// SPDX-License-Identifier: Apache-2.0
//! One disposable PostgreSQL ledger. No manual ticks or changes to clocks, effects or history.
use super::*;
use std::sync::Mutex;
use std::time::Duration as StdDuration;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

#[derive(Default)]
struct Reviews(Mutex<BTreeMap<Uuid, Vec<(Mode, String)>>>);

#[async_trait]
impl Owner for Reviews {
    async fn permits(&self, r: &Invocation) -> bool {
        r.operation == "office.check"
    }

    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        acceptance: Option<&Acceptance>,
    ) -> Observation {
        let mut log = self.0.lock().unwrap();
        let calls = log.entry(r.run).or_default();
        calls.push((mode, r.operation_key.clone()));
        let now = Utc::now();
        let work = &r.protected["workId"];
        match (r.protected["step"].as_str().unwrap(), mode) {
            ("b", Mode::Dispatch) => Observation::Accepted(Acceptance {
                binding: json!({"id":work}),
                created_at: now,
                due_at: None,
                available_until: now + Duration::hours(2),
            }),
            ("b", Mode::Lookup) => {
                assert_eq!(acceptance.unwrap().binding["id"], *work);
                assert_eq!(calls[0].1, r.operation_key);
                if calls.len() == 2 {
                    return Observation::Pending;
                }
                Observation::Confirmed {
                    output: json!({"status":"known"}),
                    evidence: json!({"id":work,"key":r.operation_key}),
                    completed_at: Some(now),
                }
            }
            ("a", Mode::Dispatch) => Observation::Invalid,
            _ => panic!("hold must suppress fresh work"),
        }
    }
}

#[tokio::test]
async fn held_arm_preserves_due_lookup_with_and_without_duplicate_hints() {
    let mut files = recovery::project(true);
    let mut export: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    export["operations"]["check"][0]["recovery"]["reconciliationIntervalSeconds"] = json!(5);
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&export).unwrap(),
    );
    // B is accepted first. A holds the run before the third arm can send.
    // The existing question follows B inside its arm, before the join.
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    let text = std::str::from_utf8(xml).unwrap();
    let task = &text[text.find("<userTask").unwrap()..text.find("</userTask>").unwrap()];
    let mut arms = String::new();
    for (order, id, to) in [
        ("first", "b", "question"),
        ("second", "a", "join"),
        ("third", "queued", "join"),
    ] {
        arms.push_str(&task.replace("question", id));
        arms.push_str(&format!(
            r#"</userTask>
          <sequenceFlow id="{order}" sourceRef="fork" targetRef="{id}"/>
          <sequenceFlow id="{id}_done" sourceRef="{id}" targetRef="{to}"/>"#
        ));
    }
    *xml = text
        .replace(
            r#"sourceRef="start" targetRef="question"/>"#,
            &format!(
                r#"sourceRef="start" targetRef="fork"/>
        <parallelGateway id="fork"/>{arms}<parallelGateway id="join"/>
        <sequenceFlow id="joined" sourceRef="join" targetRef="assess"/>"#
            ),
        )
        .replace(
            r#"sourceRef="question" targetRef="assess""#,
            r#"sourceRef="question" targetRef="join""#,
        )
        .into_bytes();

    let owner = Arc::new(Reviews::default());
    let (flow, mut caller, _dir) = customer_fixture(owner.clone(), true, files).await;
    caller.permissions.push(Permission::Wake);
    let db = flow.db.protected_session().await.unwrap();
    let engine = Engine::start(flow.clone(), StdDuration::from_secs(30))
        .await
        .unwrap();
    for (key, hints) in [("timer", false), ("race", true)] {
        let run = flow
            .admit(&caller, "accept", key, json!({"finding":"clear"}), None)
            .await
            .unwrap()
            .run;
        let until_due = timeout(StdDuration::from_secs(30), async {
            loop {
                assert_eq!(engine.sweep().await.unwrap().unavailable, 0);
                let parked = db
                    .query_opt(
                        "SELECT ceil(extract(epoch FROM (b.next_check - clock_timestamp()))*1000)::bigint
                     FROM flow_runs r JOIN flow_effects b USING(run_id)
                     WHERE run_id=$1 AND r.state='blocked' AND r.reason='invalid-evidence'
                       AND b.phase='accepted' AND r.check_expected_at=b.next_check
                       AND EXISTS (SELECT 1 FROM registry_flow_engine.history
                         WHERE instance_id=$2 AND event_data::jsonb->>'type'='TimerCreated')",
                        &[&run, &run.to_string()],
                    )
                    .await
                    .unwrap();
                if let Some(row) = parked {
                    break row.get::<_, i64>(0);
                }
                sleep(StdDuration::from_millis(40)).await;
            }
        })
        .await
        .expect("B must have a scheduled timer while A stays held");
        assert!((1..=5000).contains(&until_due));
        if hints {
            sleep(StdDuration::from_millis(until_due as u64)).await;
            let hint = || flow.wake(&caller, run, "same-result");
            tokio::try_join!(hint(), hint()).unwrap();
            assert_eq!(engine.sweep().await.unwrap().unavailable, 0);
        }
        // No sweeps, wakes or worker calls in the timer-only case after the first wait.
        let state: registry_flow_core::Execution = timeout(StdDuration::from_secs(30), async {
            loop {
                if let Some(row) = db
                    .query_opt(
                        "SELECT x.state FROM flow_runs r JOIN flow_execution x USING(run_id)
                     WHERE run_id=$1 AND r.state='blocked' AND r.reason='invalid-evidence'
                     AND r.check_expected_at=x.deadline AND r.ended_at IS NULL
                     AND EXISTS (SELECT 1 FROM flow_effects WHERE run_id=$1
                         AND disposition='committed' AND evidence->>'key'=operation_key)",
                        &[&run],
                    )
                    .await
                    .unwrap()
                {
                    break serde_json::from_value(row.get(0)).unwrap();
                }
                sleep(StdDuration::from_millis(40)).await;
            }
        })
        .await
        .expect("B must settle while A remains held");
        let signals: i64 = db
            .query_one("SELECT count(*) FROM flow_signals WHERE run_id=$1", &[&run])
            .await
            .unwrap()
            .get(0);
        assert_eq!(signals, i64::from(hints));
        assert_eq!(state.holds.len(), 1);
        assert_eq!(state.pending.len(), 2);
        assert_eq!(state.progress.calls.len(), 3, "B started its successor");
        assert!(state.progress.end.is_none());
        let held = &state.pending[state.holds.keys().next().unwrap()];
        assert_eq!(held.occurrence.step, "a");
        assert!(state
            .pending
            .values()
            .any(|p| p.occurrence.step == "queued"));
        assert_eq!(
            state
                .completed
                .values()
                .filter(|c| c.occurrence.step == "b" && c.receipt.is_some())
                .count(),
            1
        );
        let log = owner.0.lock().unwrap();
        let calls = &log[&run];
        assert_eq!(
            calls.iter().map(|c| c.0).collect::<Vec<_>>(),
            [Mode::Dispatch, Mode::Lookup, Mode::Dispatch, Mode::Lookup]
        );
        assert_ne!(calls[0].1, calls[2].1);
        assert_eq!(calls[1].1, calls[3].1);
    }
    engine.stop().await.unwrap();
}

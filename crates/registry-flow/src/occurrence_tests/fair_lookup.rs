// SPDX-License-Identifier: Apache-2.0
//! Use a fresh PostgreSQL ledger for each engine or worker test.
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

pub(super) fn parallel(human: bool, names: &[&str]) -> registry_flow_core::Index<Vec<u8>> {
    let mut files = recovery::project(human);
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    let text = std::str::from_utf8(xml).unwrap();
    let tag = if human { "userTask" } else { "serviceTask" };
    let task =
        &text[text.find(&format!("<{tag}")).unwrap()..text.find(&format!("</{tag}>")).unwrap()];
    let mut arms = String::new();
    for name in names {
        arms.push_str(&task.replace("question", name));
        arms.push_str(&format!(
            r#"</{tag}>
            <sequenceFlow id="enter_{name}" sourceRef="fork" targetRef="{name}"/>
            <sequenceFlow id="leave_{name}" sourceRef="{name}" targetRef="join"/>"#
        ));
    }
    *xml = text
        .replace(
            &format!("{task}</{tag}>"),
            &format!(r#"<parallelGateway id="fork"/>{arms}<parallelGateway id="join"/>"#),
        )
        .replace(r#"targetRef="question""#, r#"targetRef="fork""#)
        .replace(r#"sourceRef="question""#, r#"sourceRef="join""#)
        .into_bytes();
    files
}

#[derive(Default)]
struct Questions {
    checks: Mutex<BTreeMap<String, usize>>,
    issued: Mutex<BTreeMap<String, String>>,
    answers: Mutex<Vec<String>>,
    offline: std::sync::atomic::AtomicBool,
    pause: std::sync::atomic::AtomicBool,
    checking: tokio::sync::Notify,
    denied: Mutex<Option<&'static str>>,
}

#[async_trait]
impl Owner for Questions {
    async fn permits(&self, request: &Invocation) -> bool {
        assert_eq!(request.operation, "office.check");
        let step = request.protected["step"].as_str().unwrap();
        *self.checks.lock().unwrap().entry(step.into()).or_default() += 1;
        !self.offline.load(std::sync::atomic::Ordering::SeqCst)
            && *self.denied.lock().unwrap() != Some(step)
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        let step = request.protected["step"].as_str().unwrap();
        if mode == Mode::Lookup && self.pause.load(std::sync::atomic::Ordering::SeqCst) {
            self.checking.notify_one();
            std::future::pending::<()>().await;
        }
        let mut issued = self.issued.lock().unwrap();
        if mode == Mode::Dispatch {
            assert!(issued
                .insert(step.into(), request.operation_key.clone())
                .is_none());
            let now = Utc::now();
            return Observation::Accepted(Acceptance {
                binding: json!({"work":request.protected["workId"]}),
                created_at: now,
                due_at: None,
                available_until: now + Duration::hours(2),
            });
        }
        assert_eq!(mode, Mode::Lookup);
        assert_eq!(issued[step], request.operation_key);
        assert_eq!(
            accepted.unwrap().binding["work"],
            request.protected["workId"]
        );
        if self
            .answers
            .lock()
            .unwrap()
            .iter()
            .any(|answer| answer == step)
        {
            Observation::Confirmed {
                output: json!({"status":"known"}),
                evidence: json!({"key":request.operation_key}),
                completed_at: Some(Utc::now()),
            }
        } else {
            Observation::Pending
        }
    }
}

#[tokio::test]
async fn reconcile_checks_every_held_question_once_then_waits_for_the_last_answer() {
    use std::sync::atomic::Ordering;
    let owner = Arc::new(Questions::default());
    let (flow, mut caller, _dir) =
        customer_fixture(owner.clone(), true, parallel(true, &["a", "b", "c"])).await;
    caller
        .permissions
        .extend([Permission::Wake, Permission::ReadAll]);
    let db = flow.db.protected_session().await.unwrap();
    let engine = Engine::start(flow.clone(), StdDuration::from_secs(30))
        .await
        .unwrap();
    let run = flow
        .admit(
            &caller,
            "accept",
            "three",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    let wait = async |expected: &'static str| {
        timeout(StdDuration::from_secs(15), async {
            loop {
                assert_eq!(engine.sweep().await.unwrap().unavailable, 0);
                let status = flow.status(&caller, run).await.unwrap();
                if status.state == expected {
                    break status;
                }
                sleep(StdDuration::from_millis(40)).await;
            }
        })
        .await
        .expect("run should park after a bounded number of checks")
    };
    let audit_count = || async {
        db.query_one(
            "SELECT count(*) FROM flow_audit_intents WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    wait("waiting").await;
    assert_eq!(owner.issued.lock().unwrap().len(), 3);
    owner.offline.store(true, Ordering::SeqCst);
    let hint = || flow.wake(&caller, run, "offline");
    tokio::try_join!(hint(), hint()).unwrap();
    let blocked = wait("blocked").await;
    let before = owner.checks.lock().unwrap().clone();
    let retry = Command {
        command_id: Uuid::new_v4(),
        expected_revision: blocked.revision,
        action: Action::Reconcile,
        reason_code: "incident".into(),
        report: None,
        send_again: false,
        even_if_changed: false,
    };
    let receipt = flow.command(&caller, run, &retry).await.unwrap();
    assert_eq!(
        json!(receipt),
        json!(flow.command(&caller, run, &retry).await.unwrap())
    );
    let parked = wait("blocked").await;
    let checks = owner.checks.lock().unwrap().clone();
    for name in ["a", "b", "c"] {
        assert_eq!(checks[name], before[name] + 1);
    }
    let audit = audit_count().await;
    for _ in 0..3 {
        hint().await.unwrap();
        engine.sweep().await.unwrap();
        sleep(StdDuration::from_millis(50)).await;
    }
    assert_eq!(audit_count().await, audit);
    assert_eq!(*owner.checks.lock().unwrap(), checks);

    owner.offline.store(false, Ordering::SeqCst);
    *owner.answers.lock().unwrap() = vec!["b".into(), "c".into()];
    flow.command(
        &caller,
        run,
        &Command {
            command_id: Uuid::new_v4(),
            expected_revision: parked.revision,
            ..retry
        },
    )
    .await
    .unwrap();
    let partial = wait("waiting").await;
    let counts = partial.occurrences.unwrap().by_state;
    assert_eq!(counts[&OccurrenceState::Confirmed], 2);
    assert_eq!(counts[&OccurrenceState::Accepted], 1);
    let next = partial.check_expected_at.unwrap();
    assert!((20..=30).contains(&(next - Utc::now()).num_seconds()));
    let normal = owner.checks.lock().unwrap().clone();
    let healthy = order(&flow, &caller, run, Action::Reconcile, false).await;
    assert_eq!(healthy.err(), Some(Error::NothingToAsk(vec![])));
    assert_eq!(wait("waiting").await.check_expected_at, Some(next));
    assert_eq!(
        *owner.checks.lock().unwrap(),
        normal,
        "healthy poll advanced"
    );

    owner.answers.lock().unwrap().push("a".into());
    let answer = || flow.wake(&caller, run, "last-answer");
    tokio::try_join!(answer(), answer()).unwrap();
    let finished = wait("completed").await;
    assert!(finished.receipt.is_some());
    assert_eq!(finished.outcome.as_deref(), Some("referred"));
    let state: registry_flow_core::Execution = serde_json::from_value(
        db.query_one("SELECT state FROM flow_execution WHERE run_id=$1", &[&run])
            .await
            .unwrap()
            .get(0),
    )
    .unwrap();
    assert!(state.holds.is_empty() && state.pending.is_empty());
    assert_eq!(
        state
            .progress
            .calls
            .iter()
            .map(|c| c.step.as_str())
            .collect::<Vec<_>>(),
        ["enter_a/a", "enter_b/b", "enter_c/c"]
    );
    assert_eq!(
        state
            .completed
            .values()
            .filter(|c| c.occurrence.step == "join")
            .count(),
        1
    );
    assert_eq!(owner.issued.lock().unwrap().len(), 3);
    engine.stop().await.unwrap();
}

#[tokio::test]
async fn stored_completion_can_unblock_a_successor_once_without_a_second_lookup() {
    use registry_flow_core::{Execution, Stimulus};
    let mut files = recovery::project(true);
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    let text = std::str::from_utf8(xml).unwrap();
    let task = &text[text.find("<userTask").unwrap()..text.find("</userTask>").unwrap()];
    *xml = text
        .replace(
            r#"sourceRef="question" targetRef="assess"/>"#,
            &format!(
                r#"sourceRef="question" targetRef="successor"/>
        {}</userTask>
        <sequenceFlow id="reviewed_again" sourceRef="successor" targetRef="assess"/>"#,
                task.replace("question", "successor")
            ),
        )
        .into_bytes();

    let owner = Arc::new(Questions::default());
    *owner.answers.lock().unwrap() = vec!["question".into(), "successor".into()];
    let (flow, caller, _dir) = customer_fixture(owner.clone(), true, files).await;
    let db = flow.db.protected_session().await.unwrap();
    for case in ["independent", "conflict", "stopped", "live"] {
        owner.issued.lock().unwrap().clear();
        let run = flow
            .admit(&caller, "accept", case, json!({"finding":"blocked"}), None)
            .await
            .unwrap()
            .run;
        for i in 1..=3 {
            assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
        }
        let row = db
            .query_one(
                "SELECT x.state,e.step,e.output,e.evidence FROM flow_execution x
            JOIN flow_effects e USING(run_id) WHERE run_id=$1 AND e.disposition='committed'",
                &[&run],
            )
            .await
            .unwrap();
        let key: String = row.get(1);
        let mut state: Execution = serde_json::from_value(row.get(0)).unwrap();
        // Recreate a prior writer's checkpoint with a completed question,
        // its original proof and an expiry that prevented any continuation.
        state
            .holds
            .entry(key.clone())
            .or_default()
            .insert("paused".into());
        let plan = flow.plans[&flow.active].execution().unwrap();
        let mut old = plan
            .decide(
                &state,
                state.logical_time,
                Stimulus::Verified {
                    key: key.clone(),
                    output: row.get(2),
                    receipt: digest(&row.get::<_, Value>(3)).unwrap(),
                },
            )
            .unwrap()
            .state;
        let reasons = old.holds.get_mut(&key).unwrap();
        reasons.remove("paused");
        reasons.insert("recovery-expired".into());
        if case == "independent" {
            reasons.insert("authority-denied".into());
        } else if case == "conflict" {
            reasons.insert("evidence-conflict".into());
        }
        let stored = json!(old);
        db.execute(
            "UPDATE flow_execution SET state=$2,state_digest=$3 WHERE run_id=$1",
            &[&run, &stored, &digest(&stored).unwrap()],
        )
        .await
        .unwrap();
        if case == "stopped" {
            command(&flow, &caller, run, Action::Cancel).await;
        }
        let checks = owner.checks.lock().unwrap()["question"];
        // The answer is there, so no owner is asked. The next turn uses it.
        let answer = order(&flow, &caller, run, Action::Reconcile, false).await;
        assert_eq!(answer.err(), Some(Error::NothingToAsk(vec![])));
        let next = recorded(&flow, run, 4, false).await;
        assert_eq!(json!(next), json!(recorded(&flow, run, 4, false).await));
        match case {
            "live" => {
                assert!(matches!(next, Turn::Continue));
                for i in 5..=6 {
                    assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
                }
                assert!(matches!(step(&flow, run, 7, false).await, Turn::Finalize));
                assert!(matches!(step(&flow, run, 8, true).await, Turn::Done(_)));
                assert_eq!(owner.issued.lock().unwrap().len(), 2);
            }
            "stopped" => assert!(matches!(next, Turn::Finalize)),
            _ => assert!(matches!(next, Turn::Until(_))),
        }
        assert_eq!(owner.checks.lock().unwrap()["question"], checks);
        assert_eq!(
            owner.issued.lock().unwrap().contains_key("successor"),
            case == "live"
        );
    }
}

#[tokio::test]
async fn a_denied_recheck_neither_repeats_nor_advances_a_healthy_sibling() {
    use std::sync::atomic::Ordering;
    let owner = Arc::new(Questions::default());
    let (flow, caller, _dir) =
        customer_fixture(owner.clone(), true, parallel(true, &["a", "b", "c"])).await;
    let run = flow
        .admit(
            &caller,
            "accept",
            "some-held",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    let db = flow.db.protected_session().await.unwrap();
    for i in 1..=7 {
        assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
    }
    assert!(matches!(step(&flow, run, 8, false).await, Turn::Wait(_)));
    let appointment = || async {
        db.query_one("SELECT next_check FROM flow_effects WHERE run_id=$1 AND request #>> '{protected,step}'='c'",
            &[&run]).await.unwrap().get::<_,chrono::DateTime<Utc>>(0)
    };
    let scheduled = appointment().await;
    // Only the first two tasks reach their next scheduled check.
    owner.offline.store(true, Ordering::SeqCst);
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET next_check=clock_timestamp()
        WHERE run_id=$1 AND request #>> '{protected,step}' IN ('a','b')",
            &[&run]
        )
        .await
        .unwrap(),
        2
    );
    for i in [9, 10] {
        assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
    }
    assert!(matches!(step(&flow, run, 11, false).await, Turn::Wait(_)));
    let before = owner.checks.lock().unwrap().clone();
    owner.offline.store(false, Ordering::SeqCst);
    *owner.denied.lock().unwrap() = Some("a");
    owner.answers.lock().unwrap().push("b".into());
    command(&flow, &caller, run, Action::Reconcile).await;
    for i in [12, 13] {
        assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
    }
    for i in [14, 15] {
        assert!(matches!(step(&flow, run, i, false).await, Turn::Wait(_)));
    }
    assert_eq!(appointment().await, scheduled);
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("authority-denied"));
    assert_eq!(status.check_expected_at, Some(scheduled));
    let completed = db
        .query_one(
            "SELECT request #>> '{protected,step}' FROM flow_effects
        WHERE run_id=$1 AND disposition='committed'",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(completed.get::<_, &str>(0), "b");
    let counts = owner.checks.lock().unwrap();
    for name in ["a", "b", "c"] {
        assert_eq!(counts[name], before[name] + usize::from(name != "c"));
    }
}

#[tokio::test]
async fn interrupted_recheck_keeps_the_sibling_fenced_until_pending_is_recorded() {
    use std::sync::atomic::Ordering;
    let owner = Arc::new(Questions::default());
    let (flow, caller, _dir) =
        customer_fixture(owner.clone(), true, parallel(true, &["a", "b"])).await;
    let run = flow
        .admit(
            &caller,
            "accept",
            "interrupt",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    let db = flow.db.protected_session().await.unwrap();
    for i in 1..=2 {
        assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
    }
    owner.offline.store(true, Ordering::SeqCst);
    assert!(matches!(step(&flow, run, 3, false).await, Turn::Continue));
    assert!(matches!(step(&flow, run, 4, false).await, Turn::Wait(_)));
    owner.offline.store(false, Ordering::SeqCst);
    owner.pause.store(true, Ordering::SeqCst);
    command(&flow, &caller, run, Action::Reconcile).await;
    // Interrupt the worker after access passed, before the observation arrives.
    tokio::select! {
        _ = owner.checking.notified() => {},
        _ = step(&flow,run,5,false) => panic!("owner did not observe the pending command"),
    }
    let waiting = step(&flow, run, 6, false).await;
    assert_eq!(
        owner.issued.lock().unwrap().len(),
        1,
        "a fresh sibling escaped while the lookup was in flight"
    );
    assert!(matches!(waiting, Turn::Wait(_)));
    owner.pause.store(false, Ordering::SeqCst);
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET leased_until=clock_timestamp(),next_check=clock_timestamp()
       WHERE run_id=$1 AND leased_until IS NOT NULL AND reason LIKE 'recheck:%'",
            &[&run]
        )
        .await
        .unwrap(),
        1
    );
    assert!(matches!(step(&flow, run, 7, false).await, Turn::Continue));
    assert_eq!(owner.issued.lock().unwrap().len(), 1);
    assert!(matches!(step(&flow, run, 8, false).await, Turn::Continue));
    assert_eq!(owner.issued.lock().unwrap().len(), 2);
}

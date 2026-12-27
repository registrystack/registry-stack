// SPDX-License-Identifier: Apache-2.0
//! Each test requires its own empty disposable PostgreSQL ledger.
use super::*;
use std::sync::{atomic::Ordering, Mutex};
use uuid::Uuid;

#[derive(Default)]
struct Office {
    calls: Mutex<Vec<(String, Mode, bool)>>,
    lost: bool,
    unsent: bool,
    pause: Option<Mode>,
    in_flight: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

impl Office {
    fn modes(&self) -> Vec<(Mode, bool)> {
        let calls = self.calls.lock().unwrap();
        assert!(calls.iter().all(|(key, _, _)| key == &calls[0].0));
        calls.iter().map(|(_, m, a)| (*m, *a)).collect()
    }
}

#[async_trait]
impl Owner for Office {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        let first = {
            let mut calls = self.calls.lock().unwrap();
            calls.push((request.operation_key.clone(), mode, accepted.is_some()));
            calls.len() == 1
        };
        let work = &request.protected["workId"];
        if let Some(a) = accepted {
            assert_eq!(a.binding["id"], *work);
        }
        let now = Utc::now();
        // Like the real Casework adapter, close can only consume a previously
        // verified acceptance. Missing replies must be looked up by key.
        let result = match (mode, accepted.is_some()) {
            (Mode::Dispatch, false) if self.unsent => Observation::NotDispatched,
            (Mode::Dispatch, false) if self.lost && first => Observation::Unknown,
            (Mode::Lookup, false) if self.pause == Some(Mode::Dispatch) => Observation::NoReceipt,
            (Mode::Lookup | Mode::Dispatch, false) => Observation::Accepted(Acceptance {
                binding: json!({"id":work}),
                created_at: now,
                due_at: None,
                available_until: now + Duration::hours(2),
            }),
            (Mode::Lookup, true) => Observation::Confirmed {
                output: json!({"status":"known"}),
                evidence: json!({"id":work,"result":"known"}),
                completed_at: Some(now),
            },
            (Mode::Close, false) => Observation::Unknown,
            (Mode::Close, true) => Observation::Closed {
                evidence: json!({"id":work,"result":"cancelled"}),
            },
            _ => panic!("unexpected mode for an office"),
        };
        if self.pause == Some(mode) {
            self.in_flight.notify_one();
            self.release.notified().await;
        }
        result
    }
}

async fn office_run(office: Arc<Office>) -> (Flow, Principal, Uuid, tempfile::TempDir) {
    let (mut flow, caller, run, dir) = customer_run(Arc::new(Controlled {
        review: true,
        ..Controlled::default()
    }))
    .await;
    flow.owner = office;
    (flow, caller, run, dir)
}

async fn expire_lease(flow: &Flow, run: Uuid, office: &Office) {
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        office.in_flight.notified(),
    )
    .await
    .unwrap();
    // Model another worker taking over the lease without a 120-second sleep.
    // The operation, evidence, attempt budget and owner deadlines are unchanged.
    let db = flow.db.protected_session().await.unwrap();
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET leased_until=clock_timestamp(),
        next_check=clock_timestamp() WHERE run_id=$1 AND leased_until IS NOT NULL",
            &[&run]
        )
        .await
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn withdrawing_after_lost_create_looks_up_then_closes_the_original_acceptance() {
    let owner = Arc::new(Office {
        lost: true,
        ..Office::default()
    });
    let (flow, caller, run, _dir) = office_run(owner.clone()).await;
    step(&flow, run, 2, false).await;
    command(&flow, &caller, run, Action::Withdraw).await;
    step(&flow, run, 3, false).await;
    assert_eq!(
        owner.modes(),
        [(Mode::Dispatch, false), (Mode::Lookup, false)]
    );
    step(&flow, run, 4, false).await;
    assert_eq!(
        owner.modes(),
        [
            (Mode::Dispatch, false),
            (Mode::Lookup, false),
            (Mode::Close, true)
        ]
    );
    assert!(matches!(step(&flow, run, 5, false).await, Turn::Finalize));
    assert!(matches!(step(&flow, run, 6, true).await, Turn::Done(_)));
    assert_eq!(
        flow.status(&caller, run).await.unwrap().outcome.as_deref(),
        Some("withdrawn")
    );
}

#[tokio::test]
async fn stopping_after_a_definitive_non_send_requires_no_owner_settlement() {
    let owner = Arc::new(Office {
        unsent: true,
        ..Office::default()
    });
    let (flow, caller, run, _dir) = office_run(owner.clone()).await;
    step(&flow, run, 2, false).await;
    command(&flow, &caller, run, Action::Cancel).await;
    let turn = step(&flow, run, 3, false).await;
    assert_eq!(owner.modes(), [(Mode::Dispatch, false)]);
    assert!(matches!(turn, Turn::Finalize));
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT disposition FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, Option<&str>>(0), Some("suppressed"));
}

#[tokio::test]
async fn a_denied_close_waits_for_reconciliation_without_spinning() {
    let owner = Arc::new(Controlled {
        review: true,
        ..Controlled::default()
    });
    let (flow, caller, run, _dir) = customer_run(owner.clone()).await;
    step(&flow, run, 2, false).await;
    command(&flow, &caller, run, Action::Cancel).await;
    owner.revoked.store(true, Ordering::SeqCst);
    step(&flow, run, 3, false).await;
    let next = step(&flow, run, 4, false).await;
    assert!(
        !matches!(next, Turn::Continue),
        "denied close is immediately retried"
    );
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "blocked");
    assert_eq!(status.reason.as_deref(), Some("authority-denied"));
    owner.revoked.store(false, Ordering::SeqCst);
    command(&flow, &caller, run, Action::Reconcile).await;
    step(&flow, run, 5, false).await;
    assert!(matches!(step(&flow, run, 6, false).await, Turn::Finalize));
}

#[tokio::test]
async fn restored_lookup_authority_and_verified_completion_release_the_resolved_hold() {
    let owner = Arc::new(Controlled {
        review: true,
        project_time: Some(true),
        ..Controlled::default()
    });
    let (flow, caller, run, _dir) = customer_run(owner.clone()).await;
    step(&flow, run, 2, false).await;
    owner.revoked.store(true, Ordering::SeqCst);
    step(&flow, run, 3, false).await;
    step(&flow, run, 4, false).await;
    assert_eq!(
        flow.status(&caller, run).await.unwrap().reason.as_deref(),
        Some("authority-denied")
    );
    owner.revoked.store(false, Ordering::SeqCst);
    command(&flow, &caller, run, Action::Reconcile).await;
    step(&flow, run, 5, false).await;
    step(&flow, run, 6, false).await;
    assert_eq!(
        owner
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, m)| *m)
            .collect::<Vec<_>>(),
        [Mode::Dispatch, Mode::Lookup]
    );
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason, None);
    assert_eq!(status.waiting_for.as_deref(), Some("timer"));
}

#[tokio::test]
async fn lost_lease_does_not_discard_positive_acceptance_in_favour_of_absence() {
    let owner = Arc::new(Office {
        pause: Some(Mode::Dispatch),
        ..Office::default()
    });
    let (flow, _caller, run, _dir) = office_run(owner.clone()).await;
    let takeover = async {
        expire_lease(&flow, run, &owner).await;
        step(&flow, run, 3, false).await;
        owner.release.notify_one();
    };
    tokio::join!(step(&flow, run, 2, false), takeover);
    assert_eq!(
        owner.modes(),
        [(Mode::Dispatch, false), (Mode::Lookup, false)]
    );
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT phase,attempts,acceptance IS NOT NULL FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i16>(1), 1);
    assert_eq!(row.get::<_, &str>(0), "accepted");
    assert!(row.get::<_, bool>(2));
}

#[tokio::test]
async fn late_terminal_result_conflicting_with_closure_is_not_silently_discarded() {
    let owner = Arc::new(Office {
        pause: Some(Mode::Lookup),
        ..Office::default()
    });
    let (flow, caller, run, _dir) = office_run(owner.clone()).await;
    step(&flow, run, 2, false).await;
    let takeover = async {
        expire_lease(&flow, run, &owner).await;
        command(&flow, &caller, run, Action::Withdraw).await;
        step(&flow, run, 4, false).await;
        owner.release.notify_one();
    };
    tokio::join!(step(&flow, run, 3, false), takeover);
    assert_eq!(
        owner.modes(),
        [
            (Mode::Dispatch, false),
            (Mode::Lookup, true),
            (Mode::Close, true)
        ]
    );
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT count(*) FROM flow_effect_conflicts WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    assert!(!matches!(
        step(&flow, run, 5, false).await,
        Turn::Finalize | Turn::Done(_)
    ));
}

#[tokio::test]
async fn inventory_refuses_a_review_misclassified_as_an_abandonable_read() {
    let (flow, _caller, run, _dir) = office_run(Arc::new(Office::default())).await;
    step(&flow, run, 2, false).await;
    let plan = flow.plans.values().next().unwrap().clone();
    assert!(flow
        .db
        .inspect_for(Some(plan.clone()), &[])
        .await
        .unwrap()
        .blocked
        .is_empty());
    let db = flow.db.protected_session().await.unwrap();
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET kind='read' WHERE run_id=$1
        AND kind='review' AND phase='accepted'",
            &[&run]
        )
        .await
        .unwrap(),
        1
    );
    let assessment = flow.db.inspect_for(Some(plan), &[]).await.unwrap();
    assert_eq!(
        assessment.blocked.len(),
        1,
        "a stopped read would skip the office closure"
    );
    assert_eq!(assessment.blocked[0].run, run);
    assert_eq!(assessment.blocked[0].reason, "stored-work-mismatch");
}

#[tokio::test]
async fn cancellation_of_an_interrupted_generation_cannot_leave_an_inert_wait() {
    let (flow, caller, run, _dir) = office_run(Arc::new(Office::default())).await;
    step(&flow, run, 2, false).await;
    let revision = flow.status(&caller, run).await.unwrap().revision;
    let mut db = flow.db.protected_session().await.unwrap();
    let tx = db.transaction().await.unwrap();
    assert!(engine::interrupt(
        &tx,
        Ticket {
            run,
            generation: 1,
            invocation: 3
        },
        revision,
        true
    )
    .await
    .unwrap());
    tx.commit().await.unwrap();
    command(&flow, &caller, run, Action::Cancel).await;
    let row = db
        .query_one(
            "SELECT state,interrupted,generation,EXISTS(
        SELECT 1 FROM flow_outbox WHERE run_id=$1 AND intent='start:2' AND state='pending')
        FROM flow_runs WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert!(
        row.get::<_, &str>(0) == "blocked"
            || (!row.get::<_, bool>(1) && row.get::<_, i64>(2) == 2 && row.get::<_, bool>(3)),
        "an interrupted generation discards wake intents and cannot settle the task"
    );
}

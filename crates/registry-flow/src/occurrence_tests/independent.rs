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
        // The v2 office can prevent a racing creation by the original key
        // before any acceptance reaches Flow.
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
            (Mode::Close, false) => Observation::Closed {
                evidence: json!({"key":request.operation_key,"prevented":true}),
            },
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
async fn withdrawing_after_lost_create_settles_by_the_original_key_before_acceptance() {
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
        [(Mode::Dispatch, false), (Mode::Close, false)]
    );
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT disposition,evidence->>'key'=operation_key FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "prevented");
    assert!(row.get::<_, bool>(1));
    assert!(matches!(step(&flow, run, 4, false).await, Turn::Finalize));
    assert!(matches!(step(&flow, run, 5, true).await, Turn::Done(_)));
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
    // Every durable checkpoint must agree on whether a lookup is still
    // blocked. A newly scheduled lookup cannot still have a denial reason.
    flow.db
        .protected_session()
        .await
        .unwrap()
        .batch_execute(
            "ALTER TABLE flow_effects ADD CONSTRAINT checkpoint_consistency
         CHECK (next_check IS NULL OR reason IS DISTINCT FROM 'authority-denied')",
        )
        .await
        .unwrap();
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
    let owner = Arc::new(Office::default());
    let (flow, caller, run, _dir) = office_run(owner.clone()).await;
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
    let cancel = Command {
        command_id: Uuid::new_v4(),
        expected_revision: flow.status(&caller, run).await.unwrap().revision,
        action: Action::Cancel,
        reason_code: "incident".into(),
        report: None,
    };
    let stopped = flow.command(&caller, run, &cancel).await.unwrap();
    assert_eq!(stopped.state, "blocked");
    assert_eq!(stopped.reason.as_deref(), Some("execution-interrupted"));
    assert_eq!(stopped.next_action.as_deref(), Some("operator-reconcile"));
    assert_eq!(
        flow.command(&caller, run, &cancel).await.unwrap().revision,
        stopped.revision
    );
    let row = db
        .query_one(
            "SELECT interrupted,generation,stopping,EXISTS(
        SELECT 1 FROM flow_outbox WHERE run_id=$1 AND intent LIKE 'wake:%')
        FROM flow_runs WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0));
    assert_eq!(row.get::<_, i64>(1), 1);
    assert_eq!(row.get::<_, &str>(2), "cancel");
    assert!(!row.get::<_, bool>(3));
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(matches!(step(&flow, run, 3, false).await, Turn::Fenced));
    for invocation in 1..=3 {
        let turn = flow
            .tick(
                Ticket {
                    run,
                    generation: 2,
                    invocation,
                },
                invocation == 3,
                5000,
                INTERPRETER_VERSION_V2,
            )
            .await
            .unwrap();
        assert!(matches!(
            (invocation, turn),
            (1, Turn::Continue) | (2, Turn::Finalize) | (3, Turn::Done(_))
        ));
    }
    assert_eq!(
        owner.modes(),
        [(Mode::Dispatch, false), (Mode::Close, true)]
    );
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "cancelled");
}

#[tokio::test]
async fn inventory_rejects_missing_acceptance_and_changed_procedure_without_touching_the_owner() {
    let owner = Arc::new(Office::default());
    let (flow, _caller, run, _dir) = office_run(owner.clone()).await;
    step(&flow, run, 2, false).await;
    let db = flow.db.protected_session().await.unwrap();
    let plan = flow.plans.values().next().unwrap().clone();
    let row = db
        .query_one(
            "SELECT request,acceptance FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    let mut request: Value = row.get(0);
    let accepted: Value = row.get(1);
    db.execute(
        "UPDATE flow_effects SET acceptance=NULL WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    let missing = flow.db.inspect().await.unwrap();
    request["protected"]["procedure"] = json!("uninstalled");
    db.execute(
        "UPDATE flow_effects SET acceptance=$2,request=$3,request_digest=$4 WHERE run_id=$1",
        &[&run, &accepted, &request, &digest(&request).unwrap()],
    )
    .await
    .unwrap();
    let changed = flow.db.inspect_for(Some(plan), &[]).await.unwrap();
    assert_eq!((missing.blocked.len(), changed.blocked.len()), (1, 1));
    for blocked in [missing.blocked, changed.blocked] {
        assert_eq!(blocked[0].reason, "stored-work-mismatch");
        assert!(!blocked[0].can_cancel);
    }
    assert_eq!(owner.modes(), [(Mode::Dispatch, false)]);
}

#[tokio::test]
async fn inventory_isolates_a_missing_completion_instead_of_reporting_database_outage() {
    let (flow, caller, run, _dir) = office_run(Arc::new(Office::default())).await;
    let other = flow
        .admit(
            &caller,
            "accept",
            "other",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    for invocation in 2..=4 {
        step(&flow, run, invocation, false).await;
    }
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
    let db = flow.db.protected_session().await.unwrap();
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET output=NULL WHERE run_id=$1 AND phase='confirmed'",
            &[&run]
        )
        .await
        .unwrap(),
        1
    );
    let review = flow.db.inspect().await.unwrap();
    assert!(review.open.contains(&other));
    assert_eq!(review.blocked.len(), 1);
    assert_eq!(review.blocked[0].run, run);
    assert_eq!(review.blocked[0].reason, "stored-work-mismatch");
}

#[tokio::test]
async fn stopping_between_business_end_and_finalize_cannot_mix_dispositions() {
    let (flow, caller, _, _dir) = office_run(Arc::new(Office::default())).await;
    let run = flow
        .admit(
            &caller,
            "accept",
            "short",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    for invocation in 1..=3 {
        step(&flow, run, invocation, false).await;
    }
    assert!(matches!(step(&flow, run, 4, false).await, Turn::Finalize));
    let stop = Command {
        command_id: Uuid::new_v4(),
        expected_revision: flow.status(&caller, run).await.unwrap().revision,
        action: Action::Cancel,
        reason_code: "requested".into(),
        report: None,
    };
    let response = flow.command(&caller, run, &stop).await;
    assert!(matches!(response, Ok(_) | Err(Error::Conflict)));
    assert!(matches!(step(&flow, run, 5, true).await, Turn::Done(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(
        (status.state.as_str(), status.outcome.as_deref()),
        ("completed", Some("referred"))
    );
}

#[tokio::test]
async fn wrong_interpreter_cannot_send_and_reconciliation_uses_the_pinned_generation() {
    let owner = Arc::new(Office::default());
    let (flow, caller, run, _dir) = office_run(owner.clone()).await;
    let first = Ticket {
        run,
        generation: 1,
        invocation: 2,
    };
    assert!(matches!(
        flow.tick(first, false, 5000, INTERPRETER_VERSION)
            .await
            .unwrap(),
        Turn::Fenced
    ));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("unsupported-history"));
    assert_eq!(status.next_action.as_deref(), Some("operator-restore"));
    assert!(owner.modes().is_empty());
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(matches!(step(&flow, run, 2, false).await, Turn::Fenced));
    let fresh = Ticket {
        run,
        generation: 2,
        invocation: 1,
    };
    for _ in 0..2 {
        assert!(matches!(
            flow.tick(fresh, false, 5000, INTERPRETER_VERSION_V2)
                .await
                .unwrap(),
            Turn::Continue
        ));
    }
    assert_eq!(owner.modes(), [(Mode::Dispatch, false)]);
}

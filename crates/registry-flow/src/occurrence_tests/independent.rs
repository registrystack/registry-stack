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
        std::time::Duration::from_secs(30),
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

#[derive(Default)]
struct DeliveryReports {
    sent: Mutex<Option<(String, Acceptance)>>,
    submitted: tokio::sync::Notify,
    delivered: std::sync::atomic::AtomicBool,
    next: Mutex<Option<Observation>>,
    unavailable: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl Owner for DeliveryReports {
    async fn access(&self, request: &Invocation) -> crate::Result<()> {
        if self.unavailable.load(Ordering::SeqCst) {
            return Err(Error::Unavailable);
        }
        if self.permits(request).await {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }

    async fn permits(&self, request: &Invocation) -> bool {
        request.operation == "office.check"
    }

    async fn prepare(&self, r: &Invocation) -> crate::Result<Option<Value>> {
        Ok(Some(
            json!({"key":r.operation_key,"step":r.protected["step"],"operation":r.operation,
            "scope":"scope-1","request":"request-1"}),
        ))
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        saved: Option<&Acceptance>,
    ) -> Observation {
        let mut sent = self.sent.lock().unwrap();
        if mode == Mode::Dispatch {
            // The sender's clock has already passed its send deadline. A
            // prompt lookup need not wait for any real-time clock boundary.
            let created_at = Utc::now() - Duration::seconds(2);
            let receipt = Acceptance {
                binding: json!({"trace":request.protected["prepared"],"receipt":{
                    "binding":"same-notice","receipt":{"id":"sms-1","status":"queued",
                    "links":{"self":"/v1/messages/sms-1","cancel":"/v1/messages/sms-1/cancel"}}}}),
                created_at,
                due_at: None,
                available_until: created_at + Duration::seconds(1),
            };
            assert!(sent
                .replace((digest(&json!(request)).unwrap(), receipt))
                .is_none());
            return Observation::Unknown;
        }
        let (original, receipt) = sent.as_ref().unwrap();
        assert_eq!(mode, Mode::Lookup);
        assert_eq!(original, &digest(&json!(request)).unwrap());
        assert!(Utc::now() >= receipt.available_until);
        assert!(saved.is_none_or(|s| s == receipt));
        if let Some(result) = self.next.lock().unwrap().take() {
            return result;
        }
        if saved.is_none() {
            return Observation::Accepted(receipt.clone());
        }
        if !self.delivered.load(Ordering::SeqCst) {
            self.submitted.notify_one();
            return Observation::Pending;
        }
        Observation::Confirmed {
            output: json!({"status":"delivered","message":"sms-1"}),
            evidence: json!({"receipt":receipt.binding,"key":request.operation_key}),
            completed_at: None,
        }
    }
}

async fn notification_fixture(owner: Arc<dyn Owner>) -> (Flow, Principal, tempfile::TempDir) {
    let mut files = recovery::project(false);
    let mut source: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let op = &mut source["operations"]["check"][0];
    op["activity"] = json!("send-message");
    op["settings"] = json!({"evidence":"delivered"});
    op["outputs"]["message"] = json!({"type":"reference","basis":"confirmed"});
    op["outputs"]["status"]["codes"] = json!(["delivered", "delivery-expired"]);
    op["recovery"] = json!({"method":"lookup","settlement":"by-key","protection":"none",
        "maximumAttempts":1,"retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":300});
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&source).unwrap(),
    );
    let xml = files.get_mut("processes/accept.bpmn").unwrap();
    *xml=std::str::from_utf8(xml).unwrap().replace(r#"ref="office.check""#,r#"ref="office.check" evidence="delivered""#)
        .replace(r#"<sequenceFlow id="done" sourceRef="question" targetRef="assess"/>"#, r#"
          <exclusiveGateway id="report"/>
          <endEvent id="expired"/>
          <sequenceFlow id="done" sourceRef="question" targetRef="report"/>
          <sequenceFlow id="received" sourceRef="report" targetRef="assess">
            <conditionExpression xsi:type="bpmn:tFormalExpression">question.status = "delivered"</conditionExpression>
          </sequenceFlow>
          <sequenceFlow id="unsent" sourceRef="report" targetRef="expired">
            <conditionExpression xsi:type="bpmn:tFormalExpression">question.status = "delivery-expired"</conditionExpression>
          </sequenceFlow>"#).into_bytes();
    worker_fixture(
        owner,
        files,
        "intake",
        "office.check",
        Binding {
            destination: "messages".into(),
            audience: "desk".into(),
            role: "worker".into(),
            kind: Kind::Notification,
            owner_expiry: false,
            maximum_attempts: 1,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 60,
            receipt_seconds: 300,
            business_uniqueness: false,
        },
    )
    .await
}

#[tokio::test]
async fn lost_notification_acceptance_preserves_send_deadline_and_waits_for_delivery_after_restart()
{
    use std::time::Duration as StdDuration;
    let owner = Arc::new(DeliveryReports::default());
    let (flow, caller, _dir) = notification_fixture(owner.clone()).await;
    let run = flow
        .admit(
            &caller,
            "accept",
            "delivery",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    let ledger = flow.db.protected_session().await.unwrap();
    let engine = Engine::start(flow.clone(), StdDuration::from_secs(30))
        .await
        .unwrap();
    engine.sweep().await.unwrap();
    tokio::time::timeout(StdDuration::from_secs(15), async {
        loop {
            let status = flow.status(&caller, run).await.unwrap();
            assert_ne!(status.reason.as_deref(), Some("acceptance-mismatch"));
            tokio::select! {
                _ = owner.submitted.notified() => break,
                _ = tokio::time::sleep(StdDuration::from_millis(50)) => {}
            }
        }
    })
    .await
    .expect("lost acceptance should be recovered by key");
    engine.stop().await.unwrap();
    let stored = ledger
        .query_one(
            "SELECT attempts,acceptance,recovery_until FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(stored.get::<_, i16>(0), 1);
    assert_eq!(
        stored.get::<_, Value>(1),
        json!(owner.sent.lock().unwrap().as_ref().unwrap().1)
    );
    assert!(flow.status(&caller, run).await.unwrap().receipt.is_none());

    owner.delivered.store(true, Ordering::SeqCst);
    let engine = Engine::start(flow.clone(), StdDuration::from_secs(30))
        .await
        .unwrap();
    tokio::time::timeout(StdDuration::from_secs(15), async {
        loop {
            assert_eq!(engine.sweep().await.unwrap().unavailable, 0);
            let status = flow.status(&caller, run).await.unwrap();
            if status.receipt.is_some() {
                assert_eq!(status.outcome.as_deref(), Some("referred"));
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(50)).await;
        }
    })
    .await
    .expect("delivery should settle after restart");
    engine.stop().await.unwrap();
    let row = ledger.query_one("SELECT attempts,acceptance,recovery_until,output FROM flow_effects WHERE run_id=$1 AND disposition='committed'", &[&run]).await.unwrap();
    assert_eq!(row.get::<_, i16>(0), 1);
    assert_eq!(row.get::<_, Value>(1), stored.get::<_, Value>(1));
    assert_eq!(
        row.get::<_, chrono::DateTime<Utc>>(2),
        stored.get::<_, chrono::DateTime<Utc>>(2)
    );
    assert_eq!(row.get::<_, Value>(3)["status"], "delivered");
}

#[tokio::test]
async fn busy_lookup_keeps_its_recheck_across_a_lease_loss() {
    let owner = Arc::new(Office {
        pause: Some(Mode::Lookup),
        ..Office::default()
    });
    let (flow, caller, run, _dir) = office_run(owner.clone()).await;
    step(&flow, run, 2, false).await;
    tokio::select! {
        _ = owner.in_flight.notified() => {}
        _ = step(&flow,run,3,false) => panic!("expected an interrupted observation"),
    }
    command(&flow, &caller, run, Action::Reconcile).await;
    assert!(matches!(
        step(&flow, run, 4, false).await,
        Turn::Wait(1..=120000)
    ));
    assert_eq!(
        owner.modes(),
        [(Mode::Dispatch, false), (Mode::Lookup, true)]
    );
    // Only the lease expires. A former worker's appointment is still in the future.
    let db = flow.db.protected_session().await.unwrap();
    assert_eq!(
        db.execute(
            "UPDATE flow_effects SET leased_until=clock_timestamp()
        WHERE run_id=$1 AND leased_until IS NOT NULL AND next_check>clock_timestamp()",
            &[&run]
        )
        .await
        .unwrap(),
        1
    );
    owner.release.notify_one();
    assert!(matches!(step(&flow, run, 3, false).await, Turn::Continue));
    assert_eq!(
        owner.modes(),
        [
            (Mode::Dispatch, false),
            (Mode::Lookup, true),
            (Mode::Lookup, true)
        ]
    );
    assert!(matches!(step(&flow, run, 5, false).await, Turn::Wait(_)));
}

#[tokio::test]
async fn notification_recheck_requires_evidence_of_a_misclassified_send_deadline() {
    let owner = Arc::new(DeliveryReports::default());
    let (flow, caller, _dir) = notification_fixture(owner.clone()).await;
    let db = flow.db.protected_session().await.unwrap();
    for case in [
        "ambiguous",
        "unproven",
        "wrong-acceptance",
        "wrong-trace",
        "wrong-message",
        "bad-window",
        "early-mismatch",
        "reported",
        "unavailable",
        "conflict",
        "expired",
    ] {
        owner.sent.lock().unwrap().take();
        let run = flow
            .admit(&caller, "accept", case, json!({"finding":"blocked"}), None)
            .await
            .unwrap()
            .run;
        for i in [1, 2] {
            assert!(matches!(step(&flow, run, i, false).await, Turn::Continue));
        }
        let receipt = owner.sent.lock().unwrap().as_ref().unwrap().1.clone();
        // Recreate a previous worker's checkpoint. An earlier mismatch
        // cannot be attributed to an already elapsed send deadline.
        let row = db
            .query_one(
                "UPDATE flow_effects SET reason='acceptance-mismatch',next_check=NULL
            WHERE run_id=$1 AND acceptance IS NULL RETURNING step",
                &[&run],
            )
            .await
            .unwrap();
        let key: String = row.get(0);
        let mut state: registry_flow_core::Execution = serde_json::from_value(
            db.query_one("SELECT state FROM flow_execution WHERE run_id=$1", &[&run])
                .await
                .unwrap()
                .get(0),
        )
        .unwrap();
        state
            .holds
            .entry(key.clone())
            .or_default()
            .insert("acceptance-mismatch".into());
        let stored = json!(state);
        db.execute(
            "UPDATE flow_execution SET state=$2,state_digest=$3 WHERE run_id=$1",
            &[&run, &stored, &digest(&stored).unwrap()],
        )
        .await
        .unwrap();
        let when = if matches!(case, "ambiguous" | "early-mismatch") {
            receipt.created_at
        } else {
            Utc::now()
        };
        if case != "unproven" {
            db.execute("INSERT INTO flow_audit_intents (event_id, run_id, action, actor_key, detail, recorded_at)
                VALUES ($1,$2,'held','worker',$3,$4)",
                &[&Uuid::new_v4(),&run,&json!({"key":key,"reason":"acceptance-mismatch"}),&when]).await.unwrap();
        }
        if matches!(
            case,
            "reported" | "wrong-trace" | "wrong-message" | "bad-window" | "early-mismatch"
        ) {
            // Messaging may already have a terminal report on the first
            // successful lookup. It carries the same original acceptance.
            let mut proof = json!({"trace":receipt.binding["trace"],"receipt":{
                "receipt":receipt.binding["receipt"],"status":"delivered","dispatch":"submitted",
                "report":"delivered","acceptedAt":receipt.created_at,"expiresAt":receipt.available_until,
                "reportedAt":Utc::now()}});
            match case {
                "wrong-trace" => proof["trace"]["key"] = json!("another-operation"),
                "wrong-message" => proof["receipt"]["receipt"]["receipt"]["id"] = json!("sms-2"),
                "bad-window" => proof["receipt"]["expiresAt"] = json!(receipt.created_at),
                _ => {}
            }
            *owner.next.lock().unwrap() = Some(Observation::Confirmed {
                output: json!({"status":"delivered","message":"sms-1"}),
                evidence: proof,
                completed_at: None,
            });
        }
        if case == "wrong-acceptance" {
            let mut other = receipt.clone();
            other.binding["trace"]["key"] = json!("another-operation");
            *owner.next.lock().unwrap() = Some(Observation::Accepted(other));
        }
        owner
            .unavailable
            .store(case == "unavailable", Ordering::SeqCst);
        command(&flow, &caller, run, Action::Reconcile).await;
        assert!(matches!(step(&flow, run, 3, false).await, Turn::Continue));
        let next = step(&flow, run, 4, false).await;
        if case == "reported" {
            assert!(
                matches!(next, Turn::Finalize),
                "the original delivery report should settle the notification"
            );
            assert!(matches!(step(&flow, run, 5, true).await, Turn::Done(_)));
            let settled=db.query_one("SELECT acceptance,attempts FROM flow_effects WHERE run_id=$1 AND disposition='committed'", &[&run]).await.unwrap();
            assert_eq!(settled.get::<_, Value>(0), json!(receipt));
            assert_eq!(settled.get::<_, i16>(1), 1);
            continue;
        }
        assert!(matches!(next, Turn::Wait(_)));
        let record = db
            .query_one(
                "SELECT acceptance,reason,attempts FROM flow_effects WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(record.get::<_, i16>(2), 1);
        if case == "unavailable" {
            assert_eq!(record.get::<_, &str>(1), "owner-unavailable");
            assert!(record.get::<_, Option<Value>>(0).is_none());
            assert!(matches!(step(&flow, run, 5, false).await, Turn::Wait(_)));
            owner.unavailable.store(false, Ordering::SeqCst);
            command(&flow, &caller, run, Action::Reconcile).await;
            assert!(matches!(step(&flow, run, 6, false).await, Turn::Continue));
            let saved = db
                .query_one(
                    "SELECT acceptance FROM flow_effects WHERE run_id=$1",
                    &[&run],
                )
                .await
                .unwrap();
            assert_eq!(saved.get::<_, Value>(0), json!(receipt));
            continue;
        }
        if matches!(
            case,
            "ambiguous"
                | "unproven"
                | "wrong-acceptance"
                | "wrong-trace"
                | "wrong-message"
                | "bad-window"
                | "early-mismatch"
        ) {
            assert_eq!(
                record.get::<_, Option<&str>>(1),
                Some("acceptance-mismatch"),
                "{case}"
            );
            assert!(record.get::<_, Option<Value>>(0).is_none());
            // A later acceptance cannot explain a contradictory report.
            command(&flow, &caller, run, Action::Reconcile).await;
            assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
            assert!(matches!(step(&flow, run, 6, false).await, Turn::Wait(_)));
            assert_eq!(
                flow.status(&caller, run).await.unwrap().reason.as_deref(),
                Some("acceptance-mismatch")
            );
            continue;
        }
        assert_eq!(record.get::<_, Value>(0), json!(receipt));
        // A transport failure cannot supply a final outcome.
        *owner.next.lock().unwrap() = Some(Observation::Unknown);
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
        assert!(flow.status(&caller, run).await.unwrap().receipt.is_none());
        *owner.next.lock().unwrap() = Some(if case == "expired" {
            Observation::Confirmed {
                output: json!({"status":"delivery-expired","message":"sms-1"}),
                evidence: json!({"receipt":receipt.binding,"status":"expired"}),
                completed_at: None,
            }
        } else {
            let mut other = receipt.clone();
            other.binding["receipt"]["receipt"]["id"] = json!("another-message");
            Observation::Accepted(other)
        });
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert!(matches!(step(&flow, run, 6, false).await, Turn::Continue));
        let next = step(&flow, run, 7, false).await;
        if case == "expired" {
            assert!(matches!(next, Turn::Finalize));
            assert!(matches!(step(&flow, run, 8, true).await, Turn::Done(_)));
            assert_eq!(
                flow.status(&caller, run).await.unwrap().outcome.as_deref(),
                Some("expired")
            );
        } else {
            assert!(matches!(next, Turn::Wait(_)));
            command(&flow, &caller, run, Action::Reconcile).await;
            assert!(matches!(step(&flow, run, 8, false).await, Turn::Wait(_)));
            assert_eq!(
                flow.status(&caller, run).await.unwrap().reason.as_deref(),
                Some("evidence-conflict")
            );
        }
        let record = db
            .query_one(
                "SELECT attempts,acceptance FROM flow_effects WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(record.get::<_, i16>(0), 1);
        assert_eq!(record.get::<_, Value>(1), json!(receipt));
    }
}

#[tokio::test]
async fn legacy_reconcile_requires_the_current_command_receipt_and_runs_once() {
    let owner = Arc::new(Controlled {
        review: true,
        ..Default::default()
    });
    let (flow, caller, run, _dir) = customer_run(owner.clone()).await;
    let db = flow.db.protected_session().await.unwrap();
    step(&flow, run, 2, false).await;
    owner.revoked.store(true, Ordering::SeqCst);
    step(&flow, run, 3, false).await;
    step(&flow, run, 4, false).await;
    let held = || async {
        db.query_one(
            "SELECT count(*) FROM flow_audit_intents WHERE run_id=$1 AND action='held'",
            &[&run],
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
    };
    let before = held().await;
    let command = Command {
        command_id: Uuid::new_v4(),
        expected_revision: flow.status(&caller, run).await.unwrap().revision,
        action: Action::Reconcile,
        reason_code: "incident".into(),
        report: None,
    };
    let receipt = flow.command(&caller, run, &command).await.unwrap();
    // The prior writer stored a run-level acknowledgement and no per-effect mark.
    let legacy = || async {
        assert_eq!(db.execute(
            "UPDATE flow_effects SET reason='authority-denied' WHERE run_id=$1 AND reason='recheck'",
            &[&run],
        ).await.unwrap(),1);
    };
    legacy().await;
    assert_eq!(receipt.reason.as_deref(), Some("reconciling"));
    assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
    assert_eq!(held().await, before + 1);
    assert_eq!(
        json!(receipt),
        json!(flow.command(&caller, run, &command).await.unwrap())
    );
    assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
    assert!(matches!(step(&flow, run, 6, false).await, Turn::Wait(_)));
    // An old receipt cannot authorize a different run revision.
    db.execute(
        "UPDATE flow_runs SET state='running',reason='reconciling' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    assert!(matches!(step(&flow, run, 7, false).await, Turn::Wait(_)));
    assert_eq!(held().await, before + 1);
    assert_eq!(owner.calls.lock().unwrap().len(), 1);

    owner.revoked.store(false, Ordering::SeqCst);
    let retry = Command {
        command_id: Uuid::new_v4(),
        expected_revision: flow.status(&caller, run).await.unwrap().revision,
        ..command
    };
    flow.command(&caller, run, &retry).await.unwrap();
    legacy().await;
    assert!(matches!(step(&flow, run, 8, false).await, Turn::Continue));
    assert!(matches!(step(&flow, run, 9, false).await, Turn::Wait(_)));
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "waiting");
    let calls = owner.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].1, Mode::Lookup);
}

// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "postgres-test")]
//! A dedicated test receiver can account for a late receipt without
//! consuming an event twice, even after retirement of its original plan.

use async_trait::async_trait;
use chrono::{TimeDelta, Utc};
use registry_flow::*;
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
use registry_platform_posture::Posture;
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[path = "support/message.rs"]
mod message;

fn install(version: &str) -> Arc<InstalledPlan> {
    Arc::new(message::install(version, true))
}

fn input_for(key: &str) -> Value {
    json!({"finding":"blocked","to":format!("{key}@office.test")})
}

#[derive(Default)]
struct Faults {
    first: Option<String>,
    dispatch: Option<(String, String)>,
    send_window: Option<TimeDelta>,
    lose_acceptance: bool,
    original: Option<Acceptance>,
    receipt: bool,
    pending: bool,
    inactive: bool,
    empty_proof: bool,
    lookups: usize,
    closes: usize,
}
#[derive(Default)]
struct Receiver(Mutex<Faults>);

#[async_trait]
impl Owner for Receiver {
    async fn permits(&self, r: &Invocation) -> bool {
        r.protected["process"] == "accept"
            && r.protected["occurrence"]["step"] == r.protected["step"]
            && r.operation == "office.check"
            && r.destination == "local-office"
    }
    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        if r.protected["step"] == "first" {
            assert!(self
                .0
                .lock()
                .unwrap()
                .first
                .replace(r.operation_key.clone())
                .is_none());
            assert_eq!(mode, Mode::Dispatch);
            return Observation::Confirmed {
                output: json!({"status":"delivered","message":"sms-1"}),
                evidence: json!({"key":r.operation_key}),
                completed_at: None,
            };
        }
        let mut state = self.0.lock().unwrap();
        assert_eq!(r.protected["step"], "send");
        assert_ne!(state.first.as_ref().unwrap(), &r.operation_key);
        let identity = (r.operation_key.clone(), r.binding_revision.clone());
        if mode == Mode::Dispatch {
            assert!(state.dispatch.replace(identity).is_none());
            if let Some(window) = state.send_window {
                let now = Utc::now();
                let receipt = Acceptance {
                    binding: json!({"key":r.operation_key}),
                    created_at: now - TimeDelta::minutes(1),
                    due_at: None,
                    available_until: now + window,
                };
                if state.lose_acceptance {
                    state.original = Some(receipt);
                    return Observation::Unknown;
                }
                return Observation::Accepted(receipt);
            }
            return Observation::Unknown;
        }
        if mode == Mode::Close {
            state.closes += 1;
        } else {
            assert_eq!(mode, Mode::Lookup);
        }
        assert_eq!(state.dispatch.as_ref(), Some(&identity));
        state.lookups += 1;
        if let Some(original) = &state.original {
            let Some(saved) = accepted else {
                return Observation::Accepted(original.clone());
            };
            assert!(saved == original && Utc::now() >= saved.available_until);
        }
        if state.send_window.is_some() {
            if accepted.is_none() {
                let now = Utc::now();
                return Observation::Accepted(Acceptance {
                    binding: json!({"key":r.operation_key}),
                    created_at: now - TimeDelta::minutes(1),
                    due_at: None,
                    available_until: now - TimeDelta::seconds(1),
                });
            }
            let acceptance = accepted.unwrap();
            assert_eq!(acceptance.binding["key"], r.operation_key);
            if Utc::now() < acceptance.available_until {
                return Observation::Pending;
            }
        }
        if state.empty_proof {
            return Observation::DeliveredAccessInactive {
                evidence: json!({}),
            };
        }
        if state.inactive {
            return Observation::DeliveredAccessInactive {
                evidence: json!({"key":r.operation_key, "receipt":"private-receipt"}),
            };
        }
        if !state.receipt {
            if state.pending {
                return Observation::Pending;
            }
            return Observation::Unknown;
        }
        Observation::Confirmed {
            output: json!({"status":"delivered","message":"sms-1"}),
            evidence: json!({"key":r.operation_key}),
            completed_at: None,
        }
    }
}

fn command(state: &Status, action: Action) -> Command {
    Command {
        action,
        reason_code: "incident".into(),
        report: None,
        send_again: false,
        even_if_changed: false,
        expected_revision: state.revision,
        command_id: Uuid::new_v4(),
    }
}

async fn wait(flow: &Flow, user: &Principal, engine: &Engine, run: Uuid, want: &str) -> Status {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        engine.sweep().await.unwrap();
        let status = flow.status(user, run).await.unwrap();
        if status.state == want {
            return status;
        }
        assert_ne!(status.state, "blocked", "expected {want}, got {status:?}");
        assert!(
            std::time::Instant::now() < deadline,
            "expected {want}, got {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retain_uncertainty_until_the_owner_accounts_for_delivery() {
    let db = Database::local(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap();
    let db = db.with_retention(
        serde_json::from_value(json!({
            "payloadSeconds":60,"historySeconds":60,"auditSeconds":60,"backupSeconds":120
        }))
        .unwrap(),
    );
    db.migrate().await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let log = AuditWriter::open(
        AuditDestination::File(FileDestination::new(dir.path().join("journal")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let hasher = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![9; 32]))
        .unwrap()
        .key_hasher();
    let owner = Arc::new(Receiver::default());
    let operator = Principal {
        subject: "synthetic".into(),
        role: "intake".into(),
        permissions: vec![
            Permission::Start,
            Permission::ReadOwn,
            Permission::Cancel,
            Permission::Reconcile,
        ],
    };
    let plan: Arc<dyn Plan> = install("1");
    assert_eq!(plan.interpreter_version(), INTERPRETER_VERSION_V2);
    let package = plan.package();
    let original = db
        .activate(
            package,
            &package.binding_revision().unwrap(),
            "fixture",
            None,
            "operator",
        )
        .await
        .unwrap();
    let flow = Flow::open(
        db.clone(),
        "fixture",
        plan.clone(),
        vec![],
        owner.clone(),
        log.clone(),
        hasher.clone(),
    )
    .await
    .unwrap();
    let input = input_for("test");
    let original_admission = flow
        .admit(&operator, "accept", "original", input.clone(), None)
        .await
        .unwrap();
    let run = original_admission.run;
    let engine = Engine::start(flow.clone(), Duration::from_secs(10))
        .await
        .unwrap();
    let waiting = wait(&flow, &operator, &engine, run, "waiting").await;
    let cancel = command(&waiting, Action::Cancel);
    let pending = flow.command(&operator, run, &cancel).await.unwrap();
    let unresolved = wait_for_close(&flow, &operator, &engine, run, &owner).await;
    assert!(unresolved.receipt.is_none());
    assert_eq!(
        flow.command(&operator, run, &cancel)
            .await
            .unwrap()
            .revision,
        pending.revision
    );
    engine.stop().await.unwrap();
    // An optional wall-clock test runs through both actual retention
    // windows. Neither a timestamp nor an engine record is edited.
    let expiry = std::env::var_os("FLOW_TEST_RETENTION").is_some();
    if expiry {
        tokio::time::sleep(Duration::from_secs(62)).await;
        engine.sweep().await.unwrap();
        let held=db.protected_session().await.unwrap().query_one("SELECT payload_erased_at IS NULL AND input->>'to'='test@office.test' FROM flow_runs WHERE run_id=$1",&[&run]).await.unwrap();
        assert!(held.get::<_, bool>(0));
    }
    drop(engine);
    drop(flow);
    let current = install("2");
    let package = current.package();
    let revision = package.binding_revision().unwrap();
    assert_ne!(revision, plan.package().binding_revision().unwrap());
    // Even a version-only upgrade must retain the original lookup binding.
    assert!(matches!(
        db.activate(package, &revision, "fixture", Some(original), "operator")
            .await,
        Err(Error::Incompatible)
    ));
    let inventory = db.inspect().await.unwrap();
    assert_eq!(inventory.active, Some(original));
    assert_eq!(inventory.open, [run]);
    db.activate_with_priors(
        package,
        &revision,
        "fixture",
        Some(original),
        "operator",
        std::slice::from_ref(&plan),
    )
    .await
    .unwrap();
    let open = |prior| {
        Flow::open(
            db.clone(),
            "fixture",
            current.clone(),
            prior,
            owner.clone(),
            log.clone(),
            hasher.clone(),
        )
    };
    assert!(matches!(open(vec![]).await, Err(Error::Incompatible)));
    let flow = open(vec![plan]).await.unwrap();
    owner.0.lock().unwrap().receipt = true;
    let engine = Engine::start(flow.clone(), Duration::from_secs(10))
        .await
        .unwrap();
    let cancelled = wait(&flow, &operator, &engine, run, "cancelled").await;
    assert_eq!(cancelled.outcome.as_deref(), Some("cancelled"));
    assert!(cancelled.receipt.is_some());
    engine.stop().await.unwrap();
    let queries = owner.0.lock().unwrap().lookups;
    assert_eq!(
        flow.command(&operator, run, &cancel)
            .await
            .unwrap()
            .revision,
        pending.revision
    );
    assert_eq!(queries, owner.0.lock().unwrap().lookups);
    let saved = db
        .protected_session()
        .await
        .unwrap()
        .query_one(
            "SELECT attempts,evidence->>'key',operation_key FROM flow_effects
        WHERE run_id=$1 AND request->'protected'->>'step'='send' AND phase='confirmed'
        AND disposition='committed'",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(saved.get::<_, i16>(0), 1);
    assert_eq!(saved.get::<_, String>(1), saved.get::<_, String>(2));
    drop(flow);
    assert!(db.inspect().await.unwrap().open.is_empty());
    let flow = open(vec![]).await.unwrap();
    let mut engine = Engine::start(flow.clone(), Duration::from_secs(10))
        .await
        .unwrap();
    // The owner can confirm delivery after the send deadline, even when
    // Flow first records the queued receipt after that deadline.
    for (key, millis) in [
        ("late-report", 500),
        ("late-acceptance", -500),
        ("lost-acceptance", -500),
    ] {
        let lost = key == "lost-acceptance";
        *owner.0.lock().unwrap() = Faults {
            send_window: Some(TimeDelta::milliseconds(millis)),
            lose_acceptance: lost,
            pending: lost,
            receipt: !lost,
            ..Default::default()
        };
        let run = flow
            .admit(&operator, "accept", key, input_for(key), None)
            .await
            .unwrap()
            .run;
        if lost {
            // Observe the original acceptance and a pending delivery, then
            // restart with the report available under that same identity.
            tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    engine.sweep().await.unwrap();
                    let status = flow.status(&operator, run).await.unwrap();
                    assert_ne!(status.state, "blocked");
                    if status.state == "waiting" && owner.0.lock().unwrap().lookups >= 2 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .unwrap();
            engine.stop().await.unwrap();
            let row = db.protected_session().await.unwrap().query_one(
                "SELECT attempts,acceptance FROM flow_effects WHERE run_id=$1 AND request->'protected'->>'step'='send' AND phase='accepted'",
                &[&run],
            ).await.unwrap();
            assert_eq!(row.get::<_, i16>(0), 1);
            assert_eq!(
                row.get::<_, Value>(1),
                json!(owner.0.lock().unwrap().original)
            );
            owner.0.lock().unwrap().receipt = true;
            engine = Engine::start(flow.clone(), Duration::from_secs(10))
                .await
                .unwrap();
        }
        let done = wait(&flow, &operator, &engine, run, "completed").await;
        assert_eq!(done.outcome.as_deref(), Some("referred"));
        assert!(owner.0.lock().unwrap().lookups >= if lost { 3 } else { 1 });
    }
    for late_acceptance in [false, true] {
        cancel_pending_withdrawal(&flow, &owner, &operator, &engine, late_acceptance).await;
    }
    for late in [false, true] {
        inactive_delivery(&flow, &db, &owner, &operator, &engine, late).await;
    }
    *owner.0.lock().unwrap() = Faults {
        empty_proof: true,
        ..Default::default()
    };
    let empty = flow
        .admit(&operator, "accept", "empty", input_for("empty"), None)
        .await
        .unwrap()
        .run;
    let rejected = wait(&flow, &operator, &engine, empty, "blocked").await;
    assert_eq!(rejected.reason.as_deref(), Some("invalid-evidence"));
    engine.stop().await.unwrap();
    if expiry {
        tokio::time::sleep(Duration::from_secs(62)).await;
        let engine = Engine::start(flow.clone(), Duration::from_secs(10))
            .await
            .unwrap();
        engine.sweep().await.unwrap();
        engine.stop().await.unwrap();
        let ledger = db.protected_session().await.unwrap();
        let erased=ledger.query_one("SELECT r.payload_erased_at IS NOT NULL AND r.history_erased_at IS NOT NULL,
            r.input='{}'::jsonb AND r.producer IS NULL AND r.reference_key IS NULL AND r.output IS NULL,
            e.request='{}'::jsonb AND e.acceptance IS NULL AND e.evidence->>'key' IS NULL AND e.output IS NULL AND e.evidence->>'digest' IS NOT NULL
            FROM flow_runs r JOIN flow_effects e USING(run_id) WHERE run_id=$1 AND e.phase='confirmed' AND e.attempts=1 AND e.operation_key=$2",&[&run,&saved.get::<_,String>(2)]).await.unwrap();
        for i in 0..3 {
            assert!(erased.get::<_, bool>(i));
        }
        assert_eq!(
            ledger
                .query_one(
                    "SELECT COUNT(*) FROM registry_flow_engine.history WHERE instance_id=$1",
                    &[&run.to_string()]
                )
                .await
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        assert_eq!(
            flow.admit(&operator, "accept", "original", input, None)
                .await
                .unwrap(),
            original_admission
        );
        assert!(matches!(
            flow.admit(&operator, "accept", "original", input_for("other"), None)
                .await,
            Err(Error::Conflict)
        ));
        assert_eq!(
            flow.status(&operator, run).await.unwrap().receipt,
            cancelled.receipt
        );
    }
}

async fn inactive_delivery(
    flow: &Flow,
    db: &Database,
    owner: &Receiver,
    caller: &Principal,
    engine: &Engine,
    late: bool,
) {
    let mut operator = caller.clone();
    operator
        .permissions
        .extend([Permission::ReadAll, Permission::Wake]);
    *owner.0.lock().unwrap() = Faults {
        inactive: !late,
        // A send deadline cannot extend automatic recovery or prevent
        // cancellation and a later lookup under the original acceptance.
        send_window: late.then_some(TimeDelta::milliseconds(500)),
        pending: late,
        ..Default::default()
    };
    let key = if late { "late-inactive" } else { "inactive" };
    let run = flow
        .admit(caller, "accept", key, input_for(key), None)
        .await
        .unwrap()
        .run;
    let blocked = wait(
        flow,
        &operator,
        engine,
        run,
        if late { "waiting" } else { "blocked" },
    )
    .await;
    let mut reader = operator.clone();
    reader.permissions = vec![Permission::ReadAll];
    assert!(matches!(
        flow.command(&reader, run, &command(&blocked, Action::Cancel))
            .await,
        Err(Error::Denied)
    ));
    reader.subject = "other".into();
    reader.permissions = vec![Permission::ReadOwn];
    assert!(matches!(
        flow.status(&reader, run).await,
        Err(Error::Missing)
    ));
    let current = if late {
        flow.command(&operator, run, &command(&blocked, Action::Cancel))
            .await
            .unwrap();
        wait_for_close(flow, &operator, engine, run, owner).await;
        owner.0.lock().unwrap().inactive = true;
        let done = wait(flow, &operator, engine, run, "cancelled").await;
        assert_eq!(
            flow.status(caller, run).await.unwrap().reason.as_deref(),
            Some("delivery-accounted")
        );
        done
    } else {
        assert_eq!(
            blocked.next_action.as_deref(),
            Some("operator-review-access")
        );
        assert_eq!(
            flow.status(caller, run).await.unwrap().reason.as_deref(),
            Some("authority-denied")
        );
        assert!(matches!(
            flow.command(&operator, run, &command(&blocked, Action::Reconcile))
                .await,
            Err(Error::NothingToAsk(_))
        ));
        blocked
    };
    assert_eq!(current.reason.as_deref(), Some("delivered-access-inactive"));
    assert_eq!(current.receipt.is_some(), late);
    assert_ne!(current.state, "completed");
    let details = &current.occurrences.as_ref().unwrap().details;
    assert_eq!(details.len(), 2);
    for (name, disposition) in [
        ("first", OccurrenceDisposition::Committed),
        ("send", OccurrenceDisposition::Closed),
    ] {
        let step = details
            .values()
            .find(|e| e.step.as_deref() == Some(name))
            .unwrap();
        assert_eq!(step.disposition, Some(disposition));
    }
    assert!(current.last_confirmed_at.is_some() && current.output.is_none());
    assert!(!serde_json::to_string(&current)
        .unwrap()
        .contains("private-receipt"));
    let queries = owner.0.lock().unwrap().lookups;
    flow.wake(&operator, run, "repeat").await.unwrap();
    engine.sweep().await.unwrap();
    if !late {
        flow.command(&operator, run, &command(&current, Action::Cancel))
            .await
            .unwrap();
    }
    let done = wait(flow, &operator, engine, run, "cancelled").await;
    assert_eq!(done.reason.as_deref(), Some("delivered-access-inactive"));
    assert_eq!(done.outcome.as_deref(), Some("cancelled"));
    assert_eq!(queries, owner.0.lock().unwrap().lookups);
    let stored=db.protected_session().await.unwrap().query_one(
        "SELECT phase='closed' AND disposition='closed' AND attempts=1 AND output='{}'::jsonb AND confirmed_at IS NOT NULL
        AND evidence->'receipt'->>'key'=operation_key AND evidence->'receipt'->>'receipt'='private-receipt'
        FROM flow_effects WHERE run_id=$1 AND request->'protected'->>'step'='send'",&[&run]).await.unwrap();
    assert!(stored.get::<_, bool>(0));
}

async fn cancel_pending_withdrawal(
    flow: &Flow,
    owner: &Receiver,
    operator: &Principal,
    engine: &Engine,
    late_acceptance: bool,
) {
    *owner.0.lock().unwrap() = Faults::default();
    let key = if late_acceptance {
        "accept-at-cancel"
    } else {
        "withdraw-then-cancel"
    };
    let run = flow
        .admit(operator, "accept", key, input_for(key), None)
        .await
        .unwrap()
        .run;
    let waiting = wait(flow, operator, engine, run, "waiting").await;
    let mut caller = operator.clone();
    caller.permissions = vec![Permission::ReadOwn, Permission::Withdraw];
    let pending = flow
        .command(&caller, run, &command(&waiting, Action::Withdraw))
        .await
        .unwrap();
    assert_eq!(pending.reason.as_deref(), Some("withdrawal-pending"));
    let held = wait_for_close(flow, operator, engine, run, owner).await;
    let cancel = command(&held, Action::Cancel);
    assert!(matches!(
        flow.command(&caller, run, &cancel).await,
        Err(Error::Denied)
    ));
    if late_acceptance {
        owner.0.lock().unwrap().send_window = Some(TimeDelta::zero());
    } else {
        owner.0.lock().unwrap().pending = true;
    }
    let accepted = flow.command(operator, run, &cancel).await.unwrap();
    assert!(accepted.revision > held.revision);
    let before = owner.0.lock().unwrap().closes;
    tokio::time::timeout(Duration::from_secs(30), async {
        while owner.0.lock().unwrap().closes == before {
            engine.sweep().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert!(flow.status(operator, run).await.unwrap().receipt.is_none());
    owner.0.lock().unwrap().receipt = true;
    let done = wait(flow, operator, engine, run, "cancelled").await;
    assert_eq!(done.outcome.as_deref(), Some("cancelled"));
    assert!(done.receipt.is_some());
    let queries = owner.0.lock().unwrap().lookups;
    assert_eq!(
        flow.command(operator, run, &cancel).await.unwrap().revision,
        accepted.revision
    );
    assert_eq!(queries, owner.0.lock().unwrap().lookups);
}

async fn wait_for_close(
    flow: &Flow,
    operator: &Principal,
    engine: &Engine,
    run: Uuid,
    owner: &Receiver,
) -> Status {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let status = wait(flow, operator, engine, run, "waiting").await;
            if owner.0.lock().unwrap().closes > 0 {
                assert!(status.receipt.is_none());
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap()
}

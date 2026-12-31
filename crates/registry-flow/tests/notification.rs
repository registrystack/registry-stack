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
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use uuid::Uuid;
use zeroize::Zeroizing;

fn install(version: &str) -> Arc<InstalledPlan> {
    // Recovering a lost acceptance, observing pending delivery and reading
    // the report after restart require three distinct one-second polls.
    const RECOVERY_SECONDS: i64 = 8;
    let original = registry_flow_core::load("../../products/flow/examples/notify").unwrap();
    let mut files = original.sources().clone();
    let manifest = files.get_mut("flow.yaml").unwrap();
    *manifest = std::str::from_utf8(manifest)
        .unwrap()
        .replace("version: \"1\"", &format!("version: \"{version}\""))
        .into_bytes();
    let contract = files
        .get_mut("contracts/providers/partner.local_office.json")
        .unwrap();
    let mut test_export: Value = serde_json::from_slice(contract).unwrap();
    test_export["operations"]["notify"][0]["settings"] = json!({"policy":"delivery"});
    test_export["operations"]["notify"][0]["recovery"] = json!({"method":"lookup","protection":"none",
        "maximumAttempts":1,"retryDelaySeconds":1,"windowSeconds":RECOVERY_SECONDS,"evidenceSeconds":60});
    *contract = serde_json::to_vec(&test_export).unwrap();
    // Two calls under one policy exercise replay-only work identity through
    // cancellation, including when a prior deployment handles the lookup.
    files.retain(|name, _| !name.starts_with("examples/"));
    let process = files.get_mut("processes/notify.bpmn").unwrap();
    let xml = std::str::from_utf8(process).unwrap().replace(
        "ref=\"receiver.notify\"",
        "ref=\"receiver.notify\" policy=\"delivery\"",
    );
    let send = &xml[xml.find("<serviceTask").unwrap()..xml.find("<exclusiveGateway").unwrap()];
    let first = send.replace("id=\"send\"", "id=\"first\"");
    *process = xml
        .replace(send, &format!("{first}{send}"))
        .replace(r#"sourceRef="start" targetRef="send"/>"#, r#"sourceRef="start" targetRef="first"/>
        <exclusiveGateway id="outcome" gatewayDirection="Diverging"/>
        <endEvent id="stopped" name="Stopped"/>
        <sequenceFlow id="done" sourceRef="first" targetRef="outcome"/>
        <sequenceFlow id="again" sourceRef="outcome" targetRef="send">
          <conditionExpression xsi:type="bpmn:tFormalExpression">first.status = "acknowledged"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="failed" sourceRef="outcome" targetRef="stopped">
          <conditionExpression xsi:type="bpmn:tFormalExpression">first.status = "rejected"</conditionExpression>
        </sequenceFlow>"#)
        .into_bytes();
    let project = registry_flow_core::load_sources(files).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("approved");
    let digest = project.build(&path).unwrap();
    let p = &project.plan;
    let binding = Binding {
        role: "address-notifier".into(),
        destination: "local-office".into(),
        audience: "partner".into(),
        kind: Kind::Notification,
        owner_expiry: false,
        business_uniqueness: false,
        maximum_attempts: 1,
        retry_delay_seconds: 1,
        attempt_timeout_milliseconds: 1000,
        recovery_seconds: RECOVERY_SECONDS,
        receipt_seconds: 60,
    };
    let deployment=Deployment{
        roles:serde_json::from_value(json!({"address-notifier":{"actorKind":"service","accessProfiles":{"receiver":["notify"]}}})).unwrap(),
        institution:"test".into(),policy_revision:"1".into(),
        schedules: BTreeMap::new(),
        event_sources:BTreeMap::from([("notify".into(),"test-source".into())]),
        bindings:BTreeMap::from([("receiver.notify".into(),binding)]),
        providers:p.contracts.iter().map(|(alias,c)|(c.provider.clone(),p.provider_digests[alias].clone())).collect()
    };
    Arc::new(InstalledPlan::verify(&path, &digest, deployment).unwrap())
}

#[derive(Default)]
struct Faults {
    dispatch: Option<(String, String)>,
    send_window: Option<TimeDelta>,
    lose_acceptance: bool,
    original: Option<Acceptance>,
    receipt: bool,
    pending: bool,
    inactive: bool,
    empty_proof: bool,
    lookups: usize,
}
#[derive(Default)]
struct Receiver(Mutex<Faults>);

#[async_trait]
impl Owner for Receiver {
    async fn permits(&self, r: &Invocation) -> bool {
        r.protected["process"] == "notify"
            && match r.step.as_str() {
                "first" => r.protected.get("repeated").is_none(),
                "send" => r.protected["repeated"] == json!(["send"]),
                _ => false,
            }
            && r.operation == "receiver.notify"
            && r.destination == "local-office"
    }
    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        if r.step == "first" {
            assert_eq!(mode, Mode::Dispatch);
            return Observation::Confirmed {
                output: json!({"status":"acknowledged","ack":r.call["values"]["eventRef"]}),
                evidence: json!({"key":r.operation_key}),
                completed_at: None,
            };
        }
        let mut state = self.0.lock().unwrap();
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
        assert!(mode == Mode::Lookup);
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
            output: json!({"status":"acknowledged","ack":r.call["values"]["eventRef"]}),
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
async fn retain_uncertainty_until_late_receipt_without_reopening() {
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
        role: "source:test-source".into(),
        permissions: vec![
            Permission::Start,
            Permission::ReadOwn,
            Permission::Cancel,
            Permission::Reconcile,
        ],
    };
    let plan: Arc<dyn Plan> = install("1");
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
    let input = json!({"eventId":"test:event","recordRef":"test:record"});
    let original_admission = flow
        .admit(&operator, "notify", "original", input.clone(), None)
        .await
        .unwrap();
    let run = original_admission.run;
    let engine = Engine::start(flow.clone(), Duration::from_secs(10))
        .await
        .unwrap();
    let blocked = wait(&flow, &operator, &engine, run, "blocked").await;
    assert_eq!(blocked.reason.as_deref(), Some("recovery-expired"));
    flow.command(&operator, run, &command(&blocked, Action::Cancel))
        .await
        .unwrap();
    let cancelled = wait(&flow, &operator, &engine, run, "cancelled").await;
    assert_eq!(cancelled.reason.as_deref(), Some("delivery-unknown"));
    assert!(cancelled.receipt.is_some());
    engine.stop().await.unwrap();
    // An optional wall-clock test runs through both actual retention
    // windows. Neither a timestamp nor an engine record is edited.
    let expiry = std::env::var_os("FLOW_TEST_RETENTION").is_some();
    if expiry {
        tokio::time::sleep(Duration::from_secs(62)).await;
        engine.sweep().await.unwrap();
        let held=db.protected_session().await.unwrap().query_one("SELECT payload_erased_at IS NULL AND input->>'eventId'='test:event' FROM flow_runs WHERE run_id=$1",&[&run]).await.unwrap();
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
    assert_eq!(
        flow.command(&operator, run, &command(&cancelled, Action::Reconcile))
            .await
            .unwrap()
            .reason,
        cancelled.reason
    );
    owner.0.lock().unwrap().receipt = true;
    let settle = command(&cancelled, Action::Reconcile);
    let resolved = flow.command(&operator, run, &settle).await.unwrap();
    assert_eq!(resolved.state, "cancelled");
    assert_eq!(resolved.reason.as_deref(), Some("delivery-accounted"));
    assert_eq!(resolved.receipt, cancelled.receipt);
    let queries = owner.0.lock().unwrap().lookups;
    assert_eq!(
        flow.command(&operator, run, &settle)
            .await
            .unwrap()
            .revision,
        resolved.revision
    );
    assert_eq!(queries, owner.0.lock().unwrap().lookups);
    let saved=db.protected_session().await.unwrap().query_one(
        "SELECT attempts,evidence->>'key',operation_key FROM flow_effects JOIN flow_notices USING(run_id)
        WHERE run_id=$1 AND step='send' AND phase='confirmed'
        AND NOT (request->'protected' ?| ARRAY['process','repeated'])",&[&run]).await.unwrap();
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
            .admit(
                &operator,
                "notify",
                key,
                json!({"eventId":key,"recordRef":"test:record"}),
                None,
            )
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
                "SELECT attempts,acceptance FROM flow_effects WHERE run_id=$1 AND step='send' AND phase='accepted'",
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
        assert_eq!(done.outcome.as_deref(), Some("acknowledged"));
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
        .admit(
            &operator,
            "notify",
            "empty",
            json!({"eventId":"empty","recordRef":"test:record"}),
            None,
        )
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
            FROM flow_runs r JOIN flow_effects e USING(run_id) WHERE run_id=$1 AND e.step='send'",&[&run]).await.unwrap();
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
            flow.admit(&operator, "notify", "original", input, None)
                .await
                .unwrap(),
            original_admission
        );
        assert!(matches!(
            flow.admit(
                &operator,
                "notify",
                "original",
                json!({"eventId":"other","recordRef":"test:record"}),
                None
            )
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
        .admit(
            caller,
            "notify",
            key,
            json!({"eventId":key,"recordRef":"test:record"}),
            None,
        )
        .await
        .unwrap()
        .run;
    let blocked = wait(flow, &operator, engine, run, "blocked").await;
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
    let (current, receipt) = if late {
        assert_eq!(blocked.reason.as_deref(), Some("recovery-expired"));
        flow.command(&operator, run, &command(&blocked, Action::Cancel))
            .await
            .unwrap();
        let cancelled = wait(flow, &operator, engine, run, "cancelled").await;
        assert_eq!(cancelled.reason.as_deref(), Some("delivery-unknown"));
        owner.0.lock().unwrap().inactive = true;
        let reconcile = command(&cancelled, Action::Reconcile);
        let settled = flow.command(&operator, run, &reconcile).await.unwrap();
        let replay = flow.command(caller, run, &reconcile).await.unwrap();
        assert_eq!(replay.reason.as_deref(), Some("delivery-accounted"));
        (settled, cancelled.receipt)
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
            Err(Error::Conflict)
        ));
        (blocked, None)
    };
    assert_eq!(current.reason.as_deref(), Some("delivered-access-inactive"));
    assert_eq!(current.receipt, receipt);
    assert_ne!(current.state, "completed");
    assert_eq!(current.last_confirmed_step.as_deref(), Some("first"));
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
        "SELECT phase='closed' AND attempts=1 AND output IS NULL AND confirmed_at IS NULL
        AND evidence->'receipt'->>'key'=operation_key AND evidence->'receipt'->>'receipt'='private-receipt'
        FROM flow_effects WHERE run_id=$1 AND step='send'",&[&run]).await.unwrap();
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
        .admit(
            operator,
            "notify",
            key,
            json!({"eventId":key,"recordRef":"test:record"}),
            None,
        )
        .await
        .unwrap()
        .run;
    let expired = wait(flow, operator, engine, run, "blocked").await;
    assert_eq!(expired.reason.as_deref(), Some("recovery-expired"));
    let mut caller = operator.clone();
    caller.permissions = vec![Permission::ReadOwn, Permission::Withdraw];
    let pending = flow
        .command(&caller, run, &command(&expired, Action::Withdraw))
        .await
        .unwrap();
    assert_eq!(pending.reason.as_deref(), Some("withdrawal-pending"));
    let blocked = wait(flow, operator, engine, run, "blocked").await;
    assert_eq!(blocked.reason.as_deref(), Some("recovery-expired"));
    assert!(blocked.receipt.is_none());
    let cancel = command(&blocked, Action::Cancel);
    assert!(matches!(
        flow.command(&caller, run, &cancel).await,
        Err(Error::Denied)
    ));

    // Only the operator's cancellation permits a final lookup past the
    // recovery limit. The receiver rejects a second dispatch.
    let lookups = owner.0.lock().unwrap().lookups;
    if late_acceptance {
        // The owner first confirms acceptance on the final lookup, but
        // has no terminal delivery result until late reconciliation.
        owner.0.lock().unwrap().send_window = Some(TimeDelta::zero());
    } else {
        // A pending lookup without an acceptance is not a delivery receipt.
        owner.0.lock().unwrap().pending = true;
    }
    let accepted = flow.command(operator, run, &cancel).await.unwrap();
    assert!(
        accepted.revision > blocked.revision,
        "cancel ignored: {accepted:?}"
    );
    let done = wait(flow, operator, engine, run, "cancelled").await;
    assert_eq!(owner.0.lock().unwrap().lookups, lookups + 1);
    assert_eq!(done.reason.as_deref(), Some("delivery-unknown"));
    assert_eq!(done.outcome.as_deref(), Some("cancelled"));
    assert!(done.receipt.is_some());
    let current = if late_acceptance {
        done.clone()
    } else {
        // The first successful status read can arrive after cancellation.
        // Replaying the same command must not fetch another status.
        owner.0.lock().unwrap().send_window = Some(TimeDelta::zero());
        let lookup = command(&done, Action::Reconcile);
        let queued = flow.command(operator, run, &lookup).await.unwrap();
        assert_eq!(queued.state, "cancelled");
        assert_eq!(queued.reason, done.reason);
        assert_eq!(queued.receipt, done.receipt);
        assert_eq!(queued.revision, done.revision + 1);
        let replay = flow.command(operator, run, &lookup).await.unwrap();
        assert_eq!(replay.revision, queued.revision);
        assert!(matches!(
            flow.command(operator, run, &command(&done, Action::Reconcile))
                .await,
            Err(Error::Changed)
        ));
        assert_eq!(owner.0.lock().unwrap().lookups, lookups + 2);
        queued
    };
    owner.0.lock().unwrap().receipt = true;
    let resolved = flow
        .command(operator, run, &command(&current, Action::Reconcile))
        .await
        .unwrap();
    assert_eq!(resolved.state, "cancelled");
    assert_eq!(resolved.reason.as_deref(), Some("delivery-accounted"));
    assert_eq!(resolved.receipt, done.receipt);
}

// SPDX-License-Identifier: Apache-2.0
//! Use a fresh loopback database. A test-only PostgreSQL trigger fails a
//! worker acknowledgement AFTER the Flow receipt has committed.
#![cfg(feature = "postgres-test")]

use async_trait::async_trait;
use registry_flow::*;
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
use registry_platform_posture::Posture;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::{sleep, timeout};
use uuid::Uuid;
use zeroize::Zeroizing;

fn install(version: &str) -> InstalledPlan {
    let source = registry_flow_core::load("../../products/flow/examples/notify").unwrap();
    let mut files = source.sources().clone();
    let manifest = files.get_mut("flow.yaml").unwrap();
    *manifest = std::str::from_utf8(manifest)
        .unwrap()
        .replace("version: \"1\"", &format!("version: \"{version}\""))
        .into_bytes();
    let contract = files
        .get_mut("contracts/providers/partner.local_office.json")
        .unwrap();
    let mut export: Value = serde_json::from_slice(contract).unwrap();
    export["operations"]["notify"][0]["recovery"] = json!({
        "method":"lookup", "protection":"business-key", "maximumAttempts":1,
        "retryDelaySeconds":86400, "windowSeconds":2592000, "evidenceSeconds":2592000
    });
    *contract = serde_json::to_vec(&export).unwrap();
    let project = registry_flow_core::load_sources(files).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("approved");
    let digest = project.build(&path).unwrap();
    let binding = Binding {
        role: "address-notifier".into(),
        destination: "local-office".into(),
        audience: "partner".into(),
        kind: Kind::Notification,
        owner_expiry: false,
        business_uniqueness: true,
        maximum_attempts: 1,
        retry_delay_seconds: 86400,
        attempt_timeout_milliseconds: 2000,
        recovery_seconds: 2592000,
        receipt_seconds: 2592000,
    };
    let p = &project.plan;
    let deployment=Deployment{
        roles:serde_json::from_value(json!({"address-notifier":{"actorKind":"service","accessProfiles":{"receiver":["notify"]}}})).unwrap(),
        institution:"test".into(),policy_revision:version.into(),
        schedules: BTreeMap::new(),
        event_sources:BTreeMap::from([("notify".into(),"test-source".into())]),
        bindings:BTreeMap::from([("receiver.notify".into(),binding)]),
        providers:p.contracts.iter().map(|(alias,c)|(c.provider.clone(),p.provider_digests[alias].clone())).collect()
    };
    InstalledPlan::verify(&path, &digest, deployment).unwrap()
}

#[derive(Default)]
struct Receiver(Mutex<BTreeMap<Uuid, Vec<(Mode, Invocation)>>>);

#[async_trait]
impl Owner for Receiver {
    async fn permits(&self, r: &Invocation) -> bool {
        r.destination == "local-office" && r.operation == "receiver.notify"
    }
    async fn observe(&self, r: &Invocation, mode: Mode, _: Option<&Acceptance>) -> Observation {
        self.0
            .lock()
            .unwrap()
            .entry(r.run)
            .or_default()
            .push((mode, r.clone()));
        if mode == Mode::Dispatch {
            return Observation::Unknown;
        }
        assert_eq!(mode, Mode::Lookup);
        Observation::Confirmed {
            output: json!({"status":"acknowledged","ack":r.call["values"]["eventRef"]}),
            evidence: json!({"key":r.operation_key,"receipt":"private-owner-evidence"}),
            completed_at: None,
        }
    }
}

async fn admit(flow: &Flow, user: &Principal, key: &str) -> Uuid {
    flow.admit(
        user,
        "notify",
        key,
        json!({"eventId":"private-event","recordRef":"private-record"}),
        None,
    )
    .await
    .unwrap()
    .run
}

async fn history(db: &Database, run: Uuid) -> Vec<Value> {
    let rows = db
        .protected_session()
        .await
        .unwrap()
        .query(
            "SELECT event_data::jsonb FROM registry_flow_engine.history
        WHERE instance_id=$1 ORDER BY execution_id,event_id",
            &[&run.to_string()],
        )
        .await
        .unwrap();
    rows.iter().map(|row| row.get(0)).collect()
}

async fn reach(db: &Database, engine: &Engine, run: Uuid, event: &str) -> Vec<Value> {
    timeout(Duration::from_secs(30), async {
        loop {
            let report = engine.sweep().await.unwrap();
            assert_eq!(report.unavailable, 0);
            let log = history(db, run).await;
            if log.iter().any(|e| e["type"] == event) {
                return log;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("expected provider event")
}

async fn finish(
    db: &Database,
    flow: &Flow,
    user: &Principal,
    engine: &Engine,
    run: Uuid,
) -> Vec<Value> {
    for _ in 0..3 {
        flow.wake(user, run, "one-synthetic-hint").await.unwrap();
    }
    let log = reach(db, engine, run, "OrchestrationCompleted").await;
    assert_eq!(
        flow.status(user, run).await.unwrap().outcome.as_deref(),
        Some("acknowledged")
    );
    let count = db
        .protected_session()
        .await
        .unwrap()
        .query_one("SELECT COUNT(*) FROM flow_signals WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .get::<_, i64>(0);
    assert_eq!(count, 1);
    log
}

fn schedule(history: &[Value], run: Uuid, version: &str) -> Vec<(String, u64)> {
    assert_eq!(history[0]["version"], version);
    let mut tickets = vec![];
    for e in history {
        if e["type"] == "ActivityScheduled" {
            let ticket: Value = serde_json::from_str(e["input"].as_str().unwrap()).unwrap();
            let index = tickets.len() as u64 + 1;
            assert_eq!(ticket, json!({"run":run,"generation":1,"invocation":index}));
            tickets.push((e["name"].as_str().unwrap().to_owned(), index));
        }
    }
    tickets
}

// Failure at the worker ack barrier must leave PostgreSQL's original queue
// item available to Duroxide. Inspect its actual redelivery attempt count.
async fn interrupt_ack(db: &Database, run: Uuid) {
    let c = db.protected_session().await.unwrap();
    c.batch_execute("CREATE TABLE replay_fault (run_id uuid PRIMARY KEY, attempts integer);
        CREATE FUNCTION registry_flow.reject_first_ack() RETURNS trigger LANGUAGE plpgsql AS $$
        DECLARE target uuid;
        BEGIN
            SELECT f.run_id INTO target FROM registry_flow.replay_fault f
            JOIN registry_flow.flow_activity_receipts r USING(run_id)
            WHERE OLD.instance_id=f.run_id::text AND f.attempts IS NULL
              AND r.invocation=1 AND r.generation=1 AND r.receipt ? 'Wait';
            IF FOUND THEN
                IF OLD.attempt_count=1 THEN
                    RAISE EXCEPTION 'synthetic lost worker acknowledgement' USING ERRCODE='23514';
                END IF;
                UPDATE registry_flow.replay_fault SET attempts=OLD.attempt_count WHERE run_id=target;
            END IF;
            RETURN OLD;
        END $$;
        CREATE TRIGGER lose_ack BEFORE DELETE ON registry_flow_engine.worker_queue
        FOR EACH ROW EXECUTE FUNCTION registry_flow.reject_first_ack();").await.unwrap();
    c.execute("INSERT INTO replay_fault VALUES ($1,NULL)", &[&run])
        .await
        .unwrap();
}

fn principal() -> Principal {
    Principal {
        subject: "synthetic-private-caller".into(),
        role: "source:test-source".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn, Permission::Wake],
    }
}

async fn ledger() -> Database {
    let db = Database::local(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap()
        .with_retention(
            serde_json::from_value(json!({"payloadSeconds":2592000,
            "historySeconds":2592000,"auditSeconds":2592000,"backupSeconds":2592000}))
            .unwrap(),
        );
    db.migrate().await.unwrap();
    db
}

async fn open(
    db: &Database,
    path: &std::path::Path,
    current: Arc<dyn Plan>,
    priors: Vec<Arc<dyn Plan>>,
    owner: Arc<Receiver>,
) -> Flow {
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(&path).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let hasher = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![9; 32]))
        .unwrap()
        .key_hasher();

    Flow::open(
        db.clone(),
        "fixture",
        current,
        priors,
        owner,
        journal,
        hasher,
    )
    .await
    .unwrap()
}

// This is the complete reviewed, synthetic deployment and the original run
// identities. Times come from the writer. No clock is recomputed by replay.
async fn snapshot(db: &Database, control: Uuid, waiting: Uuid, queued: Uuid) -> Value {
    let c = db.protected_session().await.unwrap();
    let mut runs = json!({});
    for (name, run) in [
        ("control", control),
        ("waiting", waiting),
        ("queued", queued),
    ] {
        let row = c
            .query_one(
                "SELECT jsonb_build_object(
            'run',r.run_id,'admission',r.admission_receipt,'activation',r.activation_id,
            'generation',r.generation,'revision',r.revision,'state',r.state,'reason',r.reason,
            'engine',r.engine_version,'interpreter',r.interpreter_version,
            'admittedAt',r.admitted_at,'startedAt',r.started_at,
            'checkedAt',r.checked_at,'checkExpectedAt',r.check_expected_at,
            'terminalReceipt',r.terminal_receipt,
            'pending', (SELECT jsonb_agg(intent ORDER BY intent) FROM flow_outbox o
                WHERE o.run_id=r.run_id AND state='pending'),
            'observations', (SELECT jsonb_agg(jsonb_build_object(
                'invocation',invocation,'receipt',receipt) ORDER BY invocation)
                FROM flow_activity_receipts WHERE run_id=r.run_id AND generation=r.generation),
            'effect',(SELECT jsonb_build_object('identity',operation_key,'digest',request_digest,
                'phase',phase,'attempts',attempts,'reservedAt',reserved_at,
                'recoveryUntil',recovery_until) FROM flow_effects WHERE run_id=r.run_id))
            FROM flow_runs r WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        runs[name] = row.get(0);
        runs[name]["history"] = json!(history(db, run).await);
    }
    let package = c
        .query_one(
            "SELECT jsonb_build_object('bindings',bindings,
        'package',convert_from(package,'UTF8'),'bindingRevision',binding_revision,
        'digest',package_digest,'version',version)
        FROM flow_packages JOIN flow_activations USING(activation_id) WHERE NOT closed",
            &[],
        )
        .await
        .unwrap()
        .get::<_, Value>(0);
    json!({"deployment":package, "runs":runs, "expected":{
        "nextTicket":{"run":waiting,"generation":1,"invocation":2},
        "nextAction":"lookup","queuedTicket":{"run":queued,"generation":1,"invocation":1},
        "terminalOutcome":"acknowledged"
    }})
}

async fn write_checkpoint(db: &Database) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let owner = Arc::new(Receiver::default());
    let user = principal();
    let old: Arc<dyn Plan> = Arc::new(install("1"));
    let p = old.package();
    db.activate(
        p,
        &p.binding_revision().unwrap(),
        "fixture",
        None,
        "operator",
    )
    .await
    .unwrap();

    let first = open(db, &dir.path().join("journal"), old, vec![], owner.clone()).await;
    let engine = Engine::start(first.clone(), Duration::from_secs(30))
        .await
        .unwrap();
    let control = admit(&first, &user, "uninterrupted").await;
    reach(db, &engine, control, "TimerCreated").await;
    finish(db, &first, &user, &engine, control).await;
    let resumed = admit(&first, &user, "interrupted").await;
    interrupt_ack(db, resumed).await;
    let waiting = reach(db, &engine, resumed, "TimerCreated").await;
    let c = db.protected_session().await.unwrap();
    let replay = c
        .query_one(
            "SELECT attempts,receipt FROM flow_activity_receipts
        JOIN replay_fault USING(run_id) WHERE run_id=$1 AND generation=1 AND invocation=1",
            &[&resumed],
        )
        .await
        .unwrap();
    assert_eq!(replay.get::<_, i32>(0), 2);
    assert_eq!(replay.get::<_, Value>(1), json!({"Wait":86400000}));
    assert_eq!(owner.0.lock().unwrap()[&resumed].len(), 1);
    // Idle recovery sweeps cannot tick the owner or grow durable history.
    for _ in 0..10 {
        engine.sweep().await.unwrap();
    }
    assert_eq!(history(db, resumed).await, waiting);
    assert_eq!(owner.0.lock().unwrap()[&resumed].len(), 1);
    engine.stop().await.unwrap();
    let queued = admit(&first, &user, "queued").await;
    assert!(history(db, queued).await.is_empty());

    c.batch_execute(
        "DROP TRIGGER lose_ack ON registry_flow_engine.worker_queue;
        DROP FUNCTION registry_flow.reject_first_ack();
        DROP TABLE replay_fault;",
    )
    .await
    .unwrap();
    let checkpoint = snapshot(db, control, resumed, queued).await;
    assert_eq!(checkpoint["runs"]["waiting"]["effect"]["phase"], "unknown");
    assert_eq!(checkpoint["runs"]["queued"]["pending"], json!(["start:1"]));
    assert_eq!(checkpoint["runs"]["queued"]["history"], json!([]));
    checkpoint
}

/// Copy this test alone into an unmodified previous writer tree. Run only
/// this ignored test with FLOW_TEST_V1_CHECKPOINT pointing to a new file.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "write a previous-binary checkpoint on a new loopback database"]
async fn previous_supported_writer() {
    use std::io::Write;
    let path = std::env::var("FLOW_TEST_V1_CHECKPOINT").unwrap();
    let mut target = std::fs::File::create_new(path).unwrap();
    let db = ledger().await;
    let data = write_checkpoint(&db).await;
    target
        .write_all(&serde_json::to_vec_pretty(&data).unwrap())
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn versioned_starts_wait_replay_and_cached_redelivery() {
    let db = ledger().await;
    let checkpoint: Value = match std::env::var("FLOW_TEST_V1_CHECKPOINT") {
        Ok(path) => serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap(),
        Err(_) => write_checkpoint(&db).await,
    };
    let runs = &checkpoint["runs"];
    let run = |role: &str| serde_json::from_value::<Uuid>(runs[role]["run"].clone()).unwrap();
    let (control, resumed, queued) = (run("control"), run("waiting"), run("queued"));
    assert_eq!(snapshot(&db, control, resumed, queued).await, checkpoint);
    let id = serde_json::from_value(runs["waiting"]["activation"].clone()).unwrap();
    let reference = history(&db, control).await;
    let waiting = history(&db, resumed).await;
    let expected = schedule(&reference, control, "1.0.0");
    assert_eq!(
        expected,
        vec![
            ("flow-advance-v1".to_owned(), 1),
            ("flow-advance-v1".to_owned(), 2),
            ("flow-advance-v1".to_owned(), 3),
            ("flow-finalize-v1".to_owned(), 4),
        ]
    );
    let old: Arc<dyn Plan> = Arc::new(install("1"));
    let owner = Arc::new(Receiver::default());
    let user = principal();
    let dir = tempfile::tempdir().unwrap();
    let next: Arc<dyn Plan> = Arc::new(install("2"));
    let p = next.package();
    let priors = vec![old];
    db.activate_with_priors(
        p,
        &p.binding_revision().unwrap(),
        "fixture",
        Some(id),
        "operator",
        &priors,
    )
    .await
    .unwrap();

    let flow = open(
        &db,
        &dir.path().join("journal"),
        next,
        priors,
        owner.clone(),
    )
    .await;
    let c = db.protected_session().await.unwrap();
    let engine = Engine::start(flow.clone(), Duration::from_secs(30))
        .await
        .unwrap();
    for run in [resumed, queued] {
        reach(&db, &engine, run, "TimerCreated").await;
        let complete = finish(&db, &flow, &user, &engine, run).await;
        assert_eq!(schedule(&complete, run, "1.0.0"), expected);

        if run == resumed {
            assert!(complete.starts_with(&waiting));
        }
        let a = flow.status(&user, run).await.unwrap();
        assert_eq!(
            a.outcome.as_deref(),
            checkpoint["expected"]["terminalOutcome"].as_str()
        );
        let next = complete
            .iter()
            .skip(if run == resumed { waiting.len() } else { 0 })
            .find(|e| e["type"] == "ActivityScheduled")
            .unwrap();
        let ticket: Value = serde_json::from_str(next["input"].as_str().unwrap()).unwrap();
        let key = if run == resumed {
            "nextTicket"
        } else {
            "queuedTicket"
        };
        assert_eq!(ticket, checkpoint["expected"][key]);
        let calls = owner.0.lock().unwrap();
        let log = &calls[&run];
        if run == resumed {
            assert_eq!(log.len(), 1);
            assert_eq!(log[0].0, Mode::Lookup);
            assert_eq!(checkpoint["expected"]["nextAction"], "lookup");
            assert_eq!(
                json!(log[0].1.operation_key),
                runs["waiting"]["effect"]["identity"]
            );
        } else {
            assert_eq!(log.len(), 2);
            assert_eq!((log[0].0, log[1].0), (Mode::Dispatch, Mode::Lookup));
            assert!(log[0].1 == log[1].1);
        }
        assert_eq!(
            json!(log[0].1.binding_revision),
            checkpoint["deployment"]["bindingRevision"]
        );
    }
    let check = c
        .query_one(
            "SELECT bool_and(r.admission_receipt=CASE WHEN r.run_id=$1 THEN $3::uuid ELSE $4::uuid END)
        AND bool_and(e.attempts=1 AND e.phase='confirmed') AND count(*)=2
        AND bool_and((e.request - 'run' - 'operationKey')=
            (SELECT request - 'run' - 'operationKey' FROM flow_effects WHERE run_id=$5))
        FROM flow_runs r JOIN flow_effects e USING(run_id) WHERE r.run_id IN ($1,$2)",
            &[
                &resumed,
                &queued,
                &serde_json::from_value::<Uuid>(runs["waiting"]["admission"].clone()).unwrap(),
                &serde_json::from_value::<Uuid>(runs["queued"]["admission"].clone()).unwrap(),
                &control,
            ],
        )
        .await
        .unwrap();
    assert!(check.get::<_, bool>(0));
    engine.stop().await.unwrap();
    let data = c
        .query_one(
            "SELECT string_agg(row_to_json(h)::text,'') FROM registry_flow_engine.history h",
            &[],
        )
        .await
        .unwrap()
        .get::<_, String>(0);
    for secret in [
        "private-record",
        "private-event",
        "private-owner-evidence",
        "synthetic-private-caller",
        "Bearer ",
        "secret:",
        "postgres://",
    ] {
        assert!(!data.contains(secret));
    }
}

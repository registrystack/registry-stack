// SPDX-License-Identifier: Apache-2.0
//! Compare durable records against the actual interpreter and Duroxide
//! registration at every committed decision, including every restart suffix.
//! This is an opt-in fixture for disposable synthetic ledgers only.

use super::{registry, supported, Ticket, Turn};
use crate::{admission, model::digest, *};
use duroxide::{
    runtime::replay_engine::{ReplayEngine, TurnResult},
    Action as Command, Event, EventKind,
};
use registry_flow_core::{Execution, Stimulus};
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
use registry_platform_posture::Posture;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

// Only immutable content is compared between two live readers. The recorded
// reference's exact clock and receipt stream is the input to deterministic
// replay. Running a machine twice cannot reproduce its wall clock or new UUIDs.
struct Record {
    package: Package,
    admission: Value,
    effect: Option<Value>,
    result: Value,
    events: Vec<Value>,
    receipts: Vec<Value>,
    projections: Vec<Value>,
    due: Option<i64>,
}

async fn read(db: &Database, run: Uuid, capture_projections: bool) -> Record {
    let mut conn = db.protected_session().await.unwrap();
    let tx = snapshot(&mut conn).await;
    let record = read_record(&tx, run, capture_projections).await;
    tx.commit().await.unwrap();
    record
}

async fn snapshot(conn: &mut deadpool_postgres::Client) -> deadpool_postgres::Transaction<'_> {
    conn.build_transaction()
        .read_only(true)
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .start()
        .await
        .unwrap()
}

async fn read_record(
    tx: &tokio_postgres::Transaction<'_>,
    run: Uuid,
    capture_projections: bool,
) -> Record {
    let row = tx
        .query_one(
            "SELECT p.*,a.package_digest,
        jsonb_build_object('run',r.run_id,'admission',r.admission_receipt,
            'trigger',r.trigger_id,'activation',r.activation_id,'generation',r.generation,
            'input',r.input,'producer',r.producer,'inputDigest',r.input_digest,
            'admissionDigest',r.request_digest,'admittedAt',r.admitted_at,
            'admittedMs',floor(extract(epoch FROM r.admitted_at)*1000)::bigint,
            'engine',r.engine_version,'interpreter',r.interpreter_version,
            'bindingDigest',p.binding_revision) AS admission,
        jsonb_build_object('outcome',r.outcome,'output',r.output) AS result,
        floor(extract(epoch FROM r.due_at)*1000)::bigint AS due,
        (SELECT jsonb_build_object('key',e.operation_key,'requestDigest',e.request_digest,
            'request',e.request,'disposition',e.phase,'attempts',e.attempts,
            'output',e.output,'evidence',e.evidence,'acceptance',e.acceptance,
            'observedUnknown',EXISTS(SELECT 1 FROM flow_audit_intents ai WHERE ai.run_id=r.run_id
                AND ai.action='owner-pending' AND ai.detail->>'phase'='unknown'))
            FROM flow_effects e WHERE e.run_id=r.run_id) AS effect
        FROM flow_runs r JOIN flow_packages p USING(activation_id)
        JOIN flow_activations a USING(activation_id) WHERE r.run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    let package = Package {
        bytes: row.get("package"),
        institution: row.get("institution"),
        project: row.get("project"),
        version: row.get("version"),
        package_digest: row.get("package_digest"),
        bindings: serde_json::from_value(row.get("bindings")).unwrap(),
    };
    let events = tx
        .query(
            "SELECT event_data::jsonb FROM registry_flow_engine.history
            WHERE instance_id=$1 ORDER BY execution_id,event_id",
            &[&run.to_string()],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let receipts = tx
        .query(
            "SELECT receipt FROM flow_activity_receipts WHERE run_id=$1
            AND generation=1 ORDER BY invocation",
            &[&run],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let projections = if capture_projections {
        tx.query(
            "SELECT state,state_digest FROM replay_observations WHERE run_id=$1 ORDER BY seq",
            &[&run],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| {
            let state: Value = r.get(0);
            assert!(digest(&state).unwrap() == r.get::<_, &str>(1));
            state
        })
        .collect()
    } else {
        vec![]
    };
    Record {
        package,
        events,
        receipts,
        projections,
        due: row.get("due"),
        admission: row.get("admission"),
        result: row.get("result"),
        effect: row.get("effect"),
    }
}

// Duroxide commits the result, subscription and timer in one turn. Do not
// split that transaction or schedule a replacement timer using today's clock.
fn boundaries(history: &[Value]) -> Vec<usize> {
    (1..=history.len())
        .filter(|&end| {
            matches!(
                history.get(end).and_then(|e| e["type"].as_str()),
                Some("ActivityScheduled" | "OrchestrationCompleted")
            ) || matches!(
                history[end - 1]["type"].as_str(),
                Some("TimerCreated" | "OrchestrationCompleted")
            )
        })
        .collect()
}

fn observed_next(record: &Record, end: usize) -> Value {
    let current = &record.events[end - 1];
    if current["type"] == "TimerCreated" {
        return json!({"wait":current["fire_at_ms"],"wake":record.events[end-2]["name"]});
    }
    let Some(next) = record.events.get(end) else {
        assert!(current["type"] == "OrchestrationCompleted");
        return json!({});
    };
    match next["type"].as_str().unwrap() {
        "ActivityScheduled" => json!({
            "event":next["event_id"],"name":next["name"],
            "ticket":serde_json::from_str::<Value>(next["input"].as_str().unwrap()).unwrap()
        }),
        "OrchestrationCompleted" => json!({"done":next["output"]}),
        _ => panic!("missing recorded decision"),
    }
}

fn replay_next(history: &[Event]) -> Value {
    let start = &history[0];
    let EventKind::OrchestrationStarted {
        name,
        version,
        input,
        ..
    } = &start.kind
    else {
        panic!("missing start");
    };
    let handler = registry()
        .resolve_handler_exact(name, &version.parse().unwrap())
        .unwrap();
    let mut replay = ReplayEngine::new(
        start.instance_id.clone(),
        start.execution_id,
        history.to_vec(),
    );
    let outcome = replay.execute_orchestration(
        handler,
        input.clone(),
        name.clone(),
        version.clone(),
        "replay-check",
    );
    match (outcome, replay.pending_actions()) {
        (
            TurnResult::Continue,
            [Command::CallActivity {
                scheduling_event_id,
                name,
                input,
                session_id: None,
                tag: None,
            }],
        ) => {
            let ticket: Ticket = serde_json::from_str(input).unwrap();
            assert!(ticket.instance() == start.instance_id);
            json!({"event":scheduling_event_id,"name":name,"ticket":ticket})
        }
        (TurnResult::Completed(output), []) => json!({"done":output}),
        (TurnResult::Continue, []) => match &history.last().unwrap().kind {
            EventKind::TimerCreated { fire_at_ms } => {
                let EventKind::QueueSubscribed { name } = &history[history.len() - 2].kind else {
                    panic!("incomplete wait")
                };
                json!({"wait":fire_at_ms,"wake":name})
            }
            EventKind::OrchestrationCompleted { .. } => json!({}),
            _ => panic!("a decision disappeared"),
        },
        _ => panic!("unexpected replay outcome"),
    }
}

// The notification probe is intentionally a single command with a lost
// reply. Owner evidence, identity and request come from the original ledger.
// The live new reader has to produce that identical command on its own.
fn notification(
    record: &Record,
    plan: Option<&InstalledPlan>,
    count: usize,
    next: &mut Value,
) -> (Value, Vec<Value>) {
    let effect = record.effect.as_ref().unwrap();
    assert!(
        effect["attempts"] == 1
            && effect["disposition"] == "confirmed"
            && effect["observedUnknown"] == true
    );
    // The recorded turns reserve, dispatch, wait, look up, advance the
    // drawing and finalize. Only dispatch and lookup contact the owner.
    let request = &effect["request"];
    let mut effects = vec![];
    if count > 0 {
        let mut item = json!({"key":effect["key"],"occurrence":request["step"],
            "requestDigest":effect["requestDigest"],"disposition":"unknown"});
        if count == 1 {
            item["disposition"] = json!("unsent");
        }
        if count >= 4 {
            item["disposition"] = effect["disposition"].clone();
            item["output"] = effect["output"].clone();
            item["evidence"] = effect["evidence"].clone();
        }
        effects.push(item);
    }
    let complete = count >= 5;
    let route = if let Some(plan) = plan {
        let saved: Invocation = serde_json::from_value(request.clone()).unwrap();
        assert!(
            saved.operation_key == effect["key"]
                && saved.binding_revision == record.admission["bindingDigest"]
        );
        assert!(saved.run.to_string() == record.admission["run"]);
        let serialized = json!(saved);
        assert!(serialized == *request && digest(&serialized).unwrap() == effect["requestDigest"]);
        let compiled = plan.execution().unwrap();
        let now = record.admission["admittedMs"].as_i64().unwrap();
        let start = compiled
            .begin(
                record.admission["run"].as_str().unwrap(),
                record.admission["trigger"].as_str().unwrap(),
                &record.admission["input"],
                now,
            )
            .unwrap();
        let change = compiled.decide(&start, now, Stimulus::Wake).unwrap();
        let [intent] = change.intents.as_slice() else {
            panic!("expected one message")
        };
        assert_eq!(intent.occurrence.key().unwrap(), saved.step);
        let call = compiled.invocation(&intent.process, &intent.call).unwrap();
        if complete {
            let end = compiled
                .decide(
                    &change.state,
                    now,
                    Stimulus::Verified {
                        key: saved.step,
                        output: effect["output"].clone(),
                        receipt: digest(&effect["evidence"]).unwrap(),
                    },
                )
                .unwrap()
                .state
                .progress;
            json!({"outcome":end.end.unwrap(),"output":end.output})
        } else {
            json!({"step":saved.step,"operation":intent.call.operation,"call":call,"deadline":intent.call.deadline_seconds})
        }
    } else if complete {
        record.result.clone()
    } else {
        json!({"step":request["step"],"operation":request["operation"],"call":request["call"],"deadline":request["deadlineSeconds"]})
    };
    if matches!(count, 1 | 3) && next.get("ticket").is_some() {
        next["owner"] = json!({"request":request,"digest":effect["requestDigest"],
            "mode":if count==1 {"dispatch"}else{"lookup"}});
    }
    (route, effects)
}

fn occurrence(state: &Value) -> &str {
    state["completed"]
        .as_object()
        .and_then(|items| items.keys().next())
        .map_or_else(|| state["run"].as_str().unwrap(), String::as_str)
}

// Start at the preceding committed business projection. From there consume
// each recorded logical clock exactly once, through the real Plan::decide.
fn transition(record: &Record, plan: &InstalledPlan, count: usize) -> Value {
    let source = &record.projections[count];
    let compiled = plan.execution().unwrap();
    let state: Execution = if count == 0 {
        compiled
            .begin(
                record.admission["run"].as_str().unwrap(),
                record.admission["trigger"].as_str().unwrap(),
                &record.admission["input"],
                record.admission["admittedMs"].as_i64().unwrap(),
            )
            .unwrap()
    } else {
        let restored: Execution =
            serde_json::from_value(record.projections[count - 1].clone()).unwrap();
        let change = compiled
            .decide(
                &restored,
                source["logicalTime"].as_i64().unwrap(),
                Stimulus::Wake,
            )
            .unwrap();
        assert!(change.intents.is_empty() && !change.more);
        if count + 1 == record.projections.len() {
            assert!(change.due == record.due);
        }
        change.state
    };
    for (key, done) in &state.completed {
        assert!(done.occurrence.key().unwrap() == *key);
    }
    json!(state)
}

struct Case<'a> {
    capability: &'static str,
    writer: &'a str,
    reference: &'a Record,
    reader: &'a Record,
    original: &'a Value,
}

impl Case<'_> {
    fn capture(&self, restart: Option<usize>) -> Value {
        let observed = self.reference;
        let typed = restart.is_some();
        let active = if typed { self.reader } else { observed };
        let plan = typed.then(|| InstalledPlan::restore(&active.package).unwrap());
        let meta = &active.admission;
        let version = meta["interpreter"].as_str().unwrap();
        assert_eq!(version, INTERPRETER_VERSION_V2);
        assert!(supported(meta["engine"].as_str().unwrap(), version));
        if let Some(plan) = &plan {
            assert!(plan.interpreter_version() == version);
            assert!(plan.package().binding_revision().unwrap() == meta["bindingDigest"]);
            let producer = (!meta["producer"].is_null()).then(|| meta["producer"].clone());
            admission::restore(
                &meta["input"],
                producer,
                meta["inputDigest"].as_str().unwrap(),
            )
            .unwrap();
        }
        let mut checkpoints = vec![];
        for (boundary, end) in boundaries(&observed.events)
            .into_iter()
            .enumerate()
            .skip(restart.unwrap_or(0))
        {
            let prefix = &observed.events[..end];
            let count = prefix
                .iter()
                .filter(|e| e["type"] == "ActivityCompleted")
                .count();
            let (mut next, history, turns) = if typed {
                let events: Vec<Event> = serde_json::from_value(json!(prefix)).unwrap();
                let mut turns = vec![];
                for event in &events {
                    if let EventKind::ActivityCompleted { result } = &event.kind {
                        // Duroxide 0.2.1 encodes string values without JSON
                        // quotes, including unit variants such as Continue.
                        let turn: Turn = serde_json::from_str(result)
                            .or_else(|_| serde_json::from_value(Value::String(result.clone())))
                            .unwrap();
                        turns.push(turn);
                    }
                }
                (replay_next(&events), json!(events), json!(turns))
            } else {
                (
                    observed_next(observed, end),
                    json!(prefix),
                    json!(&observed.receipts[..count]),
                )
            };
            let (projection, effects) = if active.effect.is_none() {
                let state = if let Some(plan) = &plan {
                    transition(active, plan, count)
                } else {
                    observed.projections[count].clone()
                };
                (state, vec![])
            } else {
                notification(active, plan.as_ref(), count, &mut next)
            };
            let id = if let Some(effect) = &active.effect {
                effect["request"]["step"].as_str().unwrap()
            } else {
                occurrence(&projection)
            };
            checkpoints.push(json!({"boundary":boundary,"occurrence":id,"logicalTime":prefix[end-1]["timestamp_ms"],
                "state":{"projection":projection,"history":history,"receipts":turns},
                "effects":effects,"next":next}));
        }
        assert!(!checkpoints.is_empty());
        json!({"id":self.capability,"format":"v1alpha2",
            "capability":self.capability,"writer":self.writer,
            "packageDigest":active.package.package_digest,"bindingDigest":meta["bindingDigest"],
            "admission":meta,"original":self.original,"checkpoints":checkpoints})
    }
}

fn save(path: &Path, content: &Value) {
    use std::io::Write;
    let bytes = serde_json::to_vec_pretty(content).unwrap();
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    file.write_all(&bytes).unwrap();
}

fn export(name: &str, cases: &[Case<'_>]) {
    let root = std::path::PathBuf::from(std::env::var("FLOW_TEST_REPLAY_DIR").unwrap()).join(name);
    fs::create_dir(&root).unwrap();
    let restarts = root.join("restarts");
    fs::create_dir(&restarts).unwrap();
    let mut expected = vec![];
    let mut actual = vec![];
    let mut required = vec![];
    for (index, case) in cases.iter().enumerate() {
        let reference = case.capture(None);
        let count = reference["checkpoints"].as_array().unwrap().len();
        required.push(json!({"format":reference["format"],"capability":case.capability}));
        expected.push(reference);
        actual.push(case.capture(Some(0)));
        for boundary in 0..count {
            let suffix = case.capture(Some(boundary));
            save(&restarts.join(format!("{index}-{boundary}.json")), &suffix);
        }
    }
    save(
        &root.join("expected.json"),
        &json!({"required":required,"cases":expected}),
    );
    save(
        &root.join("actual.json"),
        &json!({"required":required,"cases":actual}),
    );
    assert!(
        expected == actual,
        "production replay differed, compare captures using the independent checker"
    );
}

fn writer() -> String {
    let sha = std::env::var("FLOW_TEST_WRITER_REVISION").unwrap();
    assert!(sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()));
    sha
}

fn schedules(record: &Record) -> Vec<(&Value, &Value)> {
    record
        .events
        .iter()
        .filter(|e| e["type"] == "ActivityScheduled")
        .map(|e| (&e["name"], &e["input"]))
        .collect()
}

#[tokio::test]
#[ignore = "uses the original writer, original resumed reader and a separate upgraded reader"]
async fn previous_writer() {
    let source = writer();
    let checkpoint: Value = serde_json::from_slice(
        &fs::read(std::env::var("FLOW_TEST_REPLAY_CHECKPOINT").unwrap()).unwrap(),
    )
    .unwrap();
    let reference_url = std::env::var("FLOW_TEST_REPLAY_REFERENCE_URL").unwrap();
    let upgraded_url = std::env::var("FLOW_TEST_DATABASE_URL").unwrap();
    let reference = Database::local(&reference_url).await.unwrap();
    let upgraded = Database::local(&upgraded_url).await.unwrap();
    // The old reader's disposable copy must stay on its original schema.
    // Inspect only its recorded results in one read-only snapshot. The
    // upgraded reader still has to pass every current serving check.
    let mut previous = reference.client().await.unwrap();
    let original_snapshot = snapshot(&mut previous).await;
    let original_name: String = original_snapshot
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    let new_name: String = upgraded
        .protected_session()
        .await
        .unwrap()
        .query_one("SELECT current_database()", &[])
        .await
        .unwrap()
        .get(0);
    assert!(
        original_name != new_name,
        "two separately restored readers are required"
    );
    let mut records = vec![];
    for (role, capability) in [
        ("control", "wait"),
        ("waiting", "pending-effect"),
        ("queued", "queued-start"),
    ] {
        let start = &checkpoint["runs"][role];
        let run = serde_json::from_value(start["run"].clone()).unwrap();
        let original = read_record(&original_snapshot, run, false).await;
        let new = read(&upgraded, run, false).await;
        let archive = &checkpoint["deployment"];
        let prior = start["history"].as_array().unwrap();
        for row in [&original, &new] {
            assert!(
                row.admission["trigger"] == "accept"
                    && row.admission["interpreter"] == INTERPRETER_VERSION_V2
            );
            assert!(
                row.admission["input"]
                    == json!({"finding":"blocked","to":"private-event@private-record.test"})
            );
            assert!(
                row.admission["admission"] == start["admission"]
                    && row.admission["activation"] == start["activation"]
            );
            assert!(row.package.bytes == archive["package"].as_str().unwrap().as_bytes());
            assert!(json!(row.package.bindings) == archive["bindings"]);
            assert!(
                row.package.package_digest == archive["digest"]
                    && row.admission["bindingDigest"] == archive["bindingRevision"]
            );
            assert!(row.events.starts_with(prior));
            if role != "control" {
                let key = if role == "waiting" {
                    "nextTicket"
                } else {
                    "queuedTicket"
                };
                let schedule = row.events[prior.len()..]
                    .iter()
                    .find(|e| e["type"] == "ActivityScheduled")
                    .unwrap();
                let next: Value =
                    serde_json::from_str(schedule["input"].as_str().unwrap()).unwrap();
                assert!(next == checkpoint["expected"][key]);
            }
        }
        if role == "waiting" {
            assert!(start["effect"]["phase"] == "unknown" && start["effect"]["attempts"] == 1);
            let effect = new.effect.as_ref().unwrap();
            assert!(
                effect["key"] == start["effect"]["identity"]
                    && effect["requestDigest"] == start["effect"]["digest"]
            );
            assert!(checkpoint["expected"]["nextAction"] == "lookup");
        }
        if role == "queued" {
            assert!(prior.is_empty() && start["pending"] == json!(["start:1"]));
        }
        assert!(
            original.package == new.package
                && original.effect == new.effect
                && new.result == original.result
        );
        assert!(schedules(&original) == schedules(&new));
        records.push((capability, original, new, start));
    }
    original_snapshot.commit().await.unwrap();
    let cases: Vec<_> = records
        .iter()
        .map(|(capability, reference, reader, original)| Case {
            capability,
            writer: &source,
            reference,
            reader,
            original,
        })
        .collect();
    export("delivery", &cases);
}

async fn current_plan(db: &Database, root: &Path) -> Flow {
    let source = registry_flow_core::load("../../products/flow/examples/waiting-room").unwrap();
    let destination = root.join("package");
    let digest = source.build(&destination).unwrap();
    let deployment = Deployment {
        institution: "test".into(),
        policy_revision: "machine-observations".into(),
        roles: serde_json::from_value(json!({"intake":{"actorKind":"service",
            "accessProfiles":{"flow":["intake"]}}}))
        .unwrap(),
        providers: source
            .plan
            .contracts
            .iter()
            .map(|(alias, c)| {
                (
                    c.provider.clone(),
                    source.plan.provider_digests[alias].clone(),
                )
            })
            .collect(),
        bindings: BTreeMap::new(),
        schedules: BTreeMap::new(),
        event_sources: BTreeMap::new(),
    };
    let plan = Arc::new(InstalledPlan::verify(destination, &digest, deployment).unwrap());
    assert_eq!(plan.interpreter_version(), INTERPRETER_VERSION_V2);
    let package = plan.package();
    db.activate(
        package,
        &package.binding_revision().unwrap(),
        "fixture",
        None,
        "operator",
    )
    .await
    .unwrap();
    open_plan(db, root, plan).await
}

async fn open_plan(db: &Database, root: &Path, plan: Arc<InstalledPlan>) -> Flow {
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(root.join("audit.jsonl")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32]))
        .unwrap()
        .key_hasher();
    Flow::open(
        db.clone(),
        "fixture",
        plan,
        vec![],
        Arc::new(Standalone),
        journal,
        keys,
    )
    .await
    .unwrap()
}

async fn v2_ledger() -> Database {
    let retention = serde_json::from_value(json!({
        "payloadSeconds":3600, "historySeconds":3600,
        "auditSeconds":86400, "backupSeconds":86400
    }))
    .unwrap();
    let db = Database::local(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap()
        .with_retention(retention);
    db.migrate().await.unwrap();
    db
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses one fresh loopback database and starts the registered worker"]
async fn current_writer() {
    use tokio::time::{sleep, timeout};
    let source = writer();
    let db = v2_ledger().await;
    let root = tempfile::tempdir().unwrap();
    let flow = current_plan(&db, root.path()).await;
    let c = db.protected_session().await.unwrap();
    // Observe writes in their real transaction, even if two activities
    // finish before a polling reader could take a snapshot.
    c.batch_execute("CREATE TABLE replay_observations(seq bigint GENERATED ALWAYS AS IDENTITY,run_id uuid,state jsonb,state_digest text);
       CREATE FUNCTION note_projection() RETURNS trigger LANGUAGE plpgsql AS $$
       BEGIN
           INSERT INTO replay_observations(run_id,state,state_digest) VALUES(NEW.run_id,NEW.state,NEW.state_digest);
           RETURN NEW;
       END $$;
       CREATE TRIGGER capture_projection AFTER INSERT OR UPDATE OF state ON flow_execution
       FOR EACH ROW EXECUTE FUNCTION note_projection();").await.unwrap();
    let user = Principal {
        subject: "synthetic-clerk".into(),
        role: "intake".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn],
    };
    let mut runs = vec![];
    for (capability, finding) in [
        ("admission", "clear"),
        ("call", "blocked"),
        ("wait", "clear"),
    ] {
        let run = flow
            .admit_projected(
                &user,
                "accept",
                capability,
                json!({"finding":finding}),
                None,
                admission::Evidence::machine(
                    VerifiedCaller {
                        issuer: "urn:synthetic".into(),
                        subject: "synthetic-clerk".into(),
                    },
                    admission::Applicant::Unnamed,
                ),
            )
            .await
            .unwrap()
            .run;
        let start = read(&db, run, true).await;
        assert!(start.events.is_empty() && start.projections.len() == 1 && start.effect.is_none());
        runs.push((capability, run, start));
    }
    let engine = Engine::start(flow, Duration::from_secs(30)).await.unwrap();
    timeout(Duration::from_secs(90), async {
        loop {
            let report = engine.sweep().await.unwrap();
            assert_eq!(report.unavailable, 0);
            let row = c
                .query_one(
                    "SELECT count(*) FROM registry_flow_engine.history
                WHERE event_data::jsonb->>'type' IN ('TimerCreated','OrchestrationCompleted')",
                    &[],
                )
                .await
                .unwrap();
            if row.get::<_, i64>(0) == 3 {
                break;
            }
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("waiting for durable procedure observations");
    engine.stop().await.unwrap();
    let mut records = vec![];
    for (capability, run, start) in runs {
        let observed = read(&db, run, true).await;
        assert!(
            observed.admission == start.admission
                && observed.projections[0] == start.projections[0]
        );
        assert!(observed.projections.len() == observed.receipts.len() + 1);
        assert!(observed.effect.is_none() && observed.admission["producer"]["kind"] == "machine");
        let child = observed.projections[1]["completed"]
            .as_object()
            .unwrap()
            .values()
            .any(|c| {
                c["occurrence"]["scope"]
                    .as_array()
                    .is_some_and(|s| !s.is_empty())
            });
        assert!(child, "the durable state must contain the child return");
        if capability == "call" {
            assert!(observed.result["outcome"] == "referred");
        } else {
            assert!(
                observed.due.is_some() && observed.events.last().unwrap()["type"] == "TimerCreated"
            );
        }
        records.push((
            capability,
            observed,
            start.projections.into_iter().next().unwrap(),
        ));
    }
    c.batch_execute(
        "DROP TRIGGER capture_projection ON flow_execution;
       DROP FUNCTION note_projection(); DROP TABLE replay_observations;",
    )
    .await
    .unwrap();
    let cases: Vec<_> = records
        .iter()
        .map(|(capability, reference, original)| Case {
            capability,
            writer: &source,
            reference,
            reader: reference,
            original,
        })
        .collect();
    export("v2", &cases);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "uses a restored copy of the previous v2 writer's ledger and its captures"]
async fn previous_v2_reader() {
    let source = writer();
    let checkpoint: Value = serde_json::from_slice(
        &fs::read(std::env::var("FLOW_TEST_V2_CHECKPOINT").unwrap()).unwrap(),
    )
    .unwrap();
    let db = v2_ledger().await;
    let mut records = vec![];
    let previous = checkpoint["cases"].as_array().unwrap();
    let capabilities = ["admission", "call", "wait"];
    assert_eq!(previous.len(), capabilities.len());
    for (capability, case) in capabilities.into_iter().zip(previous) {
        let run = serde_json::from_value(case["admission"]["run"].clone()).unwrap();
        let mut observed = read(&db, run, false).await;
        assert!(observed.admission["interpreter"] == INTERPRETER_VERSION_V2);
        assert!(observed.effect.is_none());
        // The previous writer removed its observation trigger and table.
        // Recover each committed projection once, even when two decision
        // boundaries share the same activity receipt.
        for step in case["checkpoints"].as_array().unwrap() {
            let state = &step["state"];
            if state["receipts"].as_array().unwrap().len() == observed.projections.len() {
                observed.projections.push(state["projection"].clone());
            }
        }
        assert_eq!(observed.projections.len(), observed.receipts.len() + 1);
        let row = db
            .protected_session()
            .await
            .unwrap()
            .query_one(
                "SELECT state, state_digest FROM flow_execution WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        let last = observed.projections.last().unwrap();
        assert!(*last == row.get::<_, Value>(0) && digest(last).unwrap() == row.get::<_, &str>(1));
        records.push((capability, run, observed, case));
    }
    let cases: Vec<_> = records
        .iter()
        .map(|(capability, _, record, case)| {
            let replay = Case {
                capability,
                writer: &source,
                reference: record,
                reader: record,
                original: &case["original"],
            };
            assert!(replay.capture(None) == **case);
            replay
        })
        .collect();
    export("previous-v2", &cases);

    // Resume a live wait under its original activation. A repeated hint
    // may cause only one new turn and cannot advance the appointment.
    let (_, run, before, _) = records.last().unwrap();
    assert!(before.due.is_some() && before.events.last().unwrap()["type"] == "TimerCreated");
    let root = tempfile::tempdir().unwrap();
    let plan = Arc::new(InstalledPlan::restore(&before.package).unwrap());
    let flow = open_plan(&db, root.path(), plan).await;
    let caller = Principal {
        subject: "synthetic-clerk".into(),
        role: "intake".into(),
        permissions: vec![Permission::Wake],
    };
    let engine = Engine::start(flow.clone(), Duration::from_secs(30))
        .await
        .unwrap();
    flow.wake(&caller, *run, "same-hint").await.unwrap();
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let report = engine.sweep().await.unwrap();
            assert_eq!(report.interrupted + report.unavailable, 0);
            let after = read(&db, *run, false).await;
            if after.events.len() > before.events.len()
                && after.events.last().unwrap()["type"] == "TimerCreated"
            {
                assert!(after.events.starts_with(&before.events));
                assert!(after.receipts.starts_with(&before.receipts));
                assert_eq!(after.receipts.len(), before.receipts.len() + 1);
                assert!(after.admission == before.admission && after.effect.is_none());
                assert_eq!(after.due, before.due);
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("resuming the original appointment");
    flow.wake(&caller, *run, "same-hint").await.unwrap();
    let hints = db
        .protected_session()
        .await
        .unwrap()
        .query_one(
            "SELECT count(*) FROM flow_outbox WHERE run_id=$1 AND intent LIKE 'wake:%'",
            &[run],
        )
        .await
        .unwrap();
    assert_eq!(hints.get::<_, i64>(0), 1);
    engine.stop().await.unwrap();
}

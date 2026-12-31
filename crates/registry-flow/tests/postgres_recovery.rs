// SPDX-License-Identifier: Apache-2.0
//! Run the checked timed permit project on the PostgreSQL provider and
//! worker. The receiver injects failures around its own durable commit.

use async_trait::async_trait;
use chrono::Utc;
use registry_flow::*;
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
use registry_platform_posture::Posture;
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_postgres::NoTls;
use uuid::Uuid;
use zeroize::Zeroizing;

mod support;

fn submission(case: &str) -> Value {
    json!({"recordId":case,"revision":2})
}

fn step(r: &Invocation) -> &str {
    r.protected["step"].as_str().unwrap()
}

fn scenario(request: &Invocation) -> &str {
    let field = match step(request) {
        "read" => "recordId",
        "review" => "subject",
        "issue" => "application",
        _ => panic!("unexpected operation"),
    };
    request.call["values"][field].as_str().unwrap()
}

#[derive(Default)]
struct Faults {
    ready: bool,
    revoked: bool,
    /// The installation does not say where the recipient signs in.
    unnamed: bool,
    reviews: usize,
    closures: usize,
    preparations: Vec<String>,
    writes: Vec<String>,
    lookups: Vec<String>,
}

struct Receiver(
    Mutex<Faults>,
    Arc<tokio_postgres::Client>,
    tokio::sync::Notify,
    tokio::sync::Notify,
);
impl Receiver {
    async fn pause(&self) {
        self.2.notify_one();
        self.3.notified().await;
    }
}

#[async_trait]
impl Owner for Receiver {
    async fn access(&self, request: &Invocation) -> Result<()> {
        if scenario(request) == "outage" {
            return Err(Error::Unavailable);
        }
        if self.permits(request).await {
            Ok(())
        } else {
            Err(Error::Denied)
        }
    }
    async fn permits(&self, r: &Invocation) -> bool {
        if step(r) == "issue" && scenario(r) == "before" && r.protected.get("prepared").is_none() {
            self.pause().await;
        }
        // Stop after the owner has committed and both the original
        // response and the first receipt reply were lost. An unsuccessful
        // receipt lookup must never be treated as proof of absence.
        if step(r) == "issue" && scenario(r) == "ambiguous"
            && self.0.lock().unwrap().lookups.contains(&r.operation_key)
            && self.1.query_opt("SELECT 1 FROM registry_flow.flow_effects WHERE operation_key=$1 AND phase='unknown'", &[&r.operation_key]).await.unwrap().is_some()
        {
            self.pause().await;
        }
        r.destination == "test-office"
            && r.service_role == "permit-worker"
            && !self.0.lock().unwrap().revoked
    }
    async fn prepare(&self, r: &Invocation) -> Result<Option<Value>> {
        if r.operation.ends_with(".action") {
            let key = r.protected["roles"]["decision"][0].as_str().unwrap();
            let review = &r.protected["steps"][key];
            assert_eq!(review["operation"], "offices.review");
            assert_eq!(review["output"]["status"], "approved");
            assert_eq!(review["acceptance"]["binding"], review["evidence"]);
            assert!(review["acceptance"]["dueAt"].is_string());
            assert_eq!(
                review["evidence"]["request"]["expiresAfterSeconds"],
                2_592_000
            );
            self.0
                .lock()
                .unwrap()
                .preparations
                .push(r.operation_key.clone());
            return Ok(Some(
                json!({"condition": "if-match-original", "key":r.operation_key}),
            ));
        }
        Ok(None)
    }
    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        let case = scenario(r);
        if step(r) == "issue" {
            if case == "not-sent" {
                let first = self
                    .0
                    .lock()
                    .unwrap()
                    .lookups
                    .iter()
                    .all(|k| k != &r.operation_key);
                if first && mode == Mode::Lookup {
                    self.0.lock().unwrap().lookups.push(r.operation_key.clone());
                    return Observation::NoReceipt;
                }
                if first && mode == Mode::Dispatch {
                    self.0.lock().unwrap().writes.push(r.operation_key.clone());
                    return Observation::Unknown;
                }
            }
            if mode == Mode::Dispatch && self.0.lock().unwrap().unnamed {
                return Observation::RecipientSignInMissing;
            }
            if mode == Mode::Dispatch {
                if case == "after" {
                    self.pause().await
                }
                let prepared=self.1.query_one("SELECT request->'protected'->'prepared' FROM registry_flow.flow_effects WHERE operation_key=$1 AND phase='reserved'",&[&r.operation_key]).await.unwrap();
                assert_eq!(prepared.get::<_, Value>(0), r.protected["prepared"]);
                self.1
                    .execute(
                        "INSERT INTO flow_test_receiver VALUES ($1,$2)",
                        &[&r.run, &r.operation_key],
                    )
                    .await
                    .unwrap();
                // Fault injection into this disposable test database only:
                // the owner has committed and this response will be lost.
                // Keep valid JSON with an invalid Duroxide event. This
                // drives the real poison handling path through all retries.
                if case == "poison" {
                    assert!(self.1.execute("UPDATE registry_flow_engine.history SET event_data='{}' WHERE instance_id=$1",&[&r.run.to_string()]).await.unwrap()>0);
                }
            } else {
                assert!(self
                    .1
                    .query_opt(
                        "SELECT 1 FROM flow_test_receiver WHERE run_id=$1 AND operation_key=$2",
                        &[&r.run, &r.operation_key]
                    )
                    .await
                    .unwrap()
                    .is_some());
            }
        }
        let mut f = self.0.lock().unwrap();
        if step(r) == "issue" {
            assert_eq!(
                r.protected["prepared"],
                json!({"condition": "if-match-original","key":r.operation_key})
            );
        }
        match (step(r), mode) {
            ("read", Mode::Dispatch | Mode::Lookup) => Observation::Confirmed {
                output: if case == "pure" {
                    json!({"status":"current","application":case,"initiator":"protected-only",
                    "record":case,"venue":"East Hall","day":"2027-05-04"})
                } else {
                    json!({"status":"current","application":case,"initiator":"protected-only",
                    "record":case,"venue":"East Hall","day":"2027-05-04","socialLevel":3})
                },
                evidence: json!({"revision":2}),
                completed_at: None,
            },
            ("review", Mode::Dispatch) => {
                assert_eq!(r.deadline_seconds, Some(2_592_000));
                assert_eq!(r.protected["initiator"], "protected-only");
                assert_eq!(r.call["values"]["band"], "higher");
                f.reviews += 1;
                let created = Utc::now();
                Observation::Accepted(Acceptance {
                    binding: json!({"key":r.operation_key,"request":{"request":{"subject":case},"expiresAfterSeconds":2_592_000}}),
                    created_at: created,
                    due_at: Some(created + chrono::Duration::days(30)),
                    available_until: created + chrono::Duration::days(31),
                })
            }
            ("review", Mode::Close) => {
                f.closures += 1;
                Observation::Closed {
                    evidence: json!({"closed":true}),
                }
            }
            ("review", Mode::Lookup) => {
                let a = accepted.unwrap();
                assert_eq!(a.binding["key"], r.operation_key);
                if case == "expires" {
                    return Observation::Expired {
                        evidence: json!({"expired":true}),
                        expired_at: a.due_at.unwrap(),
                    };
                }
                if !f.ready {
                    return Observation::Pending;
                }
                let at = if case == "late" {
                    a.due_at.unwrap()
                } else {
                    a.created_at + chrono::Duration::seconds(1)
                };
                let projected = if case == "changed-time" {
                    a.due_at.unwrap()
                } else {
                    at
                };
                Observation::Confirmed {
                    output: json!({"status":"approved","completedAt":projected,"receipt":"fixture:approval"}),
                    evidence: a.binding.clone(),
                    completed_at: Some(at),
                }
            }
            ("issue", Mode::Dispatch) => {
                f.writes.push(r.operation_key.clone());
                Observation::Unknown
            }
            ("issue", Mode::Lookup | Mode::Close) => {
                assert!(f.writes.contains(&r.operation_key));
                let first = !f.lookups.contains(&r.operation_key);
                f.lookups.push(r.operation_key.clone());
                if case == "ambiguous" && first {
                    return Observation::Unknown;
                }
                Observation::Confirmed {
                    output: json!({"status":"committed","permit":r.operation_key}),
                    evidence: json!({"key":r.operation_key}),
                    completed_at: None,
                }
            }
            _ => panic!("unexpected owner call"),
        }
    }
}

fn principal() -> Principal {
    Principal {
        subject: "synthetic-clerk".into(),
        role: "source:test-source".into(),
        permissions: vec![
            Permission::ReadOwn,
            Permission::Start,
            Permission::Reconcile,
            Permission::Withdraw,
            Permission::Cancel,
            Permission::Wake,
        ],
    }
}

async fn wait(flow: &Flow, engine: &Engine, id: Uuid, expected: &str) -> Status {
    let now = std::time::Instant::now();
    loop {
        engine.sweep().await.unwrap();
        let status = flow.status(&principal(), id).await.unwrap();
        if status.state == expected {
            return status;
        }
        assert!(
            now.elapsed() < Duration::from_secs(30),
            "expected {expected}, got {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn command(action: Action, s: &Status) -> Command {
    Command {
        command_id: Uuid::new_v4(),
        action,
        expected_revision: s.revision,
        reason_code: "requested".into(),
        report: None,
        send_again: false,
        even_if_changed: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn durable_admission_wait_recovery_and_finalization() {
    let url =
        std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated fresh PostgreSQL 17 database");
    let (inspect, connection) = tokio_postgres::connect(&url, NoTls).await.unwrap();
    tokio::spawn(connection);
    let db = Database::local(&url).await.unwrap();
    const HOST: &[Migration] = &[Migration {
        id: "test-handoff",
        sql: "CREATE TABLE flow_test_extension(id uuid)",
    }];
    db.migrate_with(HOST).await.unwrap();
    db.migrate_with(HOST).await.unwrap();
    db.verify_migrations(HOST).await.unwrap();
    // An ordinary idle connection using the ledger role must be enough to
    // prevent an in-place extension upgrade. Never disconnect that session.
    assert!(matches!(
        db.migrate_with(&[Migration {
            id: "new-extension",
            sql: "CREATE TABLE flow_extension_after_stop(id uuid)",
        }])
        .await,
        Err(Error::Incompatible)
    ));
    assert!(inspect
        .query_one(
            "SELECT to_regclass('registry_flow.flow_extension_after_stop') IS NULL",
            &[]
        )
        .await
        .unwrap()
        .get::<_, bool>(0));
    assert!(db
        .migrate_with(&[Migration {
            id: "test-handoff",
            sql: "SELECT 1"
        }])
        .await
        .is_err());
    let session = db.protected_session().await.unwrap();
    session
        .query("SELECT id FROM flow_test_extension", &[])
        .await
        .unwrap();
    drop(session);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(&path).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![9; 32]))
        .unwrap()
        .key_hasher();
    let left = Arc::new(support::permit("1", "event_permits", "permit_issue", "register").unwrap());
    assert_eq!(left.interpreter_version(), INTERPRETER_VERSION_V2);
    let right = Arc::new(
        support::permit("1", "competing_project", "competing_trigger", "other_alias").unwrap(),
    );
    let inspect = Arc::new(inspect);
    inspect.batch_execute("CREATE TABLE flow_test_receiver(run_id uuid PRIMARY KEY,operation_key text UNIQUE NOT NULL)").await.unwrap();
    let receiver = Arc::new(Receiver(
        Default::default(),
        inspect.clone(),
        Default::default(),
        Default::default(),
    ));
    // A host must pin an explicit retention policy before activation.
    assert!(matches!(
        db.activate(
            left.package(),
            &left.package().binding_revision().unwrap(),
            "fixture",
            None,
            "operator"
        )
        .await,
        Err(Error::Incompatible)
    ));
    let db = db.with_retention(
        serde_json::from_value(json!({
            "payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400
        }))
        .unwrap(),
    );
    // Rehashing a modified package must not confer approval.
    let mut altered = left.package().clone();
    altered.bytes.push(b' ');
    assert!(matches!(
        db.activate(
            &altered,
            &altered.binding_revision().unwrap(),
            "fixture",
            None,
            "operator"
        )
        .await,
        Err(Error::Incompatible)
    ));

    let l = left.package().binding_revision().unwrap();
    let r = right.package().binding_revision().unwrap();
    let (a, b) = tokio::join!(
        db.activate(left.package(), &l, "fixture", None, "operator"),
        db.activate(right.package(), &r, "fixture", None, "operator")
    );
    let (first, active, old_trigger, rejected) = match (a, b) {
        (Ok(id), Err(Error::Conflict)) => (left, id, "permit_issue", right),
        (Err(Error::Conflict), Ok(id)) => (right, id, "competing_trigger", left),
        _ => panic!("expected one exclusive activation winner"),
    };
    // A replacement may move an alias, not change the approved project.
    assert!(matches!(
        db.activate(
            rejected.package(),
            &rejected.package().binding_revision().unwrap(),
            "fixture",
            Some(active),
            "operator"
        )
        .await,
        Err(Error::Incompatible)
    ));
    // The active policy is part of the approved deployment. A service
    // restart cannot alter retention, even within safe recovery bounds.
    let changed = db.clone().with_retention(
        serde_json::from_value(json!({
            "payloadSeconds":7200,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400
        }))
        .unwrap(),
    );
    assert!(matches!(
        Flow::open(
            changed,
            "fixture",
            first.clone(),
            vec![],
            receiver.clone(),
            journal.clone(),
            keys.clone(),
        )
        .await,
        Err(Error::Incompatible)
    ));
    let project = first.package().project.clone();
    let flow = Flow::open(
        db.clone(),
        "fixture",
        first.clone(),
        vec![],
        receiver.clone(),
        journal.clone(),
        keys.clone(),
    )
    .await
    .unwrap();
    let user = principal();
    let upgrade = db.clone();
    let input = submission("hold");
    let reference = Reference {
        source: "test-source".into(),
        object_type: "application".into(),
        reference: "single-exact".into(),
    };
    let run = flow
        .admit(&user, old_trigger, "one", input.clone(), Some(&reference))
        .await
        .unwrap();
    assert_eq!(inspect.query_one("SELECT count(*) FROM registry_flow.flow_outbox WHERE state='pending' AND run_id=$1",
        &[&run.run]).await.unwrap().get::<_,i64>(0),1);
    assert_eq!(
        flow.admit(&user, old_trigger, "one", input.clone(), Some(&reference))
            .await
            .unwrap(),
        run
    );
    assert!(matches!(
        flow.admit(&user, old_trigger, "one", submission("other"), None)
            .await,
        Err(Error::Conflict)
    ));
    let mut other = principal();
    other.subject = "other".into();
    assert!(flow.lookup(&other, &reference).await.unwrap().is_empty());
    assert_eq!(flow.lookup(&user, &reference).await.unwrap().len(), 1);
    let hidden = flow.lookup_page(&other, &reference, None).await.unwrap();
    assert!(hidden.items.is_empty() && hidden.next_cursor.is_none());
    let visible = flow.lookup_page(&user, &reference, None).await.unwrap();
    assert_eq!(visible.items.len(), 1);
    assert_eq!(visible.items[0].run, run.run);
    assert!(visible.next_cursor.is_none());
    other.role = "other".into();
    assert!(matches!(
        flow.admit(&other, old_trigger, "one", input.clone(), None)
            .await,
        Err(Error::Denied)
    ));
    let delay = Duration::from_secs(5);
    let engine = Engine::start(flow.clone(), delay).await.unwrap();
    let waiting = wait(&flow, &engine, run.run, "waiting").await;
    assert!(waiting.due_at.is_some());
    engine.stop().await.unwrap();
    assert_eq!(db.inspect().await.unwrap().open, vec![run.run]);
    let next = Arc::new(support::permit("2", &project, "replacement", "renamed").unwrap());
    let p = next.package();
    assert!(matches!(
        db.activate(p, "substitution", "fixture", Some(active), "operator")
            .await,
        Err(Error::Incompatible)
    ));
    let revision = p.binding_revision().unwrap();
    assert!(matches!(
        db.activate(p, &revision, "fixture", Some(active), "operator")
            .await,
        Err(Error::Incompatible)
    ));
    let priors: Vec<Arc<dyn Plan>> = vec![first];
    db.activate_with_priors(p, &revision, "fixture", Some(active), "operator", &priors)
        .await
        .unwrap();
    assert!(Flow::open(
        db.clone(),
        "wrong",
        next.clone(),
        priors.clone(),
        receiver.clone(),
        journal.clone(),
        keys.clone()
    )
    .await
    .is_err());
    assert!(Flow::open(
        db.clone(),
        "fixture",
        next.clone(),
        vec![],
        receiver.clone(),
        journal.clone(),
        keys.clone()
    )
    .await
    .is_err());
    let flow = Flow::open(db, "fixture", next, priors, receiver.clone(), journal, keys)
        .await
        .unwrap();
    assert_eq!(
        flow.admit(&user, "replacement", "one", input.clone(), Some(&reference))
            .await
            .unwrap(),
        run
    );
    let claim = inspect.query_one("SELECT trigger_id,admission_scope,provider,action FROM registry_flow.flow_exclusive_targets WHERE released_at IS NULL",&[]).await.unwrap();
    assert_eq!(claim.get::<_, String>(0), "replacement");
    assert_eq!(claim.get::<_, String>(1), old_trigger);
    assert_eq!(claim.get::<_, String>(2), "breg.events");
    assert_eq!(claim.get::<_, String>(3), "issue_permit");
    assert!(matches!(
        flow.admit(
            &user,
            "replacement",
            "one",
            submission("changed"),
            Some(&reference)
        )
        .await,
        Err(Error::Conflict)
    ));
    let fresh = flow
        .admit(&user, "replacement", "two", submission("pure"), None)
        .await
        .unwrap();
    let engine = Engine::start(flow.clone(), delay).await.unwrap();
    let result = wait(&flow, &engine, fresh.run, "completed").await;
    assert_eq!(result.outcome.as_deref(), Some("needs_information"));
    let withdrawn = flow
        .admit(&user, "replacement", "stop", submission("stop"), None)
        .await
        .unwrap();
    let requested = std::time::Instant::now();
    let (withdraw, response) = loop {
        let pending = wait(&flow, &engine, withdrawn.run, "waiting").await;
        let withdraw = command(Action::Withdraw, &pending);
        match flow.command(&user, withdrawn.run, &withdraw).await {
            Ok(response) => break (withdraw, response),
            Err(Error::Changed) if requested.elapsed() < Duration::from_secs(30) => continue,
            Err(e) => panic!("withdrawal failed {e}"),
        }
    };
    let done = wait(&flow, &engine, withdrawn.run, "cancelled").await;
    assert_eq!(
        flow.command(&user, withdrawn.run, &withdraw)
            .await
            .unwrap()
            .revision,
        response.revision
    );
    assert_eq!(done.outcome.as_deref(), Some("withdrawn"));
    assert_eq!(receiver.0.lock().unwrap().closures, 1);
    receiver.0.lock().unwrap().ready = true;
    for _ in 0..2 {
        flow.wake(&user, run.run, "hint").await.unwrap();
    }
    let result = wait(&flow, &engine, run.run, "completed").await;
    assert_eq!(result.version, "1");
    assert_eq!(result.outcome.as_deref(), Some("issued"));
    assert_eq!(
        flow.command(&user, run.run, &command(Action::Withdraw, &result))
            .await
            .unwrap()
            .receipt,
        result.receipt
    );
    for case in ["late", "changed-time"] {
        let late = flow
            .admit(&user, "replacement", case, submission(case), None)
            .await
            .unwrap();
        assert_eq!(
            wait(&flow, &engine, late.run, "blocked")
                .await
                .reason
                .as_deref(),
            Some("evidence-mismatch")
        );
    }
    let expires = flow
        .admit(&user, "replacement", "expires", submission("expires"), None)
        .await
        .unwrap();
    assert_eq!(
        wait(&flow, &engine, expires.run, "completed")
            .await
            .outcome
            .as_deref(),
        Some("timed_out")
    );
    {
        let f = receiver.0.lock().unwrap();
        assert_eq!(f.writes.len(), 1);
        assert_eq!(f.writes, f.lookups);
        assert_eq!(f.preparations, f.writes);
    }
    // Stop scheduled checks past the installation margin. Silence alone
    // must not expire a review or replace a healthy execution.
    receiver.0.lock().unwrap().ready = false;
    let mut stops = vec![];
    for (case, action, outcome) in [
        ("withdraw-overdue", Action::Withdraw, "withdrawn"),
        ("cancel-overdue", Action::Cancel, "cancelled"),
    ] {
        let run = flow
            .admit(&user, "replacement", case, submission(case), None)
            .await
            .unwrap();
        let pending = wait(&flow, &engine, run.run, "waiting").await;
        assert!(pending.check_expected_at.is_some());
        stops.push((run.run, action, outcome));
    }
    let overdue = flow
        .admit(&user, "replacement", "overdue", submission("overdue"), None)
        .await
        .unwrap();
    let pending = wait(&flow, &engine, overdue.run, "waiting").await;
    assert!(pending.check_expected_at.is_some());
    engine.stop().await.unwrap();
    let before = receiver.0.lock().unwrap().reviews;
    assert_eq!(engine.sweep().await.unwrap().interrupted, 0);
    tokio::time::sleep(delay + Duration::from_secs(2)).await;
    let delayed = engine.sweep().await.unwrap();
    assert_eq!((delayed.interrupted, delayed.replaced), (0, 0));
    for &(run, action, _) in &stops {
        let waiting = flow.status(&user, run).await.unwrap();
        assert_eq!(waiting.state, "waiting");
        let stop = command(action, &waiting);
        let receipt = flow.command(&user, run, &stop).await.unwrap();
        assert_eq!(receipt.state, "waiting");
        assert!(matches!(
            flow.command(&user, run, &command(Action::Reconcile, &waiting))
                .await,
            Err(Error::Changed)
        ));
        assert_eq!(
            flow.command(&user, run, &stop).await.unwrap().revision,
            receipt.revision
        );
        let row = inspect
            .query_one(
                "SELECT generation,interrupted FROM registry_flow.flow_runs WHERE run_id=$1",
                &[&run],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, i64>(0), 1);
        assert!(!row.get::<_, bool>(1));
    }
    let delayed = flow.status(&user, overdue.run).await.unwrap();
    assert_eq!(delayed.state, "waiting");
    assert!(delayed.outcome.is_none());
    receiver.0.lock().unwrap().ready = true;
    let engine = Engine::start(flow.clone(), delay).await.unwrap();
    for (run, _, outcome) in stops {
        let ended = wait(&flow, &engine, run, "cancelled").await;
        assert_eq!(ended.outcome.as_deref(), Some(outcome));
        assert!(ended.receipt.is_some());
    }
    assert_eq!(receiver.0.lock().unwrap().closures, 3);
    assert_eq!(
        wait(&flow, &engine, overdue.run, "completed")
            .await
            .outcome
            .as_deref(),
        Some("issued")
    );
    assert_eq!(receiver.0.lock().unwrap().reviews, before);
    let fence = inspect
        .query_one(
            "SELECT generation FROM registry_flow.flow_runs WHERE run_id=$1",
            &[&overdue.run],
        )
        .await
        .unwrap();
    assert_eq!(fence.get::<_, i64>(0), 1);
    engine.stop().await.unwrap();
    let engine = Engine::start(flow.clone(), Duration::from_secs(90))
        .await
        .unwrap();
    for case in ["before", "after"] {
        let run = flow
            .admit(&user, "replacement", case, submission(case), None)
            .await
            .unwrap();
        engine.sweep().await.unwrap();
        tokio::time::timeout(Duration::from_secs(30), receiver.2.notified())
            .await
            .unwrap();
        let current = flow.status(&user, run.run).await.unwrap();
        let cmd = command(Action::Withdraw, &current);
        let receipt = flow.command(&user, run.run, &cmd).await.unwrap();
        assert_eq!(receipt.reason.as_deref(), Some("withdrawal-pending"));
        receiver.3.notify_one();
        let done = wait(&flow, &engine, run.run, "cancelled").await;
        assert!(done.receipt.is_some());
        assert_eq!(
            inspect
                .query_one(
                    "SELECT count(*) FROM flow_test_receiver WHERE run_id=$1",
                    &[&run.run]
                )
                .await
                .unwrap()
                .get::<_, i64>(0),
            i64::from(case == "after")
        );
    }
    // Re-check current authority at the original binding, including
    // after the engine has resumed. A revoked operation cannot prepare.
    let denied = flow
        .admit(&user, "replacement", "revoked", submission("revoked"), None)
        .await
        .unwrap();
    receiver.0.lock().unwrap().revoked = true;
    let blocked = wait(&flow, &engine, denied.run, "blocked").await;
    assert_eq!(blocked.reason.as_deref(), Some("authority-denied"));
    assert_eq!(
        inspect
            .query_one(
                "SELECT count(*) FROM registry_flow.flow_effects WHERE run_id=$1 AND (attempts<>0 OR first_handed_at IS NOT NULL OR request->'protected' ? 'prepared')",
                &[&denied.run]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    receiver.0.lock().unwrap().revoked = false;
    flow.command(&user, denied.run, &command(Action::Reconcile, &blocked))
        .await
        .unwrap();
    assert_eq!(
        wait(&flow, &engine, denied.run, "completed")
            .await
            .outcome
            .as_deref(),
        Some("issued")
    );
    // The owner refuses a request that does not say where the recipient signs
    // in, and records nothing. Once an operator has named it, the same step
    // goes on, also after the first recovery window has passed.
    receiver.0.lock().unwrap().unnamed = true;
    let unnamed = flow
        .admit(&user, "replacement", "unnamed", submission("unnamed"), None)
        .await
        .unwrap();
    let mut held = wait(&flow, &engine, unnamed.run, "blocked").await;
    for named in [false, true] {
        assert_eq!(
            held.reason.as_deref(),
            Some("recipient-sign-in-issuer-missing")
        );
        assert_eq!(
            inspect
                .execute(
                    "UPDATE registry_flow.flow_effects
                     SET recovery_until=clock_timestamp()-interval '1 second'
                     WHERE run_id=$1 AND request->'protected'->>'step'='issue' AND phase='unsent' AND attempts=0",
                    &[&unnamed.run]
                )
                .await
                .unwrap(),
            1
        );
        receiver.0.lock().unwrap().unnamed = !named;
        flow.command(&user, unnamed.run, &command(Action::Reconcile, &held))
            .await
            .unwrap();
        let next = if named { "completed" } else { "blocked" };
        held = wait(&flow, &engine, unnamed.run, next).await;
    }
    assert_eq!(held.outcome.as_deref(), Some("issued"));
    let row = inspect.query_one("SELECT attempts,e.operation_key FROM registry_flow.flow_effects e JOIN flow_test_receiver r USING(run_id, operation_key) WHERE run_id=$1 AND request->'protected'->>'step'='issue'", &[&unnamed.run]).await.unwrap();
    assert_eq!(row.get::<_, i16>(0), 1);
    let key = row.get::<_, String>(1);
    {
        let f = receiver.0.lock().unwrap();
        assert_eq!(f.writes.iter().filter(|k| **k == key).count(), 1);
        assert_eq!(f.preparations.iter().filter(|k| **k == key).count(), 1);
    }
    // Both requests after a refusal say in the audit what they correct.
    let corrected: i64 = inspect
        .query_one(
            "SELECT count(*) FROM registry_flow.flow_audit_intents
             WHERE run_id=$1 AND action='owner-attempt'
             AND detail->>'corrects'='recipient-sign-in-issuer-missing'",
            &[&unnamed.run],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(corrected, 2);
    // A verified absence, unlike a lost lookup, permits the identical
    // prepared write within a durable business-key owner's budget.
    let absent = flow
        .admit(
            &user,
            "replacement",
            "not-sent",
            submission("not-sent"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        wait(&flow, &engine, absent.run, "completed")
            .await
            .outcome
            .as_deref(),
        Some("issued")
    );
    let row = inspect.query_one("SELECT attempts,e.operation_key FROM registry_flow.flow_effects e JOIN flow_test_receiver r USING(run_id, operation_key) WHERE run_id=$1 AND request->'protected'->>'step'='issue'", &[&absent.run]).await.unwrap();
    assert_eq!(row.get::<_, i16>(0), 2);
    let key = row.get::<_, String>(1);
    {
        let f = receiver.0.lock().unwrap();
        assert_eq!(f.writes.iter().filter(|k| **k == key).count(), 2);
        assert_eq!(f.lookups.iter().filter(|k| **k == key).count(), 2);
        assert_eq!(f.preparations.iter().filter(|k| **k == key).count(), 1);
    }

    let outage = flow
        .admit(&user, "replacement", "outage", submission("outage"), None)
        .await
        .unwrap();
    let waiting = wait(&flow, &engine, outage.run, "waiting").await;
    assert_eq!(waiting.reason.as_deref(), Some("owner-unavailable"));

    let ambiguous = flow
        .admit(
            &user,
            "replacement",
            "ambiguous",
            submission("ambiguous"),
            None,
        )
        .await
        .unwrap();
    engine.sweep().await.unwrap();
    tokio::time::timeout(Duration::from_secs(30), receiver.2.notified())
        .await
        .unwrap();
    let current = flow.status(&user, ambiguous.run).await.unwrap();
    assert!(current.receipt.is_none());
    let withdraw = command(Action::Withdraw, &current);
    let ongoing = flow.command(&user, ambiguous.run, &withdraw).await.unwrap();
    assert_eq!(ongoing.reason.as_deref(), Some("withdrawal-pending"));
    assert!(ongoing.receipt.is_none());
    let state = inspect.query_one("SELECT phase,stopping FROM registry_flow.flow_effects JOIN registry_flow.flow_runs USING(run_id) WHERE run_id=$1 AND request->'protected'->>'step'='issue'", &[&ambiguous.run]).await.unwrap();
    assert_eq!(state.get::<_, String>(0), "unknown");
    assert_eq!(
        state.get::<_, Option<String>>(1).as_deref(),
        Some("withdraw")
    );
    receiver.3.notify_one();
    let terminal = wait(&flow, &engine, ambiguous.run, "cancelled").await;
    assert_eq!(terminal.outcome.as_deref(), Some("withdrawn"));
    assert!(terminal.receipt.is_some());
    let recovered = inspect.query_one("SELECT attempts, e.evidence->>'key', e.request->'protected'->'prepared'->>'key', r.operation_key
        FROM registry_flow.flow_effects e JOIN flow_test_receiver r USING(run_id) WHERE run_id=$1 AND request->'protected'->>'step'='issue'", &[&ambiguous.run]).await.unwrap();
    assert_eq!(recovered.get::<_, i16>(0), 1);
    assert_eq!(recovered.get::<_, String>(1), recovered.get::<_, String>(3));
    assert_eq!(recovered.get::<_, String>(2), recovered.get::<_, String>(3));
    assert_eq!(
        flow.command(&user, ambiguous.run, &withdraw)
            .await
            .unwrap()
            .revision,
        ongoing.revision
    );
    assert_eq!(
        flow.command(&user, ambiguous.run, &command(Action::Withdraw, &terminal))
            .await
            .unwrap()
            .receipt,
        terminal.receipt
    );
    let lost = flow
        .admit(&user, "replacement", "poison", submission("poison"), None)
        .await
        .unwrap();
    engine.sweep().await.unwrap();
    let now = std::time::Instant::now();
    loop {
        let state = inspect
            .query_opt(
                "SELECT status FROM registry_flow_engine.executions WHERE instance_id=$1",
                &[&lost.run.to_string()],
            )
            .await
            .unwrap();
        if state.is_some_and(|r| r.get::<_, String>(0) == "Failed") {
            break;
        }
        assert!(
            now.elapsed() < Duration::from_secs(45),
            "provider did not exhaust its history read retries"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let elapsed = now.elapsed();
    let sweep = engine.sweep().await.unwrap();
    // A replacement may look up the interrupted write, never send it
    // again. Cancellation must still account for the original commitment.
    assert_eq!((sweep.replaced, sweep.interrupted), (1, 0));
    let status = flow.status(&user, lost.run).await.unwrap();
    assert!(status.receipt.is_none());
    let cancel = command(Action::Cancel, &status);
    let stopping = flow.command(&user, lost.run, &cancel).await.unwrap();
    assert!(stopping.receipt.is_none());
    let done = wait(&flow, &engine, lost.run, "cancelled").await;
    assert_eq!(done.outcome.as_deref(), Some("cancelled"));
    let generation = inspect
        .query_one(
            "SELECT generation FROM registry_flow.flow_runs WHERE run_id=$1",
            &[&lost.run],
        )
        .await
        .unwrap();
    assert_eq!(generation.get::<_, i64>(0), 2);
    assert_eq!(
        inspect
            .query_one(
                "SELECT count(*) FROM flow_test_receiver WHERE run_id=$1",
                &[&lost.run]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    assert_eq!(
        inspect
            .query_one(
                "SELECT attempts FROM registry_flow.flow_effects WHERE run_id=$1 AND disposition='committed' AND request->'protected'->>'step'='issue'",
                &[&lost.run]
            )
            .await
            .unwrap()
            .get::<_, i16>(0),
        1
    );
    println!(
        "History failed after {elapsed:?}. Detected in one sweep. Settled by the replacement in {:?}",
        now.elapsed() - elapsed
    );
    engine.stop().await.unwrap();
    if std::env::var_os("FLOW_TEST_PILOT").is_some() {
        pilot(&flow, &receiver, &inspect).await;
    }
    let journal = std::fs::read_to_string(path).unwrap();
    assert!(!journal.contains("synthetic-clerk") && !journal.contains("protected-only"));
    let history=inspect.query_one("SELECT count(*) FROM registry_flow_engine.history h
        WHERE row_to_json(h)::text LIKE '%protected-only%' OR row_to_json(h)::text LIKE '%synthetic-clerk%'", &[]).await.unwrap();
    assert_eq!(history.get::<_, i64>(0), 0);
    // A newer database is not a migration target for this older binary.
    inspect
        .execute(
            "INSERT INTO registry_flow.flow_migrations VALUES (9999)",
            &[],
        )
        .await
        .unwrap();
    assert!(matches!(
        upgrade.migrate_with(HOST).await,
        Err(Error::Incompatible)
    ));
}

async fn pilot(flow: &Flow, receiver: &Receiver, inspect: &tokio_postgres::Client) {
    const SIZE: &str="SELECT coalesce(sum(pg_total_relation_size(oid)),0)::bigint FROM pg_class WHERE relkind='r' AND relnamespace IN ('registry_flow'::regnamespace,'registry_flow_engine'::regnamespace)";
    const COUNT: i64 = 24;
    let size = inspect.query_one(SIZE, &[]).await.unwrap().get::<_, i64>(0);
    receiver.0.lock().unwrap().ready = false;
    let mut ids = Vec::new();
    for index in 0..COUNT {
        let id = flow
            .admit(
                &principal(),
                "replacement",
                &format!("pilot-{index}"),
                submission(&format!("pilot-{index}")),
                None,
            )
            .await
            .unwrap()
            .run;
        ids.push(id);
    }
    let engine = Engine::start(flow.clone(), Duration::from_secs(30))
        .await
        .unwrap();
    let started = std::time::Instant::now();
    loop {
        engine.sweep().await.unwrap();
        let accepted=inspect.query_one("SELECT count(*) FROM registry_flow.flow_effects WHERE run_id=ANY($1) AND phase='accepted'",&[&ids]).await.unwrap().get::<_,i64>(0);
        if accepted == COUNT {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "only {accepted} accepted"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    engine.stop().await.unwrap();
    let per = (inspect.query_one(SIZE, &[]).await.unwrap().get::<_, i64>(0) - size) / COUNT;
    let resume = std::time::Instant::now();
    for id in &ids[..6] {
        flow.wake(&principal(), *id, "ready").await.unwrap();
    }
    receiver.0.lock().unwrap().ready = true;
    let engine = Engine::start(flow.clone(), Duration::from_secs(30))
        .await
        .unwrap();
    let mut hints = Vec::new();
    let mut left = ids.clone();
    loop {
        engine.sweep().await.unwrap();
        let completed=inspect.query("SELECT run_id FROM registry_flow.flow_runs WHERE run_id=ANY($1) AND ended_at IS NOT NULL",&[&left]).await.unwrap();
        for r in completed {
            let run = r.get::<_, Uuid>(0);
            left.retain(|v| *v != run);
            if ids[..6].contains(&run) {
                hints.push(resume.elapsed());
            }
        }
        if left.is_empty() {
            break;
        }
        assert!(
            resume.elapsed() < Duration::from_secs(90),
            "{} outstanding",
            left.len()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    println!("Pilot {COUNT} waits, {per} bytes per wait, six signalled p95 to terminal {:?}, backlog drained {:?}",hints.last().unwrap(),resume.elapsed());
    assert_eq!(
        inspect
            .query_one(
                "SELECT count(*) FROM flow_test_receiver WHERE run_id=ANY($1)",
                &[&ids]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        COUNT
    );
    engine.stop().await.unwrap();
}

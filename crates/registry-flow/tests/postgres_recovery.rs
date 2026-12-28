// SPDX-License-Identifier: Apache-2.0
//! Exercises the actual PostgreSQL provider and worker. The plan and owner
//! here are explicit test fixtures for fault injection, not a product journey.

use async_trait::async_trait;
use chrono::Utc;
use registry_flow::*;
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
use registry_platform_posture::Posture;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_postgres::NoTls;
use uuid::Uuid;
use zeroize::Zeroizing;

struct Fixture(Package);

impl Fixture {
    fn new(version: &str) -> Self {
        let binding = |kind| Binding {
            destination: "test-office".to_string(),
            audience: "fixture".to_string(),
            role: "worker".to_string(),
            kind,
            owner_expiry: true,
            maximum_attempts: 2,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 30,
            receipt_seconds: 60,
            business_uniqueness: true,
        };
        Self(Package {
            institution: "test".into(),
            project: "worker".into(),
            version: version.into(),
            package_digest: format!("test-{version}"),
            bytes: version.as_bytes().to_vec(),
            bindings: BTreeMap::from([
                ("office.review".into(), binding(Kind::Review)),
                ("register.action".into(), binding(Kind::Exclusive)),
            ]),
        })
    }
}

impl Plan for Fixture {
    fn package(&self) -> &Package {
        &self.0
    }
    fn authorize(&self, trigger: &str, role: &str) -> Result<()> {
        if trigger != "test" || role != "requester" {
            return Err(Error::Denied);
        }
        Ok(())
    }
    fn validate_admission(&self, _: &str, _: &str, input: &Value) -> Result<()> {
        if input.get("case").and_then(Value::as_str).is_none() {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn advance(
        &self,
        _: &str,
        input: &Value,
        replies: &BTreeMap<String, Value>,
    ) -> Result<Advance> {
        let case = input["case"].as_str().unwrap();
        let end = |s: &str| {
            Ok(Advance::End {
                outcome: s.to_owned(),
                output: json!({}),
            })
        };
        if case == "pure" {
            return end(&self.0.version);
        }
        let call = |step: &str, operation: &str, duration| {
            Ok(Advance::Call(Call {
                step: step.into(),
                operation: operation.into(),
                call: json!({"values":{"case":case}}),
                protected: json!({"initiator":"protected-only"}),
                deadline_seconds: duration,
            }))
        };
        let Some(review) = replies.get("review") else {
            return call("review", "office.review", Some(10));
        };
        if review["status"] == "expired" {
            return end("timed-out");
        }
        if review["status"] != "approved" {
            return Err(Error::Invalid);
        }
        if !replies.contains_key("write") {
            return call("write", "register.action", None);
        }
        end("committed")
    }
}

#[derive(Default)]
struct Faults {
    ready: bool,
    revoked: bool,
    reviews: usize,
    closures: usize,
    preparations: Vec<String>,
    writes: Vec<String>,
    lookups: Vec<String>,
}

#[derive(Default)]
struct Receiver(Mutex<Faults>);

#[async_trait]
impl Owner for Receiver {
    async fn permits(&self, r: &Invocation) -> bool {
        r.destination == "test-office"
            && r.service_role == "worker"
            && !self.0.lock().unwrap().revoked
    }
    async fn prepare(&self, r: &Invocation) -> Result<Option<Value>> {
        if r.operation == "register.action" {
            assert_eq!(r.protected["steps"]["review"]["operation"], "office.review");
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
        let mut f = self.0.lock().unwrap();
        let case = r.call["values"]["case"].as_str().unwrap();
        if r.step == "write" {
            assert_eq!(
                r.protected["prepared"],
                json!({"condition": "if-match-original","key":r.operation_key})
            );
        }
        match (r.step.as_str(), mode) {
            ("review", Mode::Dispatch) => {
                f.reviews += 1;
                let created = Utc::now();
                Observation::Accepted(Acceptance {
                    binding: json!({"key":r.operation_key}),
                    created_at: created,
                    due_at: Some(created + chrono::Duration::seconds(10)),
                    available_until: created + chrono::Duration::seconds(60),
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
                Observation::Confirmed {
                    output: json!({"status":"approved"}),
                    evidence: a.binding.clone(),
                    completed_at: Some(at),
                }
            }
            ("write", Mode::Dispatch) => {
                f.writes.push(r.operation_key.clone());
                Observation::Unknown
            }
            ("write", Mode::Lookup) => {
                assert!(f.writes.contains(&r.operation_key));
                f.lookups.push(r.operation_key.clone());
                Observation::Confirmed {
                    output: json!({"status":"committed"}),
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
        role: "requester".into(),
        permissions: vec![
            Permission::ReadOwn,
            Permission::Start,
            Permission::Reconcile,
            Permission::Withdraw,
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
            now.elapsed() < Duration::from_secs(25),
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
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn durable_admission_wait_recovery_and_finalization() {
    let url =
        std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated fresh PostgreSQL 17 database");
    let (inspect, connection) = tokio_postgres::connect(&url, NoTls).await.unwrap();
    tokio::spawn(connection);
    let db = Database::local(&url).await.unwrap();
    db.migrate().await.unwrap();
    db.migrate().await.unwrap();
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
    let first = Arc::new(Fixture::new("one"));
    let receiver = Arc::new(Receiver::default());
    let p = first.package();
    let active = db
        .activate(
            p,
            &p.binding_revision().unwrap(),
            "fixture",
            None,
            "operator",
        )
        .await
        .unwrap();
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
    let input = json!({"case":"hold"});
    let reference = Reference {
        source: "test-source".into(),
        object_type: "application".into(),
        reference: "single-exact".into(),
    };
    let run = flow
        .admit(&user, "test", "one", input.clone(), Some(&reference))
        .await
        .unwrap();
    assert_eq!(inspect.query_one("SELECT count(*) FROM registry_flow.flow_outbox WHERE state='pending' AND run_id=$1",
        &[&run.run]).await.unwrap().get::<_,i64>(0),1);
    assert_eq!(
        flow.admit(&user, "test", "one", input.clone(), Some(&reference))
            .await
            .unwrap(),
        run
    );
    assert!(matches!(
        flow.admit(&user, "test", "one", json!({"case":"other"}), None)
            .await,
        Err(Error::Conflict)
    ));
    let mut other = principal();
    other.subject = "other".into();
    assert!(flow.lookup(&other, &reference).await.unwrap().is_empty());
    assert_eq!(flow.lookup(&user, &reference).await.unwrap().len(), 1);
    other.role = "other".into();
    assert!(matches!(
        flow.admit(&other, "test", "one", input.clone(), None).await,
        Err(Error::Denied)
    ));
    let delay = Duration::from_secs(5);
    let engine = Engine::start(flow.clone(), delay).await.unwrap();
    let waiting = wait(&flow, &engine, run.run, "waiting").await;
    assert!(waiting.due_at.is_some());
    engine.stop().await.unwrap();
    let next = Arc::new(Fixture::new("two"));
    let p = next.package();
    assert!(matches!(
        db.activate(p, "substitution", "fixture", Some(active), "operator")
            .await,
        Err(Error::Incompatible)
    ));
    db.activate(
        p,
        &p.binding_revision().unwrap(),
        "fixture",
        Some(active),
        "operator",
    )
    .await
    .unwrap();
    assert!(Flow::open(
        db.clone(),
        "wrong",
        next.clone(),
        vec![first.clone()],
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
    let flow = Flow::open(
        db,
        "fixture",
        next,
        vec![first],
        receiver.clone(),
        journal,
        keys,
    )
    .await
    .unwrap();
    assert_eq!(
        flow.admit(&user, "test", "one", input.clone(), Some(&reference))
            .await
            .unwrap(),
        run
    );
    let fresh = flow
        .admit(&user, "test", "two", json!({"case":"pure"}), None)
        .await
        .unwrap();
    let engine = Engine::start(flow.clone(), delay).await.unwrap();
    let result = wait(&flow, &engine, fresh.run, "completed").await;
    assert_eq!(result.outcome.as_deref(), Some("two"));
    let withdrawn = flow
        .admit(&user, "test", "stop", json!({"case":"stop"}), None)
        .await
        .unwrap();
    let pending = wait(&flow, &engine, withdrawn.run, "waiting").await;
    let withdraw = command(Action::Withdraw, &pending);
    let response = flow.command(&user, withdrawn.run, &withdraw).await.unwrap();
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
    assert_eq!(result.version, "one");
    assert_eq!(result.outcome.as_deref(), Some("committed"));
    assert_eq!(
        flow.command(&user, run.run, &command(Action::Withdraw, &result))
            .await
            .unwrap()
            .receipt,
        result.receipt
    );
    let late = flow
        .admit(&user, "test", "late", json!({"case":"late"}), None)
        .await
        .unwrap();
    assert_eq!(
        wait(&flow, &engine, late.run, "blocked")
            .await
            .reason
            .as_deref(),
        Some("evidence-mismatch")
    );
    let expires = flow
        .admit(&user, "test", "expires", json!({"case":"expires"}), None)
        .await
        .unwrap();
    assert_eq!(
        wait(&flow, &engine, expires.run, "completed")
            .await
            .outcome
            .as_deref(),
        Some("timed-out")
    );
    {
        let f = receiver.0.lock().unwrap();
        assert_eq!(f.writes.len(), 1);
        assert_eq!(f.writes, f.lookups);
        assert_eq!(f.preparations, f.writes);
    }
    // Stop delivery of all scheduled checks. Silence for less than the
    // installation margin must never choose the timer branch.
    receiver.0.lock().unwrap().ready = false;
    let overdue = flow
        .admit(&user, "test", "overdue", json!({"case":"overdue"}), None)
        .await
        .unwrap();
    let pending = wait(&flow, &engine, overdue.run, "waiting").await;
    assert!(pending.check_expected_at.is_some());
    engine.stop().await.unwrap();
    let before = receiver.0.lock().unwrap().reviews;
    assert_eq!(engine.sweep().await.unwrap().interrupted, 0);
    tokio::time::sleep(delay + Duration::from_secs(2)).await;
    assert_eq!(engine.sweep().await.unwrap().interrupted, 1);
    let interrupted = flow.status(&user, overdue.run).await.unwrap();
    assert_eq!(interrupted.reason.as_deref(), Some("execution-interrupted"));
    assert!(interrupted.outcome.is_none());
    assert!(matches!(
        flow.command(&user, overdue.run, &command(Action::Reconcile, &pending))
            .await,
        Err(Error::Conflict)
    ));
    flow.command(
        &user,
        overdue.run,
        &command(Action::Reconcile, &interrupted),
    )
    .await
    .unwrap();
    receiver.0.lock().unwrap().ready = true;
    let engine = Engine::start(flow.clone(), delay).await.unwrap();
    assert_eq!(
        wait(&flow, &engine, overdue.run, "completed")
            .await
            .outcome
            .as_deref(),
        Some("committed")
    );
    assert_eq!(receiver.0.lock().unwrap().reviews, before);
    let fence = inspect
        .query_one(
            "SELECT generation FROM registry_flow.flow_runs WHERE run_id=$1",
            &[&overdue.run],
        )
        .await
        .unwrap();
    assert_eq!(fence.get::<_, i64>(0), 2);
    engine.stop().await.unwrap();
    let journal = std::fs::read_to_string(path).unwrap();
    assert!(!journal.contains("synthetic-clerk") && !journal.contains("protected-only"));
    let history=inspect.query_one("SELECT count(*) FROM registry_flow_engine.history h
        WHERE row_to_json(h)::text LIKE '%protected-only%' OR row_to_json(h)::text LIKE '%synthetic-clerk%'", &[]).await.unwrap();
    assert_eq!(history.get::<_, i64>(0), 0);
}

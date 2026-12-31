// SPDX-License-Identifier: Apache-2.0
//! Reproduce two independent blockers in the original worker on a disposable ledger.
//! The plan wrapper lets the old evaluator see only its own replies. Without it
//! v1 rejects the unconsumed second reply before reconstructing the request.
use crate::{
    engine::{Ticket, Turn},
    model::digest,
    *,
};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
use registry_platform_posture::Posture;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

struct Fixture(InstalledPlan);
impl Plan for Fixture {
    fn package(&self) -> &Package {
        self.0.package()
    }
    fn authorize(&self, t: &str, r: &str) -> Result<()> {
        self.0.authorize(t, r)
    }
    fn validate_admission(&self, t: &str, r: &str, i: &Value) -> Result<()> {
        self.0.validate_admission(t, r, i)
    }
    fn advance(&self, t: &str, i: &Value, replies: &BTreeMap<String, Value>) -> Result<Advance> {
        let mut own = replies.clone();
        own.remove("sibling");
        self.0.advance(t, i, &own)
    }
}
#[async_trait]
impl Owner for Fixture {
    async fn permits(&self, _: &Invocation) -> bool {
        true
    }
    async fn observe(&self, r: &Invocation, mode: Mode, _: Option<&Acceptance>) -> Observation {
        match (r.step.as_str(), mode) {
            ("read", Mode::Dispatch) => Observation::Confirmed {
                output: json!({"status":"current","application":"scope","initiator":"synthetic",
                    "venue":"Hall","day":"2027-05-04","socialLevel":3}),
                evidence: json!({"revision":2}),
                completed_at: None,
            },
            ("review", Mode::Dispatch) => {
                let now = Utc::now();
                Observation::Accepted(Acceptance {
                    binding: json!({"key":r.operation_key}),
                    created_at: now,
                    due_at: Some(now + Duration::days(30)),
                    available_until: now + Duration::days(31),
                })
            }
            ("review", Mode::Lookup) => Observation::Pending,
            _ => panic!("unexpected delivery"),
        }
    }
}

async fn legacy_fixture() -> (Database, Flow, Principal, tempfile::TempDir) {
    let url =
        std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated fresh PostgreSQL 17 database");
    let db = Database::local(&url).await.unwrap().with_retention(
        serde_json::from_value(json!({
            "payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400
        }))
        .unwrap(),
    );
    db.migrate_with(&[]).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(dir.path().join("audit.jsonl")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![9; 32]))
        .unwrap()
        .key_hasher();
    let plan = Arc::new(Fixture(
        test_support::permit("1", "event_permits", "permit_issue", "register").unwrap(),
    ));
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
    let flow = Flow::open(
        db.clone(),
        "fixture",
        plan.clone(),
        vec![],
        plan,
        journal,
        keys,
    )
    .await
    .unwrap();
    let user = Principal {
        subject: "synthetic-clerk".into(),
        role: "source:test-source".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn],
    };
    (db, flow, user, dir)
}

#[tokio::test]
async fn a_busy_connection_defers_a_legacy_call_before_any_attempt() {
    let (db, flow, user, _dir) = legacy_fixture().await;
    let run = flow
        .admit(
            &user,
            "permit_issue",
            "busy",
            json!({"recordId":"scope","revision":2}),
            None,
        )
        .await
        .unwrap()
        .run;
    let tick = async |invocation| {
        flow.tick(
            Ticket {
                run,
                generation: 1,
                invocation,
            },
            false,
            5000,
            INTERPRETER_VERSION,
        )
        .await
        .unwrap()
    };
    let other = flow.clone();
    let place = other
        .connections
        .try_enter("register.action")
        .unwrap()
        .unwrap();
    assert!(matches!(tick(1).await, Turn::Wait(_)));
    let session = db.protected_session().await.unwrap();
    assert!(session
        .query_opt("SELECT 1 FROM flow_effects WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .is_none());
    drop(place);
    assert!(matches!(tick(1).await, Turn::Wait(_)));
    assert!(matches!(tick(2).await, Turn::Continue));
    assert_eq!(
        session
            .query_one("SELECT attempts FROM flow_effects WHERE run_id=$1", &[&run])
            .await
            .unwrap()
            .get::<_, i16>(0),
        1
    );
}

#[tokio::test]
async fn independent_pending_and_frozen_proofs() {
    let (db, flow, user, _dir) = legacy_fixture().await;
    let mut reasons = vec![];
    for phase in ["reserved", "confirmed"] {
        let run = flow
            .admit(
                &user,
                "permit_issue",
                phase,
                json!({"recordId":"scope","revision":2}),
                None,
            )
            .await
            .unwrap()
            .run;
        let ticket = |invocation| Ticket {
            run,
            generation: 1,
            invocation,
        };
        assert!(matches!(
            flow.tick(ticket(1), false, 5000, INTERPRETER_VERSION)
                .await
                .unwrap(),
            Turn::Continue
        ));
        assert!(matches!(
            flow.tick(ticket(2), false, 5000, INTERPRETER_VERSION)
                .await
                .unwrap(),
            Turn::Continue
        ));
        let db = db.protected_session().await.unwrap();
        let mut req: Value = db
            .query_one(
                "SELECT request FROM flow_effects WHERE run_id=$1 AND step='read'",
                &[&run],
            )
            .await
            .unwrap()
            .get(0);
        req["step"] = json!("sibling");
        req["operationKey"] = json!(format!("second-{run}"));
        let hash = digest(&req).unwrap();
        db.execute("INSERT INTO flow_effects(run_id,step,operation_key,request_digest,request,kind,phase,recovery_until,evidence,output)
           SELECT run_id,'sibling',$2,$3,$4,kind,$5,recovery_until,CASE WHEN $5='confirmed' THEN evidence END,CASE WHEN $5='confirmed' THEN output END
           FROM flow_effects WHERE run_id=$1 AND step='read'", &[&run,&req["operationKey"].as_str().unwrap(),&hash,&req,&phase]).await.unwrap();
        flow.tick(ticket(3), false, 5000, INTERPRETER_VERSION)
            .await
            .unwrap();
        reasons.push(flow.status(&user, run).await.unwrap().reason);
    }
    // These remain refusals for the legacy interpreter. The v2 handback
    // uses immutable occurrence identities and causal proof references.
    assert_eq!(
        reasons,
        [
            Some("ambiguous-effect".to_owned()),
            Some("request-mismatch".to_owned())
        ]
    );
}

fn waiting_plan() -> InstalledPlan {
    let source = registry_flow_core::load("../../products/flow/examples/waiting-room").unwrap();
    install_waiting_plan(source)
}

fn install_waiting_plan(source: registry_flow_core::Project) -> InstalledPlan {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("package");
    let digest = source.build(&package).unwrap();
    let deployment = Deployment {
        institution: "test".into(),
        policy_revision: "test-auth".into(),
        roles: serde_json::from_value(json!({"intake":{"actorKind":"service",
            "accessProfiles":{"flow":["intake"]}}}))
        .unwrap(),
        providers: source
            .plan
            .contracts
            .iter()
            .map(|(key, c)| {
                (
                    c.provider.clone(),
                    source.plan.provider_digests[key].clone(),
                )
            })
            .collect(),
        bindings: BTreeMap::new(),
        schedules: BTreeMap::new(),
        event_sources: BTreeMap::new(),
    };
    InstalledPlan::verify(&package, &digest, deployment).unwrap()
}

#[tokio::test]
async fn waiting_child_is_private_and_due_time_survives_redelivery() {
    let url = std::env::var("FLOW_TEST_DATABASE_URL").unwrap();
    let db = Database::local(&url).await.unwrap().with_retention(
        serde_json::from_value(json!({
            "payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400
        }))
        .unwrap(),
    );
    db.migrate_with(&[]).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(dir.path().join("audit.jsonl")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32]))
        .unwrap()
        .key_hasher();
    let plan = Arc::new(waiting_plan());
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
    let flow = Flow::open(
        db.clone(),
        "fixture",
        plan,
        vec![],
        Arc::new(Standalone),
        journal,
        keys,
    )
    .await
    .unwrap();
    let caller = Principal {
        subject: "synthetic-clerk".into(),
        role: "intake".into(),
        permissions: vec![Permission::Start, Permission::ReadOwn, Permission::Cancel],
    };
    let input = json!({"finding":"clear"});
    assert!(matches!(
        flow.admit(&caller, "classify", "child", input.clone(), None)
            .await,
        Err(Error::Denied)
    ));
    let run = flow
        .admit(&caller, "accept", "root", input, None)
        .await
        .unwrap()
        .run;
    let ticket = |invocation| Ticket {
        run,
        generation: 1,
        invocation,
    };
    let wait = flow
        .tick(ticket(1), false, 5000, INTERPRETER_VERSION_V2)
        .await
        .unwrap();
    let Turn::Until(end) = wait else {
        panic!("must wait for the deadline of the process")
    };
    let left = end - Utc::now().timestamp_millis();
    assert!((1_209_590_000..=1_209_600_000).contains(&left), "{left}");
    assert_eq!(
        json!(flow
            .tick(ticket(1), false, 5000, INTERPRETER_VERSION_V2)
            .await
            .unwrap()),
        json!(wait)
    );
    let client = db.protected_session().await.unwrap();
    let query="SELECT state, (SELECT count(*) FROM flow_effects WHERE run_id=$1) FROM flow_execution WHERE run_id=$1";
    let first = client.query_one(query, &[&run]).await.unwrap();
    assert_eq!(first.get::<_, i64>(1), 0);
    let load = |r: &tokio_postgres::Row| r.get::<_, Value>(0);
    assert_eq!(load(&first)["completed"].as_object().unwrap().len(), 6);
    assert!(matches!(
        flow.tick(ticket(2), false, 5000, INTERPRETER_VERSION_V2)
            .await
            .unwrap(),
        Turn::Until(_)
    ));
    let second = client.query_one(query, &[&run]).await.unwrap();
    assert_eq!(load(&first)["scopes"], load(&second)["scopes"]);
    assert_eq!(load(&first)["completed"], load(&second)["completed"]);
    let status = flow.status(&caller, run).await.unwrap();
    let command = Command {
        action: Action::Cancel,
        command_id: uuid::Uuid::new_v4(),
        expected_revision: status.revision,
        reason_code: "requested".into(),
        report: None,
        send_again: false,
        even_if_changed: false,
    };
    assert!(
        flow.command(&caller, run, &command).await.is_ok(),
        "a live v2 wait must enter Stop on authorized cancellation"
    );
    assert_eq!(status.waiting_for.as_deref(), Some("timer"));
    assert_eq!(status.next_action.as_deref(), Some("await-time"));
    assert!(matches!(
        flow.tick(ticket(3), false, 5000, INTERPRETER_VERSION_V2)
            .await
            .unwrap(),
        Turn::Finalize
    ));
    assert!(matches!(
        flow.tick(ticket(4), true, 5000, INTERPRETER_VERSION_V2)
            .await
            .unwrap(),
        Turn::Done(_)
    ));
    let state: String = client
        .query_one("SELECT state FROM flow_runs WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .get(0);
    assert_eq!(state, "cancelled");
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
    assert!(db.inspect().await.unwrap().blocked.is_empty());
    client.execute("UPDATE flow_execution SET state=jsonb_set(state,'{root}','null'::jsonb) WHERE run_id=$1",&[&other]).await.unwrap();
    let review = db.inspect().await.unwrap();
    assert_eq!(review.blocked.len(), 1);
    assert_eq!(review.blocked[0].reason, "stored-work-mismatch");
    assert_eq!(review.blocked[0].run, other);
}

#[path = "../../registry-flow-core/tests/support/recovery.rs"]
mod recovery;

#[derive(Default)]
struct Controlled {
    calls: std::sync::Mutex<Vec<(String, Mode)>>,
    handed: tokio::sync::Notify,
    reply: tokio::sync::Notify,
    revoked: std::sync::atomic::AtomicBool,
    revoke_on_prepare: bool,
    review: bool,
    project_time: Option<bool>,
}

#[async_trait]
impl Owner for Controlled {
    fn completion_field(&self, _: &Invocation) -> Option<&str> {
        self.project_time.map(|_| "settled")
    }
    async fn permits(&self, _: &Invocation) -> bool {
        !self.revoked.load(std::sync::atomic::Ordering::SeqCst)
    }
    async fn prepare(&self, _: &Invocation) -> Result<Option<Value>> {
        if self.revoke_on_prepare {
            self.revoked
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(None)
    }
    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        assert_eq!(request.protected["step"], "question");
        assert_eq!(request.call["values"], json!({"finding":"clear"}));
        self.calls
            .lock()
            .unwrap()
            .push((request.operation_key.clone(), mode));
        match (self.review, mode) {
            (false, Mode::Dispatch) => {
                self.handed.notify_one();
                self.reply.notified().await;
                Observation::Confirmed {
                    output: json!({"status":"known"}),
                    evidence: json!({"key":request.operation_key}),
                    completed_at: None,
                }
            }
            (true, Mode::Dispatch) => {
                let created_at = Utc::now();
                Observation::Accepted(Acceptance {
                    binding: json!({"id":request.protected["workId"]}),
                    created_at,
                    due_at: None,
                    available_until: created_at + Duration::hours(2),
                })
            }
            (true, Mode::Lookup) => {
                assert_eq!(accepted.unwrap().binding["id"], request.protected["workId"]);
                if let Some(matches) = self.project_time {
                    let time = Utc::now();
                    let other = time - Duration::minutes(1);
                    return Observation::Confirmed {
                        output: json!({"status":"known", "settled":if matches {time} else {other},
                            "completedAt":if matches {other} else {time}}),
                        evidence: json!({"key":request.operation_key}),
                        completed_at: Some(time),
                    };
                }
                Observation::Pending
            }
            (true, Mode::Close) => {
                assert!(accepted.is_some());
                Observation::Closed {
                    evidence: json!({"cancelled":true,"id":request.protected["workId"]}),
                }
            }
            _ => panic!("only the reviewed operation may run"),
        }
    }
}

async fn customer_fixture(
    owner: Arc<dyn Owner>,
    review: bool,
    files: registry_flow_core::Index<Vec<u8>>,
) -> (Flow, Principal, tempfile::TempDir) {
    worker_fixture(
        owner,
        files,
        "intake",
        "office.check",
        customer_binding(review),
    )
    .await
}

fn customer_binding(review: bool) -> Binding {
    Binding {
        destination: "record".into(),
        audience: "desk".into(),
        role: "worker".into(),
        kind: if review { Kind::Review } else { Kind::Read },
        owner_expiry: false,
        maximum_attempts: 2,
        retry_delay_seconds: 2,
        attempt_timeout_milliseconds: 30000,
        recovery_seconds: 3600,
        receipt_seconds: 7200,
        business_uniqueness: review,
    }
}

async fn worker_fixture(
    owner: Arc<dyn Owner>,
    files: registry_flow_core::Index<Vec<u8>>,
    caller_role: &str,
    operation: &str,
    binding: Binding,
) -> (Flow, Principal, tempfile::TempDir) {
    bound_fixture(owner, files, caller_role, &[(operation, binding)]).await
}

/// An installation of these sources that has no operation yet.
fn deployment(
    source: &registry_flow_core::Project,
    caller_role: &str,
    binding: &Binding,
) -> Deployment {
    Deployment {
        institution: "test".into(),
        policy_revision: "test-auth".into(),
        roles: serde_json::from_value(
            json!({(caller_role):{"actorKind":"service","accessProfiles":{"flow":["intake"]}},
        (binding.role.as_str()):{"actorKind":"service","accessProfiles":{(binding.audience.as_str()):["check"]}},
        "officer":{"actorKind":"human","accessProfiles":{"casework":["officer"]}}}),
        )
        .unwrap(),
        providers: source.plan.contracts.iter().map(|(alias, contract)|
            (contract.provider.clone(), source.plan.provider_digests[alias].clone())
        ).collect(),
        bindings: BTreeMap::new(),
        schedules: BTreeMap::new(),
        event_sources: BTreeMap::new(),
    }
}

/// Several operations of one owner under one binding.
async fn fixture_with(
    owner: Arc<dyn Owner>,
    files: registry_flow_core::Index<Vec<u8>>,
    caller_role: &str,
    operations: &[&str],
    binding: Binding,
) -> (Flow, Principal, tempfile::TempDir) {
    let bindings: Vec<_> = operations
        .iter()
        .map(|operation| (*operation, binding.clone()))
        .collect();
    bound_fixture(owner, files, caller_role, &bindings).await
}

/// Every operation runs under the service role and audience of the first one.
async fn bound_fixture(
    owner: Arc<dyn Owner>,
    files: registry_flow_core::Index<Vec<u8>>,
    caller_role: &str,
    bindings: &[(&str, Binding)],
) -> (Flow, Principal, tempfile::TempDir) {
    let binding = &bindings[0].1;
    let retention = bindings
        .iter()
        .map(|(_, binding)| binding.recovery_seconds)
        .fold(3_600, i64::max);
    let db = Database::local(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap())
        .await
        .unwrap()
        .with_retention(
            serde_json::from_value(json!({
                "payloadSeconds":retention,"historySeconds":retention,
                "auditSeconds":86400,"backupSeconds":86400
            }))
            .unwrap(),
        );
    db.migrate_with(&[]).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(dir.path().join("journal")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let keys = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32]))
        .unwrap()
        .key_hasher();
    let source = registry_flow_core::load_sources(files).unwrap();
    let package = dir.path().join("package");
    let digest = source.build(&package).unwrap();
    let mut deployment = deployment(&source, caller_role, binding);
    assert!(matches!(
        InstalledPlan::verify(&package, &digest, deployment.clone()),
        Err(Error::Incompatible)
    ));
    deployment.bindings.extend(
        bindings
            .iter()
            .map(|(name, binding)| ((*name).to_owned(), binding.clone())),
    );
    let plan = Arc::new(InstalledPlan::verify(&package, &digest, deployment).unwrap());
    let p = plan.package();
    db.activate(
        p,
        &p.binding_revision().unwrap(),
        "fixture",
        None,
        "operator",
    )
    .await
    .unwrap();
    let flow = Flow::open(db, "fixture", plan, vec![], owner, journal, keys)
        .await
        .unwrap();
    let caller = Principal {
        subject: "synthetic-clerk".into(),
        role: caller_role.into(),
        permissions: vec![
            Permission::Start,
            Permission::ReadOwn,
            Permission::Cancel,
            Permission::Withdraw,
            Permission::Reconcile,
        ],
    };
    (flow, caller, dir)
}

async fn customer_run(owner: Arc<Controlled>) -> (Flow, Principal, uuid::Uuid, tempfile::TempDir) {
    let mut files = recovery::project(owner.review);
    if owner.project_time.is_some() {
        let mut v: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
        for field in ["settled", "completedAt"] {
            v["operations"]["check"][0]["outputs"][field] =
                json!({"type":"instant","basis":"confirmed"});
        }
        files.insert(recovery::PROVIDER.into(), serde_json::to_vec(&v).unwrap());
    }
    let (flow, caller, dir) = customer_fixture(owner.clone(), owner.review, files).await;
    let run = flow
        .admit(&caller, "accept", "root", json!({"finding":"clear"}), None)
        .await
        .unwrap()
        .run;
    assert!(matches!(step(&flow, run, 1, false).await, Turn::Continue));
    assert!(flow.db.inspect().await.unwrap().blocked.is_empty());
    (flow, caller, run, dir)
}

/// One activity of the second interpreter, with the turn that it records.
async fn recorded(flow: &Flow, run: uuid::Uuid, invocation: i64, finalize: bool) -> Turn {
    flow.tick(
        Ticket {
            run,
            generation: 1,
            invocation,
        },
        finalize,
        5000,
        INTERPRETER_VERSION_V2,
    )
    .await
    .unwrap()
}

/// The same, with a wait given as the time that is left.
async fn step(flow: &Flow, run: uuid::Uuid, invocation: i64, finalize: bool) -> Turn {
    match recorded(flow, run, invocation, finalize).await {
        Turn::Until(end) => Turn::Wait((end - Utc::now().timestamp_millis()).max(0) as u64),
        turn => turn,
    }
}

async fn command(flow: &Flow, who: &Principal, run: uuid::Uuid, action: Action) {
    order(flow, who, run, action, false).await.unwrap();
}

async fn order(
    flow: &Flow,
    who: &Principal,
    run: uuid::Uuid,
    action: Action,
    send_again: bool,
) -> Result<Status> {
    let revision = flow.status(who, run).await?.revision;
    flow.command(
        who,
        run,
        &Command {
            action,
            command_id: uuid::Uuid::new_v4(),
            expected_revision: revision,
            reason_code: "requested".into(),
            report: None,
            send_again,
            even_if_changed: false,
        },
    )
    .await
}

/// Everything that a command can change about a run.
async fn saved(flow: &Flow, run: uuid::Uuid) -> Value {
    let db = flow.db.protected_session().await.unwrap();
    db.query_one(
        "SELECT jsonb_build_object('run',to_jsonb(r),
            'execution',(SELECT to_jsonb(x) FROM flow_execution x WHERE x.run_id=r.run_id),
            'steps',(SELECT jsonb_agg(to_jsonb(e) ORDER BY e.step) FROM flow_effects e
                WHERE e.run_id=r.run_id),
            'wakes',(SELECT count(*) FROM flow_outbox o WHERE o.run_id=r.run_id))
         FROM flow_runs r WHERE r.run_id=$1",
        &[&run],
    )
    .await
    .unwrap()
    .get(0)
}

#[tokio::test]
async fn late_read_cannot_continue_the_stopped_procedure() {
    let owner = Arc::new(Controlled::default());
    let (flow, caller, run, _dir) = customer_run(owner.clone()).await;
    let stop = async {
        tokio::time::timeout(std::time::Duration::from_secs(30), owner.handed.notified())
            .await
            .unwrap();
        command(&flow, &caller, run, Action::Cancel).await;
        assert!(matches!(step(&flow, run, 3, false).await, Turn::Finalize));
        assert!(matches!(step(&flow, run, 4, true).await, Turn::Done(_)));
        owner.reply.notify_one();
    };
    let (late, ()) = tokio::join!(step(&flow, run, 2, false), stop);
    assert!(matches!(late, Turn::Done(_)));
    assert_eq!(flow.status(&caller, run).await.unwrap().state, "cancelled");
    assert_eq!(owner.calls.lock().unwrap().len(), 1);
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT disposition,evidence,output IS NULL FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "abandoned");
    assert_eq!(row.get::<_, Value>(1), json!({"possibleDisclosure":true}));
    assert!(row.get::<_, bool>(2));
}

#[tokio::test]
async fn reconciliation_is_separate_from_dispatch_and_closure() {
    let owner = Arc::new(Controlled {
        review: true,
        ..Controlled::default()
    });
    let (flow, caller, run, _dir) = customer_run(owner.clone()).await;
    assert!(matches!(step(&flow, run, 2, false).await, Turn::Continue));
    assert!(matches!(step(&flow, run, 3, false).await, Turn::Continue));
    let wait = step(&flow, run, 4, false).await;
    assert!(
        matches!(wait, Turn::Wait(20_000..=30_000)),
        "use the reviewed 30-second reconciliation interval, not dispatch retry delay"
    );
    command(&flow, &caller, run, Action::Withdraw).await;
    assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
    assert!(matches!(step(&flow, run, 6, false).await, Turn::Finalize));
    assert!(matches!(step(&flow, run, 7, true).await, Turn::Done(_)));
    let status = flow.status(&caller, run).await.unwrap();
    assert_eq!(status.state, "cancelled");
    assert_eq!(status.outcome.as_deref(), Some("withdrawn"));
    let calls = owner.calls.lock().unwrap();
    assert_eq!(
        calls.iter().map(|(_, m)| *m).collect::<Vec<_>>(),
        [Mode::Dispatch, Mode::Lookup, Mode::Close]
    );
    assert!(calls.iter().all(|(k, _)| k == &calls[0].0));
}

#[tokio::test]
async fn revocation_after_preparation_suppresses_the_unsent_request() {
    let owner = Arc::new(Controlled {
        revoke_on_prepare: true,
        ..Controlled::default()
    });
    let (flow, caller, run, _dir) = customer_run(owner.clone()).await;
    assert!(matches!(step(&flow, run, 2, false).await, Turn::Continue));
    step(&flow, run, 3, false).await;
    assert_eq!(
        flow.status(&caller, run).await.unwrap().reason.as_deref(),
        Some("authority-denied")
    );
    command(&flow, &caller, run, Action::Cancel).await;
    assert!(matches!(step(&flow, run, 4, false).await, Turn::Finalize));
    assert!(matches!(step(&flow, run, 5, true).await, Turn::Done(_)));
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT disposition,attempts FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, &str>(0), "suppressed");
    assert_eq!(row.get::<_, i16>(1), 0);
    assert!(owner.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn one_owner_wake_rechecks_a_wait_once_without_dispatch() {
    let owner = Arc::new(Controlled {
        review: true,
        ..Controlled::default()
    });
    let (flow, mut caller, run, _dir) = customer_run(owner.clone()).await;
    caller.permissions.push(Permission::Wake);
    for invocation in [2, 3] {
        assert!(matches!(
            step(&flow, run, invocation, false).await,
            Turn::Continue
        ));
    }
    assert!(matches!(step(&flow, run, 4, false).await, Turn::Wait(_)));
    flow.wake(&caller, run, "owner-one").await.unwrap();
    assert!(matches!(step(&flow, run, 5, false).await, Turn::Continue));
    flow.wake(&caller, run, "owner-one").await.unwrap();
    assert!(matches!(step(&flow, run, 6, false).await, Turn::Wait(_)));
    assert_eq!(
        owner
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, m)| *m)
            .collect::<Vec<_>>(),
        [Mode::Dispatch, Mode::Lookup, Mode::Lookup]
    );
}

async fn completion_projection(matches: bool) {
    let owner = Arc::new(Controlled {
        review: true,
        project_time: Some(matches),
        ..Controlled::default()
    });
    let (flow, _caller, run, _dir) = customer_run(owner).await;
    step(&flow, run, 2, false).await;
    step(&flow, run, 3, false).await;
    let row = flow
        .db
        .client()
        .await
        .unwrap()
        .query_one(
            "SELECT disposition, reason FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(
        row.get::<_, Option<&str>>("disposition"),
        matches.then_some("committed")
    );
    assert_eq!(
        row.get::<_, Option<&str>>("reason"),
        (!matches).then_some("evidence-mismatch")
    );
}
#[tokio::test]
async fn v2_ignores_unrelated_completion_field() {
    completion_projection(true).await;
}

#[tokio::test]
async fn v2_refuses_conflicting_bound_completion_field() {
    completion_projection(false).await;
}

mod absent_owner;
mod database_faults;
mod dates;
mod deadline;
mod delivery;
mod desk;
mod external;
mod fair_lookup;
mod holds;
mod independent;
mod late_start;
mod long_wait;
mod lookup;
mod not_dispatched;
mod page;
mod person;
mod planned_stop;
mod recheck;
mod record_changed;
mod replaced_execution;
mod revision;
mod scripted;
mod slow_owner;
mod status;
mod storing;

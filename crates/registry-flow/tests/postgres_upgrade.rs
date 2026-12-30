// SPDX-License-Identifier: Apache-2.0
//! Use a newly created loopback database. This test injects an unreadable
//! deployment and a worker acknowledgement failure into its private ledger.
#![cfg(feature = "postgres-test")]

use registry_flow::{
    runtime::{Providers, Runtime},
    *,
};
use serde_json::json;
use std::{fs, path::Path, time::Duration};
use tokio::time::{sleep, timeout};
use uuid::Uuid;

fn runtime(root: &Path) -> Runtime {
    Runtime::load(
        &root.join("runtime.yaml"),
        Some("development"),
        Providers::standalone(),
    )
    .unwrap()
}

fn project(root: &Path) {
    let source = registry_flow_core::load("../../products/flow/examples/quote").unwrap();
    let pkg = root.join("package");
    let digest = source.build(&pkg).unwrap();
    fs::write(root.join("audit"), [b'a'; 32]).unwrap();
    fs::write(
        root.join("jwks.json"),
        include_bytes!("../../../products/platform/examples/identity/keys/case-portal.jwks.json"),
    )
    .unwrap();
    fs::write(
        root.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter-intake: {actorKind: service, accessProfiles: {flow: [intake]}}
",
    )
    .unwrap();
    let config = json!({
        "apiVersion":registry_flow::runtime::ENVELOPE.api_version, "kind":"FlowRuntimeConfig",
        "secretProviders":{"environment":{},"file":{"root":root}},
        "database":{"runtimeUrlRef":"secret:env/FLOW_TEST_DATABASE_URL","migrationUrlRef":"secret:env/FLOW_TEST_DATABASE_URL","transport":"loopback-plaintext"},
        "databaseId":"quote-demo","institution":"town","package":{"root":pkg,"expectedDigest":digest},
        "service":root.join("service.yaml"), "listener":{"bind":"127.0.0.1:8089","tlsTermination":"development-loopback"},
        "authentication":{"issuer":"https://issuer.example/flow","audience":"registry-flow","jwksSource":{"type":"static","documentRef":"secret:file/jwks.json"}},
        "clients":{"counter":{"role":"counter-intake","scopes":{"start":"start","read":"read-own"}}},
        "audit":{"hashKeyRef":"secret:file/audit"},"auditFile":root.join("audit.jsonl"),
        "sweepSeconds":1,"maximumDelaySeconds":10,
        "retention":{"payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400}
    });
    fs::write(root.join("runtime.yaml"), config.to_string()).unwrap();
}

fn principal() -> Principal {
    Principal {
        subject: "synthetic-clerk".into(),
        role: "counter-intake".into(),
        permissions: vec![
            Permission::Start,
            Permission::ReadOwn,
            Permission::ReadResult,
            Permission::Reconcile,
            Permission::Cancel,
            Permission::Wake,
        ],
    }
}

fn action(action: Action, revision: i64) -> Command {
    Command {
        command_id: Uuid::new_v4(),
        action,
        expected_revision: revision,
        reason_code: "incident".to_owned(),
        report: None,
    }
}

async fn wait(flow: &Flow, engine: &Engine, user: &Principal, run: Uuid, state: &str) -> Status {
    timeout(Duration::from_secs(30), async {
        loop {
            let report = engine.sweep().await.unwrap();
            assert_eq!(report.unavailable, 0);
            let status = flow.status(user, run).await.unwrap();
            if status.state == state {
                return status;
            }
            sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("run did not reach expected state")
}

async fn approval_race(db: &Database, candidate: &Runtime, digest: &str, extra: Uuid) {
    let mut conn = db.protected_session().await.unwrap();
    let gate = conn.transaction().await.unwrap();
    gate.query_one(
        "SELECT 1 FROM flow_packages WHERE NOT closed FOR SHARE",
        &[],
    )
    .await
    .unwrap();
    let release = async {
        while !gate
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE relation='flow_packages'::regclass
             AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
        {
            sleep(Duration::from_millis(10)).await;
        }
        gate.execute(
            "UPDATE flow_runs SET interpreter_version='8.1.0' WHERE run_id=$1",
            &[&extra],
        )
        .await
        .unwrap();
        gate.commit().await.unwrap();
    };
    let apply = candidate.apply(db, digest, "operator");
    tokio::pin!(apply);
    let result = timeout(Duration::from_secs(15), async {
        tokio::select! {
            biased;
            () = release => apply.await,
            early = &mut apply => panic!("activation returned before the admission fence: {early:?}"),
        }
    })
    .await
    .expect("activation did not wait for the admission fence");
    assert!(matches!(result, Err(Error::Incompatible)));
    assert_eq!(
        conn.query_one("SELECT count(*) FROM flow_notices", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    conn.execute(
        "UPDATE flow_runs SET interpreter_version=$1 WHERE run_id=$2",
        &[&INTERPRETER_VERSION, &extra],
    )
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reviewed_upgrade_isolates_the_exact_open_work_set() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    project(root);
    let candidate = runtime(root);
    let db = candidate.database(true).await.unwrap();
    // A ledger from the development preview has no posture marker. Even an
    // empty activation history cannot turn that ledger into production.
    let url = std::env::var("FLOW_TEST_DATABASE_URL").unwrap();
    let (client, connection) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
        .await
        .unwrap();
    let driver = tokio::spawn(connection);
    client
        .batch_execute(concat!(
            "CREATE SCHEMA registry_flow; SET search_path=registry_flow,pg_catalog;",
            include_str!("../migrations/001.sql")
        ))
        .await
        .unwrap();
    let jobs = registry_platform_dispatch::postgres::JobTable::new(
        "registry_flow",
        "flow_outbox",
        "run_id",
        "intent",
    )
    .unwrap();
    for ddl in jobs.create_statements() {
        client.batch_execute(&ddl).await.unwrap();
    }
    drop(client);
    driver.await.unwrap().unwrap();
    let production = db
        .clone()
        .with_posture(
            registry_platform_posture::Posture::Production,
            "other_worker",
            true,
        )
        .unwrap();
    assert!(matches!(
        production.migrate().await,
        Err(Error::Incompatible)
    ));
    drop(production);
    db.migrate().await.unwrap();
    assert_eq!(
        db.protected_session()
            .await
            .unwrap()
            .query_one("SELECT posture FROM flow_ledger", &[])
            .await
            .unwrap()
            .get::<_, String>(0),
        "development"
    );
    let initial = candidate.activation_plan(&db).await.unwrap().1;
    candidate
        .apply(&db, initial["planDigest"].as_str().unwrap(), "operator")
        .await
        .unwrap();
    let prior = runtime(root).api(db.clone(), vec![]).await.unwrap();
    let user = principal();
    let admit = |key| {
        prior
            .flow
            .admit(&user, "quote", key, json!({"level":3}), None)
    };
    let bad = admit("damaged").await.unwrap().run;
    let unknown = admit("unknown").await.unwrap().run;
    let skew = admit("unknown-engine").await.unwrap().run;
    let good = admit("untouched").await.unwrap().run;
    // Apply takes exclusive ownership of the same audit stream.
    drop(prior);
    let conn = db.protected_session().await.unwrap();
    conn.execute("UPDATE flow_runs SET input='{}' WHERE run_id=$1", &[&bad])
        .await
        .unwrap();
    conn.execute(
        "UPDATE flow_runs SET interpreter_version='9.0.0' WHERE run_id=$1",
        &[&unknown],
    )
    .await
    .unwrap();
    conn.execute(
        "UPDATE flow_runs SET engine_version='unsupported-private-version' WHERE run_id=$1",
        &[&skew],
    )
    .await
    .unwrap();
    let report = candidate.activation_plan(&db).await.unwrap().1;
    assert!(!report.to_string().contains("unsupported-private-version"));
    let blocks = report["inventory"]["blocked"]
        .as_array()
        .expect("plan must identify each isolated run");
    assert_eq!(blocks.len(), 3);
    for (run, reason) in [
        (bad, "input-mismatch"),
        (unknown, "unsupported-history"),
        (skew, "unsupported-history"),
    ] {
        assert!(blocks
            .iter()
            .any(|b| b["run"] == json!(run) && b["reason"] == reason && b["revision"] == 1));
    }
    assert_eq!(report["inventory"]["incompatible"], json!([]));
    let digest = report["planDigest"].as_str().unwrap();
    approval_race(&db, &candidate, digest, good).await;
    candidate.apply(&db, digest, "operator").await.unwrap();
    let api = runtime(root).api(db.clone(), vec![]).await.unwrap();
    let flow = &api.flow;
    let engine = Engine::start(flow.clone(), Duration::from_secs(10))
        .await
        .unwrap();
    let result = wait(flow, &engine, &user, good, "completed").await;
    assert_eq!(result.output, Some(json!({"band":"higher"})));
    for run in [bad, unknown, skew] {
        let status = flow.status(&user, run).await.unwrap();
        assert_eq!(status.state, "blocked");
        let reason = conn.query_one("SELECT n.reason FROM flow_notices n JOIN flow_audit_intents a
            USING(run_id) WHERE n.run_id=$1 AND a.action='upgrade-blocked' AND a.detail->>'reason'=n.reason",
            &[&run]).await.unwrap().get::<_,String>(0);
        assert_eq!(status.reason.as_ref(), Some(&reason));
        assert!(matches!(
            flow.command(&user, run, &action(Action::Reconcile, status.revision))
                .await,
            Err(Error::Incompatible)
        ));
        assert!(conn
            .query_opt(
                "SELECT 1 FROM registry_flow_engine.instances WHERE instance_id=$1",
                &[&run.to_string()]
            )
            .await
            .unwrap()
            .is_none());
    }
    let cancel = action(
        Action::Cancel,
        flow.status(&user, unknown).await.unwrap().revision,
    );
    let cancelled = flow.command(&user, unknown, &cancel).await.unwrap();
    assert_eq!(cancelled.state, "cancelled");
    assert!(cancelled.receipt.is_some());
    assert_eq!(
        flow.command(&user, unknown, &cancel).await.unwrap().receipt,
        cancelled.receipt
    );
    let cancel = action(
        Action::Cancel,
        flow.status(&user, skew).await.unwrap().revision,
    );
    let mut viewer = principal();
    viewer.permissions = vec![Permission::ReadOwn];
    assert!(matches!(
        flow.command(&viewer, skew, &cancel).await,
        Err(Error::Denied)
    ));
    assert_eq!(
        flow.command(&user, skew, &cancel).await.unwrap().state,
        "cancelled"
    );
    // Simulate restoring exactly the original protected input from a backup.
    conn.execute(
        "UPDATE flow_runs SET input=$1 WHERE run_id=$2",
        &[&json!({"level":3}), &bad],
    )
    .await
    .unwrap();
    let revision = flow.status(&user, bad).await.unwrap().revision;
    flow.command(&user, bad, &action(Action::Reconcile, revision))
        .await
        .unwrap();
    assert_eq!(
        wait(flow, &engine, &user, bad, "completed").await.output,
        result.output
    );
    assert!(db.inspect().await.unwrap().open.is_empty());
    engine.stop().await.unwrap();
    changed_prior(root, &db, flow, &user).await;
    selected_interpreter(root, &db, &user).await;
    pending_effect(root, &db, &user).await;
}

// A prior role must not revive work once the replacement is active. Only
// a verified prior with the exact archived bytes can support reconciliation.
async fn changed_prior(root: &Path, db: &Database, old: &Flow, user: &Principal) {
    let run = old
        .admit(user, "quote", "new-prior", json!({"level":3}), None)
        .await
        .unwrap()
        .run;
    let original = runtime(root).plan;
    let path = root.join("runtime.yaml");
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    // Keep the superseded API open against its own audit stream so we
    // can verify that the ledger rejects its recovery command.
    doc["auditFile"] = json!(root.join("replacement.jsonl"));
    doc["sweepSeconds"] = json!(2);
    fs::write(&path, doc.to_string()).unwrap();
    let candidate = runtime(root);
    let planned = candidate.activation_plan(db).await.unwrap().1;
    let blocked = &planned["inventory"]["blocked"];
    assert_eq!(blocked[0]["run"], json!(run));
    assert_eq!(blocked[0]["reason"], "prior-installation-mismatch");
    candidate
        .apply(db, planned["planDigest"].as_str().unwrap(), "operator")
        .await
        .unwrap();
    let api = runtime(root).api(db.clone(), vec![]).await.unwrap();
    let status = api.flow.status(user, run).await.unwrap();
    assert_eq!(status.state, "blocked");
    let command = action(Action::Reconcile, status.revision);
    for unavailable in [&api.flow, old] {
        assert!(matches!(
            unavailable.command(user, run, &command).await,
            Err(Error::Incompatible)
        ));
    }
    drop(api);
    let prior = runtime(root).api(db.clone(), vec![original]).await.unwrap();
    let recovered = prior.flow.command(user, run, &command).await.unwrap();
    assert_eq!(recovered.state, "running");
    let engine = Engine::start(prior.flow.clone(), Duration::from_secs(10))
        .await
        .unwrap();
    let done = wait(&prior.flow, &engine, user, run, "completed").await;
    assert_eq!(done.output, Some(json!({"band":"higher"})));
    engine.stop().await.unwrap();
}

// Exercise the embedded Plan contract independent of any particular process
// syntax. Both versions use the exact checked routing and the same engine.
struct Versioned(std::sync::Arc<InstalledPlan>, &'static str);

impl Plan for Versioned {
    fn package(&self) -> &Package {
        self.0.package()
    }
    fn interpreter_version(&self) -> &'static str {
        self.1
    }
    fn authorize(&self, trigger: &str, role: &str) -> Result<()> {
        self.0.authorize(trigger, role)
    }
    fn validate_admission(
        &self,
        trigger: &str,
        role: &str,
        input: &serde_json::Value,
    ) -> Result<()> {
        self.0.validate_admission(trigger, role, input)
    }
    fn advance(
        &self,
        trigger: &str,
        input: &serde_json::Value,
        replies: &std::collections::BTreeMap<String, serde_json::Value>,
    ) -> Result<Advance> {
        self.0.advance(trigger, input, replies)
    }
}

async fn selected_interpreter(root: &Path, db: &Database, user: &Principal) {
    use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter, FileDestination};
    use registry_platform_posture::Posture;
    use std::sync::Arc;
    use zeroize::Zeroizing;
    let journal = AuditWriter::open(
        AuditDestination::File(FileDestination::new(root.join("versions.log")).unwrap()),
        Posture::Development,
    )
    .await
    .unwrap();
    let hasher = AuditProfile::production_from_secret_bytes(Zeroizing::new(
        fs::read(root.join("audit")).unwrap(),
    ))
    .unwrap()
    .key_hasher();
    let old = runtime(root).plan;
    let writer = runtime(root).api(db.clone(), vec![]).await.unwrap();
    let queued = writer
        .flow
        .admit(user, "quote", "queued-v1", json!({"level":3}), None)
        .await
        .unwrap()
        .run;
    drop(writer);
    let path = root.join("runtime.yaml");
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    // Build an actual v2 package. Both starts perform the same local
    // calculation, and only the old start must use the previous projection.
    let source = registry_flow_core::load("../../products/flow/examples/quote").unwrap();
    let mut files = source.sources().clone();
    for (name, bytes) in &mut files {
        if name == "flow.yaml" || name.starts_with("examples/") {
            let text = std::str::from_utf8(bytes).unwrap();
            *bytes = text
                .replace("v1alpha1", "v1alpha2")
                .replace(r#"version: "1""#, r#"version: "2""#)
                .replace(r#""responses": {}"#, r#""events": []"#)
                .into_bytes();
        }
    }
    let project = registry_flow_core::load_sources(files).unwrap();
    let path_v2 = root.join("package-v2");
    let digest = project.build(&path_v2).unwrap();
    doc["package"] = json!({"root":path_v2,"expectedDigest":digest});
    doc["sweepSeconds"] = json!(3);
    fs::write(&path, doc.to_string()).unwrap();
    let candidate = runtime(root).with_activation_priors(vec![old.clone()]);
    let inspected = candidate.activation_plan(db).await.unwrap().1;
    candidate
        .apply(db, inspected["planDigest"].as_str().unwrap(), "operator")
        .await
        .unwrap();
    let plan = candidate.plan;
    let open = |version| {
        Flow::open(
            db.clone(),
            "quote-demo",
            if version == INTERPRETER_VERSION_V2 {
                plan.clone()
            } else {
                Arc::new(Versioned(plan.clone(), version))
            },
            vec![old.clone()],
            Arc::new(Standalone),
            journal.clone(),
            hasher.clone(),
        )
    };
    assert!(matches!(open("2.0.1").await, Err(Error::Incompatible)));
    let flow = open(INTERPRETER_VERSION_V2).await.unwrap();
    let run = flow
        .admit(user, "quote", "fresh-v2", json!({"level":3}), None)
        .await
        .unwrap()
        .run;
    let c = db.protected_session().await.unwrap();
    assert_eq!(
        c.query_one(
            "SELECT interpreter_version FROM flow_runs WHERE run_id=$1",
            &[&run]
        )
        .await
        .unwrap()
        .get::<_, String>(0),
        "2.0.0"
    );
    assert!(db.inspect().await.unwrap().blocked.is_empty());
    let engine = Engine::start(flow.clone(), Duration::from_secs(10))
        .await
        .unwrap();
    for (id, version) in [(queued, "1.0.0"), (run, "2.0.0")] {
        let result = wait(&flow, &engine, user, id, "completed").await;
        assert_eq!(result.output, Some(json!({"band":"higher"})));
        assert_eq!(result.proposed, Some(vec![]));
        assert_eq!(
        c.query_one(
            "SELECT orchestration_version FROM registry_flow_engine.instances WHERE instance_id=$1",
            &[&id.to_string()]
        )
        .await
        .unwrap()
        .get::<_, String>(0),
        version
    );
    }
    // The names go only to a caller who may read the result.
    c.execute(
        "UPDATE flow_runs SET proposed=ARRAY['band'] WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    let mut other = user.clone();
    other.permissions.retain(|p| *p != Permission::ReadResult);
    for (caller, names) in [(user, Some(vec!["band".to_owned()])), (&other, None)] {
        assert_eq!(flow.status(caller, run).await.unwrap().proposed, names);
    }
    engine.stop().await.unwrap();
}

// A damaged earlier effect is never proof of non-dispatch. In particular
// cancellation cannot turn it into a terminal receipt or release its key.
async fn pending_effect(root: &Path, db: &Database, user: &Principal) {
    let candidate = runtime(root);
    let api = runtime(root).api(db.clone(), vec![]).await.unwrap();
    // A corrupted post-activation version may not prevent healthy startup.
    let skew = api
        .flow
        .admit(user, "quote", "startup-skew", json!({"level":3}), None)
        .await
        .unwrap()
        .run;
    db.protected_session()
        .await
        .unwrap()
        .execute(
            "UPDATE flow_runs SET interpreter_version='88.0.0' WHERE run_id=$1",
            &[&skew],
        )
        .await
        .unwrap();
    drop(api);
    let api = runtime(root).api(db.clone(), vec![]).await.unwrap();
    let blocked = api.flow.status(user, skew).await.unwrap();
    assert_eq!(blocked.reason.as_deref(), Some("unsupported-history"));
    api.flow
        .command(user, skew, &action(Action::Cancel, blocked.revision))
        .await
        .unwrap();
    let run = api
        .flow
        .admit(user, "quote", "damaged-effect", json!({"level":3}), None)
        .await
        .unwrap()
        .run;
    drop(api);
    let c = db.protected_session().await.unwrap();
    c.execute("INSERT INTO flow_effects(run_id,step,operation_key,request_digest,request,kind,phase,recovery_until)
        VALUES ($1,'lost','earlier-key','damaged-proof','{}','notification','unknown',
        clock_timestamp()+interval '1 hour')",&[&run]).await.unwrap();
    let report = candidate.activation_plan(db).await.unwrap().1;
    let affected = &report["inventory"]["blocked"][0];
    assert_eq!(affected["run"], json!(run));
    assert_eq!(affected["reason"], "stored-work-mismatch");
    assert_eq!(affected["canCancel"], false);
    candidate
        .apply(db, report["planDigest"].as_str().unwrap(), "operator")
        .await
        .unwrap();
    let host = runtime(root).api(db.clone(), vec![]).await.unwrap();
    let status = host.flow.status(user, run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("stored-work-mismatch"));
    for attempt in [Action::Cancel, Action::Reconcile] {
        assert!(matches!(
            host.flow
                .command(user, run, &action(attempt, status.revision))
                .await,
            Err(Error::Incompatible)
        ));
    }
    let pending=c.query_one("SELECT operation_key,phase,terminal_receipt IS NULL FROM flow_effects JOIN flow_runs USING(run_id) WHERE run_id=$1",&[&run]).await.unwrap();
    assert_eq!(pending.get::<_, String>(0), "earlier-key");
    assert_eq!(pending.get::<_, String>(1), "unknown");
    assert!(pending.get::<_, bool>(2));
}

// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::runtime::{Providers, Runtime};
use std::time::Duration as StdDuration;
use std::{fs, path::Path};
use tokio::time::{sleep, timeout};

#[path = "../../../registry-flow-core/tests/support/dates.rs"]
mod fixture;

#[path = "../../../registry-flow-core/tests/support/legacy_date.rs"]
mod legacy_date;

#[test]
fn restore_the_original_package_after_the_date_cost_change() {
    let plan = install_waiting_plan(legacy_date::project());
    let restored = InstalledPlan::restore(plan.package()).unwrap();
    assert!(restored.package() == plan.package());
}

#[tokio::test]
async fn office_waits_for_the_confirmed_date_across_restart() {
    run_date(false).await;
}

#[tokio::test]
async fn office_waits_for_the_literal_date_across_restart() {
    run_date(true).await;
}

async fn install(root: &Path, owner: Arc<Controlled>, date: &str) -> Flow {
    let mut files = fixture::question(date);
    let mut provider: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    for field in ["settled", "completedAt"] {
        provider["operations"]["check"][0]["outputs"][field] =
            json!({"type":"instant","basis":"confirmed"});
    }
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&provider).unwrap(),
    );
    let source = registry_flow_core::load_sources(files).unwrap();
    let package = root.join("package");
    let digest = source.build(&package).unwrap();
    let providers = Providers {
        owner,
        bindings: BTreeMap::from([("office.check".into(), customer_binding(true))]),
        digests: BTreeMap::from([(
            "desk.incoming".into(),
            source.plan.provider_digests["office"].clone(),
        )]),
        revision: "desk".into(),
        ..Providers::standalone()
    };
    fs::write(root.join("audit"), [b'a'; 32]).unwrap();
    fs::write(
        root.join("jwks.json"),
        include_bytes!(
            "../../../../products/platform/examples/identity/keys/case-portal.jwks.json"
        ),
    )
    .unwrap();
    fs::write(
        root.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  intake: {actorKind: service, accessProfiles: {flow: [intake]}}
  worker: {actorKind: service, accessProfiles: {desk: [check]}}
",
    )
    .unwrap();
    let config = json!({
        "apiVersion":crate::runtime::ENVELOPE.api_version, "kind":"FlowRuntimeConfig",
        "secretProviders":{"environment":{},"file":{"root":root}},
        "database":{"runtimeUrlRef":"secret:env/FLOW_TEST_DATABASE_URL","migrationUrlRef":"secret:env/FLOW_TEST_DATABASE_URL","transport":"loopback-plaintext"},
        "databaseId":"fixture","institution":"test","package":{"root":package,"expectedDigest":digest},
        "service":root.join("service.yaml"), "listener":{"bind":"127.0.0.1:8089","tlsTermination":"development-loopback"},
        "authentication":{"issuer":"https://issuer.example/flow","audience":"registry-flow","jwksSource":{"type":"static","documentRef":"secret:file/jwks.json"}},
        "clients":{"counter":{"role":"intake","scopes":{"start":"start","read":"read-own","cancel":"cancel","wake":"wake"}}},
        "audit":{"hashKeyRef":"secret:file/audit"},"auditFile":root.join("audit.jsonl"),
        "sweepSeconds":1,"maximumDelaySeconds":30,
        "retention":{"payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400}
    });
    let path = root.join("runtime.yaml");
    fs::write(&path, config.to_string()).unwrap();
    let runtime = Runtime::load(&path, Some("development"), providers).unwrap();
    let db = runtime.database(true).await.unwrap();
    db.migrate().await.unwrap();
    let (_, plan) = runtime.activation_plan(&db).await.unwrap();
    assert_eq!(plan["packageDigest"], digest);
    assert_eq!(
        plan["maximumDemand"]["accept"]["runningTimeSeconds"],
        172_800
    );
    assert_eq!(plan["maximumDemand"]["accept"]["requests"], 1);
    runtime
        .apply(&db, plan["planDigest"].as_str().unwrap(), "operator")
        .await
        .unwrap();
    runtime.api(db, vec![]).await.unwrap().flow.clone()
}

async fn run_date(literal: bool) {
    let owner = Arc::new(Controlled {
        review: true,
        project_time: Some(true),
        ..Controlled::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let mut flow = install(&root, owner.clone(), "start.readyAt").await;
    let caller = Principal {
        subject: "synthetic-clerk".into(),
        role: "intake".into(),
        permissions: vec![
            Permission::Start,
            Permission::ReadOwn,
            Permission::Cancel,
            Permission::Wake,
        ],
    };
    let db = flow.db.protected_session().await.unwrap();
    let margin = StdDuration::from_secs(30);
    // The ledger is ready before the date is chosen, so a slow setup cannot
    // use up the time until the opening.
    let opening =
        chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis() + 10_000).unwrap();
    if literal {
        // Only the package can hold a literal date.
        let root = root.join("literal");
        fs::create_dir(&root).unwrap();
        flow = install(&root, owner.clone(), &opening.to_rfc3339()).await;
    }
    let engine = Engine::start(flow.clone(), margin).await.unwrap();
    let admit = |key, at| {
        flow.admit(
            &caller,
            "accept",
            key,
            json!({"finding":"clear","readyAt":at}),
            None,
        )
    };
    // A literal must win even if the request supplies a time in the past.
    let ready_at = if literal {
        opening - Duration::hours(1)
    } else {
        opening
    };
    let run = admit("due", ready_at).await.unwrap().run;
    // Only the field form lets a second filing wait for a later opening.
    // Cancel it before its own timer, independent of the live run's wake.
    let cancelled = if literal {
        None
    } else {
        Some(
            admit("cancel", opening + Duration::hours(1))
                .await
                .unwrap()
                .run,
        )
    };
    timeout(margin, async {
        loop {
            assert_eq!(engine.sweep().await.unwrap().unavailable, 0);
            let count: i64 = db
                .query_one(
                    "SELECT count(DISTINCT instance_id) FROM registry_flow_engine.history
                WHERE instance_id IN ($1,$2) AND event_data::jsonb->>'type'='TimerCreated'",
                    &[&run.to_string(), &cancelled.map(|id| id.to_string())],
                )
                .await
                .unwrap()
                .get(0);
            if count == 1 + i64::from(cancelled.is_some()) {
                break;
            }
            sleep(StdDuration::from_millis(40)).await;
        }
    })
    .await
    .expect("each date must be durably scheduled");
    engine.stop().await.unwrap();
    let snapshot: Value = db
        .query_one("SELECT state FROM flow_execution WHERE run_id=$1", &[&run])
        .await
        .unwrap()
        .get(0);
    assert!(snapshot["scopes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|scope| scope["waiting"]["due"] == opening.timestamp_millis()));
    assert!(owner.calls.lock().unwrap().is_empty());
    if let Some(id) = cancelled {
        command(&flow, &caller, id, Action::Cancel).await;
    }
    for _ in 0..2 {
        flow.wake(&caller, run, "opening").await.unwrap();
    }
    let engine = Engine::start(flow.clone(), margin).await.unwrap();
    timeout(margin, async {
        loop {
            assert_eq!(engine.sweep().await.unwrap().unavailable, 0);
            let stopped = match cancelled {
                Some(id) => flow.status(&caller, id).await.unwrap().state == "cancelled",
                None => true,
            };
            if stopped && flow.status(&caller, run).await.unwrap().state == "completed" {
                break;
            }
            sleep(StdDuration::from_millis(40)).await;
        }
    })
    .await
    .expect("only the uncancelled run may reach the office");
    engine.stop().await.unwrap();
    let rows = db
        .query(
            "SELECT run_id, first_handed_at,disposition FROM flow_effects",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, uuid::Uuid>(0), run);
    assert!(
        rows[0]
            .get::<_, chrono::DateTime<Utc>>(1)
            .timestamp_millis()
            >= opening.timestamp_millis()
    );
    assert_eq!(rows[0].get::<_, &str>(2), "committed");
    let calls = owner.calls.lock().unwrap();
    assert_eq!(
        calls.iter().map(|(_, m)| *m).collect::<Vec<_>>(),
        [Mode::Dispatch, Mode::Lookup]
    );
    assert_eq!(calls[0].0, calls[1].0);
}

// SPDX-License-Identifier: Apache-2.0
//! Use a third, fresh FLOW_TEST_THIRD_DATABASE_URL for a live deployment change.
use super::*;
use registry_flow::{client::FlowClient, Action};
use registry_flow_core::{Execution, Frame};
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::{client::BearerToken, PeerPolicy};
use std::{path::PathBuf, process::Stdio};
use uuid::Uuid;

struct Release {
    runtime: PathBuf,
    package: String,
    supplier: String,
}

fn releases(root: &Path, address: &str) -> [Release; 2] {
    let service = root.join("service.yaml");
    fs::write(&service, "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n  counter-intake:\n    actorKind: service\n    accessProfiles: {flow: [intake]}\n").unwrap();
    let prepare = |version: &str, project: Project, supplier: String| {
        let checked = project.test();
        assert!(checked.diagnostics.is_empty(), "{:?}", checked.diagnostics);
        let pkg = root.join(format!("package-{version}"));
        let package = project.build(&pkg).unwrap();
        let runtime = root.join(format!("runtime-{version}.yaml"));
        let cfg = json!({
            "apiVersion":"id.registrystack.org/formats/flow/runtime/v1alpha1","kind":"FlowRuntimeConfig",
            "secretProviders":{"environment":{}},
            "database":{"runtimeUrlRef":"secret:env/DATABASE","migrationUrlRef":"secret:env/DATABASE","transport":"loopback-plaintext"},
            "databaseId":"handover","institution":"town","package":{"root":pkg,"expectedDigest":package},
            "service":service,"listener":{"bind":address,"tlsTermination":"development-loopback"},
            "authentication":{"issuer":"https://issuer.example/flow","audience":"registry-flow","jwksSource":{"type":"static","documentRef":"secret:env/JWKS"}},
            "clients":{"counter":{"role":"counter-intake","scopes":{"start":"start","read":"read-own","result":"read-result","cancel":"cancel"}}},
            "audit":{"hashKeyRef":"secret:env/AUDIT_KEY"},"auditFile":root.join("audit.jsonl"),
            "sweepSeconds":1,"maximumDelaySeconds":30,
            "retention":{"payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400}
        });
        fs::write(&runtime, cfg.to_string()).unwrap();
        Release {
            runtime,
            package,
            supplier,
        }
    };
    let project = root.join("project");
    let original = root.join("original.flowpkg");
    let source = load(SUPPLIER).unwrap();
    let digest = source.export_callable(&original).unwrap();
    let first = customer(&project, "assessment", "publication", &original);

    // Re-import a revised supplier at the same alias. Keep the customer's BPMN,
    // input, decision and expected result identical across both installations.
    let mut files = source.sources().clone();
    for (path, from, to) in [
        ("flow.yaml", r#"version: "1""#, r#"version: "2""#),
        ("processes/pause.bpmn", r#""notice""#, r#""short_notice""#),
        ("processes/pause.bpmn", "PT4S", "PT3S"),
    ] {
        let bytes = files.get_mut(path).unwrap();
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(text.contains(from));
        *bytes = text.replace(from, to).into_bytes();
    }
    let revised = root.join("revised.flowpkg");
    let supplier = load_sources(files).unwrap();
    assert!(supplier.test().diagnostics.is_empty());
    let replacement = supplier.export_callable(&revised).unwrap();
    assert_ne!(digest, replacement);
    let mut manifest: Value = serde_json::from_slice(&first.sources()["flow.yaml"]).unwrap();
    manifest["project"]["version"] = json!("2");
    fs::write(project.join("flow.yaml"), manifest.to_string()).unwrap();
    let second = Project::import_callable(&project, &revised, "pause", "publication").unwrap();
    [
        prepare("1", first, digest),
        prepare("2", second, replacement),
    ]
}

fn report(cmd: &mut Command) -> Value {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

// The replacement must run with the very same --prior as plan and apply.
struct Server(std::process::Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn serve(mut cmd: Command, base: &str) -> Server {
    let mut server = Server(cmd.stdout(Stdio::null()).spawn().unwrap());
    let client = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let now = Instant::now();
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "Flow exited during startup"
        );
        if let Ok(resp) = client.get(format!("{base}/v1/capabilities")).send().await {
            assert_eq!(resp.status(), 401);
            return server;
        }
        assert!(now.elapsed() < Duration::from_secs(30));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct Counter {
    client: FlowClient,
    key: PrivateJwk,
}
impl Counter {
    fn token(&self, scope: &str) -> BearerToken {
        BearerToken::new(access(&self.key, scope)).unwrap()
    }
    async fn admit(&self, key: &str) -> Admission {
        self.client
            .start(&self.token("start"), "assessment", key, &json!({"level":3}))
            .await
            .unwrap()
    }
    async fn wait(&self, admission: &Admission, expected: &str) -> Status {
        let now = Instant::now();
        loop {
            let status = self
                .client
                .status(&self.token("read result"), admission.run)
                .await
                .unwrap();
            assert_eq!(status.version, admission.version);
            if status.state == expected {
                if expected == "waiting" {
                    assert_eq!(status.waiting_for.as_deref(), Some("timer"));
                    assert!(status.due_at.is_some());
                }
                return status;
            }
            assert!(
                status.receipt.is_none() && now.elapsed() < Duration::from_secs(45),
                "{status:?}"
            );
            tokio::time::sleep(Duration::from_millis(75)).await;
        }
    }
}

// Inspect the actual durable child frames. A successful parent output alone
// cannot distinguish these two suppliers or show a duplicate call.
async fn check_path(
    db: &tokio_postgres::Client,
    status: &Status,
    release: &Release,
    wait: Option<&str>,
) {
    let row = db
        .query_one(
            "SELECT e.state, r.state, a.package_digest, r.due_at, r.terminal_receipt
             FROM registry_flow.flow_execution e JOIN registry_flow.flow_runs r USING(run_id)
             JOIN registry_flow.flow_activations a USING(activation_id) WHERE e.run_id=$1",
            &[&status.run],
        )
        .await
        .unwrap();
    let execution: Execution = serde_json::from_value(row.get(0)).unwrap();
    assert_eq!(row.get::<_, &str>(1), status.state);
    assert_eq!(row.get::<_, &str>(2), release.package);
    assert_eq!(
        row.get::<_, Option<chrono::DateTime<chrono::Utc>>>(3),
        status.due_at
    );
    assert_eq!(row.get::<_, Option<Uuid>>(4), status.receipt);
    assert_eq!(execution.stopping, status.state == "cancelled");
    assert_eq!(execution.progress.end.as_deref(), wait.map(|_| "quoted"));
    let frame = Frame::Call {
        site: "notice".into(),
        target: "publication".into(),
        digest: release.supplier.clone(),
    };
    let mut paths = Vec::new();
    for step in execution.completed.values() {
        if !step.occurrence.scope.is_empty() {
            assert_eq!(step.occurrence.scope, std::slice::from_ref(&frame));
        }
        paths.push(step.occurrence.example_path());
    }
    paths.sort();
    let mut expected = vec!["fee", "notice/begin", "start"];
    if let Some(wait) = wait {
        expected.extend(["notice", wait, "notice/elapsed", "quoted"]);
    }
    expected.sort();
    assert_eq!(paths, expected);
}

#[tokio::test]
async fn waiting_child_keeps_its_reviewed_definition_across_activation() {
    registry_platform_crypto::tls::install_default_provider().unwrap();
    let database = std::env::var("FLOW_TEST_THIRD_DATABASE_URL").unwrap();
    for name in ["FLOW_TEST_DATABASE_URL", "FLOW_TEST_SECOND_DATABASE_URL"] {
        assert!(
            std::env::var(name).as_ref() != Ok(&database),
            "use a fresh third ledger"
        );
    }
    let root = tempfile::tempdir().unwrap();
    let port = ReservedPort::new();
    let base = port.origin();
    let [old, new] = releases(root.path(), &port.address().to_string());
    assert_ne!(old.package, new.package);
    let counter = Counter {
        client: FlowClient::new(base.parse().unwrap(), PeerPolicy::AcceptDevelopmentPeer).unwrap(),
        key: generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap(),
    };
    let command = |release: &Release, operation: &str| {
        let mut cmd = Command::new(RUNTIME);
        cmd.args(["--posture", "development", "--runtime"])
            .arg(&release.runtime)
            .arg(operation)
            .env("DATABASE", &database)
            .env("JWKS", json!({"keys":[counter.key.public()]}).to_string())
            .env("AUDIT_KEY", "synthetic-test-audit-key-for-procedures");
        cmd
    };
    let replacement = |operation: &str| {
        let mut cmd = command(&new, operation);
        cmd.arg("--prior").arg(&old.runtime);
        cmd
    };
    let activate = |mut cmd: Command, plan: &Value, release: &Release| {
        assert_eq!(plan["inventory"]["incompatible"], json!([]));
        assert_eq!(plan["definitions"]["publication"], release.supplier);
        assert_eq!(plan["packageDigest"], release.package);
        let applied = report(cmd.args([
            "--approved-plan",
            plan["planDigest"].as_str().unwrap(),
            "--operator",
            "clerk",
        ]));
        assert_eq!(applied["version"], plan["version"]);
    };
    report(&mut command(&old, "migrate"));
    let initial = report(&mut command(&old, "plan"));
    assert_eq!(initial["inventory"]["open"], json!([]));
    activate(command(&old, "apply"), &initial, &old);
    let (db, connection) = tokio_postgres::connect(&database, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(connection);

    let original = serve(command(&old, "serve"), &base).await;
    let first = counter.admit("first").await;
    assert_eq!(first.version, "1");
    let original_wait = counter.wait(&first, "waiting").await;
    drop(original);
    check_path(&db, &original_wait, &old, None).await;

    // The old timer remains durably open across activation. Without the
    // reviewed prior installation the replacement alone cannot recover it.
    let missing = report(&mut command(&new, "plan"));
    assert_eq!(missing["inventory"]["incompatible"], json!([first.run]));
    let plan = report(&mut replacement("plan"));
    assert_eq!(plan["inventory"]["open"], json!([first.run]));
    assert_eq!(
        plan["priorBindingRevisions"],
        json!([initial["bindingRevision"]])
    );
    activate(replacement("apply"), &plan, &new);
    check_path(&db, &original_wait, &old, None).await;
    println!(
        "original wait preserved across activation, due {}",
        original_wait.due_at.unwrap()
    );

    let _active = serve(replacement("serve"), &base).await;
    assert_eq!(counter.admit("first").await, first);
    let stopped = counter.admit("stop").await;
    assert_eq!(stopped.version, "2");
    let waiting = counter.wait(&stopped, "waiting").await;
    check_path(&db, &waiting, &new, None).await;
    let cancel = registry_flow::Command {
        action: Action::Cancel,
        command_id: Uuid::new_v4(),
        expected_revision: waiting.revision,
        reason_code: "requested".into(),
        report: None,
        send_again: false,
        even_if_changed: false,
    };
    for _ in 0..2 {
        counter
            .client
            .command(&counter.token("read cancel"), stopped.run, &cancel)
            .await
            .unwrap();
    }

    // Let another run finish the revised timer before we check that the
    // cancelled child still has no parent successor after its own deadline.
    let next = counter.admit("next").await;
    assert_eq!(next.version, "2");
    assert_eq!(counter.admit("next").await, next);
    for (run, release, wait) in [
        (&first, &old, "notice/notice"),
        (&next, &new, "notice/short_notice"),
    ] {
        let done = counter.wait(run, "completed").await;
        assert_eq!(done.outcome.as_deref(), Some("quoted"));
        assert_eq!(done.output, Some(json!({"band":"higher"})));
        check_path(&db, &done, release, Some(wait)).await;
        println!(
            "{}  {}  {}  {wait} -> quoted",
            run.version, release.supplier, release.package
        );
    }
    assert_eq!(counter.admit("stop").await, stopped);
    let cancelled = counter.wait(&stopped, "cancelled").await;
    assert_eq!(cancelled.outcome.as_deref(), Some("cancelled"));
    assert_eq!(cancelled.output, Some(json!({})));
    check_path(&db, &cancelled, &new, None).await;
    let counts = db
        .query_one(
            "SELECT count(*), count(DISTINCT admission_receipt), count(DISTINCT terminal_receipt),
             (SELECT count(*) FROM registry_flow.flow_effects),
             (SELECT count(*) FROM registry_flow.flow_commands),
             max(ended_at) FILTER (WHERE run_id=$1) >= $2
             FROM registry_flow.flow_runs",
            &[&next.run, &waiting.due_at.unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(
        std::array::from_fn(|i| counts.get::<_, i64>(i)),
        [3, 3, 3, 0, 1]
    );
    assert!(
        counts.get::<_, bool>(5),
        "the cancelled timer must have elapsed"
    );
    println!("{}  three admissions, three terminal receipts, zero effects, one cancellation without a parent successor", sha256_uri(&fs::read(RUNTIME).unwrap()));
}

// SPDX-License-Identifier: Apache-2.0

//! Run the public schema-test and packaging commands in fresh processes
//! against isolated TLS PostgreSQL databases.

#![cfg(unix)]

use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{routing::get, Json, Router};
use registry_breg::postgres::{provision_managed_schemas, SqlIdentifier};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::{
    package::{write_sum_file, PackageLimits},
    sha256_uri,
};
use registry_platform_crypto::PrivateJwk;
use registry_platform_testing::{fixtures, jwks_from_private_jwk, MockIdp};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio_postgres::{config::SslMode, Client, Config};
use tokio_postgres_rustls::MakeRustlsConnect;

const INSTANCE_ID: &str = "schema-test-instance";
const DATABASE_ID: &str = "schema-test-database";
const AUDIENCE: &str = "urn:breg:schema-test";
const JOURNEY_ID: &str = "fixed-output";

#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_test_executes_a_scripted_action_and_emits_a_receipt() {
    let (output, receipt) = run_schema_test(FixtureAudit::File);

    assert_command_succeeded(&output);
    let stdout =
        serde_json::from_slice::<Value>(&output.stdout).expect("successful command output is JSON");
    assert_eq!(stdout["command"], "test");
    assert_eq!(stdout["successfulJourneyIds"], json!([JOURNEY_ID]));
    let receipt = receipt.expect("the successful schema test publishes its receipt");
    assert_eq!(receipt["kind"], "BRegSchemaTestReceipt");
    assert_eq!(receipt["successfulJourneyIds"], json!([JOURNEY_ID]));
}

#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_test_keeps_stdout_for_its_report_when_audit_goes_to_stdout() {
    let (output, receipt) = run_schema_test(FixtureAudit::Stdout);

    assert_command_succeeded(&output);
    // The whole of stdout is the one JSON report; the companion audit
    // entries go to stderr instead.
    let stdout = serde_json::from_slice::<Value>(&output.stdout)
        .expect("stdout holds exactly one JSON document");
    assert_eq!(stdout["command"], "test");
    assert_eq!(stdout["successfulJourneyIds"], json!([JOURNEY_ID]));
    let audit_lines: Vec<Value> = String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|entry| entry.get("phase").is_some())
        .collect();
    assert!(
        !audit_lines.is_empty(),
        "the schema test writes its audit entries to stderr"
    );
    assert!(receipt.is_some(), "the schema test publishes its receipt");
}

#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_test_fingerprint_only_measures_the_schema_the_full_run_binds() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime builds");
    let mut database = runtime.block_on(TestDatabase::create());
    let idp = runtime.block_on(MockIdp::start());
    let project = ProjectFixture::write(&database, &idp, FixtureAudit::File);
    runtime.block_on(database.provision_policy_roles_for_project(&project.project_root));

    let measured = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args([
            "--format",
            "json",
            "test",
            path(&project.project_root),
            "--fingerprint-only",
            "--runtime-config",
            path(&project.runtime_config),
        ])
        .output()
        .expect("bregctl test --fingerprint-only starts");
    let receipt_after_measure = project.receipt.exists();
    // The full run installs on the same database, so it also proves the
    // measurement left nothing behind.
    let full = project.schema_test(None);
    runtime.block_on(idp.stop());
    runtime.block_on(database.cleanup());

    assert_command_succeeded(&measured);
    assert!(!receipt_after_measure, "a measurement writes no receipt");
    let measured =
        serde_json::from_slice::<Value>(&measured.stdout).expect("measurement output is JSON");
    assert_eq!(measured["ok"], true);
    assert_eq!(measured["command"], "test");
    assert!(measured.get("successfulJourneyIds").is_none());
    assert!(measured.get("receipt").is_none());
    assert_command_succeeded(&full);
    let full = serde_json::from_slice::<Value>(&full.stdout).expect("test output is JSON");
    assert_eq!(measured["schemaFingerprint"], full["schemaFingerprint"]);
    assert_eq!(measured["registryRevision"], full["registryRevision"]);
}

#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_rehearses_and_packages_a_successor_over_historical_action_plans() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime builds");
    let idp = runtime.block_on(MockIdp::start());
    let mut initial_db = runtime.block_on(TestDatabase::create());
    let initial = ProjectFixture::write(&initial_db, &idp, FixtureAudit::File);
    runtime.block_on(initial_db.provision_policy_roles_for_project(&initial.project_root));
    let initial_test = initial.schema_test(None);
    runtime.block_on(initial_db.cleanup());
    assert_command_succeeded(&initial_test);
    let initial_build = initial.project_root.join("initial-build");
    assert_command_succeeded(&initial.package(&initial_build, None));

    let check_package = |package: &Path| {
        Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--format", "json", "check", "--package", path(package)])
            .output()
            .expect("strict check starts")
    };
    let predecessor = initial_build.join("package");
    assert_command_succeeded(&check_package(&predecessor));
    let openapi = predecessor.join("openapi/openapi.json");
    let current_openapi = fs::read(&openapi).unwrap();
    seal_historical_vocabulary(&predecessor);
    assert_eq!(fs::read(openapi).unwrap(), current_openapi);
    let strict = check_package(&predecessor);
    assert_eq!(strict.status.code(), Some(1), "{strict:?}");
    let refusal: Value = serde_json::from_slice(&strict.stdout).unwrap();
    let diagnostic = &refusal["diagnostics"][0];
    assert_eq!(
        diagnostic["code"],
        "breg.package.generated-artifacts-refused"
    );
    assert!(diagnostic["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("bregctl test and bregctl package with --baseline-package ACTIVE"));

    let mut successor_db = runtime.block_on(TestDatabase::create());
    let successor = ProjectFixture::write(&successor_db, &idp, FixtureAudit::File);
    runtime.block_on(successor_db.provision_policy_roles_for_project(&successor.project_root));
    let rehearsal = successor.schema_test(Some(&predecessor));
    runtime.block_on(idp.stop());
    runtime.block_on(successor_db.cleanup());
    assert_command_succeeded(&rehearsal);
    let successor_build = successor.project_root.join("successor-build");
    assert_command_succeeded(&successor.package(&successor_build, Some(&predecessor)));
    assert_command_succeeded(&check_package(&successor_build.join("package")));
}

/// The maintained example runs its own journey, which saves a Record of a type
/// with a timer, once with the timer armed and once without its instants.
#[test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
fn public_bregctl_test_saves_a_record_with_a_timer() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime builds");
    for armed in [true, false] {
        let mut database = runtime.block_on(TestDatabase::create());
        let idp = runtime.block_on(MockIdp::start());
        let project = ProjectFixture::write(&database, &idp, FixtureAudit::File);
        project.become_future_activation(&idp, armed);
        runtime.block_on(database.provision_policy_roles_for_project(&project.project_root));
        let output = project.schema_test(None);
        runtime.block_on(idp.stop());
        runtime.block_on(database.cleanup());

        assert_command_succeeded(&output);
        let report = serde_json::from_slice::<Value>(&output.stdout)
            .expect("successful command output is JSON");
        assert_eq!(
            report["successfulJourneyIds"],
            json!(["future-activation-authoring"]),
            "armed {armed}"
        );
    }
}

fn seal_historical_vocabulary(root: &Path) {
    let manifest = root.join("package.json");
    let mut envelope: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    let relative = "source/registry.yaml";
    let file = root.join(relative);
    let mut text = fs::read_to_string(&file).unwrap();
    for (current, historical) in [
        ("actionPlans:", "functions:"),
        ("type: scripted", "type: function"),
        ("actionPlan:", "function:"),
    ] {
        assert!(text.contains(current), "{relative} lacks {current}");
        text = text.replace(current, historical);
    }
    set_private(&file);
    fs::write(file, &text).unwrap();
    let entry = envelope["manifest"]["files"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|entry| entry["path"] == relative)
        .unwrap();
    entry["sha256"] = json!(sha256_uri(text.as_bytes()));
    entry["size"] = json!(text.len());
    set_private(&manifest);
    fs::write(manifest, canonicalize_json(&envelope).unwrap()).unwrap();
    fs::remove_file(root.join("SHA256SUMS")).unwrap();
    write_sum_file(
        root,
        None,
        &PackageLimits {
            max_files: 4096,
            max_file_bytes: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_depth: 16,
            max_path_bytes: 512,
        },
        "test package",
    )
    .unwrap();
}

#[tokio::test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
async fn public_bregctl_test_times_out_with_a_leased_automatic_application() {
    run_blocked_automatic_application(true).await;
}

#[tokio::test]
#[ignore = "requires BREG_TEST_DATABASE_URL and a PostgreSQL administrator"]
async fn public_bregctl_test_preserves_the_claim_when_shutdown_grace_expires() {
    run_blocked_automatic_application(false).await;
}

async fn run_blocked_automatic_application(release_during_grace: bool) {
    let mut database = TestDatabase::create().await;
    let idp = MockIdp::start().await;
    let project = ProjectFixture::write(&database, &idp, FixtureAudit::File);
    database
        .provision_policy_roles_for_project(&project.project_root)
        .await;
    fs::write(
        project.project_root.join("tests/journeys.yaml"),
        WAIT_JOURNEY,
    )
    .expect("automatic application journey writes");
    fs::write(
        &project.credentials,
        format!(
            "apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1\nkind: BRegSchemaTestCredentials\nbindings:\n{}",
            ["start", "submit", "await-application"]
                .map(|step| format!("  - {{journeyId: wait-for-application, stepId: {step}, credential: {{type: bearer, tokenRef: secret:file/operator-token}}}}\n"))
                .concat()
        ),
    )
    .expect("automatic application credentials bind");
    // The CLI fetches its initial JWKS after installing the schema and before
    // entering the journey. Hold that fetch until PostgreSQL can block Apply.
    let (jwks_requested, send_jwks) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let jwks = jwks_from_private_jwk(
        &PrivateJwk::parse(fixtures::ED25519_PRIVATE_JWK).expect("fixture key parses"),
    );
    let app = Router::new().route(
        "/jwks",
        get({
            let (jwks_requested, send_jwks) = (Arc::clone(&jwks_requested), Arc::clone(&send_jwks));
            move || async move {
                jwks_requested.notify_one();
                send_jwks.notified().await;
                Json(jwks)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("fixture JWKS listener binds");
    let jwks_uri = format!("http://{}/jwks", listener.local_addr().unwrap());
    let jwks_server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let config = fs::read_to_string(&project.runtime_config).expect("fixture config reads");
    let config = config.replace(
        "type: static, documentRef: secret:file/oidc-jwks",
        &format!("type: uri, uri: {jwks_uri}"),
    );
    let config = if release_during_grace {
        config
    } else {
        config.replace(
            "shutdownGraceMilliseconds: 3000",
            "shutdownGraceMilliseconds: 500",
        )
    };
    fs::write(&project.runtime_config, config)
        .expect("fixture config names the gated JWKS endpoint");

    let mut command = ChildGuard(
        Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args([
                "--format",
                "json",
                "test",
                path(&project.project_root),
                "--runtime-config",
                path(&project.runtime_config),
                "--credentials",
                path(&project.credentials),
                "--output",
                path(&project.receipt),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("bregctl test starts in a fresh process"),
    );
    tokio::time::timeout(Duration::from_secs(30), jwks_requested.notified())
        .await
        .expect("CLI requests the keys after installing the schema");
    let (mut admin, connection) =
        connect(&database_url(&database.admin_url, &database.database)).await;
    let barrier = admin
        .transaction()
        .await
        .expect("application barrier begins");
    let table: String = barrier
        .query_one(
            "SELECT oid::regclass::text FROM pg_class WHERE relnamespace='registry_data'::regnamespace
                AND relkind='r'",
            &[],
        )
        .await
        .expect("the fixture record table is installed")
        .get(0);
    barrier
        .batch_execute(&format!("LOCK TABLE {table} IN SHARE MODE"))
        .await
        .expect("the barrier holds the application's insert");
    send_jwks.notify_one();
    let apply_backend = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if command.0.try_wait().expect("CLI status reads").is_some() {
                panic!("CLI exited before the leased application reached the barrier");
            }
            let blocked = barrier
                .query_opt(
                    "SELECT pid FROM pg_locks
                     WHERE relation=$1::text::regclass AND mode='RowExclusiveLock'
                       AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid))",
                    &[&table],
                )
                .await
                .expect("application barrier status reads");
            if let Some(row) = blocked {
                break row.get::<_, i32>(0);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Apply reaches the barrier");
    let initial_job = application_job(&barrier).await;
    assert_eq!(
        (initial_job.state.as_str(), initial_job.attempt_count),
        ("applying", 1)
    );
    assert!(initial_job.claim_token.is_some() && initial_job.live_lease);

    let (exit, alive_during_cleanup) = if release_during_grace {
        // The step began before the insert. Release it after the one-second
        // deadline but within the shutdown grace and the worker's own budget.
        tokio::time::sleep(Duration::from_millis(1250)).await;
        let alive = command.0.try_wait().expect("CLI status reads").is_none();
        barrier
            .commit()
            .await
            .expect("application barrier releases");
        (command.wait_for_exit().await, alive)
    } else {
        let exit = command.wait_for_exit().await;
        barrier
            .commit()
            .await
            .expect("application barrier releases");
        (exit, false)
    };
    let report: Value = serde_json::from_reader(command.0.stdout.take().unwrap())
        .expect("refused command reports JSON");
    // Let PostgreSQL finish unwinding any cancelled transaction before
    // inspecting the job and its effects from a new statement.
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let connected: bool = admin
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid=$1)",
                    &[&apply_backend],
                )
                .await
                .expect("application backend status reads")
                .get(0);
            if !connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the application backend disconnects");
    let job = application_job(&admin).await;
    let results: i64 = admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_results",
            &[],
        )
        .await
        .expect("application results read")
        .get(0);
    let records: i64 = admin
        .query_one(&format!("SELECT count(*) FROM {table}"), &[])
        .await
        .expect("application records read")
        .get(0);
    drop(admin);
    connection
        .await
        .expect("disposable PostgreSQL observer stops");
    idp.stop().await;
    database.cleanup().await;
    jwks_server.abort();
    assert!(jwks_server.await.unwrap_err().is_cancelled());

    assert_eq!(exit.code(), Some(1));
    assert_eq!(report["diagnostics"][0]["code"], "test.step.failed");
    assert_eq!(report["diagnostics"][0]["path"], "journeys[0].steps[2]");
    assert!(report["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .starts_with("fixture.proposal.wait-timed-out"));
    assert!(!project.receipt.exists());
    assert_eq!(job.attempt_count, 1);
    if release_during_grace {
        assert!(
            alive_during_cleanup,
            "the CLI dropped the worker at the step deadline"
        );
        assert_eq!(job.state, "applied");
        assert!(job.claim_token.is_none());
        assert_eq!((results, records), (1, 1));
    } else {
        assert_eq!(job.state, "applying");
        assert!(
            job.claim_token == initial_job.claim_token,
            "claim token changed"
        );
        assert_eq!(job.next_attempt_at, initial_job.next_attempt_at);
        assert!(job.live_lease);
        assert_eq!((results, records), (0, 0));
    }
}

struct ChildGuard(Child);

impl ChildGuard {
    async fn wait_for_exit(&mut self) -> std::process::ExitStatus {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(exit) = self.0.try_wait().expect("CLI status reads") {
                    break exit;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("CLI exits after bounded cleanup")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        match self.0.try_wait() {
            Ok(Some(_)) => {}
            Ok(None) => {
                if let Err(error) = self.0.kill().and_then(|()| self.0.wait()) {
                    eprintln!("could not terminate and reap the disposable CLI: {error}");
                }
            }
            Err(error) => eprintln!("could not read the disposable CLI status: {error}"),
        }
    }
}

struct ApplicationJob {
    state: String,
    attempt_count: i32,
    claim_token: Option<String>,
    next_attempt_at: String,
    live_lease: bool,
}

async fn application_job(admin: &impl tokio_postgres::GenericClient) -> ApplicationJob {
    let job = admin
        .query_one(
            "SELECT state, attempt_count, claim_token::text, next_attempt_at::text,
                    next_attempt_at > clock_timestamp()
             FROM registry_internal.registry_proposal_application_jobs",
            &[],
        )
        .await
        .expect("application job reads");
    ApplicationJob {
        state: job.get(0),
        attempt_count: job.get(1),
        claim_token: job.get(2),
        next_attempt_at: job.get(3),
        live_lease: job.get(4),
    }
}

#[derive(Clone, Copy)]
enum FixtureAudit {
    File,
    Stdout,
}

fn run_schema_test(audit: FixtureAudit) -> (Output, Option<Value>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("test runtime builds");
    let mut database = runtime.block_on(TestDatabase::create());
    let idp = runtime.block_on(MockIdp::start());
    let project = ProjectFixture::write(&database, &idp, audit);
    runtime.block_on(database.provision_policy_roles_for_project(&project.project_root));

    let output = project.schema_test(None);

    let receipt = fs::read(&project.receipt)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());

    runtime.block_on(idp.stop());
    runtime.block_on(database.cleanup());
    (output, receipt)
}

fn assert_command_succeeded(output: &Output) {
    assert!(
        output.status.success(),
        "bregctl failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

struct ProjectFixture {
    _root: TempDir,
    project_root: PathBuf,
    runtime_config: PathBuf,
    credentials: PathBuf,
    receipt: PathBuf,
}

impl ProjectFixture {
    /// Replace the project with the maintained `future-activation` example.
    fn become_future_activation(&self, idp: &MockIdp, armed: bool) {
        let root = &self.project_root;
        fs::remove_dir_all(root.join("handlers")).expect("the unused handler removes");
        fs::write(
            root.join("registry.yaml"),
            include_str!("../../../products/breg/examples/future-activation/registry.yaml"),
        )
        .expect("project source writes");
        let journeys =
            include_str!("../../../products/breg/examples/future-activation/tests/journeys.yaml")
                .lines()
                .filter(|line| {
                    armed
                        || !["activatesAt:", "activationNotAfter:", "activationRevision:"]
                            .iter()
                            .any(|instant| line.trim_start().starts_with(instant))
                })
                .collect::<Vec<_>>()
                .join("\n");
        assert_eq!(journeys.contains("activatesAt"), armed);
        fs::write(root.join("tests/journeys.yaml"), journeys).expect("journey source writes");

        let secrets = root.join("secrets");
        write_secret(&secrets.join("hook-key"), &[0x33; 32]);
        write_secret(
            &secrets.join("operator-token"),
            idp.mint_token(json!({
                "aud": AUDIENCE,
                "registry_actor_kind": "service",
                "registry_principal": "synthetic-service-editor",
                "registry_purpose": "service-administration",
                "jurisdiction": "zone-a",
                "scope": "registry:services:write",
            }))
            .as_bytes(),
        );
        let mut runtime =
            fs::read_to_string(&self.runtime_config).expect("runtime configuration reads");
        runtime.push_str(
            r#"destinations:
  hooks:
    service-events:
      origin: https://receiver.example
      path: /events
      networkProfile: production-https
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: secret:file/hook-key
      classificationCeiling: internal
      deliveryCeilings:
        attemptTimeoutMilliseconds: 1000
"#,
        );
        fs::write(&self.runtime_config, runtime).expect("runtime configuration writes");
        let bindings = ["create-scheduled-service", "read-scheduled-service"].map(|step| {
            format!(
                "  - journeyId: future-activation-authoring
    stepId: {step}
    credential: {{type: bearer, tokenRef: secret:file/operator-token}}
"
            )
        });
        fs::write(
            &self.credentials,
            format!(
                "apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings:
{}",
                bindings.concat()
            ),
        )
        .expect("schema-test credentials write");
    }

    fn schema_test(&self, baseline: Option<&Path>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bregctl"));
        command.env_remove("REGISTRY_STACK_POSTURE").args([
            "--format",
            "json",
            "test",
            path(&self.project_root),
            "--runtime-config",
            path(&self.runtime_config),
            "--credentials",
            path(&self.credentials),
            "--output",
            path(&self.receipt),
        ]);
        if let Some(baseline) = baseline {
            command.args(["--baseline-package", path(baseline)]);
        }
        command.output().expect("bregctl test starts")
    }

    fn package(&self, build: &Path, baseline: Option<&Path>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_bregctl"));
        command.env_remove("REGISTRY_STACK_POSTURE").args([
            "--format",
            "json",
            "package",
            path(&self.project_root),
            "--test-receipt",
            path(&self.receipt),
            "--output",
            path(build),
        ]);
        if let Some(baseline) = baseline {
            command.args(["--baseline-package", path(baseline)]);
        }
        command.output().expect("bregctl package starts")
    }

    fn write(database: &TestDatabase, idp: &MockIdp, audit: FixtureAudit) -> Self {
        let root = tempfile::tempdir().expect("fixture directory creates");
        let root_path = root.path().canonicalize().expect("fixture path resolves");
        let handlers = root_path.join("handlers");
        let tests = root_path.join("tests");
        let secrets = root_path.join("secrets");
        let empty_package = root_path.join("empty-package");
        fs::create_dir_all(&handlers).expect("handler directory creates");
        fs::create_dir_all(&tests).expect("journey directory creates");
        fs::create_dir_all(&secrets).expect("secret directory creates");
        fs::create_dir_all(&empty_package).expect("empty package directory creates");

        fs::write(root_path.join("registry.yaml"), project_source())
            .expect("project source writes");
        fs::write(
            handlers.join("fixed-output.rhai"),
            r#"fn plan(ctx) { #{effects: [#{id: "record", set: #{code: "FIXED"}}]} }"#,
        )
        .expect("Rhai action plan writes");
        fs::write(tests.join("journeys.yaml"), journey_source()).expect("journey source writes");

        write_secret(
            &secrets.join("runtime-url"),
            database.runtime_url.as_bytes(),
        );
        write_secret(
            &secrets.join("migration-url"),
            database.migration_url.as_bytes(),
        );
        write_secret(&secrets.join("audit-key"), &[0x71; 32]);
        write_secret(&secrets.join("cursor-key"), &[0x52; 32]);
        write_secret(
            &secrets.join("oidc-jwks"),
            &serde_json::to_vec(&jwks_from_private_jwk(
                &PrivateJwk::parse(fixtures::ED25519_PRIVATE_JWK).expect("test signing key parses"),
            ))
            .expect("test JWKS serializes"),
        );
        write_secret(
            &secrets.join("operator-token"),
            idp.mint_token(json!({
                "aud": AUDIENCE,
                "registry_actor_kind": "service",
                "registry_principal": "schema-test-fixture-operator",
                "registry_purpose": "fixture-assurance",
                "scope": "registry:schema-test-fixture:invoke",
            }))
            .as_bytes(),
        );

        let runtime_config = root_path.join("runtime.yaml");
        fs::write(
            &runtime_config,
            runtime_source(&secrets, &empty_package, database, idp, audit),
        )
        .expect("runtime configuration writes");
        set_private(&runtime_config);
        registry_breg::runtime_config::load_runtime_config(
            &runtime_config,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Default,
            },
        )
        .expect("runtime configuration loads")
        .secret_resolver()
        .expect("runtime secret resolver builds")
        .resolve("secret:file/operator-token")
        .expect("operator token resolves through the public runtime configuration");

        let credentials = root_path.join("credentials.yaml");
        fs::write(
            &credentials,
            format!(
                r#"apiVersion: id.registrystack.org/formats/breg/schema-test-credentials/v1
kind: BRegSchemaTestCredentials
bindings:
  - journeyId: {JOURNEY_ID}
    stepId: invoke-fixed-output
    credential: {{type: bearer, tokenRef: secret:file/operator-token}}
"#,
            ),
        )
        .expect("schema-test credentials write");
        set_private(&credentials);
        let receipt = root_path.join("schema-test-receipt.json");
        Self {
            _root: root,
            project_root: root_path,
            runtime_config,
            credentials,
            receipt,
        }
    }
}

fn project_source() -> &'static str {
    r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: schema-test
  canonicalBaseIri: https://schema-test.example.test
  version: 0.1.0
  defaultLanguage: en
package:
  sourceRevision: schema-test-source
datasets:
  schema-test: {}
manifestProjection:
  accessProfile: operator
  classificationCeiling: public
  catalog:
    baseUrl: https://schema-test.invalid
    title: Schema Test
    publisher: {id: schema-test-authority, name: Synthetic Publisher}
  authorities: [{id: schema-test-authority, name: Synthetic Publisher}]
  publicServices: [{id: schema-test-service, title: Schema Test, competentAuthority: schema-test-authority}]
  datasets:
    - {id: schema-test, title: Schema Test, owner: Synthetic Publisher, status: active}
  dataServices:
    - {id: schema-test-data, title: Schema Test, endpointUrl: https://schema-test.invalid, servesDatasets: [schema-test]}
  distributions: []
recordTypes:
  record:
    primaryDataset: schema-test
    route: records
    mutationMode: create-only
    classification: public
    fields:
      - {id: code, type: string, required: true, maximumLength: 32, classification: public}
actionPlans:
  fixed-output-plan:
    runtime: rhai
    source: handlers/fixed-output.rhai
    entrypoint: plan
    abi: registry.action-plan/v1
actions:
  create-fixed-record:
    execution: {mode: immediate}
    inputs:
      - {id: request, type: string, required: true, maximumLength: 32, classification: public}
    plan:
      type: scripted
      actionPlan: fixed-output-plan
      inputs: [request]
      writes:
        - id: record
          target: {recordType: record}
          operation: create
          fields: [code]
  file-record:
    execution:
      mode: proposal
      proposal:
        review: {type: none}
        retention: {mode: retain}
    inputs:
      - {id: code, type: string, required: true, maximumLength: 32, classification: public}
    plan:
      type: fixed
      effects:
        - {id: record, target: {recordType: record}, operation: create, set: {code: {fromInput: code}}}
accessProfiles:
  operator:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry:schema-test-fixture:invoke]
    requiredPurposes: [fixture-assurance]
    permissions:
      records:
        - {recordType: record, operations: [get, list], readableFields: [code], rowBoundaries: unrestricted}
      actions:
        - action: create-fixed-record
          operations: [invoke]
          targets: [{recordType: record, rowBoundaries: unrestricted}]
          results: [record]
        - {action: file-record, operations: [start], targets: [{recordType: record, rowBoundaries: unrestricted}]}
      proposals:
        - {action: file-record, party: owner, operations: [get, submit], targets: [{recordType: record, rowBoundaries: unrestricted}]}
"#
}

const WAIT_JOURNEY: &str = r#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: wait-for-application
    steps:
      - id: start
        action: file-record
        accessProfile: operator
        claims: {principal: schema-test-fixture-operator, scopes: ['registry:schema-test-fixture:invoke'], purpose: fixture-assurance}
        request: {type: proposal, transition: start, input: {code: WAIT-APPLY}}
        expect: {outcome: success, status: 201, fields: {state: draft}}
        capture: draft
      - id: submit
        action: file-record
        accessProfile: operator
        claims: {principal: schema-test-fixture-operator, scopes: ['registry:schema-test-fixture:invoke'], purpose: fixture-assurance}
        request: {type: proposal, transition: submit, proposalCapture: draft, idempotencyKey: submit-record}
        expect: {outcome: success, status: 200, fields: {state: submitted}}
      - id: await-application
        action: file-record
        accessProfile: operator
        claims: {principal: schema-test-fixture-operator, scopes: ['registry:schema-test-fixture:invoke'], purpose: fixture-assurance}
        request: {type: proposal, transition: get, proposalCapture: draft, waitSeconds: 1}
        expect: {outcome: success, status: 200, fields: {state: applied}}
"#;

fn journey_source() -> &'static str {
    r#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: fixed-output
    steps:
      - id: invoke-fixed-output
        action: create-fixed-record
        accessProfile: operator
        claims:
          principal: schema-test-fixture-operator
          scopes: [registry:schema-test-fixture:invoke]
          purpose: fixture-assurance
        request:
          type: invoke
          idempotencyKey: fixed-output
          input: {request: ignored-by-fixed-output}
        expect: {outcome: success, status: 200}
        captureResults: {record: fixed-record}
"#
}

fn runtime_source(
    root: &Path,
    package: &Path,
    database: &TestDatabase,
    idp: &MockIdp,
    audit: FixtureAudit,
) -> String {
    let audit_target = match audit {
        FixtureAudit::File => {
            let audit_path = root.with_file_name("audit").join("audit.jsonl");
            format!("path: {}, retentionDays: 90", audit_path.display())
        }
        FixtureAudit::Stdout => "destination: stdout".to_owned(),
    };
    format!(
        r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener: {{bind: 127.0.0.1:0, tlsTermination: loopback-plaintext}}
identity:
  environment: local
  instanceId: {INSTANCE_ID}
  databaseId: {DATABASE_ID}

secretProviders:
  file: {{root: {}}}
database:
  runtimeUrlRef: secret:file/runtime-url
  migrationUrlRef: secret:file/migration-url
  pool:
    maximumConnections: 4
    waitTimeoutMilliseconds: 2000
    createTimeoutMilliseconds: 2000
    recycleTimeoutMilliseconds: 2000
  roles:
    migration: {}
    runtime: {}
package:
  root: {}
authentication:
  oidc:
    issuers:
      primary:
        issuer: {}
        audience: {AUDIENCE}
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: unrestricted
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
        jwksSource: {{type: static, documentRef: secret:file/oidc-jwks}}
        jwksCache:
          cacheTtlSeconds: 60
          negativeCacheTtlSeconds: 1
          refreshCooldownSeconds: 1
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 0
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit: {{hashKeyRef: secret:file/audit-key, {audit_target}}}
cursor: {{secretRef: secret:file/cursor-key, maximumAgeSeconds: 300}}
operationalTimeouts:
  httpRequestMilliseconds: 5000
  shutdownGraceMilliseconds: 3000
  recordLockMilliseconds: 4000
  migrationLockMilliseconds: 2000
  migrationStatementMilliseconds: 5000
"#,
        root.display(),
        database.migration_role.as_str(),
        database.runtime_role.as_str(),
        package.display(),
        idp.issuer(),
    )
}

struct TestDatabase {
    admin_url: String,
    database: SqlIdentifier,
    migration_role: SqlIdentifier,
    runtime_role: SqlIdentifier,
    migration_url: String,
    runtime_url: String,
    cleaned: bool,
}

impl TestDatabase {
    async fn create() -> Self {
        let root_url = env::var("BREG_TEST_DATABASE_URL")
            .expect("BREG_TEST_DATABASE_URL is required for this ignored test");
        let suffix = unique_suffix();
        let database = SqlIdentifier::parse(&format!("breg_schema_{suffix}"))
            .expect("generated database identifier validates");
        let migration_role = SqlIdentifier::parse(&format!("breg_schema_migration_{suffix}"))
            .expect("generated migration role validates");
        let runtime_role = SqlIdentifier::parse(&format!("breg_schema_runtime_{suffix}"))
            .expect("generated runtime role validates");
        let password = format!("rs{suffix}password");

        let (root, _root_connection) = connect(&root_url).await;
        root.batch_execute(&format!(
            "CREATE ROLE \"{}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{}';\n\
             CREATE ROLE \"{}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD '{}';",
            migration_role.as_str(),
            password,
            runtime_role.as_str(),
            password,
        ))
        .await
        .expect("test administrator provisions isolated roles");
        root.batch_execute(&format!("CREATE DATABASE \"{}\";", database.as_str()))
            .await
            .expect("test administrator provisions an isolated database");

        let (admin, _admin_connection) = connect(&database_url(&root_url, &database)).await;
        admin
            .batch_execute(&format!(
                "REVOKE ALL ON DATABASE \"{}\" FROM PUBLIC;\n\
                 GRANT CONNECT ON DATABASE \"{}\" TO \"{}\", \"{}\";",
                database.as_str(),
                database.as_str(),
                migration_role.as_str(),
                runtime_role.as_str(),
            ))
            .await
            .expect("test database privileges are constrained");
        provision_managed_schemas(&admin, &migration_role)
            .await
            .expect("managed schemas are provisioned");

        let migration_url = role_url(&root_url, &database, &migration_role, &password);
        let runtime_url = role_url(&root_url, &database, &runtime_role, &password);
        verify_role_connection(&migration_url, &migration_role).await;
        verify_role_connection(&runtime_url, &runtime_role).await;

        Self {
            migration_url,
            runtime_url,
            admin_url: root_url,
            database,
            migration_role,
            runtime_role,
            cleaned: false,
        }
    }

    async fn provision_policy_roles_for_project(&self, project_root: &Path) {
        let yaml = fs::read(project_root.join("registry.yaml"))
            .expect("fixture registry.yaml reads for policy-role provisioning");
        let parsed = registry_breg::contract::parse_project_yaml(&yaml)
            .expect("fixture registry.yaml parses");
        let handler_path = project_root.join("handlers/fixed-output.rhai");
        let assets = if handler_path.is_file() {
            vec![registry_breg::contract::ModuleAssetSource {
                module: None,
                path: "handlers/fixed-output.rhai".to_owned(),
                bytes: fs::read(&handler_path).expect("fixture handler reads"),
            }]
        } else {
            Vec::new()
        };
        let compiled = registry_breg::compiler::compile_project_with_assets(
            &parsed,
            &[],
            &assets,
            registry_breg::compiler::CompileProfile::Authoring,
        )
        .expect("fixture project compiles");
        let required =
            registry_breg::postgres::required_policy_roles(&compiled, &self.runtime_role);
        let (root, _root_connection) = connect(&self.admin_url).await;
        registry_breg::postgres::provision_policy_roles(&root, &self.runtime_role, &required)
            .await
            .expect("test administrator provisions derived policy roles");
    }

    async fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        let (root, _root_connection) = connect(&self.admin_url).await;
        root.batch_execute(&format!(
            "DROP DATABASE \"{}\" WITH (FORCE);",
            self.database.as_str(),
        ))
        .await
        .expect("isolated schema-test database drops");
        let derived = registry_breg::postgres::list_derived_policy_roles(&root, &self.runtime_role)
            .await
            .expect("derived policy roles list for cleanup");
        for role in derived {
            root.batch_execute(&format!("DROP ROLE IF EXISTS \"{role}\";"))
                .await
                .expect("derived policy role drops");
        }
        root.batch_execute(&format!(
            "DROP ROLE \"{}\"; DROP ROLE \"{}\";",
            self.runtime_role.as_str(),
            self.migration_role.as_str(),
        ))
        .await
        .expect("isolated schema-test roles drop");
        self.cleaned = true;
    }
}

async fn verify_role_connection(url: &str, expected: &SqlIdentifier) {
    let (client, _connection) = connect(url).await;
    let current: String = client
        .query_one("SELECT current_user", &[])
        .await
        .expect("generated role can query its disposable database")
        .get(0);
    assert_eq!(current, expected.as_str());
}

fn role_url(root: &str, database: &SqlIdentifier, role: &SqlIdentifier, password: &str) -> String {
    let mut url = url::Url::parse(root).expect("PostgreSQL URL parses as a URL");
    url.set_username(role.as_str())
        .expect("generated role is URL-safe");
    url.set_password(Some(password))
        .expect("generated password is URL-safe");
    url.set_path(database.as_str());
    url.to_string()
}

fn database_url(root: &str, database: &SqlIdentifier) -> String {
    let mut url = url::Url::parse(root).expect("PostgreSQL URL parses as a URL");
    url.set_path(database.as_str());
    url.to_string()
}

async fn connect(url: &str) -> (Client, JoinHandle<()>) {
    registry_platform_crypto::tls::install_default_provider().expect("the TLS provider installs");
    let (connector, _) =
        MakeRustlsConnect::with_native_certs().expect("native TLS certificate roots are available");
    let mut config = Config::from_str(url).expect("PostgreSQL URL parses");
    config.ssl_mode(SslMode::Require);
    let (client, connection) = config
        .connect(connector)
        .await
        .expect("TLS PostgreSQL connection succeeds");
    let task = tokio::spawn(async move {
        connection
            .await
            .expect("TLS PostgreSQL connection remains healthy");
    });
    (client, task)
}

fn unique_suffix() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time follows the Unix epoch")
        .as_nanos();
    format!(
        "{}_{}_{}",
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

fn write_secret(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("fixture secret writes");
    set_private(path);
}

fn set_private(path: &Path) {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("fixture file permissions restrict access");
}

fn path(path: &Path) -> &str {
    path.to_str().expect("fixture path is UTF-8")
}

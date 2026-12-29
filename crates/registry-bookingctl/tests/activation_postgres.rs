// SPDX-License-Identifier: Apache-2.0

//! Package activation against a real PostgreSQL, each test on its own
//! disposable schema.
//!
//! `bookingctl apply` is the only writer of the activation ledger: it
//! migrates, adopts, publishes, and records one row in one transaction under
//! the migration lock, and it audits every attempt. `plan` and `status` read
//! with the runtime credential and write nothing. Startup serves only the
//! package the ledger names, on the database the ledger names, and in split
//! role mode the runtime credential cannot write the ledger while the
//! service still starts and serves.

use chrono::{TimeDelta, Utc};
use registry_booking::config::RuntimeConfig;
use registry_booking::hooks::{ActivatedHooks, HookRuntimeIdentity};
use registry_booking::store::{attempt_key_reference, ClaimRow, ClaimState, PostgresStore};
use registry_booking_core::LedgerKind;
use registry_bookingctl::activation;
use registry_platform_config::{SecretProvider, SecretResolver};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

/// The advisory lock every apply takes for its transaction.
const MIGRATION_LOCK_KEY: i64 = 0x7363_6865_6475_6c65;

const POLICY: &str = r#"apiVersion: id.registrystack.org/formats/booking/project/v1alpha1
kind: BookingProject
project:
  id: registry-updates
  version: "1"
services:
  registry-update:
    label: Registry record update
offerings:
  registry-update-30:
    service: registry-update
    label: 30-minute counter update
    mode: exact-time
    location: bangkok-counter
    because: A 30-minute registry update at an interchangeable counter station.
    exactTime:
      durationMinutes: 30
      bufferBeforeMinutes: 5
      bufferAfterMinutes: 5
      leadTimeMinutes: 120
      horizonDays: 60
      pool: update-stations
      startIncrementMinutes: 30
      maximumRecipients: 1
    cancellationCutoffMinutes: 240
holidaySets:
  office-holidays:
    revision: 1
    label: Public holidays observed by the registry offices.
openings:
  bangkok-counter-hours:
    location: bangkok-counter
    holidaySet: office-holidays
    weekdays: [mon, tue, wed, thu, fri]
    startTime: "09:00"
    endTime: "12:30"
    effectiveFrom: "2026-10-01"
    effectiveUntil: "2026-12-31"
    because: Counter opening hours reviewed by the office manager.
channels: [public, assisted]
holdPolicy:
  ttlMinutes: 5
  maximumPerCaller: 3
  because: Holds are short because counter capacity is scarce.
"#;

/// A successor of [`POLICY`]: the same deployment with a changed label, so
/// its package and policy digests differ.
fn successor_policy() -> String {
    POLICY.replacen(
        "label: 30-minute counter update",
        "label: 30-minute counter visit",
        1,
    )
}

fn observer_policy(policy: &str) -> String {
    format!(
        "{policy}hooks:\n  confirmed-observer:\n    phase: after\n    trigger: appointment.confirmed\n    projection: [appointmentId, revision, state]\n    handler: {{type: url, destinationId: appointment-events}}\n"
    )
}

/// The binding digest v0.60.0 stored for a delivery captured for
/// `http://127.0.0.1:9/appointment-events` under the default budget and the
/// key reference `secret:env/SCHEDULING_ACTIVATION_RETAINED_HOOK_KEY`. It is
/// written here and never computed, so a build that records or reads those
/// rows differently fails.
const BINDING_CAPTURED_BY_V0600: &str =
    "sha256:379625e6aa7c85b9e4599fdba3ca68e008e90fd4fe4fe3bf9400ba19823881fc";

/// A static key set, so the runtime starts without reaching an issuer.
const JWKS: &str = r#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"}]}"#;

/// A fixed, non-secret audit HMAC key for the disposable deployments.
const AUDIT_HMAC: &str = "0123456789abcdef0123456789abcdef";

fn base_url() -> String {
    std::env::var("BOOKING_TEST_DATABASE_URL")
        .expect("BOOKING_TEST_DATABASE_URL names a disposable PostgreSQL test server")
}

fn scoped_url(base: &str, schema: &str) -> String {
    let separator = if base.contains('?') { '&' } else { '?' };
    format!("{base}{separator}options=-csearch_path%3D{schema}")
}

/// `base` with its user information replaced, for a role the test created.
fn with_login(base: &str, user: &str, password: &str) -> String {
    let (scheme, rest) = base.split_once("://").expect("a URL with a scheme");
    let host = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    format!("{scheme}://{user}:{password}@{host}")
}

async fn connect(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
        .await
        .expect("the test server accepts the connection");
    tokio::spawn(async move {
        // The connection ends when the test drops the client.
        let _ = connection.await;
    });
    client
}

/// A sealed package directory holding `policy`.
fn package(root: &Path, name: &str, policy: &str) -> PathBuf {
    let project = root.join(name);
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(project.join("booking.yaml"), policy).unwrap();
    registry_platform_config::package::write_sum_file(
        &project,
        None,
        &registry_booking::config::package_limits(),
        registry_booking::config::PACKAGE_COMMAND,
    )
    .expect("the package is sealed");
    project
}

/// One disposable deployment: a schema, the secret names its runtime
/// configurations resolve, and a directory for its packages and audit.
struct Deployment {
    admin: tokio_postgres::Client,
    schema: String,
    root: tempfile::TempDir,
    runtime_secret: String,
    migration_secret: String,
    audit_secret: String,
    jwks_secret: String,
    roles: Vec<String>,
}

impl Deployment {
    /// A deployment whose runtime and migration credentials are the test
    /// server's own role: single role mode.
    async fn single(prefix: &str) -> Self {
        let base = base_url();
        let admin = connect(&base).await;
        let schema = format!("{prefix}_{}", Uuid::new_v4().simple());
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .expect("a disposable schema is created");
        let deployment = Self::named(admin, schema, Vec::new());
        std::env::set_var(
            &deployment.runtime_secret,
            scoped_url(&base, &deployment.schema),
        );
        std::env::set_var(
            &deployment.migration_secret,
            scoped_url(&base, &deployment.schema),
        );
        deployment
    }

    /// A deployment with a migration role that owns the schema and a runtime
    /// role that holds nothing until apply grants it: split role mode.
    async fn split(prefix: &str) -> Self {
        let base = base_url();
        let admin = connect(&base).await;
        let suffix = Uuid::new_v4().simple().to_string();
        let schema = format!("{prefix}_{suffix}");
        let migration_role = format!("booking_migration_{suffix}");
        let runtime_role = format!("booking_runtime_{suffix}");
        let password = Uuid::new_v4().simple().to_string();
        admin
            .batch_execute(&format!(
                "CREATE ROLE {migration_role} LOGIN PASSWORD '{password}';\
                 CREATE ROLE {runtime_role} LOGIN PASSWORD '{password}';\
                 CREATE SCHEMA {schema} AUTHORIZATION {migration_role};"
            ))
            .await
            .expect("the two deployment roles and their schema are created");
        let deployment = Self::named(
            admin,
            schema,
            vec![runtime_role.clone(), migration_role.clone()],
        );
        std::env::set_var(
            &deployment.runtime_secret,
            scoped_url(
                &with_login(&base, &runtime_role, &password),
                &deployment.schema,
            ),
        );
        std::env::set_var(
            &deployment.migration_secret,
            scoped_url(
                &with_login(&base, &migration_role, &password),
                &deployment.schema,
            ),
        );
        deployment
    }

    fn named(admin: tokio_postgres::Client, schema: String, roles: Vec<String>) -> Self {
        let tag = Uuid::new_v4().simple().to_string().to_ascii_uppercase();
        let deployment = Self {
            admin,
            schema,
            root: tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap(),
            runtime_secret: format!("BOOKING_ACTIVATION_RUNTIME_{tag}"),
            migration_secret: format!("BOOKING_ACTIVATION_MIGRATION_{tag}"),
            audit_secret: format!("BOOKING_ACTIVATION_AUDIT_{tag}"),
            jwks_secret: format!("BOOKING_ACTIVATION_JWKS_{tag}"),
            roles,
        };
        std::env::set_var(&deployment.audit_secret, AUDIT_HMAC);
        std::env::set_var(&deployment.jwks_secret, JWKS);
        deployment
    }

    fn package(&self, name: &str, policy: &str) -> PathBuf {
        package(self.root.path(), name, policy)
    }

    fn audit_path(&self) -> PathBuf {
        self.root.path().join("audit.ndjson")
    }

    /// Write one runtime configuration for this deployment and return its
    /// path.
    fn config(&self, name: &str, package: &Path, options: ConfigOptions<'_>) -> PathBuf {
        let expected = options
            .expected_digest
            .map(|digest| format!("  expectedDigest: {digest}\n"))
            .unwrap_or_default();
        let text = format!(
            "apiVersion: id.registrystack.org/formats/booking/runtime/v1alpha1\n\
             kind: BookingRuntimeConfig\n\
             package:\n  root: {package}\n{expected}\
             identity:\n  databaseId: {database_id}\n\
             listener:\n  bind: {bind}\n  tlsTermination: development-loopback\n\
             secretProviders:\n  environment: {{}}\n\
             authentication:\n  oidc:\n    issuers:\n      main:\n        issuer: https://identity.example.test\n\
             \x20       audience: urn:example:booking\n\
             \x20       allowedClients: [booking-test-client]\n\
             \x20       jwksSource:\n          type: static\n          documentRef: secret:env/{jwks}\n\
             database:\n  runtimeUrlRef: secret:env/{runtime}\n\
             \x20 migrationUrlRef: secret:env/{migration}\n\
             \x20 transport: loopback-plaintext\n\
             taskGrantStatus: unchecked-final-fifteen-minutes\n\
             audit:\n  path: {audit}\n  retentionDays: 90\n  hashKeyRef: secret:env/{audit_key}\n\
             retention:\n  receiptRetentionDays: 2\n",
            package = package.display(),
            database_id = options.database_id,
            bind = options.bind,
            jwks = self.jwks_secret,
            runtime = self.runtime_secret,
            migration = self.migration_secret,
            audit = self.audit_path().display(),
            audit_key = self.audit_secret,
        );
        let path = self.root.path().join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    /// The migration store, for fixtures that must reach the schema directly.
    fn migration_store(&self, config: &Path) -> PostgresStore {
        let config = RuntimeConfig::load(config, registry_booking::config::DEFAULT_POSTURE)
            .expect("the runtime configuration loads");
        let resolver = SecretResolver::new([SecretProvider::Environment], "")
            .expect("the environment secret provider configures");
        PostgresStore::connect_migration(
            &config.database.as_database_config(),
            &resolver,
            config.development_witness(),
        )
        .unwrap()
    }

    async fn scalar_i64(&self, sql: &str) -> i64 {
        self.admin
            .query_one(&sql.replace("{schema}", &self.schema), &[])
            .await
            .expect("the admin query runs")
            .get(0)
    }

    async fn ledger_rows(&self) -> i64 {
        self.scalar_i64("SELECT count(*) FROM {schema}.scheduling_activations")
            .await
    }

    async fn tables(&self) -> i64 {
        self.admin
            .query_one(
                "SELECT count(*) FROM pg_tables WHERE schemaname=$1",
                &[&self.schema],
            )
            .await
            .expect("the catalog is readable")
            .get(0)
    }

    /// Every activation audit entry, in write order.
    fn activation_audit(&self) -> Vec<Value> {
        std::fs::read_to_string(self.root.path().join("audit.schedulingctl.ndjson"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("an audit entry is JSON"))
            .filter(|entry| entry["schema"] == "booking-activation-audit/v1")
            .collect()
    }

    async fn drop(self) {
        self.admin
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .await
            .expect("the disposable schema is dropped");
        for role in &self.roles {
            self.admin
                .batch_execute(&format!("DROP OWNED BY {role}; DROP ROLE {role}"))
                .await
                .expect("the disposable role is dropped");
        }
    }
}

struct ConfigOptions<'a> {
    database_id: &'a str,
    bind: &'a str,
    expected_digest: Option<&'a str>,
}

impl Default for ConfigOptions<'_> {
    fn default() -> Self {
        Self {
            database_id: "booking-activation-test",
            bind: "127.0.0.1:8105",
            expected_digest: None,
        }
    }
}

/// Run one operator command on a plain thread: each builds its own
/// single-threaded runtime, which cannot nest inside this test's runtime.
fn ctl<F>(command: F) -> anyhow::Result<Value>
where
    F: FnOnce() -> anyhow::Result<Value> + Send + 'static,
{
    std::thread::spawn(command)
        .join()
        .expect("the command does not panic")
}

fn apply(config: &Path) -> anyhow::Result<Value> {
    let config = config.to_path_buf();
    ctl(move || {
        activation::apply(
            &config,
            None,
            &[],
            registry_booking::config::DEFAULT_POSTURE,
        )
    })
}

fn plan(config: &Path) -> Value {
    let config = config.to_path_buf();
    ctl(move || activation::plan(&config, registry_booking::config::DEFAULT_POSTURE))
        .expect("plan reports")
}

fn status(config: &Path) -> Value {
    let config = config.to_path_buf();
    ctl(move || activation::status(&config, registry_booking::config::DEFAULT_POSTURE))
        .expect("status reports")
}

fn refusal(result: anyhow::Result<Value>) -> String {
    format!("{:#}", result.expect_err("the command refuses"))
}

fn add_hook_destination(config: &Path, url: &str, key_secret: &str) {
    let mut text = std::fs::read_to_string(config).expect("the runtime configuration is readable");
    text.push_str(&format!(
        "destinations:\n  hooks:\n    appointment-events:\n      url: {url}\n      hmacSha256KeyRef: secret:env/{key_secret}\n"
    ));
    std::fs::write(config, text).expect("the hook destination is written");
}

#[tokio::test]
async fn activation_posture_is_fixed_and_status_reports_the_mismatch() {
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let production = registry_booking::config::DEFAULT_POSTURE;
    let development = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    for (applied, other) in [(production, development), (development, production)] {
        let deployment = Deployment::single("activation_posture").await;
        let package = deployment.package("package", POLICY);
        let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

        let path = config.clone();
        ctl(move || activation::apply(&path, None, &[], applied)).expect("initial apply");
        let path = config.clone();
        let plan = ctl(move || activation::plan(&path, other)).expect("refused plan report");
        assert!(
            plan["refusals"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| { finding["code"] == "platform.activation.posture-mismatch" }),
            "{plan}"
        );
        let cli_report = |command: &str| {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_bookingctl"))
                .args([
                    "--format",
                    "json",
                    command,
                    "--posture",
                    other.posture.as_str(),
                ])
                .arg("--runtime-config")
                .arg(&config)
                .env_remove("REGISTRY_STACK_POSTURE")
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            serde_json::from_slice::<Value>(&output.stdout).unwrap()
        };
        let plan = cli_report("plan");
        assert_eq!(plan["refusals"][0]["path"], "/database", "{plan}");
        assert_eq!(
            plan["diagnostics"][0]["code"], "platform.activation.posture-mismatch",
            "{plan}"
        );
        assert_eq!(plan["diagnostics"][0]["path"], "/database", "{plan}");
        let apply = cli_report("apply");
        assert_eq!(
            apply["diagnostics"][0]["code"], "platform.activation.posture-mismatch",
            "{apply}"
        );
        assert_eq!(apply["diagnostics"][0]["path"], "/database", "{apply}");
        let path = config.clone();
        let refused = refusal(ctl(move || activation::apply(&path, None, &[], other)));
        assert!(
            refused.contains(&format!(
                "activated in the {} posture",
                applied.posture.as_str()
            )),
            "{refused}"
        );

        let startup = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            registry_booking::runtime::serve_from_path(&config, other),
        )
        .await
        .expect("startup refuses promptly")
        .unwrap_err();
        assert!(
            startup
                .to_string()
                .contains("platform.activation.posture-mismatch"),
            "{startup}"
        );
        let status = ctl(move || activation::status(&config, other)).expect("status reports");
        assert_eq!(
            status["diagnostics"][0]["code"],
            "platform.activation.posture-mismatch"
        );
        assert_eq!(status["history"].as_array().unwrap().len(), 1);
        assert_eq!(status["history"][0]["posture"], applied.posture.as_str());
    }
}

#[tokio::test]
async fn plan_on_an_empty_database_reports_the_initial_activation_and_writes_nothing() {
    let deployment = Deployment::single("activation_plan_empty").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

    let report = plan(&config);
    assert_eq!(report["command"], "plan");
    assert!(report["activePackage"].is_null(), "{report}");
    assert_eq!(report["databaseIdCheck"], "initial");
    assert_eq!(report["schemaVersion"], 0);
    assert_eq!(
        report["pendingSchemaVersions"],
        serde_json::json!([200, 201, 202])
    );
    assert_eq!(report["policy"]["revisionAdvances"], true);
    assert_eq!(report["policy"]["revision"], 2);
    assert_eq!(report["retainedHookBindings"], "none-retained");
    assert_eq!(report["changesPending"], true);
    assert_eq!(report["refusals"], serde_json::json!([]));
    assert_eq!(deployment.tables().await, 0, "plan created a table");
    assert!(
        deployment.activation_audit().is_empty(),
        "plan wrote an audit entry"
    );
    deployment.drop().await;
}

/// A policy hook whose destination cannot sign is refused by apply before
/// it writes anything, so plan reports the same refusal and no pending
/// change. Plan resolves the key reference only to learn whether it names a
/// key of a usable size; the report carries neither the key nor its source.
#[tokio::test]
async fn plan_reports_a_hook_destination_apply_cannot_sign_for() {
    let deployment = Deployment::single("activation_plan_hook_key").await;
    let policy = format!(
        "{POLICY}hooks:\n  confirmed-observer:\n    phase: after\n    trigger: appointment.confirmed\n    projection: [appointmentId, revision, state]\n    handler: {{type: url, destinationId: appointment-events}}\n"
    );
    let package = deployment.package("package", &policy);
    let key_secret = format!("{}_HOOK_KEY", deployment.audit_secret);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "destinations:\n  hooks:\n    appointment-events:\n      url: http://127.0.0.1:9/events\n      hmacSha256KeyRef: secret:env/{key_secret}\n"
    ));
    std::fs::write(&config, text).unwrap();

    for key in [None, Some("too-short")] {
        match key {
            Some(value) => std::env::set_var(&key_secret, value),
            None => std::env::remove_var(&key_secret),
        }
        let report = plan(&config);
        assert_eq!(report["changesPending"], false, "{report}");
        let refusals = report["refusals"].as_array().expect("refusals");
        assert_eq!(refusals.len(), 1, "{report}");
        assert_eq!(
            refusals[0]["code"],
            "bookingctl.activation.hook-destinations"
        );
        let message = refusals[0]["message"].as_str().unwrap();
        let path = "destinations.hooks.appointment-events.hmacSha256KeyRef";
        let reason = if key.is_some() {
            "9 bytes"
        } else {
            "the referenced secret is unavailable"
        };
        assert!(message.contains(path), "{message}");
        assert!(message.contains(reason), "{message}");
        let action = if key.is_some() {
            "Supply 32 to 64 exact key bytes."
        } else {
            "Create the secret under the configured provider, or correct the name."
        };
        assert!(message.ends_with(action), "{message}");
        assert!(!report.to_string().contains("too-short"), "{report}");
        let refused = apply(&config).expect_err("apply refuses the same destination");
        let message = format!("{refused:#}");
        assert!(message.contains(path), "{message}");
        assert!(message.contains(reason), "{message}");
        assert!(!message.contains("too-short"), "{message}");
        assert_eq!(deployment.tables().await, 0, "apply created a table");
    }

    std::env::set_var(&key_secret, "k".repeat(32));
    let report = plan(&config);
    assert_eq!(report["changesPending"], true, "{report}");
    assert_eq!(report["refusals"], serde_json::json!([]));
    std::env::remove_var(&key_secret);
    deployment.drop().await;
}

#[tokio::test]
async fn plan_refuses_invalid_reminder_keys_and_keys_shared_with_observers() {
    let deployment = Deployment::single("activation_plan_reminder_keys").await;
    let package = deployment.package("package", POLICY);
    let observer_secret = format!("{}_OBSERVER_KEY", deployment.audit_secret);
    let reminder_secret = format!("{}_REMINDER_KEY", deployment.audit_secret);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "destinations:\n  hooks:\n    appointment-events:\n      url: http://127.0.0.1:9/events\n      hmacSha256KeyRef: secret:env/{observer_secret}\n  reminders:\n    url: http://127.0.0.1:9/reminders\n    hmacSha256KeyRef: secret:env/{reminder_secret}\n"
    ));
    std::fs::write(&config, text).unwrap();
    let first = "destinations.reminders.hmacSha256KeyRef";
    let second = "destinations.hooks.appointment-events.hmacSha256KeyRef";
    std::env::set_var(&observer_secret, "k".repeat(32));
    for (size, expected) in [
        (31, format!("{first} has 31 bytes (trailing newline: false). Supply 32 to 64 exact key bytes.")),
        (32, format!("{first} and {second} resolve to the same key bytes. Give {second} its own key by writing 32 new random bytes to another secret and referencing it there.")),
    ] {
        std::env::set_var(&reminder_secret, "k".repeat(size));
        let report = plan(&config);
        assert_eq!(report["changesPending"], false, "{report}");
        let refusals = report["refusals"].as_array().unwrap();
        assert_eq!(refusals.len(), 1, "{report}");
        assert_eq!(refusals[0]["code"], "bookingctl.activation.reminder-destinations");
        assert_eq!(refusals[0]["message"], expected);
    }
    std::env::set_var(&reminder_secret, "r".repeat(32));
    let report = plan(&config);
    assert_eq!(report["changesPending"], true, "{report}");
    assert_eq!(report["refusals"], serde_json::json!([]));
    std::env::remove_var(&observer_secret);
    std::env::remove_var(&reminder_secret);
    assert_eq!(deployment.tables().await, 0, "plan created a table");
    deployment.drop().await;
}

#[tokio::test]
async fn apply_records_one_row_per_activation_and_a_previous_package_is_a_new_row() {
    let deployment = Deployment::single("activation_history").await;
    let first = deployment.package("first", POLICY);
    let second = deployment.package("second", &successor_policy());
    let first_config = deployment.config("first.yaml", &first, ConfigOptions::default());
    let second_config = deployment.config("second.yaml", &second, ConfigOptions::default());

    let initial = ctl({
        let config = first_config.clone();
        move || {
            activation::apply(
                &config,
                Some("CHG-4242"),
                &["snapshot-2026-09-27".to_owned()],
                registry_booking::config::DEFAULT_POSTURE,
            )
        }
    })
    .expect("the first package activates");
    assert_eq!(initial["command"], "apply");
    assert_eq!(initial["applyOrder"], 1);
    assert!(initial["predecessorPackageDigest"].is_null());
    assert_eq!(initial["roleMode"], "single");
    assert!(initial["roleModeStatement"]
        .as_str()
        .unwrap()
        .starts_with("single-role mode"));
    assert_eq!(
        initial["schemaVersionsApplied"],
        serde_json::json!([200, 201, 202])
    );
    assert_eq!(initial["effects"]["projectIdAdopted"], true);
    assert_eq!(initial["effects"]["policyRevision"], 2);
    assert_eq!(initial["effects"]["policyRevisionAdvanced"], true);

    // The operator reference is kept only as a keyed hash, in the ledger and
    // in the audit stream; the backup reference is kept as given.
    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT operator_reference_hash, backup_references, plan_kind \
                 FROM {}.scheduling_activations",
                deployment.schema
            ),
            &[],
        )
        .await
        .unwrap();
    let hash: String = row.get(0);
    assert!(!hash.contains("CHG-4242"));
    assert!(!hash.is_empty());
    assert_eq!(row.get::<_, Vec<String>>(1), ["snapshot-2026-09-27"]);
    assert_eq!(row.get::<_, String>(2), "initial");
    let audit_text =
        std::fs::read_to_string(deployment.root.path().join("audit.schedulingctl.ndjson")).unwrap();
    assert!(
        !audit_text.contains("CHG-4242"),
        "the raw reference was audited"
    );
    let audit = deployment.activation_audit();
    assert_eq!(audit.len(), 2, "{audit:?}");
    assert_eq!(audit[0]["phase"], "request");
    assert_eq!(audit[1]["phase"], "response");
    assert_eq!(audit[0]["correlation"], initial["activationId"]);
    assert_eq!(audit[1]["correlation"], initial["activationId"]);
    assert_eq!(audit[0]["record"]["operatorReferenceHash"], hash.as_str());
    assert_eq!(audit[1]["record"]["outcome"], "allowed");

    // The startup the runtime performs is not an activation: no row is
    // written until the successor is applied.
    let successor = apply(&second_config).expect("the successor activates");
    assert_eq!(successor["applyOrder"], 2);
    assert_eq!(
        successor["predecessorPackageDigest"],
        initial["packageDigest"]
    );
    assert_eq!(successor["schemaVersionsApplied"], serde_json::json!([]));
    assert_eq!(successor["effects"]["policyRevision"], 3);

    // Going back is an activation like any other. The same operator
    // reference on it hashes differently: the hash is keyed to the
    // activation, so two rows cannot be linked by it.
    let rehashed = ctl({
        let config = first_config.clone();
        move || {
            activation::apply(
                &config,
                Some("CHG-4242"),
                &[],
                registry_booking::config::DEFAULT_POSTURE,
            )
        }
    })
    .expect("the previous package activates again");
    let second_hash: String = deployment
        .admin
        .query_one(
            &format!(
                "SELECT operator_reference_hash FROM {}.scheduling_activations \
                 WHERE apply_order = 3",
                deployment.schema
            ),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_ne!(second_hash, hash, "one reference linked two activations");
    assert!(!second_hash.contains("CHG-4242"));

    let back = apply(&second_config).expect("the successor activates again");
    assert_eq!(rehashed["applyOrder"], 3);
    assert_eq!(rehashed["packageDigest"], initial["packageDigest"]);
    assert_eq!(
        rehashed["predecessorPackageDigest"],
        successor["packageDigest"]
    );
    assert_eq!(back["applyOrder"], 4);
    assert_eq!(back["packageDigest"], successor["packageDigest"]);
    assert_eq!(deployment.ledger_rows().await, 4);

    let report = status(&second_config);
    assert_eq!(
        report["activePackage"]["packageDigest"],
        successor["packageDigest"]
    );
    let history = report["history"].as_array().unwrap();
    assert_eq!(history.len(), 4);
    assert_eq!(history[0]["planKind"], "initial");
    assert_eq!(history[2]["planKind"], "successor");
    assert_eq!(history[0]["roleMode"], "single");
    assert!(history[0]["runtimeRole"].is_string(), "{report}");
    assert_eq!(report["schemaVersion"], 202);
    assert_eq!(report["roleMode"], "single");
    assert!(report["roleModeStatement"].is_string());
    deployment.drop().await;
}

#[tokio::test]
async fn activation_reports_retained_hook_deliveries_a_changed_destination_blocks() {
    let deployment = Deployment::single("activation_hook").await;
    let initial_policy = observer_policy(POLICY);
    let successor_policy = observer_policy(&successor_policy());
    let changed_policy = successor_policy.replacen(
        "label: Registry record update",
        "label: Registry record update service",
        1,
    );
    let initial_package = deployment.package("initial", &initial_policy);
    let successor_package = deployment.package("successor", &successor_policy);
    let changed_package = deployment.package("changed", &changed_policy);
    let initial_config =
        deployment.config("initial.yaml", &initial_package, ConfigOptions::default());
    let successor_config = deployment.config(
        "successor.yaml",
        &successor_package,
        ConfigOptions::default(),
    );
    let changed_listener = registry_platform_testing::ReservedPort::new();
    let changed_bind = changed_listener.address().to_string();
    let changed_config = deployment.config(
        "changed.yaml",
        &changed_package,
        ConfigOptions {
            bind: &changed_bind,
            ..ConfigOptions::default()
        },
    );
    let hook_secret = "SCHEDULING_ACTIVATION_RETAINED_HOOK_KEY";
    std::env::set_var(hook_secret, "canary-hook-signing-key-material".repeat(2));
    add_hook_destination(
        &initial_config,
        "http://127.0.0.1:9/appointment-events",
        hook_secret,
    );
    add_hook_destination(
        &successor_config,
        "http://127.0.0.1:9/appointment-events",
        hook_secret,
    );
    add_hook_destination(
        &changed_config,
        "http://127.0.0.1:9/changed-appointment-events",
        hook_secret,
    );

    let initial = apply(&initial_config).expect("the initial package activates");
    assert_eq!(
        initial["schemaVersionsApplied"],
        serde_json::json!([200, 201, 202])
    );
    assert_eq!(initial["applyOrder"], 1);

    let config = RuntimeConfig::load(&initial_config, registry_booking::config::DEFAULT_POSTURE)
        .expect("the runtime configuration loads");
    let loaded = config.load_policy().expect("the initial package verifies");
    let resolver = SecretResolver::new([SecretProvider::Environment], "")
        .expect("the environment secret provider configures");
    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT policy_revision, policy_digest FROM {}.scheduling_meta WHERE singleton",
                deployment.schema
            ),
            &[],
        )
        .await
        .expect("the published policy is readable");
    let policy_revision: i64 = row.get(0);
    let policy_digest: String = row.get(1);
    let hooks = ActivatedHooks::activate(
        &loaded.policy.hook_declarations(),
        &config.destinations.hooks,
        &resolver,
        HookRuntimeIdentity {
            posture: registry_platform_config::Posture::Production,
            database_id: config.database_id().to_owned(),
            package_digest: loaded.package_digest.clone(),
            project_id: loaded.policy.project.id.to_string(),
            policy_revision,
            policy_digest: policy_digest.clone(),
        },
        deployment.schema.clone(),
        Duration::from_secs(2 * 24 * 60 * 60),
    )
    .expect("the initial hook destination activates");
    let start = Utc::now() + TimeDelta::days(1);
    let claim = ClaimRow {
        claim_id: Uuid::new_v4(),
        kind: LedgerKind::Booking,
        state: ClaimState::Active,
        offering: "registry-update-30".to_owned(),
        supply_id: "update-station-1".to_owned(),
        channel: Some("public".to_owned()),
        displayed_start: start,
        displayed_end: start + TimeDelta::minutes(30),
        occupied_start: start - TimeDelta::minutes(5),
        occupied_end: start + TimeDelta::minutes(35),
        units: 1,
        allocations: Vec::new(),
        party: None,
        party_references: Vec::new(),
        source_manager: None,
        duplicate_key: None,
        external_references: Vec::new(),
        hold_expires_at: None,
        revision: 1,
        policy_revision,
        actor: "canary-retained-hook-actor".to_owned(),
        reason: None,
        created_at: Utc::now(),
        closed_at: None,
        owner: None,
    };
    let mut capture_client = connect(&scoped_url(&base_url(), &deployment.schema)).await;
    let transaction = capture_client
        .transaction()
        .await
        .expect("the retained delivery transaction opens");
    let captured = hooks
        .capture(&transaction, "appointment.confirmed", &claim)
        .await
        .expect("the retained hook delivery is captured");
    assert_eq!(captured, 1);
    transaction
        .commit()
        .await
        .expect("the retained hook delivery commits");
    let binding: String = deployment
        .admin
        .query_one(
            &format!(
                "SELECT destination_binding_digest FROM {}.registry_webhook_deliveries",
                deployment.schema
            ),
            &[],
        )
        .await
        .expect("the retained delivery is readable")
        .get(0);
    assert_eq!(
        binding, BINDING_CAPTURED_BY_V0600,
        "the retained row is the one v0.60.0 stored"
    );

    let allowed_plan = plan(&successor_config);
    assert_eq!(allowed_plan["retainedHookBindings"], "verified");
    assert_eq!(allowed_plan["blockedHookDeliveries"], serde_json::json!([]));
    assert_eq!(allowed_plan["refusals"], serde_json::json!([]));
    assert_eq!(allowed_plan["changesPending"], true);
    let allowed = apply(&successor_config).expect("the unchanged binding stays deliverable");
    assert_eq!(allowed["applyOrder"], 2);
    assert_eq!(allowed["blockedHookDeliveries"], serde_json::json!([]));

    // A changed recipient is reported with its reason and refuses neither
    // the activation nor startup.
    let blocked = serde_json::json!([{
        "reason": "destination-binding-refused",
        "destinationId": "appointment-events",
        "deliveryId": "confirmed-observer",
        "policyDigest": policy_digest,
        "unfinished": 1,
        "deadLettered": 0,
    }]);
    let blocked_plan = plan(&changed_config);
    assert_eq!(blocked_plan["retainedHookBindings"], "blocked");
    assert_eq!(blocked_plan["blockedHookDeliveries"], blocked);
    assert_eq!(blocked_plan["refusals"], serde_json::json!([]));
    assert_eq!(blocked_plan["changesPending"], true);
    let applied = apply(&changed_config).expect("a blocked delivery does not refuse apply");
    assert_eq!(applied["applyOrder"], 3);
    assert_eq!(applied["blockedHookDeliveries"], blocked);
    assert_serves(&changed_config, &changed_bind).await;

    let state = deployment
        .admin
        .query_one(
            &format!(
                "SELECT state, attempt FROM {}.registry_webhook_delivery_state",
                deployment.schema
            ),
            &[],
        )
        .await
        .expect("the blocked delivery is retained");
    assert_eq!(state.get::<_, String>(0), "pending");
    assert_eq!(state.get::<_, i16>(1), 0);

    std::env::remove_var(hook_secret);
    deployment.drop().await;
}

/// Fresh attempt storage keeps spent caller-scoped digests and enforces raw
/// caller retention and erasure without converting older rows.
#[tokio::test]
async fn fresh_attempt_storage_preserves_digests_and_refuses_partial_erasure() {
    let deployment = Deployment::single("activation_attempt_key_reference").await;
    let first = deployment.package("first", POLICY);
    let first_config = deployment.config("first.yaml", &first, ConfigOptions::default());
    apply(&first_config).expect("the initial package activates");

    let live_reference = attempt_key_reference(
        "https://issuer.test",
        "subject-é",
        "appointment:create",
        "fresh-live",
    );
    let erased_reference = attempt_key_reference(
        "https://issuer.test",
        "subject-é",
        "hold:create",
        "fresh-erased",
    );
    deployment
        .admin
        .execute(
            &format!(
                "INSERT INTO {schema}.scheduling_attempts
                     (attempt_id, key_reference, actor_issuer, actor_subject, scope,
                      idempotency_key, request_hash, state, status_code, receipt,
                      expires_at, erased_at)
                 VALUES
                     ('00000000-0000-4000-8000-000000001101', $1, 'https://issuer.test',
                      'subject-é', 'appointment:create', 'fresh-live', 'sha256:live',
                      'completed', 201, '{{}}'::jsonb, now() + interval '1 day', NULL),
                     ('00000000-0000-4000-8000-000000001102', $2, NULL,
                      NULL, 'hold:create', NULL, 'sha256:erased',
                      'refused', 409, NULL, now() - interval '1 day', now());",
                schema = deployment.schema
            ),
            &[&live_reference, &erased_reference],
        )
        .await
        .expect("store retained and erased attempts in fresh storage");

    let rows = deployment
        .admin
        .query(
            &format!(
                "SELECT attempt_id::text, key_reference, actor_issuer, actor_subject,
                        idempotency_key, scope, request_hash
                   FROM {}.scheduling_attempts ORDER BY attempt_id",
                deployment.schema
            ),
            &[],
        )
        .await
        .expect("the stored attempts remain");
    assert_eq!(rows.len(), 2);

    let live = &rows[0];
    assert_eq!(
        live.get::<_, String>(1),
        attempt_key_reference(
            "https://issuer.test",
            "subject-é",
            "appointment:create",
            "fresh-live"
        ),
        "fresh storage retains the caller-scoped runtime digest"
    );
    assert_eq!(
        live.get::<_, Option<String>>(2).as_deref(),
        Some("https://issuer.test")
    );
    assert_eq!(
        live.get::<_, Option<String>>(3).as_deref(),
        Some("subject-é")
    );
    assert_eq!(
        live.get::<_, Option<String>>(4).as_deref(),
        Some("fresh-live")
    );

    let erased = &rows[1];
    assert_eq!(
        erased.get::<_, String>(1),
        attempt_key_reference(
            "https://issuer.test",
            "subject-é",
            "hold:create",
            "fresh-erased"
        ),
        "an erased key stays spent under its digest"
    );
    assert_eq!(erased.get::<_, Option<String>>(2), None);
    assert_eq!(erased.get::<_, Option<String>>(3), None);
    assert_eq!(erased.get::<_, Option<String>>(4), None);
    assert_eq!(erased.get::<_, String>(5), "hold:create");
    assert_eq!(erased.get::<_, String>(6), "sha256:erased");

    // The raw caller and key are cleared together, and only from an erased
    // receipt.
    for statement in [
        "UPDATE {schema}.scheduling_attempts SET actor_issuer=NULL \
         WHERE attempt_id='00000000-0000-4000-8000-000000001101'",
        "UPDATE {schema}.scheduling_attempts \
         SET actor_issuer=NULL, actor_subject=NULL, idempotency_key=NULL \
         WHERE attempt_id='00000000-0000-4000-8000-000000001101'",
        "UPDATE {schema}.scheduling_attempts SET idempotency_key='fresh-erased' \
         WHERE attempt_id='00000000-0000-4000-8000-000000001102'",
    ] {
        let error = deployment
            .admin
            .batch_execute(&statement.replace("{schema}", &deployment.schema))
            .await
            .expect_err("a partial or premature clearing is refused");
        let constraint = error
            .as_db_error()
            .and_then(|error| error.constraint())
            .map(str::to_owned);
        assert_eq!(
            constraint.as_deref(),
            Some("scheduling_attempts_raw_caller_check"),
            "{statement}"
        );
    }

    for (value, expected_code, expected_constraint) in [
        ("NULL", "23502", None),
        (
            "'sha256:invalid'",
            "23514",
            Some("scheduling_attempts_key_reference_check"),
        ),
        (
            "(SELECT key_reference FROM {schema}.scheduling_attempts \
             WHERE attempt_id='00000000-0000-4000-8000-000000001101')",
            "23505",
            Some("scheduling_attempts_key_reference_key"),
        ),
    ] {
        let statement = format!(
            "UPDATE {{schema}}.scheduling_attempts SET key_reference={value} \
             WHERE attempt_id='00000000-0000-4000-8000-000000001102'"
        )
        .replace("{schema}", &deployment.schema);
        let error = deployment
            .admin
            .batch_execute(&statement)
            .await
            .expect_err("a missing, malformed, or already-spent digest is refused");
        let error = error
            .as_db_error()
            .expect("a database constraint refuses it");
        assert_eq!(error.code().code(), expected_code, "{statement}");
        assert_eq!(error.constraint(), expected_constraint, "{statement}");
    }

    deployment.drop().await;
}

/// Fresh claim storage accepts no owner or one complete non-empty owner pair.
#[tokio::test]
async fn fresh_claim_storage_refuses_a_partial_owner() {
    let deployment = Deployment::single("activation_claim_owner").await;
    let first = deployment.package("first", POLICY);
    let first_config = deployment.config("first.yaml", &first, ConfigOptions::default());
    apply(&first_config).expect("the initial package activates");

    deployment
        .admin
        .batch_execute(&format!(
            "SET registry_scheduling.allocation_writer = 'v2';
             INSERT INTO {schema}.scheduling_claims
                (claim_id, kind, state, offering, supply_id, displayed_start,
                 displayed_end, occupied_start, occupied_end, units, revision,
                 policy_revision, actor, operational_service, operational_location, operational_mode)
             VALUES ('00000000-0000-4000-8000-000000001930', 'booking', 'active',
                     'registry-update-30', 'update-stations', now(), now() + interval '30 minutes',
                     now(), now() + interval '30 minutes', 1, 1, 1, 'ownerless-actor', 'registry-update', 'main-office', 'exact-time');",
            schema = deployment.schema
        ))
        .await
        .expect("store a fresh claim without an owner");

    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT state, actor, owner_issuer, owner_subject
                   FROM {}.scheduling_claims
                  WHERE claim_id='00000000-0000-4000-8000-000000001930'",
                deployment.schema
            ),
            &[],
        )
        .await
        .expect("the ownerless claim remains");
    assert_eq!(row.get::<_, String>(0), "active");
    assert_eq!(row.get::<_, String>(1), "ownerless-actor");
    assert_eq!(row.get::<_, Option<String>>(2), None);
    assert_eq!(row.get::<_, Option<String>>(3), None);

    for statement in [
        "UPDATE {schema}.scheduling_claims SET owner_issuer='https://issuer.test' \
         WHERE claim_id='00000000-0000-4000-8000-000000001930'",
        "UPDATE {schema}.scheduling_claims SET owner_subject='subject-1' \
         WHERE claim_id='00000000-0000-4000-8000-000000001930'",
        "UPDATE {schema}.scheduling_claims SET owner_issuer='', owner_subject='subject-1' \
         WHERE claim_id='00000000-0000-4000-8000-000000001930'",
        "UPDATE {schema}.scheduling_claims SET owner_issuer='https://issuer.test', owner_subject='' \
         WHERE claim_id='00000000-0000-4000-8000-000000001930'",
    ] {
        let error = deployment
            .admin
            .batch_execute(&statement.replace("{schema}", &deployment.schema))
            .await
            .expect_err("a partial or empty owner is refused");
        let constraint = error
            .as_db_error()
            .and_then(|error| error.constraint())
            .map(str::to_owned);
        assert_eq!(
            constraint.as_deref(),
            Some("scheduling_claims_owner_check"),
            "{statement}"
        );
    }
    deployment
        .admin
        .batch_execute(&format!(
            "UPDATE {}.scheduling_claims
                SET owner_issuer='https://issuer.test', owner_subject='subject-1'
              WHERE claim_id='00000000-0000-4000-8000-000000001930'",
            deployment.schema
        ))
        .await
        .expect("a whole owner is accepted");

    deployment.drop().await;
}

/// The one next step a repeated apply names. The command cannot know whether
/// the service was restarted, so it never reports that no restart is needed.
const UNCHANGED_NEXT_STEP: &str = "Restart the service unless you know that it was restarted after this activation finished. Then run `bookingctl status --runtime-config FILE`.";

#[tokio::test]
async fn repackaging_the_predecessor_keeps_one_policy_revision_and_both_activations() {
    let deployment = Deployment::split("activation_repackage").await;
    let previous = deployment.root.path().join("previous");
    std::fs::create_dir(&previous).unwrap();
    let policy = POLICY
        .replacen("formats/booking/project/", "formats/scheduling/project/", 1)
        .replacen("kind: BookingProject", "kind: SchedulingProject", 1);
    std::fs::write(previous.join("scheduling.yaml"), &policy).unwrap();
    registry_platform_config::package::write_sum_file(
        &previous,
        None,
        &registry_booking::config::package_limits(),
        registry_booking::config::PACKAGE_COMMAND,
    )
    .unwrap();
    let old = deployment.config("previous.yaml", &previous, ConfigOptions::default());
    let first = apply(&old).expect("the verified predecessor can still be served");
    let offered = deployment.package("current", POLICY);
    let config = deployment.config("current.yaml", &offered, ConfigOptions::default());
    let preview = plan(&config);
    assert_eq!(preview["changesPending"], true);
    assert_eq!(preview["policy"]["revisionAdvances"], false);
    assert_eq!(
        preview["policy"]["activeDigest"],
        preview["policy"]["candidateDigest"]
    );
    assert_eq!(preview["pendingSchemaVersions"], serde_json::json!([]));
    let next = apply(&config).expect("the renamed package activates");
    assert_eq!(next["predecessorPackageDigest"], first["packageDigest"]);
    assert_ne!(next["packageDigest"], first["packageDigest"]);
    assert_eq!(next["effects"]["policyRevisionAdvanced"], false);
    assert_eq!(
        next["effects"]["policyRevision"],
        first["effects"]["policyRevision"]
    );
    assert_eq!(next["effects"]["projectIdAdopted"], false);
    assert_eq!(apply(&config).unwrap()["applied"], false);
    assert_eq!(deployment.ledger_rows().await, 2);
    assert_eq!(
        deployment
            .scalar_i64("SELECT count(*) FROM {schema}.scheduling_policy_revisions")
            .await,
        1
    );
    assert_eq!(
        std::fs::read_to_string(previous.join("scheduling.yaml")).unwrap(),
        policy
    );
    deployment.drop().await;
}

#[tokio::test]
async fn repeating_the_active_package_reports_unchanged_and_writes_no_ledger_row() {
    let deployment = Deployment::split("activation_unchanged").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    let applied = apply(&config).expect("the package activates");
    assert_eq!(applied["change"], "activate");
    assert_eq!(applied["applied"], true);
    let recorded = status(&config)["history"][0].clone();
    let revision = "SELECT policy_revision FROM {schema}.scheduling_meta";
    let revision_before = deployment.scalar_i64(revision).await;

    let unchanged = apply(&config).expect("a repeat is not a failure");
    assert_eq!(unchanged["change"], "none");
    assert_eq!(unchanged["applied"], false);
    assert_eq!(unchanged["packageDigest"], applied["packageDigest"]);
    assert_eq!(unchanged["activeActivationId"], applied["activationId"]);
    assert_eq!(unchanged["activatedAt"], recorded["appliedAt"]);
    assert_eq!(unchanged["nextStep"], UNCHANGED_NEXT_STEP);
    // The attempt's own id names no ledger row, so the report never shows it.
    assert!(unchanged.get("activationId").is_none(), "{unchanged}");
    assert!(unchanged.get("restartRequired").is_none(), "{unchanged}");
    assert_eq!(unchanged["blockedHookDeliveries"], serde_json::json!([]));

    assert_eq!(deployment.ledger_rows().await, 1);
    assert_eq!(status(&config)["history"][0], recorded);
    assert_eq!(deployment.scalar_i64(revision).await, revision_before);
    let audit = deployment.activation_audit();
    assert_eq!(audit.len(), 4, "{audit:?}");
    assert_eq!(audit[3]["record"]["outcome"], "unchanged");
    assert_eq!(
        audit[3]["record"]["activeActivationId"],
        applied["activationId"]
    );
    assert_ne!(audit[3]["correlation"], applied["activationId"]);
    assert_eq!(audit[2]["correlation"], audit[3]["correlation"]);

    // The package stands, but this command's own entry is missing.
    let error = apply_audited_by(&config, 1).expect_err("the unaudited response is reported");
    let message = error
        .downcast_ref::<activation::AppliedUnaudited>()
        .expect("the failure names the missing audit entry")
        .to_string();
    assert!(message.contains("nothing was changed"), "{message}");
    assert!(!message.contains("was applied"), "{message}");
    assert!(
        message.contains(applied["activationId"].as_str().unwrap()),
        "{message}"
    );
    assert_eq!(deployment.ledger_rows().await, 1);
    deployment.drop().await;
}

/// The active package digest is not enough: a repeat names every difference
/// between the database and the target instead of answering unchanged.
#[tokio::test]
async fn repeating_the_active_package_refuses_a_database_that_is_not_at_the_target() {
    let deployment = Deployment::split("activation_not_at_target").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    apply(&config).expect("the package activates");
    let schema = &deployment.schema;
    let [runtime_role, migration_role] = [&deployment.roles[0], &deployment.roles[1]];

    // The writer fence on scheduling_meta admits only a marked session.
    deployment
        .admin
        .batch_execute("SET registry_scheduling.allocation_writer='v2'")
        .await
        .unwrap();
    for (break_it, restore, expected) in [
        (
            format!("INSERT INTO {schema}.scheduling_schema_migrations(version, applied_at) VALUES (999999, now())"),
            format!("DELETE FROM {schema}.scheduling_schema_migrations WHERE version=999999"),
            "holds schema version 999999, newer than this release knows",
        ),
        (
            format!("UPDATE {schema}.scheduling_meta SET policy_digest='sha256:{}'", "0".repeat(64)),
            format!("UPDATE {schema}.scheduling_meta SET policy_digest=(SELECT policy_digest FROM {schema}.scheduling_policy_revisions ORDER BY policy_revision DESC LIMIT 1)"),
            "not in the state this runtime expects",
        ),
        (
            format!("UPDATE {schema}.scheduling_meta SET scheduling_id='another-deployment'"),
            format!("UPDATE {schema}.scheduling_meta SET scheduling_id='registry-updates'"),
            "belongs to another deployment",
        ),
        (
            format!("ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} GRANT TRIGGER ON TABLES TO {runtime_role}"),
            format!("ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} REVOKE TRIGGER ON TABLES FROM {runtime_role}"),
            "TRIGGER",
        ),
    ] {
        deployment.admin.batch_execute(&break_it).await.expect("the database is changed");
        let error = refusal(apply(&config));
        assert!(error.contains(expected), "{expected}: {error}");
        // The plan refuses it too, beside noting that the package is active.
        let planned = plan(&config);
        assert!(
            planned["refusals"].as_array().unwrap().iter().any(|found| {
                found["code"] != "bookingctl.activation.package-already-active"
            }),
            "{expected}: {planned}"
        );
        assert_eq!(deployment.ledger_rows().await, 1, "{expected}");
        deployment.admin.batch_execute(&restore).await.expect("the database is restored");
        assert_eq!(
            apply(&config).expect("the restored database is at the target")["change"],
            "none",
            "{expected}"
        );
    }
    deployment.drop().await;
}

#[tokio::test]
async fn apply_refuses_a_foreign_database_without_writing() {
    let deployment = Deployment::single("activation_refusals").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    apply(&config).expect("the package activates");

    // Planning the active package changes nothing and is not a refusal.
    let report = plan(&config);
    assert_eq!(report["changesPending"], false);
    assert_eq!(report["databaseIdCheck"], "match");
    assert_eq!(
        report["refusals"][0]["code"],
        "bookingctl.activation.package-already-active"
    );

    // A configuration naming another database is refused before any
    // statement changes this one, by plan and by apply.
    let successor = deployment.package("successor", &successor_policy());
    let foreign = deployment.config(
        "foreign.yaml",
        &successor,
        ConfigOptions {
            database_id: "another-database",
            ..ConfigOptions::default()
        },
    );
    let report = plan(&foreign);
    assert_eq!(report["databaseIdCheck"], "mismatch");
    // A plan apply would refuse records no activation.
    assert_eq!(report["changesPending"], false, "{report}");
    assert_eq!(
        report["refusals"][0]["code"],
        "bookingctl.activation.database-id-mismatch"
    );
    let meta_before = deployment
        .scalar_i64("SELECT policy_revision FROM {schema}.scheduling_meta")
        .await;
    let error = refusal(apply(&foreign));
    assert!(error.contains("identity.databaseId"), "{error}");
    assert!(!error.contains("another-database"), "{error}");
    assert_eq!(deployment.ledger_rows().await, 1);
    assert_eq!(
        deployment
            .scalar_i64("SELECT policy_revision FROM {schema}.scheduling_meta")
            .await,
        meta_before,
        "the refused apply published its policy"
    );
    // The active package does not make another database identity acceptable.
    let foreign_repeat = deployment.config(
        "foreign-repeat.yaml",
        &package,
        ConfigOptions {
            database_id: "another-database",
            ..ConfigOptions::default()
        },
    );
    let error = refusal(apply(&foreign_repeat));
    assert!(error.contains("identity.databaseId"), "{error}");
    assert_eq!(deployment.ledger_rows().await, 1);
    let audit = deployment.activation_audit();
    assert_eq!(audit.len(), 6, "{audit:?}");
    assert_eq!(
        audit[3]["record"]["reason"],
        "bookingctl.activation.database-id-mismatch"
    );
    deployment.drop().await;
}

#[tokio::test]
async fn apply_refuses_to_activate_without_its_audit_destination() {
    let deployment = Deployment::single("activation_audit").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    std::fs::create_dir(deployment.root.path().join("audit.schedulingctl.ndjson")).unwrap();

    let error = refusal(apply(&config));
    assert!(
        error.starts_with("opening the bookingctl audit destination"),
        "{error}"
    );
    assert_eq!(deployment.tables().await, 0, "an unaudited apply wrote");
    deployment.drop().await;
}

#[tokio::test]
async fn apply_waits_for_the_migration_lock_another_apply_holds() {
    // Split roles name the waiting apply: sibling tests take the same lock
    // on the same server under other roles.
    let deployment = Deployment::split("activation_lock").await;
    let migration_role = deployment.roles[1].clone();
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

    let holder = connect(&base_url()).await;
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
        .await
        .unwrap();
    let waiting = std::thread::spawn({
        let config = config.clone();
        move || {
            activation::apply(
                &config,
                None,
                &[],
                registry_booking::config::DEFAULT_POSTURE,
            )
        }
    });

    let mut blocked = false;
    for _ in 0..200 {
        let waiters: i64 = deployment
            .admin
            .query_one(
                "SELECT count(*) FROM pg_locks JOIN pg_stat_activity USING (pid) \
                 WHERE locktype='advisory' AND NOT granted AND usename=$1",
                &[&migration_role],
            )
            .await
            .unwrap()
            .get(0);
        if waiters > 0 {
            blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(blocked, "the apply never waited on the migration lock");
    assert!(
        !waiting.is_finished(),
        "the apply finished under a held lock"
    );
    assert_eq!(deployment.tables().await, 0, "the waiting apply wrote");

    holder.batch_execute("COMMIT").await.unwrap();
    let report = waiting
        .join()
        .expect("the apply does not panic")
        .expect("the apply proceeds once the lock is released");
    assert_eq!(report["applyOrder"], 1);
    deployment.drop().await;
}

#[tokio::test]
async fn successor_apply_waits_for_publication_locks_before_it_publishes() {
    // Split roles name the waiting apply among sibling tests on the server.
    let deployment = Deployment::split("activation_publication_lock_order").await;
    let migration_role = deployment.roles[1].clone();
    let first = deployment.package("first", POLICY);
    let successor = deployment.package("successor", &successor_policy());
    let first_config = deployment.config("first.yaml", &first, ConfigOptions::default());
    let successor_config =
        deployment.config("successor.yaml", &successor, ConfigOptions::default());
    apply(&first_config).expect("the initial package activates");
    assert!(
        deployment
            .scalar_i64("SELECT count(*) FROM {schema}.scheduling_supply")
            .await
            > 0,
        "the policy anchors no supply to wait on"
    );
    let original_revision = deployment
        .scalar_i64("SELECT policy_revision FROM {schema}.scheduling_meta")
        .await;

    let holder = connect(&base_url()).await;
    holder.batch_execute("BEGIN").await.unwrap();
    holder
        .batch_execute(&format!(
            "SELECT supply_id FROM {}.scheduling_supply FOR UPDATE",
            deployment.schema
        ))
        .await
        .unwrap();
    let waiting = std::thread::spawn({
        let config = successor_config.clone();
        move || {
            activation::apply(
                &config,
                None,
                &[],
                registry_booking::config::DEFAULT_POSTURE,
            )
        }
    });

    let mut blocked = false;
    for _ in 0..200 {
        let waiters: i64 = deployment
            .admin
            .query_one(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE usename=$1 AND wait_event_type='Lock' \
                 AND wait_event IN ('transactionid', 'tuple')",
                &[&migration_role],
            )
            .await
            .unwrap()
            .get(0);
        if waiters > 0 {
            blocked = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        blocked,
        "the successor apply never waited on the supply anchor"
    );
    // A row-lock wait holds a tuple lock in AccessExclusive mode, so only
    // relation locks show a migration's DDL.
    let exclusive: i64 = deployment
        .admin
        .query_one(
            "SELECT count(*) FROM pg_locks JOIN pg_stat_activity USING (pid) \
             WHERE usename=$1 AND granted AND locktype='relation' \
             AND mode='AccessExclusiveLock'",
            &[&migration_role],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        exclusive, 0,
        "the apply held migration locks while it waited on supply"
    );
    assert!(
        !waiting.is_finished(),
        "the successor applied while blocked"
    );
    assert_eq!(
        deployment.ledger_rows().await,
        1,
        "the successor was published"
    );
    assert_eq!(
        deployment
            .scalar_i64("SELECT policy_revision FROM {schema}.scheduling_meta")
            .await,
        original_revision,
        "the successor policy was published"
    );

    holder.batch_execute("COMMIT").await.unwrap();
    let report = waiting
        .join()
        .expect("the apply does not panic")
        .expect("the successor applies once the anchor is released");
    assert_eq!(report["schemaVersionsApplied"], serde_json::json!([]));
    assert_eq!(deployment.ledger_rows().await, 2);
    assert!(
        deployment
            .scalar_i64("SELECT policy_revision FROM {schema}.scheduling_meta")
            .await
            > original_revision,
        "the successor policy was not published"
    );
    deployment.drop().await;
}

/// A ledger a pre-1.0 release left is refused by name, with the fresh-install
/// remedy, at plan, at apply, and at startup, and nothing is written.
#[tokio::test]
async fn a_pre_1_0_schema_is_refused_by_name_at_plan_apply_and_startup() {
    refuses_a_pre_1_0_ledger_by_name_at_plan_apply_and_startup("activation_pre_1_0", 1).await;
}

/// v0.42.0 and v0.43.0 recorded their baseline as version 100. Its outbox
/// is not the shared dispatch shape this release's intent worker reads, and
/// a ledger records versions only, so the version itself is what is refused.
#[tokio::test]
async fn a_v0_43_0_baseline_ledger_is_refused_by_name_at_plan_apply_and_startup() {
    refuses_a_pre_1_0_ledger_by_name_at_plan_apply_and_startup("activation_baseline_100", 100)
        .await;
}

async fn refuses_a_pre_1_0_ledger_by_name_at_plan_apply_and_startup(prefix: &str, version: i64) {
    let deployment = Deployment::single(prefix).await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    deployment
        .admin
        .batch_execute(&format!(
            "CREATE TABLE {schema}.scheduling_schema_migrations (
                 version bigint PRIMARY KEY CHECK (version > 0),
                 applied_at timestamptz NOT NULL
             );
             INSERT INTO {schema}.scheduling_schema_migrations(version, applied_at)
                 VALUES ({version}, now());",
            schema = deployment.schema
        ))
        .await
        .expect("seed the ledger a pre-1.0 release left");
    let expected = format!("the Booking database uses a pre-1.0 schema (versions {version}); this release supports fresh installs only. Create a fresh database and apply the package");

    let planned = {
        let config = config.clone();
        refusal(ctl(move || {
            activation::plan(&config, registry_booking::config::DEFAULT_POSTURE)
        }))
    };
    assert!(planned.contains(&expected), "{planned}");
    let applied = refusal(apply(&config));
    assert!(applied.contains(&expected), "{applied}");
    let started = startup_refusal(&config).await;
    assert!(started.contains(&expected), "{started}");

    let versions: Vec<i64> = deployment
        .admin
        .query(
            &format!(
                "SELECT version FROM {}.scheduling_schema_migrations ORDER BY version",
                deployment.schema
            ),
            &[],
        )
        .await
        .expect("the unchanged schema history")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(versions, [version], "a pre-1.0 schema was migrated");
    deployment.drop().await;
}

#[tokio::test]
async fn startup_refuses_a_database_the_ledger_does_not_name_for_this_package() {
    let deployment = Deployment::single("activation_startup").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

    // No ledger row: the schema is current but nothing was activated.
    deployment
        .migration_store(&config)
        .migrate()
        .await
        .expect("the schema migrates");
    let error = registry_booking::runtime::serve_from_path(
        &config,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses a database with no active package")
    .to_string();
    assert!(
        error.contains("no Booking package has been applied to this database; run `bookingctl plan --runtime-config FILE` then `bookingctl apply --runtime-config FILE`"),
        "{error}"
    );
    assert_eq!(deployment.ledger_rows().await, 0, "startup activated");

    let applied = apply(&config).expect("the package activates");

    // Another package on disk than the one the ledger names.
    let successor = deployment.package("successor", &successor_policy());
    let other = deployment.config("other.yaml", &successor, ConfigOptions::default());
    let error = registry_booking::runtime::serve_from_path(
        &other,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses a package the ledger does not name")
    .to_string();
    assert!(
        error.contains(&format!(
            "is not the active package {} on this database; run `bookingctl plan --runtime-config FILE` then `bookingctl apply --runtime-config FILE`",
            applied["packageDigest"].as_str().unwrap()
        )),
        "{error}"
    );

    // The ledger belongs to another database.
    let foreign = deployment.config(
        "foreign.yaml",
        &package,
        ConfigOptions {
            database_id: "another-database",
            ..ConfigOptions::default()
        },
    );
    let error = registry_booking::runtime::serve_from_path(
        &foreign,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses a foreign ledger")
    .to_string();
    assert!(error.contains("identity.databaseId"), "{error}");

    // A pin naming another package than the one at package.root.
    let pinned = deployment.config(
        "pinned.yaml",
        &package,
        ConfigOptions {
            expected_digest: Some(
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ),
            ..ConfigOptions::default()
        },
    );
    let error = registry_booking::runtime::serve_from_path(
        &pinned,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses a package its pin does not name");
    let report = error
        .configuration_report()
        .unwrap_or_else(|| panic!("startup refusal carries a report: {error}"));
    let findings: Vec<(&str, &str)> = report
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect();
    assert_eq!(
        findings,
        [("booking.package.digest-mismatch", "/package/expectedDigest")]
    );

    assert_eq!(
        deployment.ledger_rows().await,
        1,
        "startup wrote the ledger"
    );
    deployment.drop().await;
}

/// Start the service from `config` and require it to report ready on `bind`.
async fn assert_serves(config: &Path, bind: &str) {
    let server = tokio::spawn({
        let config = config.to_path_buf();
        async move {
            registry_booking::runtime::serve_from_path(
                &config,
                registry_booking::config::DEFAULT_POSTURE,
            )
            .await
        }
    });
    let mut ready = None;
    for _ in 0..300 {
        if server.is_finished() {
            break;
        }
        ready = http_status(bind, "/ready").await;
        if ready == Some(200) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if server.is_finished() {
        let outcome = server.await.expect("the server task does not panic");
        panic!("the service stopped instead of serving: {outcome:?}");
    }
    assert_eq!(ready, Some(200), "the service never reported ready");
    server.abort();
}

/// Read one HTTP status code from `GET path`, or none when nothing answers.
async fn http_status(address: &str, path: &str) -> Option<u16> {
    let mut stream = tokio::net::TcpStream::connect(address).await.ok()?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .ok()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.ok()?;
    let text = String::from_utf8_lossy(&response);
    text.split_whitespace().nth(1)?.parse().ok()
}

#[tokio::test]
async fn split_roles_deny_the_runtime_a_ledger_write_and_the_service_still_serves() {
    let deployment = Deployment::split("activation_split").await;
    let package = deployment.package("package", POLICY);
    let listener = registry_platform_testing::ReservedPort::new();
    let bind = listener.address().to_string();
    let config = deployment.config(
        "runtime.yaml",
        &package,
        ConfigOptions {
            bind: &bind,
            ..ConfigOptions::default()
        },
    );

    let applied = apply(&config).expect("the package activates with the migration credential");
    assert_eq!(applied["roleMode"], "split");
    assert!(applied["roleModeStatement"].is_null());
    let report = status(&config);
    assert_eq!(report["roleMode"], "split");
    assert!(report["roleModeStatement"].is_null());
    assert_eq!(report["history"].as_array().map(Vec::len), Some(1));

    // The runtime credential reads the ledger and cannot change it.
    let runtime = connect(&std::env::var(&deployment.runtime_secret).unwrap()).await;
    runtime
        .query("SELECT activation_id FROM scheduling_activations", &[])
        .await
        .expect("the runtime reads the ledger");
    for statement in [
        LEDGER_INSERT,
        "UPDATE scheduling_activations SET database_id='elsewhere'",
        "DELETE FROM scheduling_activations",
        "DELETE FROM scheduling_schema_migrations",
    ] {
        let error = runtime
            .batch_execute(statement)
            .await
            .expect_err("the runtime role cannot write the ledger");
        assert_eq!(
            error.code(),
            Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE),
            "{statement}"
        );
    }
    assert_eq!(deployment.ledger_rows().await, 1);

    // The service starts under the runtime credential and serves.
    assert_serves(&config, &bind).await;
    assert_eq!(
        deployment.ledger_rows().await,
        1,
        "startup wrote the ledger"
    );
    deployment.drop().await;
}

#[tokio::test]
async fn split_apply_grants_the_runtime_role_only_booking_objects() {
    // A schema Booking shares with another application, such as public,
    // holds objects the migration role owns that are not Booking's.
    let deployment = Deployment::split("activation_foreign").await;
    let (runtime_role, migration_role) = (deployment.roles[0].clone(), deployment.roles[1].clone());
    let schema = deployment.schema.clone();
    deployment
        .admin
        .batch_execute(&format!(
            "CREATE TABLE {schema}.other_app_records (id bigint GENERATED ALWAYS AS IDENTITY, body text);\
             CREATE SEQUENCE {schema}.other_app_counter;\
             CREATE FUNCTION {schema}.other_app_touch() RETURNS integer LANGUAGE sql AS 'SELECT 1';\
             REVOKE EXECUTE ON FUNCTION {schema}.other_app_touch() FROM PUBLIC;\
             ALTER TABLE {schema}.other_app_records OWNER TO {migration_role};\
             ALTER SEQUENCE {schema}.other_app_counter OWNER TO {migration_role};\
             ALTER FUNCTION {schema}.other_app_touch() OWNER TO {migration_role};"
        ))
        .await
        .expect("another application's objects are created");
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

    let applied = apply(&config).expect("the package activates with the migration credential");
    assert_eq!(applied["roleMode"], "split");
    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT has_table_privilege($1, '{schema}.other_app_records', 'SELECT, INSERT, UPDATE, DELETE'), \
                        has_sequence_privilege($1, '{schema}.other_app_counter', 'USAGE, SELECT'), \
                        has_sequence_privilege($1, pg_get_serial_sequence('{schema}.other_app_records', 'id'), 'USAGE, SELECT'), \
                        has_function_privilege($1, '{schema}.other_app_touch()', 'EXECUTE'), \
                        has_table_privilege($1, '{schema}.scheduling_claims', 'SELECT, INSERT, UPDATE, DELETE')"
            ),
            &[&runtime_role],
        )
        .await
        .expect("the runtime role's privileges are readable");
    let privileges: [bool; 5] = [row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)];
    assert_eq!(
        privileges,
        [false, false, false, false, true],
        "the runtime role holds [foreign table, foreign sequence, foreign identity, foreign function, scheduling_claims]"
    );

    // The foreign objects it was never granted do not count as lost grants.
    let unchanged = apply(&config).expect("the runtime role holds every grant");
    assert_eq!(unchanged["change"], "none");
    deployment
        .admin
        .batch_execute(&format!(
            "DROP TABLE {schema}.other_app_records; DROP SEQUENCE {schema}.other_app_counter; \
             DROP FUNCTION {schema}.other_app_touch()"
        ))
        .await
        .expect("the foreign objects are dropped");
    deployment.drop().await;
}

#[tokio::test]
async fn plan_before_the_first_split_apply_reports_the_initial_activation() {
    // The runtime role holds nothing until the first apply grants it, so it
    // cannot even see the schema: plan must read that as an empty database.
    let deployment = Deployment::split("activation_plan_split").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

    let report = plan(&config);
    assert!(report["activePackage"].is_null(), "{report}");
    assert_eq!(report["databaseIdCheck"], "initial");
    assert_eq!(report["retainedHookBindings"], "none-retained");
    assert_eq!(report["changesPending"], true);
    assert_eq!(report["refusals"], serde_json::json!([]));
    assert_eq!(deployment.tables().await, 0, "plan created a table");
    deployment.drop().await;
}

/// Whether `statement`, run by `client`, is refused for want of privilege.
async fn denied(client: &tokio_postgres::Client, statement: &str) -> bool {
    client
        .batch_execute(statement)
        .await
        .err()
        .and_then(|error| error.code().cloned())
        == Some(tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
}

const LEDGER_INSERT: &str = "INSERT INTO scheduling_activations(activation_id, apply_order, \
     package_digest, database_id, plan_kind, applied_at, role_mode, runtime_role, posture) \
     VALUES(gen_random_uuid(), 99, \
     'sha256:0000000000000000000000000000000000000000000000000000000000000000', \
     'booking-activation-test', 'initial', now(), 'split', 'intruder', 'production')";

#[tokio::test]
async fn a_runtime_role_that_can_write_the_ledger_is_refused_at_startup_until_apply_reissues_its_grants(
) {
    let deployment = Deployment::split("activation_drift").await;
    let runtime_role = deployment.roles[0].clone();
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    let applied = apply(&config).expect("the package activates");
    assert_eq!(applied["roleMode"], "split");

    // Someone grants the runtime role a ledger write after the apply.
    deployment
        .admin
        .batch_execute(&format!(
            "GRANT INSERT ON {}.scheduling_activations TO {runtime_role}",
            deployment.schema
        ))
        .await
        .unwrap();
    let error = registry_booking::runtime::serve_from_path(
        &config,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses a split ledger the runtime role can write")
    .to_string();
    assert!(
        error.contains("records split role mode")
            && error.contains("run `bookingctl apply --runtime-config FILE`"),
        "{error}"
    );

    // The active package applies again, because its recorded role mode no
    // longer holds; plan says so without calling it a refusal.
    let report = plan(&config);
    assert_eq!(report["changesPending"], true, "{report}");
    assert_eq!(report["effectiveRoleMode"], "single");
    assert_eq!(report["refusals"], serde_json::json!([]));
    let reapplied = apply(&config).expect("apply reissues the runtime role's grants");
    assert_eq!(reapplied["applyOrder"], 2);
    assert_eq!(reapplied["roleMode"], "split");
    let runtime = connect(&std::env::var(&deployment.runtime_secret).unwrap()).await;
    assert!(denied(&runtime, LEDGER_INSERT).await, "the grant survived");
    assert_eq!(plan(&config)["changesPending"], false);
    assert_eq!(deployment.ledger_rows().await, 2);

    // A write on the schema history counts the same as one on the ledger.
    deployment
        .admin
        .batch_execute(&format!(
            "GRANT UPDATE ON {}.scheduling_schema_migrations TO {runtime_role}",
            deployment.schema
        ))
        .await
        .unwrap();
    let error = startup_refusal(&config).await;
    assert!(error.contains("records split role mode"), "{error}");
    let reapplied = apply(&config).expect("apply reissues the runtime role's grants");
    assert_eq!(reapplied["roleMode"], "split");
    assert_eq!(deployment.ledger_rows().await, 3);

    // A column-level write on either ledger counts the same as a table-level
    // one, and apply's revoke takes it back with the table's.
    let mut rows = 3;
    for grant in [
        "GRANT UPDATE (package_digest) ON {schema}.scheduling_activations TO {role}",
        "GRANT INSERT (version) ON {schema}.scheduling_schema_migrations TO {role}",
    ] {
        deployment
            .admin
            .batch_execute(
                &grant
                    .replace("{schema}", &deployment.schema)
                    .replace("{role}", &runtime_role),
            )
            .await
            .unwrap();
        let error = startup_refusal(&config).await;
        assert!(
            error.contains("records split role mode"),
            "{grant}: {error}"
        );
        let reapplied = apply(&config).expect("apply reissues the runtime role's grants");
        assert_eq!(reapplied["roleMode"], "split", "{grant}");
        rows += 1;
        assert_eq!(deployment.ledger_rows().await, rows);
    }
    deployment.drop().await;
}

/// The refusal startup reports, bounded so a startup that serves instead
/// fails the test rather than holding it open.
async fn startup_refusal(config: &Path) -> String {
    tokio::time::timeout(
        Duration::from_secs(20),
        registry_booking::runtime::serve_from_path(
            config,
            registry_booking::config::DEFAULT_POSTURE,
        ),
    )
    .await
    .expect("startup refuses instead of serving")
    .expect_err("startup refuses")
    .to_string()
}

/// What follows a fix that takes grants away with the object it moves.
const THEN_APPLY: &str =
    "then run `bookingctl apply --runtime-config FILE` to reissue the runtime role's grants";

/// What follows a fix that leaves the runtime role's grants in place.
const THEN_RERUN: &str =
    "then rerun the command that refused, or run `bookingctl plan --runtime-config FILE` to confirm";

/// The fix a weakened split names, then what to run next.
fn names_fix(error: &str, fix: &str, then: &str) -> bool {
    error.contains(&format!("run `{fix}` as a database administrator, {then}"))
}

/// Whether `role` holds `privilege` on the Booking table `table`.
async fn holds(deployment: &Deployment, role: &str, table: &str, privilege: &str) -> bool {
    deployment
        .admin
        .query_one(
            "SELECT has_table_privilege($1::text, format('%I.%I', $2::text, $3::text), $4::text)",
            &[&role, &deployment.schema, &table, &privilege],
        )
        .await
        .expect("the catalog is readable")
        .get(0)
}

#[tokio::test]
async fn a_runtime_role_owning_a_booking_table_is_refused_with_an_exact_owner_fix() {
    let deployment = Deployment::split("activation_owner").await;
    let (runtime_role, migration_role) = (deployment.roles[0].clone(), deployment.roles[1].clone());
    let fix = format!(
        "ALTER TABLE {}.scheduling_supply OWNER TO {migration_role}",
        deployment.schema
    );
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    assert_eq!(
        apply(&config).expect("the package activates")["roleMode"],
        "split"
    );

    // The runtime role comes to own a table apply writes and attaches a
    // deferred trigger that would run as the migration role at commit.
    let schema = deployment.schema.clone();
    deployment
        .admin
        .batch_execute(&format!(
            "ALTER TABLE {schema}.scheduling_supply OWNER TO {runtime_role}"
        ))
        .await
        .unwrap();
    connect(&std::env::var(&deployment.runtime_secret).unwrap())
        .await
        .batch_execute(&format!(
            "CREATE CONSTRAINT TRIGGER planted AFTER UPDATE ON {schema}.scheduling_supply \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW \
             EXECUTE FUNCTION suppress_redundant_updates_trigger()"
        ))
        .await
        .expect("the owning runtime role attaches a trigger");
    let error = startup_refusal(&config).await;
    assert!(names_fix(&error, &fix, THEN_APPLY), "{error}");

    let report = plan(&config);
    assert_eq!(report["effectiveRoleMode"], "single", "{report}");
    assert_eq!(
        report["refusals"][0]["code"], "bookingctl.activation.split-role-weakened",
        "{report}"
    );
    let error = refusal(apply(&config));
    assert!(names_fix(&error, &fix, THEN_APPLY), "{error}");
    assert_eq!(
        deployment.ledger_rows().await,
        1,
        "a weakened split was recorded"
    );

    // Moving the table leaves the trigger the runtime role attached,
    // and apply still refuses, naming it.
    deployment.admin.batch_execute(&fix).await.unwrap();
    let drop_trigger = format!("DROP TRIGGER planted ON {schema}.scheduling_supply");
    let error = refusal(apply(&config));
    assert!(names_fix(&error, &drop_trigger, THEN_RERUN), "{error}");
    assert_eq!(deployment.ledger_rows().await, 1);
    deployment.admin.batch_execute(&drop_trigger).await.unwrap();

    // Membership in a role that owns a Booking table counts the same,
    // one that grants no inherited privilege but still permits SET ROLE too.
    let owner = format!("{runtime_role}_owner");
    deployment
        .admin
        .batch_execute(&format!(
            "CREATE ROLE {owner}; GRANT {owner} TO {runtime_role} WITH INHERIT FALSE, SET TRUE;\
             ALTER TABLE {schema}.scheduling_meta OWNER TO {owner}"
        ))
        .await
        .unwrap();
    let error = refusal(apply(&config));
    assert!(
        names_fix(
            &error,
            &format!("ALTER TABLE {schema}.scheduling_meta OWNER TO {migration_role}"),
            THEN_APPLY
        ),
        "{error}"
    );
    assert_eq!(deployment.ledger_rows().await, 1);

    deployment
        .admin
        .batch_execute(&format!(
            "ALTER TABLE {schema}.scheduling_meta OWNER TO {migration_role}; DROP ROLE {owner}"
        ))
        .await
        .unwrap();
    // Moving ownership back took the runtime role's grants on the table
    // with it, so startup refuses and the active package is not yet served
    // as applied: apply reissues the grants as one more row.
    assert!(!holds(&deployment, &runtime_role, "scheduling_supply", "SELECT").await);
    let error = startup_refusal(&config).await;
    assert!(
        error.contains(&format!(
            "the runtime role {runtime_role} no longer holds every grant `bookingctl apply` issues it; run `bookingctl apply --runtime-config FILE` to reissue them"
        )),
        "{error}"
    );
    let report = plan(&config);
    assert_eq!(report["effectiveRoleMode"], "split", "{report}");
    assert_eq!(report["changesPending"], true, "{report}");
    assert_eq!(
        apply(&config).expect("apply reissues the grants")["roleMode"],
        "split"
    );
    assert_eq!(deployment.ledger_rows().await, 2);
    assert!(holds(&deployment, &runtime_role, "scheduling_supply", "UPDATE").await);
    assert_eq!(plan(&config)["changesPending"], false);
    deployment.drop().await;
}

#[tokio::test]
async fn a_runtime_role_with_create_on_the_schema_is_refused_in_split_mode_naming_revoke_create() {
    let deployment = Deployment::split("activation_create").await;
    let runtime_role = deployment.roles[0].clone();
    let fix = format!(
        "REVOKE CREATE ON SCHEMA {} FROM {runtime_role}",
        deployment.schema
    );
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    let grant = format!(
        "GRANT CREATE ON SCHEMA {} TO {runtime_role}",
        deployment.schema
    );
    deployment.admin.batch_execute(&grant).await.unwrap();

    let error = refusal(apply(&config));
    assert!(names_fix(&error, &fix, THEN_RERUN), "{error}");
    assert_eq!(
        deployment.tables().await,
        0,
        "the refused apply wrote tables"
    );

    deployment
        .admin
        .batch_execute(&format!(
            "REVOKE CREATE ON SCHEMA {} FROM {runtime_role}",
            deployment.schema
        ))
        .await
        .unwrap();
    assert_eq!(
        apply(&config).expect("the package activates")["roleMode"],
        "split"
    );

    deployment.admin.batch_execute(&grant).await.unwrap();
    let error = startup_refusal(&config).await;
    assert!(names_fix(&error, &fix, THEN_RERUN), "{error}");
    assert_eq!(
        deployment.ledger_rows().await,
        1,
        "startup wrote the ledger"
    );

    // Held through PUBLIC, the privilege is revoked from PUBLIC.
    let schema = &deployment.schema;
    deployment
        .admin
        .batch_execute(&format!(
            "REVOKE CREATE ON SCHEMA {schema} FROM {runtime_role};\
             GRANT CREATE ON SCHEMA {schema} TO PUBLIC"
        ))
        .await
        .unwrap();
    let error = refusal(apply(&config));
    assert!(
        names_fix(
            &error,
            &format!("REVOKE CREATE ON SCHEMA {schema} FROM PUBLIC"),
            THEN_RERUN
        ),
        "{error}"
    );
    assert_eq!(deployment.ledger_rows().await, 1);
    deployment.drop().await;
}

#[tokio::test]
async fn a_runtime_role_holding_trigger_on_a_booking_table_is_refused_in_split_mode_naming_revoke_trigger(
) {
    let deployment = Deployment::split("activation_trigger").await;
    let (runtime_role, migration_role) = (deployment.roles[0].clone(), deployment.roles[1].clone());
    let schema = deployment.schema.clone();
    let fix = format!("REVOKE TRIGGER ON {schema}.scheduling_supply FROM {runtime_role}");
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

    // A default privilege would hand the runtime role TRIGGER on every table
    // the first apply creates. Apply does not take it away: it refuses before
    // any migration, naming the default privilege to revoke, since the tables
    // a later refusal would name do not survive its rollback.
    deployment
        .admin
        .batch_execute(&format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             GRANT TRIGGER ON TABLES TO {runtime_role}"
        ))
        .await
        .unwrap();
    let default_fix = format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
         REVOKE TRIGGER ON TABLES FROM {runtime_role}"
    );
    let error = refusal(apply(&config));
    assert!(names_fix(&error, &default_fix, THEN_RERUN), "{error}");
    assert_eq!(
        deployment.tables().await,
        0,
        "a refused apply created tables"
    );
    deployment.admin.batch_execute(&default_fix).await.unwrap();
    assert_eq!(
        apply(&config).expect("the package activates")["roleMode"],
        "split"
    );
    assert!(!holds(&deployment, &runtime_role, "scheduling_supply", "TRIGGER").await);

    // TRIGGER granted afterwards lets the runtime role attach a deferred
    // trigger that runs as the migration role at the next apply's commit.
    deployment
        .admin
        .batch_execute(&format!(
            "GRANT TRIGGER ON {schema}.scheduling_supply TO {runtime_role}"
        ))
        .await
        .unwrap();
    let error = startup_refusal(&config).await;
    assert!(names_fix(&error, &fix, THEN_RERUN), "{error}");
    let report = plan(&config);
    assert_eq!(report["effectiveRoleMode"], "single", "{report}");
    assert_eq!(
        report["refusals"][0]["code"], "bookingctl.activation.split-role-weakened",
        "{report}"
    );
    let error = refusal(apply(&config));
    assert!(names_fix(&error, &fix, THEN_RERUN), "{error}");
    assert_eq!(
        deployment.ledger_rows().await,
        1,
        "a weakened split was recorded"
    );

    deployment.admin.batch_execute(&fix).await.unwrap();
    let report = plan(&config);
    assert_eq!(report["effectiveRoleMode"], "split", "{report}");
    assert_eq!(report["changesPending"], false, "{report}");

    // Held through PUBLIC, the privilege is revoked from PUBLIC.
    deployment
        .admin
        .batch_execute(&format!(
            "GRANT TRIGGER ON {schema}.scheduling_supply TO PUBLIC"
        ))
        .await
        .unwrap();
    let error = refusal(apply(&config));
    assert!(
        names_fix(
            &error,
            &format!("REVOKE TRIGGER ON {schema}.scheduling_supply FROM PUBLIC"),
            THEN_RERUN
        ),
        "{error}"
    );
    assert_eq!(deployment.ledger_rows().await, 1);
    deployment.drop().await;
}

/// Membership in the migration role is its authority, whether it is
/// inherited or only permits `SET ROLE` to it.
#[tokio::test]
async fn a_runtime_role_holding_the_migration_role_is_recorded_as_single() {
    for options in ["", " WITH INHERIT FALSE, SET TRUE"] {
        let deployment = Deployment::split("activation_member").await;
        let (runtime_role, migration_role) =
            (deployment.roles[0].clone(), deployment.roles[1].clone());
        deployment
            .admin
            .batch_execute(&format!(
                "GRANT {migration_role} TO {runtime_role}{options}"
            ))
            .await
            .unwrap();
        let package = deployment.package("package", POLICY);
        let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

        let applied = apply(&config).expect("the package activates");
        assert_eq!(applied["roleMode"], "single", "{options}: {applied}");
        assert!(applied["roleModeStatement"].is_string());
        let report = status(&config);
        assert_eq!(report["history"][0]["roleMode"], "single", "{options}");
        assert_eq!(report["roleMode"], "single", "{options}");
        deployment.drop().await;
    }
}

#[tokio::test]
async fn rotating_the_runtime_role_reapplies_the_active_package() {
    let mut deployment = Deployment::split("activation_rotate").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    apply(&config).expect("the package activates");

    let rotated = format!("booking_rotated_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    deployment
        .admin
        .batch_execute(&format!(
            "CREATE ROLE {rotated} LOGIN PASSWORD '{password}'"
        ))
        .await
        .unwrap();
    deployment.roles.insert(0, rotated.clone());
    std::env::set_var(
        &deployment.runtime_secret,
        scoped_url(
            &with_login(&base_url(), &rotated, &password),
            &deployment.schema,
        ),
    );

    let reapplied = apply(&config).expect("the active package applies for the rotated role");
    assert_eq!(reapplied["applyOrder"], 2);
    assert_eq!(reapplied["roleMode"], "split");
    let report = status(&config);
    assert_eq!(report["history"][1]["runtimeRole"], rotated.as_str());
    let runtime = connect(&std::env::var(&deployment.runtime_secret).unwrap()).await;
    assert!(denied(&runtime, LEDGER_INSERT).await);
    assert_eq!(plan(&config)["changesPending"], false);
    deployment.drop().await;
}

#[tokio::test]
async fn plan_and_status_as_a_rotated_runtime_role_that_cannot_read_the_ledger_name_apply() {
    let mut deployment = Deployment::split("activation_plan_rotated").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    apply(&config).expect("the package activates");

    let rotated = format!("booking_rotated_{}", Uuid::new_v4().simple());
    let password = Uuid::new_v4().simple().to_string();
    deployment
        .admin
        .batch_execute(&format!(
            "CREATE ROLE {rotated} LOGIN PASSWORD '{password}'"
        ))
        .await
        .unwrap();
    deployment.roles.insert(0, rotated.clone());
    std::env::set_var(
        &deployment.runtime_secret,
        scoped_url(
            &with_login(&base_url(), &rotated, &password),
            &deployment.schema,
        ),
    );
    let planned = |config: &Path| {
        let config = config.to_path_buf();
        ctl(move || activation::plan(&config, registry_booking::config::DEFAULT_POSTURE))
    };
    // Status must not read an activated database as empty either.
    let status_refusal = |config: &Path| {
        let config = config.to_path_buf();
        let error =
            ctl(move || activation::status(&config, registry_booking::config::DEFAULT_POSTURE))
                .expect_err("status refuses an unreadable ledger");
        assert!(
            error
                .chain()
                .any(|cause| cause.downcast_ref::<activation::Refusal>().is_some()),
            "{error:#}"
        );
        format!("{error:#}")
    };
    let expected = format!(
        "the Booking runtime role cannot read the activation ledger in schema {}; run `bookingctl apply --runtime-config FILE` to grant the runtime role its privileges, then rerun `bookingctl plan --runtime-config FILE`",
        deployment.schema
    );

    // Without USAGE on the schema the ledger is invisible, which must not
    // read as an empty database.
    let error = planned(&config).expect_err("a role that cannot see the ledger is refused");
    assert!(
        error
            .chain()
            .any(|cause| cause.downcast_ref::<activation::Refusal>().is_some()),
        "{error:#}"
    );
    assert!(format!("{error:#}").ends_with(&expected), "{error:#}");
    let startup = registry_booking::runtime::serve_from_path(
        &config,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses the unreadable ledger before listening");
    assert!(startup.to_string().ends_with(&expected), "{startup}");
    let refused = status_refusal(&config);
    assert!(refused.ends_with(&expected), "{refused}");

    // With USAGE but without SELECT on the ledger tables.
    deployment
        .admin
        .batch_execute(&format!(
            "GRANT USAGE ON SCHEMA {} TO {rotated}",
            deployment.schema
        ))
        .await
        .unwrap();
    let error = planned(&config).expect_err("a role that cannot read the ledger is refused");
    assert!(format!("{error:#}").ends_with(&expected), "{error:#}");
    let startup = registry_booking::runtime::serve_from_path(
        &config,
        registry_booking::config::DEFAULT_POSTURE,
    )
    .await
    .expect_err("startup refuses the unreadable ledger before listening");
    assert!(startup.to_string().ends_with(&expected), "{startup}");
    let refused = status_refusal(&config);
    assert!(refused.ends_with(&expected), "{refused}");

    apply(&config).expect("the active package applies for the rotated role");
    assert_eq!(plan(&config)["changesPending"], false);
    assert!(status(&config)["activePackage"].is_object());
    let repaired = RuntimeConfig::load(&config, registry_booking::config::DEFAULT_POSTURE)
        .expect("the repaired runtime configuration loads");
    let resolver = SecretResolver::new([SecretProvider::Environment], "")
        .expect("the environment secret provider configures");
    let store = PostgresStore::connect_runtime_pooled(
        &repaired.database.as_database_config(),
        repaired.database.pool.as_ref(),
        &resolver,
        repaired.development_witness(),
    )
    .unwrap();
    store
        .ready()
        .await
        .expect("startup readiness recovers after apply");
    drop(store);
    deployment.drop().await;
}

/// An audit sink that accepts its first `lines` lines and refuses every
/// later write.
struct LimitedSink {
    lines: usize,
}

impl std::io::Write for LimitedSink {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        if self.lines == 0 {
            return Err(std::io::Error::other("the test sink refuses this append"));
        }
        self.lines -= buffer
            .iter()
            .filter(|byte| **byte == b'\n')
            .count()
            .min(self.lines);
        Ok(buffer.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn apply_audited_by(config: &Path, lines: usize) -> anyhow::Result<Value> {
    let config = config.to_path_buf();
    ctl(move || {
        activation::apply_with_audit_sink(&config, None, &[], Box::new(LimitedSink { lines }))
    })
}

#[tokio::test]
async fn apply_writes_nothing_when_its_request_audit_entry_is_refused() {
    let deployment = Deployment::single("activation_audit_request").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

    let error = apply_audited_by(&config, 0).expect_err("the unaudited apply refuses");
    assert!(
        format!("{error:#}")
            .starts_with("writing the activation.apply request audit entry; nothing was applied"),
        "{error:#}"
    );
    assert!(error
        .chain()
        .any(|cause| cause.is::<registry_platform_audit::AuditUnavailable>()));
    assert_eq!(deployment.tables().await, 0, "an unaudited apply wrote");
    deployment.drop().await;
}

#[tokio::test]
async fn an_apply_whose_response_audit_entry_is_refused_reports_it_applied_unaudited() {
    let deployment = Deployment::single("activation_audit_response").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());

    let error = apply_audited_by(&config, 1).expect_err("the unaudited response is reported");
    let unaudited = error
        .downcast_ref::<activation::AppliedUnaudited>()
        .expect("the failure says the package was applied unaudited");
    let message = unaudited.to_string();
    assert!(message.contains("was applied as activation"), "{message}");
    assert!(
        message.contains("`bookingctl status --runtime-config FILE`"),
        "{message}"
    );
    assert_eq!(deployment.ledger_rows().await, 1, "the activation stands");
    deployment.drop().await;
}

#[tokio::test]
async fn writer_fences_require_unconditional_triggers_and_unconfigured_functions() {
    async fn assert_refused(config: &Path, runtime_config: &Path) {
        let report = plan(config);
        assert_eq!(
            report["refusals"][0]["code"], "bookingctl.activation.split-role-weakened",
            "{report}"
        );
        let error = apply(config).expect_err("apply refuses an altered writer fence");
        assert!(format!("{error:#}").contains("writer fence"), "{error:#}");
        let error = startup_refusal(runtime_config).await;
        assert!(error.contains("writer fence"), "{error}");
    }
    let deployment = Deployment::split("activation_exact_fences").await;
    let package = deployment.package("package", POLICY);
    let config = deployment.config("runtime.yaml", &package, ConfigOptions::default());
    apply(&config).expect("all migration-owned fences permit split activation");
    let runtime_config = config.clone();
    let package = deployment.package("successor", &successor_policy());
    let config = deployment.config("successor.yaml", &package, ConfigOptions::default());
    let schema = &deployment.schema;
    let clean = plan(&config);
    assert_eq!(clean["refusals"], serde_json::json!([]));

    for (relation, trigger) in [
        (
            "scheduling_claim_allocations",
            "scheduling_claim_allocations_writer_v2",
        ),
        (
            "scheduling_attendance_observations",
            "scheduling_attendance_observations_writer_v1",
        ),
    ] {
        deployment
            .admin
            .batch_execute(&format!(
                "ALTER TABLE {schema}.{relation} DISABLE TRIGGER {trigger}"
            ))
            .await
            .expect("disable a fixture fence");
        assert_refused(&config, &runtime_config).await;
        deployment
            .admin
            .batch_execute(&format!(
                "ALTER TABLE {schema}.{relation} ENABLE TRIGGER {trigger}"
            ))
            .await
            .expect("restore a fixture fence");
    }

    deployment.admin.batch_execute(&format!(
        "ALTER FUNCTION {schema}.scheduling_require_allocation_writer_v2() SET registry_scheduling.allocation_writer TO 'v2'"
    )).await.expect("configure the fixture function to bypass its writer check");
    assert_refused(&config, &runtime_config).await;
    deployment.admin.batch_execute(&format!(
        "ALTER FUNCTION {schema}.scheduling_require_allocation_writer_v2() RESET ALL; \
         DROP TRIGGER scheduling_claim_allocations_writer_v2 ON {schema}.scheduling_claim_allocations; \
         CREATE TRIGGER scheduling_claim_allocations_writer_v2 BEFORE INSERT OR UPDATE OR DELETE \
         ON {schema}.scheduling_claim_allocations FOR EACH ROW WHEN (false) \
         EXECUTE FUNCTION {schema}.scheduling_require_allocation_writer_v2()"
    )).await.expect("install a conditional fixture fence");
    assert_refused(&config, &runtime_config).await;
    deployment.admin.batch_execute(&format!(
        "DROP TRIGGER scheduling_claim_allocations_writer_v2 ON {schema}.scheduling_claim_allocations; \
         CREATE TRIGGER scheduling_claim_allocations_writer_v2 BEFORE INSERT OR UPDATE OF units OR DELETE \
         ON {schema}.scheduling_claim_allocations FOR EACH ROW \
         EXECUTE FUNCTION {schema}.scheduling_require_allocation_writer_v2()"
    )).await.expect("install a column-restricted fixture fence");
    assert_refused(&config, &runtime_config).await;
    assert_eq!(
        deployment.ledger_rows().await,
        1,
        "refused operations never activate"
    );
    deployment.drop().await;
}

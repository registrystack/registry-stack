// SPDX-License-Identifier: Apache-2.0

//! Database-backed activation tests: `notificationsctl plan` previews and
//! `notificationsctl apply` records a package, the runtime serves only the
//! package the shared ledger names active, `package.expectedDigest` pins it,
//! and unchanged template content renders the same bytes when an upgrade adds
//! a later version.
//!
//! Every test runs in its own schema inside the database named by
//! `NOTIFICATIONS_TEST_DATABASE_URL`. A test binary that passes because its
//! database URL is absent is not database verification, so the variable is
//! required: without it every test in this file fails on the spot.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::time::Duration;

use registry_notifications::activation::{
    ActivationChange, ActivationError, ActivationRefusal, ApplyRequest, RefusalCode,
    POSTURE_MISMATCH,
};
use registry_notifications::config::{RuntimeConfig, RuntimeConfigError};
use registry_notifications::package::{load_package, package_inputs, write_package_inputs};
use registry_notifications::runtime::{
    activation_plan, apply_activation, apply_package, migrate_from_path, serve_from_path,
    PackageChange, RuntimeError,
};
use registry_notifications::store::PostgresStore;
use registry_notifications_core::{Package, TemplatePreviewRequest};
use registry_platform_audit::AuditDestination;
use registry_platform_testing::{
    assert_plan_names_refusal, PlanRule, Planned, Refusals, ReservedPort,
};
use serde_json::{json, Value};
use uuid::Uuid;

/// The activation lock key, the ASCII bytes of "messagin".
const LEDGER_LOCK_KEY: i64 = 0x6d65_7373_6167_696e;

/// One isolated schema and the secret reference that reaches it.
struct Isolated {
    schema: String,
    reference: String,
    migration_reference: String,
    admin: tokio_postgres::Client,
}

async fn isolated_schema() -> Isolated {
    let base = std::env::var("NOTIFICATIONS_TEST_DATABASE_URL")
        .expect("NOTIFICATIONS_TEST_DATABASE_URL names a disposable PostgreSQL test server");
    let schema = format!("notifications_{}", Uuid::new_v4().simple());
    let separator = if base.contains('?') { '&' } else { '?' };
    let scoped = format!("{base}{separator}options=-csearch_path%3D{schema}");
    let (admin, connection) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect the notifications test database");
    tokio::spawn(async move {
        connection
            .await
            .expect("the notifications admin connection")
    });
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .expect("an isolated notifications schema");
    let secret_name =
        format!("NOTIFICATIONS_SCHEMA_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&secret_name, &scoped);
    Isolated {
        schema,
        reference: format!("secret:env/{secret_name}"),
        migration_reference: format!("secret:env/{secret_name}"),
        admin,
    }
}

async fn isolated_split_schema() -> (Isolated, String, String) {
    let base = std::env::var("NOTIFICATIONS_TEST_DATABASE_URL")
        .expect("NOTIFICATIONS_TEST_DATABASE_URL names a disposable PostgreSQL test server");
    let suffix = Uuid::new_v4().simple().to_string();
    let schema = format!("notifications_{suffix}");
    let migration_role = format!("msg_migration_{suffix}");
    let runtime_role = format!("msg_runtime_{suffix}");
    let (admin, connection) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .expect("connect the notifications test database");
    tokio::spawn(async move {
        connection
            .await
            .expect("the notifications admin connection")
    });
    admin
        .batch_execute(&format!(
            "CREATE ROLE {migration_role} LOGIN PASSWORD 'notifications-test'; \
         CREATE ROLE {runtime_role} LOGIN PASSWORD 'notifications-test'; \
         CREATE SCHEMA {schema} AUTHORIZATION {migration_role}"
        ))
        .await
        .expect("split Notifications roles and schema");
    let scoped = |role: &str| {
        let mut url = url::Url::parse(&base).expect("the test database URL");
        url.set_username(role).expect("a role in the URL");
        url.set_password(Some("notifications-test"))
            .expect("a password in the URL");
        url.query_pairs_mut()
            .append_pair("options", &format!("-csearch_path={schema}"));
        url.to_string()
    };
    let runtime_name = format!("NOTIFICATIONS_RUNTIME_{}", suffix.to_ascii_uppercase());
    let migration_name = format!("NOTIFICATIONS_MIGRATION_{}", suffix.to_ascii_uppercase());
    std::env::set_var(&runtime_name, scoped(&runtime_role));
    std::env::set_var(&migration_name, scoped(&migration_role));
    (
        Isolated {
            schema,
            reference: format!("secret:env/{runtime_name}"),
            migration_reference: format!("secret:env/{migration_name}"),
            admin,
        },
        migration_role,
        runtime_role,
    )
}

impl Isolated {
    /// Every digest the ledger recorded, oldest first.
    async fn ledger(&self) -> Vec<String> {
        self.admin
            .query(
                &format!(
                    "SELECT package_digest FROM {}.messaging_activations ORDER BY apply_order",
                    self.schema
                ),
                &[],
            )
            .await
            .expect("the package ledger")
            .iter()
            .map(|row| row.get(0))
            .collect()
    }
}

/// A public P-256 key (RFC 7517, appendix A.1); nothing here signs a token.
fn static_jwks() -> String {
    json!({"keys": [{
        "kty": "EC",
        "crv": "P-256",
        "kid": "test-1",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"
    }]})
    .to_string()
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A deployment over a copy of the published starter package.
struct Deployment {
    root: tempfile::TempDir,
    listener: ReservedPort,
    reference: String,
    migration_reference: String,
    package_generation: Cell<u32>,
}

impl Deployment {
    fn new(isolated: &Isolated) -> Self {
        Self::with_references(&isolated.reference, &isolated.migration_reference)
    }

    /// A deployment whose runtime and migration credentials are the given
    /// secret references.
    fn with_references(reference: &str, migration_reference: &str) -> Self {
        let root = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .expect("a runtime directory");
        let starter = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/notifications/examples/starter");
        let project = root.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::copy(
            starter.join("notifications.yaml"),
            project.join("notifications.yaml"),
        )
        .unwrap();
        copy_tree(&starter.join("templates"), &project.join("templates"));
        copy_tree(&starter.join("providers"), &project.join("providers"));
        let deployment = Self {
            root,
            listener: ReservedPort::new(),
            reference: reference.to_owned(),
            migration_reference: migration_reference.to_owned(),
            package_generation: Cell::new(0),
        };
        deployment.install_project();
        deployment.write_runtime(None);
        deployment
    }

    fn project(&self) -> PathBuf {
        self.root.path().join("project")
    }

    fn package(&self) -> PathBuf {
        self.root
            .path()
            .join(format!("package-{}", self.package_generation.get()))
    }

    fn install_project(&self) {
        let inputs = package_inputs(&self.project()).expect("the package inputs");
        let generation = self.package_generation.get() + 1;
        let output = self.root.path().join(format!("package-{generation}"));
        write_package_inputs(&output, &inputs, None).expect("the installed package");
        self.package_generation.set(generation);
    }

    fn runtime_path(&self) -> PathBuf {
        self.root.path().join("runtime.yaml")
    }

    fn write_runtime(&self, expected_digest: Option<&str>) {
        let jwks_name =
            format!("NOTIFICATIONS_JWKS_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
        let audit_name =
            format!("NOTIFICATIONS_AUDIT_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
        std::env::set_var(&jwks_name, static_jwks());
        std::env::set_var(&audit_name, "an-audit-master-secret-of-32-bytes!");
        let mut package = json!({"root": self.package()});
        if let Some(digest) = expected_digest {
            package["expectedDigest"] = json!(digest);
        }
        let runtime = json!({
            "apiVersion": registry_notifications_core::NOTIFICATIONS_RUNTIME_API_VERSION,
            "kind": registry_notifications_core::NOTIFICATIONS_RUNTIME_KIND,
        "identity": {"databaseId": "notifications-test"},
            "package": package,
            "listener": {"bind": self.listener.address().to_string(), "tlsTermination": "development-loopback"},
            "secretProviders": {"environment": {}},
            "database": {
                "runtimeUrlRef": self.reference,
                "migrationUrlRef": self.migration_reference,
                "transport": "loopback-plaintext"
            },
            "authentication": {"oidc": {"issuers": {"main": {
                "issuer": "https://identity.example.test",
                "audience": "urn:example:notifications",
                "jwksSource": {"type": "static", "documentRef": format!("secret:env/{jwks_name}")},
                "allowedClients": ["case-system", "operations-console"]
            }}}},
            "audit": {
                "path": self.root.path().join("audit").join("notifications.jsonl"),
                "retentionDays": 90,
                "hashKeyRef": format!("secret:env/{audit_name}")
            }
        });
        std::fs::write(
            self.runtime_path(),
            serde_norway::to_string(&runtime).unwrap(),
        )
        .unwrap();
    }

    fn config(&self) -> RuntimeConfig {
        RuntimeConfig::load(
            self.runtime_path(),
            registry_notifications::config::DEFAULT_POSTURE,
        )
        .expect("the runtime configuration")
    }

    fn loaded(&self) -> Package {
        load_package(&self.package())
            .expect("the deployment package")
            .package
    }

    /// Ship version 2 of the email template beside version 1, the way an
    /// adopter upgrades a template without touching the version in use.
    fn add_reminder_version_two(&self) {
        let project = self.project();
        let manifest = std::fs::read_to_string(project.join("notifications.yaml")).unwrap();
        let upgraded = manifest.replace(
            "  - id: appointment-reminder\n    version: \"1\"\n",
            "  - id: appointment-reminder\n    version: \"1\"\n  - id: appointment-reminder\n    version: \"2\"\n",
        );
        assert_ne!(
            manifest, upgraded,
            "the starter lists appointment-reminder 1"
        );
        std::fs::write(project.join("notifications.yaml"), upgraded).unwrap();
        let one = project.join("templates/appointment-reminder/1");
        let two = project.join("templates/appointment-reminder/2");
        copy_tree(&one, &two);
        for locale in ["en", "fr"] {
            let text = two.join(locale).join("text.j2");
            let source = std::fs::read_to_string(&text).unwrap();
            std::fs::write(&text, format!("[v2] {source}")).unwrap();
        }
        self.install_project();
        self.write_runtime(None);
    }

    async fn serve_error(&self) -> RuntimeError {
        tokio::time::timeout(
            Duration::from_secs(30),
            serve_from_path(
                self.runtime_path(),
                registry_notifications::config::DEFAULT_POSTURE,
                registry_notifications::dispatch::Transports::new(),
            ),
        )
        .await
        .expect("a refused start returns instead of serving")
        .expect_err("the runtime refuses to serve")
    }
}

fn render(package: &Package, version: &str, locale: &str) -> Value {
    let preview = package
        .preview(
            "appointment-reminder",
            version,
            &TemplatePreviewRequest {
                locale: locale.to_owned(),
                data: json!({"name": "Ada", "day": "2026-10-01", "office": "Central"}),
            },
        )
        .expect("the template renders");
    let mut value = serde_json::to_value(&preview).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .remove("packageDigest")
        .expect("a preview names its package digest");
    value
}

async fn migrated(isolated: &Isolated) -> Deployment {
    let deployment = Deployment::new(isolated);
    migrate_from_path(deployment.runtime_path())
        .await
        .expect("the test schema migrations");
    deployment
}

#[tokio::test]
async fn activation_posture_is_fixed_and_loopback_postgres_works_in_production() {
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let production = registry_notifications::config::DEFAULT_POSTURE;
    let development = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    for (applied, other) in [(production, development), (development, production)] {
        let isolated = isolated_schema().await;
        let deployment = Deployment::new(&isolated);
        let path = deployment.runtime_path();

        let config = RuntimeConfig::load(&path, applied).unwrap();
        let activation = apply_activation(&config, &ApplyRequest::default())
            .await
            .unwrap();
        assert_eq!(activation.activation.posture, applied.posture);
        let status = registry_notifications::runtime::activation_status(&config)
            .await
            .unwrap();
        assert_eq!(status.active.unwrap().posture, applied.posture);
        let other_config = RuntimeConfig::load(&path, other).unwrap();
        for error in [
            activation_plan(&other_config).await.unwrap_err(),
            apply_activation(&other_config, &ApplyRequest::default())
                .await
                .unwrap_err(),
            tokio::time::timeout(
                Duration::from_secs(10),
                serve_from_path(
                    &path,
                    other,
                    registry_notifications::dispatch::Transports::new(),
                ),
            )
            .await
            .expect("startup refuses promptly")
            .unwrap_err(),
        ] {
            assert!(
                matches!(
                    error,
                    RuntimeError::Activation(ActivationError::PostureMismatch { .. })
                ),
                "{error}"
            );
        }
        let post_apply = registry_notifications::runtime::activation_status(&other_config)
            .await
            .unwrap();
        assert_eq!(post_apply.history.len(), 1);
        assert_eq!(post_apply.active.unwrap().posture, applied.posture);

        let audit_path = match config
            .audit
            .destination()
            .unwrap()
            .for_process("notificationsctl")
            .unwrap()
        {
            AuditDestination::File(destination) => destination.path().to_owned(),
            other => panic!("expected a file journal, got {other:?}"),
        };
        let journal = std::fs::read_to_string(audit_path).unwrap();
        let first: Value = serde_json::from_str(journal.lines().next().unwrap()).unwrap();
        assert_eq!(first["posture"], applied.posture.as_str());
    }
}

#[tokio::test]
async fn startup_opens_the_audit_writer_before_serving() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let config = deployment.config();
    apply_package(&config, true).await.expect("apply");

    let app = registry_notifications::runtime::assemble(
        &config,
        registry_notifications::dispatch::Transports::new(),
    )
    .await
    .expect("assemble after opening the audit writer");
    let records: Vec<Value> = std::fs::read_to_string(
        config
            .audit
            .path
            .as_ref()
            .expect("an audit file destination"),
    )
    .expect("the startup journal")
    .lines()
    .map(|line| serde_json::from_str(line).unwrap())
    .collect();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["phase"], "response");
    assert_eq!(
        records[0]["record"]["event"],
        "notifications.runtime.started"
    );
    drop(app);
}

#[tokio::test]
async fn plan_is_read_only_and_apply_records_once_and_is_idempotent() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let digest = deployment.loaded().digest().to_owned();

    let preview = activation_plan(&deployment.config())
        .await
        .expect("activation plan");
    assert_eq!(preview.package_digest, digest);
    assert_eq!(preview.active_digest, None);
    assert_eq!(preview.change, ActivationChange::Activate);
    assert!(isolated.ledger().await.is_empty());
    let operator_audit = match deployment
        .config()
        .audit
        .destination()
        .unwrap()
        .for_process("notificationsctl")
        .unwrap()
    {
        AuditDestination::File(file) => file.path().to_owned(),
        _ => panic!("the test configures a file audit destination"),
    };
    assert!(
        !operator_audit.exists(),
        "a preview does not open or write the operator audit destination"
    );

    let applied = apply_package(&deployment.config(), true)
        .await
        .expect("apply");
    assert_eq!(applied.change, PackageChange::Activate);
    assert!(applied.applied);
    assert_eq!(isolated.ledger().await, std::slice::from_ref(&digest));
    let entries: Vec<Value> = std::fs::read_to_string(&operator_audit)
        .expect("the operator audit destination")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(
        entries[0]["record"]["event"],
        "notifications.package.activation.requested"
    );
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(
        entries[1]["record"]["event"],
        "notifications.package.activation.finished"
    );
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    assert_eq!(entries[1]["record"]["applied"], true);

    let again = apply_package(&deployment.config(), true)
        .await
        .expect("a repeated apply");
    assert_eq!(again.active_digest.as_deref(), Some(digest.as_str()));
    assert_eq!(again.change, PackageChange::None);
    assert!(!again.applied);
    assert_eq!(isolated.ledger().await, [digest]);
    assert_eq!(
        std::fs::read_to_string(operator_audit)
            .unwrap()
            .lines()
            .count(),
        2,
        "an idempotent no-op writes no activation pair"
    );
}

#[tokio::test]
async fn apply_refuses_a_newer_schema_before_activation_and_audits_the_refusal() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    isolated
        .admin
        .execute(
            &format!(
                "INSERT INTO {}.messaging_schema_migrations(version,applied_at) VALUES(199,now())",
                isolated.schema
            ),
            &[],
        )
        .await
        .expect("a schema version from a future release");

    let preview = activation_plan(&deployment.config())
        .await
        .expect("the future schema has an actionable plan refusal");
    assert_eq!(preview.refusals.len(), 1);
    assert_eq!(
        preview.refusals[0].code,
        "notificationsctl.activation.schema-newer"
    );
    assert!(preview.refusals[0].message.contains("version 199"));

    let config = deployment.config();
    let refused = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect_err("apply refuses a future schema");
    match refused {
        RuntimeError::Activation(ActivationError::Refused(refusals)) => {
            assert_eq!(refusals.len(), 1);
            assert_eq!(refusals[0].code, "notificationsctl.activation.schema-newer");
        }
        other => panic!("expected a schema refusal, got {other}"),
    }
    assert!(isolated.ledger().await.is_empty());

    let versions: Vec<i64> = isolated
        .admin
        .query(
            &format!(
                "SELECT version FROM {}.messaging_schema_migrations ORDER BY version",
                isolated.schema
            ),
            &[],
        )
        .await
        .expect("the unchanged schema history")
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(versions, [100, 101, 102, 103, 104, 105, 106, 199]);

    let operator_audit = match config
        .audit
        .destination()
        .unwrap()
        .for_process("notificationsctl")
        .unwrap()
    {
        AuditDestination::File(file) => file.path().to_owned(),
        _ => panic!("the test configures a file audit destination"),
    };
    let entries: Vec<Value> = std::fs::read_to_string(operator_audit)
        .expect("the operator audit destination")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[1]["record"]["outcome"], "refused");
    assert_eq!(
        entries[1]["record"]["refusals"],
        json!(["notificationsctl.activation.schema-newer"])
    );
}

#[tokio::test]
async fn a_pre_1_0_schema_is_refused_by_name_at_plan_apply_and_startup() {
    let isolated = isolated_schema().await;
    let deployment = Deployment::new(&isolated);
    isolated
        .admin
        .batch_execute(&format!(
            "CREATE TABLE {schema}.messaging_schema_migrations (
                 version bigint PRIMARY KEY CHECK (version > 0),
                 applied_at timestamptz NOT NULL
             );
             INSERT INTO {schema}.messaging_schema_migrations(version, applied_at)
                 VALUES (1, now()), (2, now());",
            schema = isolated.schema,
        ))
        .await
        .expect("seed the ledger a pre-1.0 release left");
    let config = deployment.config();

    let preview = activation_plan(&config)
        .await
        .expect("a pre-1.0 schema has an actionable plan refusal");
    assert_eq!(preview.refusals.len(), 1);
    assert_eq!(
        preview.refusals[0].code,
        "notificationsctl.activation.schema-invalid"
    );
    assert!(
        preview.refusals[0]
            .message
            .contains("pre-1.0 schema (versions 1, 2)"),
        "{}",
        preview.refusals[0].message
    );
    assert!(preview.refusals[0].message.contains("fresh database"));

    let refused = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect_err("apply refuses a pre-1.0 schema");
    match refused {
        RuntimeError::Activation(ActivationError::Refused(refusals)) => {
            assert_eq!(refusals.len(), 1);
            assert_eq!(
                refusals[0].code,
                "notificationsctl.activation.schema-invalid"
            );
            assert!(refusals[0].message.contains("pre-1.0 schema"));
        }
        other => panic!("expected a named pre-1.0 refusal, got {other}"),
    }

    let refused = deployment.serve_error().await.to_string();
    assert!(
        refused.contains("pre-1.0 schema (versions 1, 2)") && refused.contains("fresh database"),
        "{refused}"
    );
}

#[tokio::test]
async fn package_plan_ignores_a_refused_audit_destination_and_apply_refuses_before_effect() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let blocked_parent = deployment.root.path().join("audit-parent-is-a-file");
    std::fs::write(&blocked_parent, b"not a directory").unwrap();
    let mut config = deployment.config();
    config.audit.path = Some(blocked_parent.join("audit.jsonl"));

    let preview = activation_plan(&config)
        .await
        .expect("a preview does not open the audit destination");
    assert_eq!(preview.change, ActivationChange::Activate);
    assert!(isolated.ledger().await.is_empty());

    let refused = apply_package(&config, true)
        .await
        .expect_err("an applied activation requires the audit destination");
    assert!(
        matches!(refused, RuntimeError::AuditJournal(_)),
        "{refused}"
    );
    assert!(isolated.ledger().await.is_empty());
}

#[tokio::test]
async fn a_held_audit_file_is_refused_with_what_to_do_and_not_its_path() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let config = deployment.config();
    let companion = config
        .audit
        .destination()
        .unwrap()
        .for_process("notificationsctl")
        .unwrap();
    let _held = registry_platform_audit::AuditWriter::open_without_posture(companion)
        .await
        .unwrap();
    let refused = apply_package(&config, true).await.unwrap_err();
    assert!(matches!(refused, RuntimeError::AuditJournal(_)));
    let refused = refused.to_string();
    assert!(refused.contains("wait for it to finish"), "{refused}");
    assert!(
        !refused.contains("notifications.notificationsctl"),
        "{refused}"
    );
}

#[tokio::test]
async fn concurrent_applies_record_the_package_once() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let config = deployment.config();
    let (first, second) = tokio::join!(apply_package(&config, true), apply_package(&config, true));
    let results = [first, second];
    let recorded = results
        .iter()
        .filter_map(|result| result.as_ref().ok())
        .filter(|apply| apply.applied)
        .count();
    assert_eq!(recorded, 1);
    for error in results.iter().filter_map(|result| result.as_ref().err()) {
        assert!(matches!(error, RuntimeError::AuditJournal(_)), "{error}");
    }
    assert_eq!(isolated.ledger().await.len(), 1);
}

#[tokio::test]
async fn apply_reports_the_active_digest_it_read_under_the_ledger_lock() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let config = deployment.config();
    let concurrent = format!("sha256:{}", "c".repeat(64));
    // Another activation holds the ledger lock and records a package the
    // apply has not seen when it first reads the ledger.
    isolated
        .admin
        .batch_execute(&format!(
            "BEGIN; SELECT pg_advisory_xact_lock({LEDGER_LOCK_KEY}); \
             INSERT INTO {}.messaging_activations \
               (activation_id,apply_order,package_digest,database_id,plan_kind,applied_at,role_mode,posture) \
             VALUES (gen_random_uuid(),1,'{concurrent}','notifications-test','initial',now(),'single','production')",
            isolated.schema
        ))
        .await
        .unwrap();
    let apply = tokio::spawn({
        let config = config.clone();
        async move { apply_activation(&config, &ApplyRequest::default()).await }
    });
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let waiting: i64 = isolated
                .admin
                .query_one(
                    "SELECT count(*) FROM pg_locks \
                      WHERE locktype = 'advisory' AND NOT granted \
                        AND pg_backend_pid() = ANY (pg_blocking_pids(pid))",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if waiting > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the apply waits for the ledger lock this connection holds");
    isolated.admin.batch_execute("COMMIT").await.unwrap();

    let applied = apply.await.unwrap().expect("apply");
    assert!(applied.recorded);
    assert_eq!(
        applied.activation.predecessor_package_digest.as_deref(),
        Some(concurrent.as_str())
    );
    let operator_audit = match config
        .audit
        .destination()
        .unwrap()
        .for_process("notificationsctl")
        .unwrap()
    {
        AuditDestination::File(file) => file.path().to_owned(),
        _ => panic!("the test configures a file audit destination"),
    };
    let finished: Vec<Value> = std::fs::read_to_string(operator_audit)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|entry| entry["phase"] == "response")
        .collect();
    assert_eq!(finished.len(), 1);
    assert_eq!(
        finished[0]["record"]["predecessorPackageDigest"],
        concurrent.as_str()
    );
}

#[tokio::test]
async fn the_runtime_refuses_a_package_the_ledger_does_not_name_active() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let unapplied = deployment.serve_error().await;
    assert!(matches!(
        unapplied,
        RuntimeError::Activation(ActivationError::NotActivated)
    ));

    apply_package(&deployment.config(), true)
        .await
        .expect("apply");
    let applied = deployment.loaded().digest().to_owned();
    deployment.add_reminder_version_two();
    let edited = deployment.loaded().digest().to_owned();
    assert_ne!(applied, edited);
    let mismatch = deployment.serve_error().await;
    assert!(matches!(
        mismatch,
        RuntimeError::Activation(ActivationError::PackageNotActive)
    ));
    assert!(
        !deployment
            .config()
            .audit
            .path
            .as_ref()
            .expect("an audit file destination")
            .exists(),
        "a refused start writes no runtime audit record"
    );
}

#[tokio::test]
async fn a_pinned_digest_must_match_the_package_before_any_ledger_write() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let digest = deployment.loaded().digest().to_owned();

    deployment.write_runtime(Some(&format!("sha256:{}", "0".repeat(64))));
    match RuntimeConfig::load(
        deployment.runtime_path(),
        registry_notifications::config::DEFAULT_POSTURE,
    ) {
        Err(error @ RuntimeConfigError::Package(_)) => {
            assert_eq!(error.pointer(), "/package/expectedDigest");
            assert_eq!(error.code(), "notifications.package.digest-mismatch");
            // The refusal names the digest of the package found, never the
            // pinned value as written.
            let rendered = error.to_string();
            assert!(
                !rendered.contains(&format!("sha256:{}", "0".repeat(64))),
                "{rendered}"
            );
            assert!(rendered.contains(&digest), "{rendered}");
        }
        other => panic!("expected a digest mismatch, got {other:?}"),
    }
    assert!(isolated.ledger().await.is_empty());
    assert!(matches!(
        deployment.serve_error().await,
        RuntimeError::Config(RuntimeConfigError::Package(_))
    ));

    deployment.write_runtime(Some(&digest));
    let applied = apply_package(&deployment.config(), true)
        .await
        .expect("apply under a matching pin");
    assert!(applied.applied);
    assert_eq!(isolated.ledger().await, [digest]);
}

/// Adding version 2 while leaving version 1's content unchanged preserves
/// version 1's rendered bytes, while the ledger keeps both packages in order.
/// Dispatch separately asserts that a message accepted under version 1 keeps
/// its accepted bytes.
#[tokio::test]
async fn a_template_version_renders_the_same_bytes_across_a_package_upgrade() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    apply_package(&deployment.config(), true)
        .await
        .expect("apply the first package");
    let first = deployment.loaded();
    let before = [render(&first, "1", "en"), render(&first, "1", "fr")];

    deployment.add_reminder_version_two();
    let upgrade = apply_package(&deployment.config(), false)
        .await
        .expect("preview the upgrade");
    assert_eq!(upgrade.change, PackageChange::Activate);
    assert_eq!(upgrade.active_digest.as_deref(), Some(first.digest()));
    apply_package(&deployment.config(), true)
        .await
        .expect("apply the upgrade");
    let second = deployment.loaded();
    assert_eq!(
        isolated.ledger().await,
        [first.digest().to_owned(), second.digest().to_owned()]
    );

    let after = [render(&second, "1", "en"), render(&second, "1", "fr")];
    assert_eq!(
        serde_json::to_vec(&before).unwrap(),
        serde_json::to_vec(&after).unwrap()
    );
    let upgraded = render(&second, "2", "en");
    assert!(upgraded["parts"]["text"]
        .as_str()
        .unwrap()
        .starts_with("[v2] Hello Ada"));
    assert_eq!(upgraded["parts"]["subject"], before[0]["parts"]["subject"]);
}

#[tokio::test]
async fn split_role_activation_binds_identity_and_withholds_both_ledgers() {
    let (isolated, _migration_role, runtime_role) = isolated_split_schema().await;
    let deployment = Deployment::new(&isolated);
    let config = deployment.config();
    let applied = apply_activation(
        &config,
        &ApplyRequest {
            operator_reference: Some("change-42".to_owned()),
            backup_references: vec!["snapshot-2026-09-29".to_owned()],
        },
    )
    .await
    .expect("one transactional split-role activation");
    assert_eq!(
        applied.schema_versions_applied,
        [100, 101, 102, 103, 104, 105, 106]
    );
    assert!(applied.recorded);
    assert_eq!(applied.activation.database_id, "notifications-test");
    assert_eq!(applied.activation.role_mode.as_str(), "split");
    assert!(applied
        .activation
        .operator_reference_hash
        .as_deref()
        .is_some_and(|value| value.starts_with("hmac-sha256:")));
    assert_eq!(
        applied.activation.backup_references,
        ["snapshot-2026-09-29"]
    );

    let privilege = isolated.admin.query_one(
        &format!(
            "SELECT has_table_privilege('{runtime_role}', '{schema}.messaging_activations', 'SELECT'), \
                    has_table_privilege('{runtime_role}', '{schema}.messaging_activations', 'INSERT'), \
                    has_table_privilege('{runtime_role}', '{schema}.messaging_schema_migrations', 'INSERT'), \
                    has_table_privilege('{runtime_role}', '{schema}.messaging_messages', 'INSERT')",
            schema = isolated.schema,
        ),
        &[],
    ).await.expect("runtime grants");
    assert_eq!(
        (
            privilege.get(0),
            privilege.get(1),
            privilege.get(2),
            privilege.get(3)
        ),
        (true, false, false, true)
    );

    let secrets = config.secret_resolver().expect("secrets");
    let runtime = PostgresStore::connect_runtime(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
        config.database.pool.as_ref(),
    )
    .expect("runtime store");
    registry_notifications::activation::check_runtime(
        &runtime,
        config.database_id(),
        deployment.loaded().digest(),
        registry_platform_config::Posture::Production,
    )
    .await
    .expect("the activated runtime boundary");
    let wrong_identity = registry_notifications::activation::check_runtime(
        &runtime,
        "another-deployment",
        deployment.loaded().digest(),
        registry_platform_config::Posture::Production,
    )
    .await
    .expect_err("the database identity is exact");
    assert!(matches!(
        wrong_identity,
        ActivationError::DatabaseIdMismatch
    ));

    isolated
        .admin
        .batch_execute(&format!(
            "GRANT INSERT ON {schema}.messaging_activations TO {runtime_role}",
            schema = isolated.schema,
        ))
        .await
        .expect("temporarily widen the runtime role");
    let widened = registry_notifications::activation::check_runtime(
        &runtime,
        config.database_id(),
        deployment.loaded().digest(),
        registry_platform_config::Posture::Production,
    )
    .await
    .expect_err("a widened runtime role is refused");
    assert!(matches!(widened, ActivationError::RoleModeWeakened));

    isolated
        .admin
        .batch_execute(&format!(
            "REVOKE INSERT ON {schema}.messaging_activations FROM {runtime_role}; \
             REVOKE INSERT ON {schema}.messaging_messages FROM {runtime_role}",
            schema = isolated.schema,
        ))
        .await
        .expect("make runtime grants stale");
    let stale = registry_notifications::activation::check_runtime(
        &runtime,
        config.database_id(),
        deployment.loaded().digest(),
        registry_platform_config::Posture::Production,
    )
    .await
    .expect_err("incomplete runtime grants are refused");
    assert!(matches!(stale, ActivationError::GrantsStale));

    isolated
        .admin
        .batch_execute(&format!(
            "REVOKE SELECT ON {schema}.messaging_activations FROM {runtime_role}",
            schema = isolated.schema,
        ))
        .await
        .expect("make the activation ledger unreadable");
    let startup = registry_notifications::activation::check_runtime(
        &runtime,
        config.database_id(),
        deployment.loaded().digest(),
        registry_platform_config::Posture::Production,
    )
    .await
    .expect_err("startup names the unreadable activation ledger");
    assert!(
        matches!(
            startup,
            ActivationError::Store(registry_notifications::store::StoreError::LedgerUnreadable)
        ),
        "{startup:?}"
    );
    assert!(startup
        .to_string()
        .contains("notificationsctl apply --runtime-config FILE"));
    let unreadable = registry_notifications::activation::status(&runtime)
        .await
        .expect_err("status refuses an unreadable ledger");
    match unreadable {
        ActivationError::Refused(refusals) => assert_eq!(
            refusals[0].code,
            "notificationsctl.activation.ledger-unreadable"
        ),
        other => panic!("expected a ledger refusal, got {other}"),
    }
}

#[tokio::test]
async fn startup_names_unreadable_schema_before_reading_migrations() {
    let (isolated, _migration_role, runtime_role) = isolated_split_schema().await;
    let deployment = Deployment::new(&isolated);
    let config = deployment.config();
    apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("split-role apply");
    let runtime = PostgresStore::connect_runtime(
        &config.database.as_database_config(),
        &config.secret_resolver().unwrap(),
        config.development_witness(),
        config.database.pool.as_ref(),
    )
    .expect("runtime store");
    for denial in [
        format!("REVOKE USAGE ON SCHEMA {} FROM {runtime_role}", isolated.schema),
        format!("GRANT USAGE ON SCHEMA {schema} TO {runtime_role}; REVOKE SELECT ON {schema}.messaging_schema_migrations FROM {runtime_role}", schema = isolated.schema),
    ] {
        isolated
            .admin
            .batch_execute(&denial)
            .await
            .expect("remove runtime ledger access");
        let error = registry_notifications::activation::check_runtime(
            &runtime,
            config.database_id(),
            deployment.loaded().digest(),
            registry_platform_config::Posture::Production,
        )
        .await
        .expect_err("startup refuses unreadable ledger");
        assert!(
            matches!(
                error,
                ActivationError::Store(registry_notifications::store::StoreError::LedgerUnreadable)
            ),
            "{error:?}"
        );
        assert!(error
            .to_string()
            .contains("notificationsctl apply --runtime-config FILE"));
    }
    apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("apply restores grants");
    registry_notifications::activation::check_runtime(
        &runtime,
        config.database_id(),
        deployment.loaded().digest(),
        registry_platform_config::Posture::Production,
    )
    .await
    .expect("startup recovers after grant repair");
}

/// Every entry the operator process wrote to its audit destination.
fn operator_audit_entries(config: &RuntimeConfig) -> Vec<Value> {
    let path = match config
        .audit
        .destination()
        .unwrap()
        .for_process("notificationsctl")
        .unwrap()
    {
        AuditDestination::File(file) => file.path().to_owned(),
        _ => panic!("the test configures a file audit destination"),
    };
    std::fs::read_to_string(path)
        .expect("the operator audit destination")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test]
async fn reapplying_the_active_package_over_stale_grants_records_the_repair() {
    let (isolated, _migration_role, runtime_role) = isolated_split_schema().await;
    let deployment = Deployment::new(&isolated);
    let config = deployment.config();
    let first = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("the initial split-role activation");
    assert!(first.recorded);

    isolated
        .admin
        .batch_execute(&format!(
            "REVOKE INSERT ON {schema}.messaging_messages FROM {runtime_role}",
            schema = isolated.schema,
        ))
        .await
        .expect("make runtime grants stale");
    let preview = activation_plan(&config)
        .await
        .expect("a plan over stale grants");
    assert_eq!(preview.change, ActivationChange::Activate);
    assert!(!preview.applies_unattended);
    assert_eq!(
        preview
            .unattended_reasons
            .iter()
            .map(|reason| (reason.code, reason.path))
            .collect::<Vec<_>>(),
        [("notifications.unattended.grants-stale", "grantsCurrent")]
    );
    assert_eq!(preview.grants_current, Some(false));

    let repaired = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("a reapply restores the runtime grants");
    assert!(
        repaired.recorded,
        "restoring stale grants is a change the ledger records"
    );
    assert_ne!(
        repaired.activation.activation_id,
        first.activation.activation_id
    );
    assert_eq!(
        repaired.activation.predecessor_package_digest.as_deref(),
        Some(deployment.loaded().digest())
    );
    let digest = deployment.loaded().digest().to_owned();
    assert_eq!(isolated.ledger().await, [digest.clone(), digest.clone()]);

    let entries = operator_audit_entries(&config);
    assert_eq!(entries.len(), 4);
    assert_eq!(
        entries[2]["record"]["event"],
        "notifications.package.activation.requested"
    );
    assert_eq!(
        entries[3]["record"]["event"],
        "notifications.package.activation.finished"
    );
    assert_eq!(entries[3]["record"]["outcome"], "applied");
    assert_eq!(entries[3]["record"]["applied"], true);
    assert_eq!(
        entries[3]["record"]["activationId"],
        entries[2]["record"]["activationId"]
    );

    let secrets = config.secret_resolver().expect("secrets");
    let runtime = PostgresStore::connect_runtime(
        &config.database.as_database_config(),
        &secrets,
        config.development_witness(),
        config.database.pool.as_ref(),
    )
    .expect("runtime store");
    registry_notifications::activation::check_runtime(
        &runtime,
        config.database_id(),
        &digest,
        registry_platform_config::Posture::Production,
    )
    .await
    .expect("the repaired runtime boundary");
    let settled = activation_plan(&config).await.expect("a settled plan");
    assert_eq!(settled.change, ActivationChange::None);
    assert!(settled.applies_unattended);
    assert!(settled.unattended_reasons.is_empty());
}

fn reason_codes(plan: &registry_notifications::activation::ActivationPlan) -> Vec<(&str, &str)> {
    plan.unattended_reasons
        .iter()
        .map(|reason| (reason.code, reason.path))
        .collect()
}

/// A single-role activation whose runtime credential is a split role that
/// already holds its grants is a role-mode change apply records, so the
/// plan names it instead of answering that nothing needs applying.
#[tokio::test]
async fn a_move_to_split_roles_over_current_grants_is_a_change_the_plan_names() {
    let (isolated, _migration_role, _runtime_role) = isolated_split_schema().await;
    let split = Deployment::new(&isolated);
    let single =
        Deployment::with_references(&isolated.migration_reference, &isolated.migration_reference);
    assert_eq!(split.loaded().digest(), single.loaded().digest());
    let first = apply_activation(&split.config(), &ApplyRequest::default())
        .await
        .expect("the initial split-role activation");
    assert_eq!(first.activation.role_mode.as_str(), "split");
    let moved = apply_activation(&single.config(), &ApplyRequest::default())
        .await
        .expect("a single-role activation of the same package");
    assert!(moved.recorded);
    assert_eq!(moved.activation.role_mode.as_str(), "single");

    let preview = activation_plan(&split.config())
        .await
        .expect("a plan with the split runtime credential");
    assert_eq!(
        preview.runtime_role_mode.map(|mode| mode.as_str()),
        Some("split")
    );
    assert_eq!(preview.grants_current, Some(true));
    assert_eq!(preview.change, ActivationChange::Activate);
    assert!(!preview.applies_unattended);
    assert_eq!(
        reason_codes(&preview),
        [(
            "notifications.unattended.role-mode-change",
            "runtimeRoleMode"
        )]
    );

    let applied = apply_activation(&split.config(), &ApplyRequest::default())
        .await
        .expect("the split-role activation");
    assert!(applied.recorded, "apply records the role-mode change");
    assert_eq!(applied.activation.role_mode.as_str(), "split");
    let settled = activation_plan(&split.config())
        .await
        .expect("a settled plan");
    assert_eq!(settled.change, ActivationChange::None);
    assert!(settled.applies_unattended);
}

/// Apply refuses a split runtime role that a default privilege of the
/// migration role grants TRIGGER on tables it creates, so the plan does too.
#[tokio::test]
async fn a_default_trigger_grant_to_the_runtime_role_is_refused_at_plan_as_at_apply() {
    let (isolated, migration_role, runtime_role) = isolated_split_schema().await;
    let deployment = Deployment::new(&isolated);
    let config = deployment.config();
    apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("the initial split-role activation");
    isolated
        .admin
        .batch_execute(&format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             GRANT TRIGGER ON TABLES TO {runtime_role}",
            schema = isolated.schema,
        ))
        .await
        .expect("a default TRIGGER grant to the runtime role");

    let preview = activation_plan(&config)
        .await
        .expect("a plan over a default TRIGGER grant");
    assert_eq!(preview.change, ActivationChange::Activate);
    assert!(!preview.applies_unattended);
    let refusal = preview
        .refusals
        .iter()
        .find(|refusal| refusal.code == "notificationsctl.activation.role-mode-weakened")
        .expect("the plan names apply's refusal");
    assert!(
        refusal.message.contains("ALTER DEFAULT PRIVILEGES"),
        "{}",
        refusal.message
    );
    assert_eq!(
        reason_codes(&preview),
        [("notifications.unattended.apply-refused", "refusals")]
    );

    let refused = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect_err("apply refuses the default TRIGGER grant");
    match refused {
        RuntimeError::Activation(ActivationError::Refused(refusals)) => assert_eq!(
            refusals[0].code,
            "notificationsctl.activation.role-mode-weakened"
        ),
        other => panic!("expected a role-boundary refusal, got {other}"),
    }
}

/// Over a settled split-role activation, `grant` gives the runtime role a
/// default TRIGGER privilege of the migration role. The plan must refuse it
/// with the `correction` apply names, and answer unattended once the
/// correction runs. `cleanup` runs before any assertion, so a failing case
/// leaves no default privilege or role behind for its neighbours.
async fn a_default_trigger_grant_is_refused_at_plan_and_cleared_by_its_correction(
    isolated: &Isolated,
    migration_role: &str,
    grant: &str,
    correction: &str,
    cleanup: &str,
) {
    let deployment = Deployment::new(isolated);
    let config = deployment.config();
    apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("the initial split-role activation");
    let granted = isolated.admin.batch_execute(grant).await;
    let preview = activation_plan(&config).await;
    let refused = apply_activation(&config, &ApplyRequest::default()).await;
    let corrected = isolated.admin.batch_execute(correction).await;
    let settled = activation_plan(&config).await;
    let cleaned = isolated.admin.batch_execute(cleanup).await;
    let leftover = isolated
        .admin
        .query_one(
            "SELECT count(*) FROM pg_default_acl d JOIN pg_roles r ON r.oid=d.defaclrole \
             WHERE r.rolname=$1",
            &[&migration_role],
        )
        .await
        .map(|row| row.get::<_, i64>(0));

    granted.expect("a default TRIGGER grant");
    corrected.expect("the correction the plan names");
    cleaned.expect("remove the default privilege");
    assert_eq!(
        leftover.expect("count the migration role's default privileges"),
        0,
        "{grant}: a default privilege outlived the case"
    );

    let preview = preview.expect("a plan over a default TRIGGER grant");
    assert_eq!(preview.change, ActivationChange::Activate, "{grant}");
    assert!(!preview.applies_unattended, "{grant}");
    let refusal = preview
        .refusals
        .iter()
        .find(|refusal| refusal.code == "notificationsctl.activation.role-mode-weakened")
        .unwrap_or_else(|| panic!("{grant}: the plan names apply's refusal"));
    assert!(refusal.message.contains(correction), "{}", refusal.message);
    assert_eq!(
        reason_codes(&preview),
        [("notifications.unattended.apply-refused", "refusals")],
        "{grant}"
    );

    let message = role_mode_weakened(refused.expect_err("apply refuses the default TRIGGER grant"));
    assert!(message.contains(correction), "{message}");

    let settled = settled.expect("a plan after the correction");
    assert!(settled.refusals.is_empty(), "{:?}", settled.refusals);
    assert_eq!(settled.change, ActivationChange::None, "{grant}");
    assert!(
        settled.applies_unattended,
        "{:?}",
        settled.unattended_reasons
    );
}

/// A database-wide default privilege, with no `IN SCHEMA`, reaches the tables
/// the migration role creates in the Notifications schema as well. Apply refuses
/// it, so the plan does too. The migration role is this case's own, so the
/// database-wide privilege touches no other test's tables.
#[tokio::test]
async fn a_database_wide_default_trigger_grant_is_refused_at_plan_as_at_apply() {
    let (isolated, migration_role, runtime_role) = isolated_split_schema().await;
    a_default_trigger_grant_is_refused_at_plan_and_cleared_by_its_correction(
        &isolated,
        &migration_role,
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} \
             GRANT TRIGGER ON TABLES TO {runtime_role}"
        ),
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} \
             REVOKE TRIGGER ON TABLES FROM {runtime_role}"
        ),
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} \
             REVOKE ALL ON TABLES FROM {runtime_role}"
        ),
    )
    .await;
}

/// A default TRIGGER privilege granted to `PUBLIC` reaches every role,
/// the runtime role among them. Apply refuses it, so the plan does too.
#[tokio::test]
async fn a_default_trigger_grant_to_public_is_refused_at_plan_as_at_apply() {
    let (isolated, migration_role, _runtime_role) = isolated_split_schema().await;
    let schema = isolated.schema.clone();
    a_default_trigger_grant_is_refused_at_plan_and_cleared_by_its_correction(
        &isolated,
        &migration_role,
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             GRANT TRIGGER ON TABLES TO PUBLIC"
        ),
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             REVOKE TRIGGER ON TABLES FROM PUBLIC"
        ),
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             REVOKE ALL ON TABLES FROM PUBLIC"
        ),
    )
    .await;
}

/// A default TRIGGER privilege granted to a group role reaches the runtime
/// role through its membership. Apply refuses it, so the plan does too.
#[tokio::test]
async fn a_default_trigger_grant_to_a_group_of_the_runtime_role_is_refused_at_plan_as_at_apply() {
    let (isolated, migration_role, runtime_role) = isolated_split_schema().await;
    let schema = isolated.schema.clone();
    let group_role = format!("msg_group_{}", Uuid::new_v4().simple());
    a_default_trigger_grant_is_refused_at_plan_and_cleared_by_its_correction(
        &isolated,
        &migration_role,
        &format!(
            "CREATE ROLE {group_role} NOLOGIN; \
             GRANT {group_role} TO {runtime_role}; \
             ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             GRANT TRIGGER ON TABLES TO {group_role}"
        ),
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             REVOKE TRIGGER ON TABLES FROM {group_role}"
        ),
        &format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             REVOKE ALL ON TABLES FROM {group_role}; \
             DROP ROLE {group_role}"
        ),
    )
    .await;
}

/// A single-role activation whose runtime credential then names the
/// separate runtime role, which still holds the grants an earlier split
/// apply issued it. Returns the deployment that uses that credential.
async fn single_activation_with_a_separate_runtime(isolated: &Isolated) -> Deployment {
    let split = Deployment::new(isolated);
    let single =
        Deployment::with_references(&isolated.migration_reference, &isolated.migration_reference);
    apply_activation(&split.config(), &ApplyRequest::default())
        .await
        .expect("the initial split-role activation");
    let recorded = apply_activation(&single.config(), &ApplyRequest::default())
        .await
        .expect("a single-role activation of the same package");
    assert_eq!(recorded.activation.role_mode.as_str(), "single");
    split
}

/// The role-boundary refusal apply returned.
fn role_mode_weakened(error: RuntimeError) -> String {
    match error {
        RuntimeError::Activation(ActivationError::Refused(refusals)) => {
            assert_eq!(
                refusals[0].code,
                "notificationsctl.activation.role-mode-weakened"
            );
            refusals[0].message.clone()
        }
        other => panic!("expected a role-boundary refusal, got {other}"),
    }
}

/// The codes a plan or an apply refused with.
fn refused_with(outcome: Result<Vec<ActivationRefusal>, RuntimeError>) -> Refusals {
    let found = match outcome {
        Ok(found) | Err(RuntimeError::Activation(ActivationError::Refused(found))) => found,
        Err(RuntimeError::Activation(ActivationError::PostureMismatch { .. })) => {
            return Refusals::from([POSTURE_MISMATCH.to_owned()])
        }
        Err(error) => panic!("neither an answer nor a refusal: {error}"),
    };
    found
        .iter()
        .map(|refusal| refusal.code.to_owned())
        .collect()
}

/// Every refusal of apply is one the plan names on the same database, so an
/// operator who read a clean plan is not refused by apply. The match has no
/// wildcard: a new refusal does not compile until it is tried here.
#[tokio::test]
async fn a_plan_names_every_refusal_of_apply() {
    for code in RefusalCode::ALL {
        // Each statement is one way to raise the code.
        let (rule, statements): (PlanRule, &[&str]) = match code {
            RefusalCode::SchemaNewer => (
                PlanRule::BothRefuse,
                &["INSERT INTO {schema}.messaging_schema_migrations(version, applied_at) VALUES (999999, now())"],
            ),
            RefusalCode::SchemaInvalid => (
                PlanRule::BothRefuse,
                &["INSERT INTO {schema}.messaging_schema_migrations(version, applied_at) VALUES (1, now())"],
            ),
            RefusalCode::PostureMismatch => (
                PlanRule::BothRefuse,
                &["ALTER TABLE {schema}.messaging_activations DISABLE TRIGGER USER; \
                   UPDATE {schema}.messaging_activations SET posture='development'; \
                   ALTER TABLE {schema}.messaging_activations ENABLE TRIGGER USER"],
            ),
            RefusalCode::DatabaseIdMismatch => (
                PlanRule::BothRefuse,
                &["ALTER TABLE {schema}.messaging_activations DISABLE TRIGGER USER; \
                   UPDATE {schema}.messaging_activations SET database_id='another'; \
                   ALTER TABLE {schema}.messaging_activations ENABLE TRIGGER USER"],
            ),
            RefusalCode::RoleModeWeakened => (
                PlanRule::BothRefuse,
                &[
                    "GRANT CREATE ON SCHEMA {schema} TO {runtime}",
                    "GRANT TRIGGER ON {schema}.messaging_messages TO {runtime}",
                    "ALTER TABLE {schema}.messaging_messages OWNER TO {runtime}",
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {migration} IN SCHEMA {schema} \
                     GRANT TRIGGER ON TABLES TO {runtime}",
                    "ALTER DEFAULT PRIVILEGES FOR ROLE {migration} GRANT TRIGGER ON TABLES TO PUBLIC",
                ],
            ),
            RefusalCode::LedgerUnreadable => (
                PlanRule::ApplyRepairs,
                &["REVOKE SELECT ON {schema}.messaging_activations FROM {runtime}"],
            ),
            RefusalCode::GrantsStale => (
                PlanRule::ApplyRepairs,
                &["REVOKE SELECT ON {schema}.messaging_messages FROM {runtime}"],
            ),
            // About the arguments of apply, which a plan does not take.
            RefusalCode::InvalidReference => continue,
        };
        for statement in statements {
            let (isolated, migration_role, runtime_role) = isolated_split_schema().await;
            let deployment = Deployment::new(&isolated);
            let config = deployment.config();
            apply_activation(&config, &ApplyRequest::default())
                .await
                .expect("the split-role activation");
            let statement = statement
                .replace("{schema}", &isolated.schema)
                .replace("{migration}", &migration_role)
                .replace("{runtime}", &runtime_role);
            isolated
                .admin
                .batch_execute(&statement)
                .await
                .expect("the changed database");
            let plan = activation_plan(&config).await.map(|plan| plan.refusals);
            let apply = apply_activation(&config, &ApplyRequest::default())
                .await
                .map(|_| Vec::new());
            println!("{} after {statement:?}", code.as_str());
            let answered = Planned {
                plan: refused_with(plan),
                apply: refused_with(apply),
            };
            assert_plan_names_refusal(code.as_str(), rule, &answered);
        }
    }
}

/// A separate runtime role that holds CREATE on the schema or TRIGGER on a
/// Notifications table is observed single-role, as a single-role activation
/// records, yet apply refuses that authority. The plan refuses it too and
/// names the same correction.
#[tokio::test]
async fn stray_authority_of_a_separate_runtime_role_is_refused_at_plan_as_at_apply() {
    let (isolated, _migration_role, runtime_role) = isolated_split_schema().await;
    let deployment = single_activation_with_a_separate_runtime(&isolated).await;
    let config = deployment.config();
    let schema = &isolated.schema;
    for (grant, revoke) in [
        (
            format!("GRANT CREATE ON SCHEMA {schema} TO {runtime_role}"),
            format!("REVOKE CREATE ON SCHEMA {schema} FROM {runtime_role}"),
        ),
        (
            format!("GRANT TRIGGER ON {schema}.messaging_messages TO {runtime_role}"),
            format!("REVOKE TRIGGER ON {schema}.messaging_messages FROM {runtime_role}"),
        ),
    ] {
        isolated
            .admin
            .batch_execute(&grant)
            .await
            .expect("give the runtime role stray authority");
        let preview = activation_plan(&config)
            .await
            .expect("a plan over stray authority");
        assert_eq!(
            preview.runtime_role_mode.map(|mode| mode.as_str()),
            Some("single"),
            "{grant}"
        );
        assert!(!preview.applies_unattended, "{grant}");
        assert_eq!(preview.change, ActivationChange::Activate, "{grant}");
        let refusal = preview
            .refusals
            .iter()
            .find(|refusal| refusal.code == "notificationsctl.activation.role-mode-weakened")
            .unwrap_or_else(|| panic!("{grant}: the plan names apply's refusal"));
        assert!(refusal.message.contains(&revoke), "{}", refusal.message);
        assert!(
            reason_codes(&preview)
                .contains(&("notifications.unattended.apply-refused", "refusals")),
            "{grant}"
        );

        let refused = apply_activation(&config, &ApplyRequest::default())
            .await
            .expect_err("apply refuses the stray authority");
        let message = role_mode_weakened(refused);
        assert!(message.contains(&revoke), "{message}");
        isolated
            .admin
            .batch_execute(&revoke)
            .await
            .expect("take the stray authority back");
    }
}

/// A separate runtime role with direct ledger writes over a single-role
/// activation is observed single-role, yet apply refuses a default TRIGGER
/// privilege the migration role grants it. The plan refuses it too.
#[tokio::test]
async fn a_default_trigger_grant_to_a_single_role_runtime_is_refused_at_plan_as_at_apply() {
    let (isolated, migration_role, runtime_role) = isolated_split_schema().await;
    let deployment = single_activation_with_a_separate_runtime(&isolated).await;
    let config = deployment.config();
    let schema = &isolated.schema;
    isolated
        .admin
        .batch_execute(&format!(
            "GRANT INSERT ON {schema}.messaging_activations TO {runtime_role}; \
             ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             GRANT TRIGGER ON TABLES TO {runtime_role}"
        ))
        .await
        .expect("ledger writes and a default TRIGGER grant to the runtime role");
    let correction = format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
         REVOKE TRIGGER ON TABLES FROM {runtime_role}"
    );

    let preview = activation_plan(&config)
        .await
        .expect("a plan over a default TRIGGER grant");
    assert_eq!(
        preview.runtime_role_mode.map(|mode| mode.as_str()),
        Some("single")
    );
    assert!(!preview.applies_unattended);
    let refusal = preview
        .refusals
        .iter()
        .find(|refusal| refusal.code == "notificationsctl.activation.role-mode-weakened")
        .expect("the plan names apply's refusal");
    assert!(refusal.message.contains(&correction), "{}", refusal.message);

    let refused = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect_err("apply refuses the default TRIGGER grant");
    let message = role_mode_weakened(refused);
    assert!(message.contains(&correction), "{message}");
}

/// A single-role connection is the ledger's owner, the migration role, and
/// that role's own default privileges list TRIGGER for it. That is no stray
/// authority: the plan answers that nothing needs applying, and apply
/// records nothing.
#[tokio::test]
async fn the_migration_role_s_own_default_trigger_privilege_refuses_no_single_role_plan() {
    let (isolated, migration_role, _runtime_role) = isolated_split_schema().await;
    let single =
        Deployment::with_references(&isolated.migration_reference, &isolated.migration_reference);
    let config = single.config();
    apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("the initial single-role activation");
    isolated
        .admin
        .batch_execute(&format!(
            "ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} GRANT SELECT ON TABLES TO PUBLIC; \
             ALTER DEFAULT PRIVILEGES FOR ROLE {migration_role} IN SCHEMA {schema} \
             GRANT TRIGGER ON TABLES TO {migration_role}",
            schema = isolated.schema,
        ))
        .await
        .expect("default privileges that list TRIGGER for the migration role");

    let preview = activation_plan(&config).await.expect("a single-role plan");
    assert!(preview.refusals.is_empty(), "{:?}", preview.refusals);
    assert_eq!(preview.change, ActivationChange::None);
    assert!(
        preview.applies_unattended,
        "{:?}",
        preview.unattended_reasons
    );
    let again = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("a repeated single-role activation");
    assert!(!again.recorded);
}

/// A separate runtime role observed single-role over a single-role
/// activation is never nothing to apply: apply reissues its grants, then
/// refuses the authority it keeps, as membership in the migration role, or
/// records the split-role mode once the grants take a ledger write away.
#[tokio::test]
async fn a_separate_runtime_role_with_ledger_authority_is_a_change_the_plan_names() {
    let (isolated, migration_role, runtime_role) = isolated_split_schema().await;
    let deployment = single_activation_with_a_separate_runtime(&isolated).await;
    let config = deployment.config();
    let schema = &isolated.schema;

    isolated
        .admin
        .batch_execute(&format!("GRANT {migration_role} TO {runtime_role}"))
        .await
        .expect("make the runtime role a member of the migration role");
    let preview = activation_plan(&config)
        .await
        .expect("a plan as a member of the migration role");
    assert_eq!(
        preview.runtime_role_mode.map(|mode| mode.as_str()),
        Some("single")
    );
    assert!(!preview.applies_unattended);
    assert!(
        reason_codes(&preview).contains(&(
            "notifications.unattended.runtime-role-authority",
            "runtimeRoleMode"
        )),
        "{:?}",
        preview.unattended_reasons
    );
    role_mode_weakened(
        apply_activation(&config, &ApplyRequest::default())
            .await
            .expect_err("apply refuses a member of the migration role"),
    );
    isolated
        .admin
        .batch_execute(&format!("REVOKE {migration_role} FROM {runtime_role}"))
        .await
        .expect("take the membership back");

    isolated
        .admin
        .batch_execute(&format!(
            "GRANT INSERT ON {schema}.messaging_activations TO {runtime_role}"
        ))
        .await
        .expect("give the runtime role a ledger write");
    let preview = activation_plan(&config)
        .await
        .expect("a plan over a ledger write");
    assert_eq!(preview.change, ActivationChange::Activate);
    assert!(!preview.applies_unattended);
    assert_eq!(
        reason_codes(&preview),
        [(
            "notifications.unattended.runtime-role-authority",
            "runtimeRoleMode"
        )]
    );
    let applied = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("apply takes the ledger write away");
    assert!(applied.recorded, "apply records the role-mode change");
    assert_eq!(applied.activation.role_mode.as_str(), "split");
    let settled = activation_plan(&config).await.expect("a settled plan");
    assert!(
        settled.applies_unattended,
        "{:?}",
        settled.unattended_reasons
    );
}

#[tokio::test]
async fn an_unchanged_apply_answers_its_own_request_and_names_the_active_activation() {
    let isolated = isolated_schema().await;
    let deployment = migrated(&isolated).await;
    let config = deployment.config();
    let first = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("the initial activation");
    assert!(first.recorded);

    let again = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect("a repeated activation");
    assert!(!again.recorded);
    assert_eq!(
        again.activation.activation_id,
        first.activation.activation_id
    );

    let entries = operator_audit_entries(&config);
    assert_eq!(entries.len(), 4);
    let (requested, finished) = (&entries[2], &entries[3]);
    assert_eq!(
        requested["record"]["event"],
        "notifications.package.activation.requested"
    );
    assert_eq!(finished["record"]["outcome"], "unchanged");
    assert_eq!(requested["correlation"], finished["correlation"]);
    assert_eq!(
        finished["record"]["activationId"], requested["record"]["activationId"],
        "the response answers the activation id its request announced"
    );
    assert_ne!(
        finished["record"]["activationId"],
        json!(first.activation.activation_id)
    );
    assert_eq!(
        finished["record"]["activeActivationId"],
        json!(first.activation.activation_id)
    );
}

#[tokio::test]
async fn a_post_migration_role_refusal_rolls_back_the_whole_activation_and_is_audited() {
    let (isolated, _migration_role, runtime_role) = isolated_split_schema().await;
    isolated
        .admin
        .batch_execute(&format!("ALTER ROLE {runtime_role} SUPERUSER"))
        .await
        .expect("make the runtime role too powerful");
    let deployment = Deployment::new(&isolated);
    let config = deployment.config();

    let refused = apply_activation(&config, &ApplyRequest::default())
        .await
        .expect_err("activation refuses a runtime superuser after checking its effective grants");
    match refused {
        RuntimeError::Activation(ActivationError::Refused(refusals)) => assert_eq!(
            refusals[0].code,
            "notificationsctl.activation.role-mode-weakened"
        ),
        other => panic!("expected a role-boundary refusal, got {other}"),
    }

    let row = isolated
        .admin
        .query_one(
            &format!(
                "SELECT to_regclass('{schema}.messaging_schema_migrations')::text, \
                        to_regclass('{schema}.messaging_activations')::text",
                schema = isolated.schema,
            ),
            &[],
        )
        .await
        .expect("inspect the rolled-back schema");
    assert_eq!(row.get::<_, Option<String>>(0), None);
    assert_eq!(row.get::<_, Option<String>>(1), None);

    let operator_audit = match config
        .audit
        .destination()
        .unwrap()
        .for_process("notificationsctl")
        .unwrap()
    {
        AuditDestination::File(file) => file.path().to_owned(),
        _ => panic!("the test configures a file audit destination"),
    };
    let entries: Vec<Value> = std::fs::read_to_string(operator_audit)
        .expect("the operator audit destination")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[1]["record"]["outcome"], "refused");
}

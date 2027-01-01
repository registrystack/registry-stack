// SPDX-License-Identifier: Apache-2.0

//! Shared real-binary `bregctl` PostgreSQL harness for maintenance CLI proofs.
//!
//! Publishes and activates a real package against an isolated [`TestDatabase`],
//! writes owner-only runtime configuration and secret files in a canonicalized
//! private temporary directory, and runs `BREG_TEST_BREGCTL_BINARY` with a
//! cleared environment and private output captures.

use std::ffi::OsStr;
use std::fs;
use std::io::{Read as _, Seek as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use registry_breg::audit::RegistryAudit;
use registry_breg::package::{
    prepare_package, PackageBuildRequest, PackageMigrationPlanInput, PackageSourceFile,
    FIXTURE_JOURNEYS_PATH,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_with_posture_for_test, install_compiled_schema,
    managed_schema_fingerprint, ExpectedManagedCatalog, ExpectedRegistryIdentity,
    RegistryStateTestIdentity, SqlIdentifier,
};
use registry_breg::runtime_config::load_runtime_config;
use registry_breg::CompiledRegistry;
use registry_platform_audit::AuditEntry;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use serde_json::{json, Value};
use url::Url;

use super::postgres_harness::TestDatabase;

#[allow(dead_code)] // Each maintenance CLI test target asserts its own preview notice.
pub const IRREVERSIBLE_ERASURE_PREVIEW_NOTICE: &str =
    "Preview only. Nothing was erased. This erasure cannot be undone. Pass --apply to erase.";
#[allow(dead_code)] // Each maintenance CLI test target asserts its own preview notice.
pub const ORDINARY_PREVIEW_NOTICE: &str =
    "Preview only. Nothing was erased. Pass --apply to erase.";

const AUDIT_KEY_CANARY: &str = "breg-maint-audit-key-canary-0123";
const CURSOR_KEY_CANARY: &str = "breg-maint-cursor-key-canary-012";
const STATIC_OIDC_JWKS: &[u8] = br#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"1aj_rLJsGFgw-5v925EMmeZj5JqP44xegafEKfZbdxc","alg":"EdDSA","kid":"synthetic-maintenance-jwks"}]}"#;
const EMPTY_JOURNEYS: &[u8] =
    b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
const CTL_REPORT_API_VERSION: &str = "id.registrystack.org/formats/breg/ctl-report/v1alpha1";
const CTL_REPORT_KIND: &str = "BRegCtlReport";

/// Validated runner inputs for a real-binary `bregctl` PostgreSQL test.
pub struct ConfiguredBregctl {
    binary: PathBuf,
    database_url: Url,
}

impl ConfiguredBregctl {
    pub fn from_env() -> Self {
        let binary = PathBuf::from(
            std::env::var_os("BREG_TEST_BREGCTL_BINARY")
                .expect("BREG_TEST_BREGCTL_BINARY is required for the real-binary test"),
        );
        assert!(
            binary.is_absolute() && binary.is_file(),
            "BREG_TEST_BREGCTL_BINARY must name an absolute existing file"
        );
        let raw_url = must(
            std::env::var("BREG_TEST_DATABASE_URL"),
            "BREG_TEST_DATABASE_URL is required for the real-binary test",
        );
        let database_url = must(
            Url::parse(&raw_url),
            "BREG_TEST_DATABASE_URL must be a valid PostgreSQL URL",
        );
        assert!(
            database_url.host_str().is_some_and(is_loopback_host)
                && matches!(database_url.scheme(), "postgres" | "postgresql")
                && database_url.query().is_none(),
            "maintenance fixture requires a loopback PostgreSQL URL without connection overrides"
        );
        Self {
            binary,
            database_url,
        }
    }
}

/// Reusable `bregctl` maintenance invocation parameters for preview, apply,
/// and failure runs.
#[derive(Clone, Copy)]
pub struct MaintenanceCommand<'a> {
    pub subcommand: &'a [&'a str],
    pub runtime_config: &'a Path,
    pub extra_args: &'a [&'a OsStr],
    pub forbidden: &'a [&'a str],
}

/// Occupied companion audit file holding its writer lock until [`Self::unlock`]
/// or drop, plus initial bytes for non-mutation and append-only checks.
pub struct OccupiedCompanion {
    audit_path: PathBuf,
    prior_bytes: Vec<u8>,
    prior_schema: String,
    prior_correlation: String,
    lock_guard: Option<RegistryAudit>,
}

impl OccupiedCompanion {
    pub fn assert_unchanged(&self, label: &str) {
        let bytes = must(fs::read(&self.audit_path), label);
        assert!(
            bytes == self.prior_bytes,
            "{label}: companion audit changed"
        );
    }

    pub fn unlock(&mut self) {
        assert!(self.lock_guard.take().is_some(), "lock already released");
    }

    /// Verify prior bytes were preserved, assert all bytes are value-free,
    /// check the prior entry plus one correlated request/response pair under
    /// `schema`, and return `(request_record, response_record)`.
    pub fn read_appended_pair(
        &self,
        fixture: &MaintenanceCliFixture,
        label: &str,
        schema: &str,
        extra_forbidden: &[&str],
    ) -> (Value, Value) {
        let bytes = must(fs::read(&self.audit_path), label);
        assert!(
            bytes.starts_with(&self.prior_bytes),
            "{label}: companion audit must preserve prior entries"
        );
        let entries = fixture.parse_audit_entries(label, &bytes, extra_forbidden);
        assert_eq!(entries.len(), 3, "{label}: expected prior + pair");
        let [prior, request, response]: [Value; 3] = must(entries.try_into(), label);
        assert_json_fields(
            label,
            &prior,
            &[
                ("schema", json!(self.prior_schema)),
                ("correlation", json!(self.prior_correlation)),
            ],
        );
        assert_audit_pair(label, schema, &request, &response)
    }
}

/// Private temporary layout, split-role secrets, package directory, and
/// subprocess runner shared across real-binary maintenance CLI tests.
pub struct MaintenanceCliFixture {
    binary: PathBuf,
    root: tempfile::TempDir,
    secret_root: PathBuf,
    package_root: PathBuf,
    protected_values: [String; 4],
    migration_role: SqlIdentifier,
    runtime_role: SqlIdentifier,
    label: String,
    database_id: String,
}

impl MaintenanceCliFixture {
    pub fn new(label: &str, configured: ConfiguredBregctl, database: &TestDatabase) -> Self {
        let parent = must(std::env::temp_dir().canonicalize(), "temp dir resolves");
        let root = must(
            tempfile::Builder::new()
                .prefix(&format!("breg-{label}-"))
                .tempdir_in(parent),
            "private fixture dir creates",
        );
        set_mode(root.path(), 0o700);
        let secret_root = root.path().join("secrets");
        create_owner_only_dir(&secret_root);

        let [(runtime_url, runtime_password), (migration_url, migration_password)] = [
            database.runtime_raw_config(),
            database.migration_raw_config(),
        ]
        .map(|raw| {
            let password = must(
                std::str::from_utf8(raw.get_password().expect("role has password")),
                "role password is UTF-8",
            );
            let role = raw.get_user().expect("test role is named");
            let dbname = raw.get_dbname().expect("test database is named");
            let url = role_database_url(&configured.database_url, role, password, dbname);
            (url, password.to_owned())
        });

        for (name, bytes) in [
            ("runtime-database-url", runtime_url.as_bytes()),
            ("migration-database-url", migration_url.as_bytes()),
            ("audit-key", AUDIT_KEY_CANARY.as_bytes()),
            ("cursor-key", CURSOR_KEY_CANARY.as_bytes()),
            ("oidc-jwks", STATIC_OIDC_JWKS),
        ] {
            write_owner_only_file(&secret_root.join(name), bytes);
        }

        let package_root = root.path().join("package");
        Self {
            binary: configured.binary,
            root,
            secret_root,
            package_root,
            protected_values: [
                runtime_password,
                migration_password,
                runtime_url,
                migration_url,
            ],
            migration_role: database.migration_role.clone(),
            runtime_role: database.runtime_role.clone(),
            label: label.to_owned(),
            database_id: format!("{label}-db"),
        }
    }

    pub fn absent_path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    pub fn write_private_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root.path().join(name);
        write_owner_only_file(&path, bytes);
        path
    }

    /// Install the compiled schema, publish a production package, and
    /// initialize active production registry state with an empty history
    /// baseline.
    pub async fn activate_package(
        &self,
        migration: &tokio_postgres::Client,
        compiled: &CompiledRegistry,
        source_revision: &str,
        project_bytes: &[u8],
    ) -> ExpectedRegistryIdentity {
        must(
            install_compiled_schema(migration, compiled, &self.runtime_role).await,
            "compiled schema installs",
        );
        let schema_fingerprint = must(
            managed_schema_fingerprint(
                migration,
                &self.runtime_role,
                &ExpectedManagedCatalog::compiled(compiled),
            )
            .await,
            "managed schema fingerprint resolves",
        );
        let prepared = must(
            prepare_package(PackageBuildRequest {
                from_package_digest: None,
                compiler_source_revision: source_revision.to_owned(),
                schema_fingerprint,
                project: PackageSourceFile {
                    path: "source/registry.yaml".to_owned(),
                    bytes: project_bytes.to_vec(),
                },
                modules: Vec::new(),
                fixture_journeys: PackageSourceFile {
                    path: FIXTURE_JOURNEYS_PATH.to_owned(),
                    bytes: EMPTY_JOURNEYS.to_vec(),
                },
                migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
            }),
            "fixture prepares production package",
        );
        let package_digest = must(
            prepared.publish_to_directory(&self.package_root),
            "fixture publishes package",
        )
        .digest()
        .to_owned();
        let expected = must(
            initialize_compiled_registry_state_with_posture_for_test(
                migration,
                &self.runtime_role,
                compiled,
                RegistryStateTestIdentity {
                    package_id: compiled.registry_id(),
                    database_id: &self.database_id,
                    label: &package_digest,
                },
                Posture::Production,
            )
            .await,
            "active package identity initializes",
        );
        assert!(
            expected.package_digest == package_digest,
            "activated package digest must match published package"
        );
        expected
    }

    pub fn write_runtime_config(
        &self,
        file_name: &str,
        package_digest: &str,
        audit_dir: &Path,
    ) -> PathBuf {
        let listener_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
        let audit_path = audit_dir.join("audit.jsonl");
        let config_yaml = format!(
            r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
listener:
  bind: {listener_bind}
  tlsTermination: loopback-plaintext
identity:
  environment: local
  instanceId: {label}-instance
  databaseId: {database_id}
secretProviders:
  file:
    root: {secret_root}
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
  transport: loopback-plaintext
  pool:
    maximumConnections: 4
    waitTimeoutMilliseconds: 2000
    createTimeoutMilliseconds: 2000
    recycleTimeoutMilliseconds: 2000
  roles:
    migration: {migration_role}
    runtime: {runtime_role}
package:
  root: {package_root}
  expectedDigest: {package_digest}
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example.test
        audience: urn:breg:{label}
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [maintenance-client]
        maximumTokenLifetimeSeconds: 3600
        leewayMilliseconds: 60000
        jwksSource:
          type: static
          documentRef: secret:file/oidc-jwks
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
audit:
  hashKeyRef: secret:file/audit-key
  path: {audit_path}
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 1000
  recordLockMilliseconds: 2000
  migrationLockMilliseconds: 5000
  migrationStatementMilliseconds: 15000
"#,
            label = self.label,
            database_id = self.database_id,
            secret_root = self.secret_root.display(),
            migration_role = self.migration_role.as_str(),
            runtime_role = self.runtime_role.as_str(),
            package_root = self.package_root.display(),
            audit_path = audit_path.display(),
        );
        self.write_private_file(file_name, config_yaml.as_bytes())
    }

    /// Create an owner-only audit directory, write its runtime config, append
    /// one prior companion audit entry, and keep the writer lock held.
    pub async fn prepare_occupied_companion(
        &self,
        audit_dir_name: &str,
        config_file_name: &str,
        package_digest: &str,
        prior_schema: &str,
        prior_correlation: &str,
    ) -> (PathBuf, OccupiedCompanion) {
        let audit_dir = self.root.path().join(audit_dir_name);
        create_owner_only_dir(&audit_dir);
        let runtime_config =
            self.write_runtime_config(config_file_name, package_digest, &audit_dir);
        let posture = DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        };
        let config = must(
            load_runtime_config(&runtime_config, posture),
            "fixture runtime config loads",
        );
        let audit = must(
            RegistryAudit::open_companion(&config).await,
            "companion audit opens",
        );
        must(
            audit
                .append(AuditEntry::response(
                    prior_schema,
                    prior_correlation,
                    json!({"phase": "terminal", "outcome": "recorded"}),
                ))
                .await,
            "prior companion entry appends",
        );
        let audit_path = audit_dir.join("audit.bregctl.jsonl");
        let lock_path = audit_dir.join("audit.bregctl.jsonl.lock");
        assert!(audit_path.is_file() && lock_path.is_file());
        let prior_bytes = must(fs::read(&audit_path), "occupied companion reads");
        assert!(!prior_bytes.is_empty());
        (
            runtime_config,
            OccupiedCompanion {
                audit_path,
                prior_bytes,
                prior_schema: prior_schema.to_owned(),
                prior_correlation: prior_correlation.to_owned(),
                lock_guard: Some(audit),
            },
        )
    }

    pub async fn run_json_ok(
        &self,
        command: &MaintenanceCommand<'_>,
        apply: bool,
        label: &str,
    ) -> Value {
        let report = self.run_json_raw(command, apply, 0, label).await;
        assert_ctl_envelope(label, &report, command, true, "complete");
        assert_json_fields(
            label,
            &report,
            &[("applied", json!(apply)), ("diagnostics", json!([]))],
        );
        report
    }

    #[allow(dead_code)] // Each maintenance CLI test target exercises its command's failure class.
    pub async fn run_json_operational_failure(
        &self,
        command: &MaintenanceCommand<'_>,
        apply: bool,
        expected_code: &str,
        expected_path: &str,
        label: &str,
    ) -> Value {
        self.run_json_failure(
            command,
            apply,
            ExpectedJsonFailure {
                exit: 3,
                status: "operational-failure",
                code: expected_code,
                path: expected_path,
            },
            label,
        )
        .await
    }

    #[allow(dead_code)] // Each maintenance CLI test target exercises its command's failure class.
    pub async fn run_json_domain_refusal(
        &self,
        command: &MaintenanceCommand<'_>,
        apply: bool,
        expected_code: &str,
        expected_path: &str,
        label: &str,
    ) -> Value {
        self.run_json_failure(
            command,
            apply,
            ExpectedJsonFailure {
                exit: 1,
                status: "domain-refusal",
                code: expected_code,
                path: expected_path,
            },
            label,
        )
        .await
    }

    async fn run_json_failure(
        &self,
        command: &MaintenanceCommand<'_>,
        apply: bool,
        expected: ExpectedJsonFailure<'_>,
        label: &str,
    ) -> Value {
        let report = self
            .run_json_raw(command, apply, expected.exit, label)
            .await;
        assert_ctl_envelope(label, &report, command, false, expected.status);
        assert!(
            report.get("applied").is_none(),
            "{label}: failure report must not carry `applied`"
        );
        let diagnostics = report["diagnostics"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: diagnostics must be an array"));
        assert_eq!(diagnostics.len(), 1, "{label}: expected one diagnostic");
        assert_json_fields(
            label,
            &diagnostics[0],
            &[
                ("severity", json!("error")),
                ("code", json!(expected.code)),
                ("path", json!(expected.path)),
            ],
        );
        assert!(
            diagnostics[0]["message"]
                .as_str()
                .is_some_and(|value| !value.is_empty()),
            "{label}: diagnostic must carry a non-empty message"
        );
        diagnostics[0].clone()
    }

    pub async fn run_text_preview(
        &self,
        command: &MaintenanceCommand<'_>,
        expected_notice: &str,
        label: &str,
    ) -> String {
        let output = self.run_command(command, false, false).await;
        assert_eq!(output.status.code(), Some(0), "{label}: unexpected exit");
        let stdout = self.assert_value_free(label, &output.stdout, command.forbidden);
        let stderr = self.assert_value_free(label, &output.stderr, command.forbidden);
        assert!(
            stderr == format!("{expected_notice}\n"),
            "{label}: stderr must emit only the exact preview notice"
        );
        stdout.to_owned()
    }

    async fn run_json_raw(
        &self,
        command: &MaintenanceCommand<'_>,
        apply: bool,
        expected_exit: i32,
        label: &str,
    ) -> Value {
        let output = self.run_command(command, true, apply).await;
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{label}: unexpected exit"
        );
        assert!(output.stderr.is_empty(), "{label}: stderr must be empty");
        let stdout = self.assert_value_free(label, &output.stdout, command.forbidden);
        must(serde_json::from_str(stdout), label)
    }

    async fn run_command(
        &self,
        command: &MaintenanceCommand<'_>,
        json: bool,
        apply: bool,
    ) -> Output {
        let mut args: Vec<&OsStr> = Vec::new();
        if json {
            args.extend([OsStr::new("--format"), OsStr::new("json")]);
        }
        args.extend(command.subcommand.iter().copied().map(OsStr::new));
        args.extend([
            OsStr::new("--posture"),
            OsStr::new("production"),
            OsStr::new("--runtime-config"),
            command.runtime_config.as_os_str(),
        ]);
        args.extend_from_slice(command.extra_args);
        if apply {
            args.push(OsStr::new("--apply"));
        }
        let mut child = Command::new(&self.binary);
        child.env_clear().stdin(Stdio::null()).args(args);
        wait_for_output(child, self.root.path()).await
    }

    /// Verify a fresh companion audit journal and lock exist, assert all bytes
    /// are value-free, check one correlated request/response pair under
    /// `schema`, and return `(request_record, response_record)`.
    #[allow(dead_code)] // Only targets that verify a fresh companion audit journal call this.
    pub fn read_audit_pair(
        &self,
        audit_dir: &Path,
        label: &str,
        schema: &str,
        extra_forbidden: &[&str],
    ) -> (Value, Value) {
        let audit_path = audit_dir.join("audit.bregctl.jsonl");
        let lock_path = audit_dir.join("audit.bregctl.jsonl.lock");
        assert!(
            audit_path.is_file() && lock_path.is_file(),
            "{label}: companion audit journal and lock must exist"
        );
        let bytes = must(fs::read(&audit_path), label);
        let entries = self.parse_audit_entries(label, &bytes, extra_forbidden);
        assert_eq!(entries.len(), 2, "{label}: expected request/response pair");
        let [request, response]: [Value; 2] = must(entries.try_into(), label);
        assert_audit_pair(label, schema, &request, &response)
    }

    fn parse_audit_entries(
        &self,
        label: &str,
        bytes: &[u8],
        extra_forbidden: &[&str],
    ) -> Vec<Value> {
        let text = self.assert_value_free(label, bytes, extra_forbidden);
        text.lines()
            .filter(|line| !line.is_empty())
            .map(|line| must(serde_json::from_str(line), label))
            .collect()
    }

    /// Assert `bytes` is valid UTF-8 and contains no configured secret,
    /// connection URL, or caller canary, without printing raw output on failure.
    fn assert_value_free<'a>(
        &self,
        label: &str,
        bytes: &'a [u8],
        extra_forbidden: &[&str],
    ) -> &'a str {
        let text = must(std::str::from_utf8(bytes), label);
        for forbidden in self
            .protected_values
            .iter()
            .map(String::as_str)
            .chain([AUDIT_KEY_CANARY, CURSOR_KEY_CANARY])
            .chain(extra_forbidden.iter().copied())
        {
            assert!(
                !text.contains(forbidden),
                "{label}: output or audit leaked a protected value"
            );
        }
        text
    }
}

struct ExpectedJsonFailure<'a> {
    exit: i32,
    status: &'a str,
    code: &'a str,
    path: &'a str,
}

/// Assert every `(field, expected)` pair on a JSON object without printing raw
/// child output or sensitive values on mismatch.
pub fn assert_json_fields(label: &str, object: &Value, expected: &[(&str, Value)]) {
    let map = object
        .as_object()
        .unwrap_or_else(|| panic!("{label}: expected a JSON object"));
    for (field, want) in expected {
        assert!(
            map.get(*field) == Some(want),
            "{label}: unexpected value for field `{field}`"
        );
    }
}

fn assert_ctl_envelope(
    label: &str,
    report: &Value,
    command: &MaintenanceCommand<'_>,
    ok: bool,
    status: &str,
) {
    assert_json_fields(
        label,
        report,
        &[
            ("ok", json!(ok)),
            ("command", json!(command.subcommand.join(" "))),
            ("status", json!(status)),
            ("apiVersion", json!(CTL_REPORT_API_VERSION)),
            ("kind", json!(CTL_REPORT_KIND)),
            ("posture", json!({"value": "production", "source": "flag"})),
        ],
    );
    assert!(
        report["version"]
            .as_str()
            .is_some_and(|value| !value.is_empty()),
        "{label}: report must carry a non-empty binary version"
    );
}

/// Assert an applied JSON report matches its preview across every field except
/// `applied: true`, without printing raw child output on mismatch.
#[allow(dead_code)] // Only targets whose apply payload preserves preview fields call this.
pub fn assert_applied_matches_preview(label: &str, preview: &Value, applied: &Value) {
    let mut expected = preview.clone();
    expected
        .as_object_mut()
        .unwrap_or_else(|| panic!("{label}: preview report must be a JSON object"))
        .insert("applied".to_owned(), Value::Bool(true));
    assert!(
        applied == &expected,
        "{label}: applied report differed from preview outside `applied`"
    );
}

fn assert_audit_pair(
    label: &str,
    schema: &str,
    request: &Value,
    response: &Value,
) -> (Value, Value) {
    assert_json_fields(
        label,
        request,
        &[
            ("schema", json!(schema)),
            ("phase", json!("request")),
            ("posture", json!("production")),
        ],
    );
    assert_json_fields(
        label,
        response,
        &[
            ("schema", json!(schema)),
            ("phase", json!("response")),
            ("posture", json!("production")),
        ],
    );
    assert!(
        request["correlation"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
            && response["correlation"] == request["correlation"],
        "{label}: request and response correlations must match"
    );
    (request["record"].clone(), response["record"].clone())
}

fn must<T, E>(result: Result<T, E>, message: &str) -> T {
    result.unwrap_or_else(|_| panic!("{message}"))
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost"
        || host
            .trim_matches(|ch| ch == '[' || ch == ']')
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn role_database_url(base: &Url, role: &str, password: &str, dbname: &str) -> String {
    let mut url = base.clone();
    must(url.set_username(role), "role fits database URL");
    must(url.set_password(Some(password)), "password fits URL");
    url.set_path(dbname);
    url.into()
}

fn create_owner_only_dir(path: &Path) {
    must(fs::create_dir(path), "private dir creates");
    set_mode(path, 0o700);
}

fn set_mode(
    #[cfg_attr(not(unix), allow(unused_variables))] path: &Path,
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        must(
            fs::set_permissions(path, fs::Permissions::from_mode(mode)),
            "private permissions set",
        );
    }
}

fn write_owner_only_file(path: &Path, bytes: &[u8]) {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = must(options.open(path), "private file opens");
    must(file.write_all(bytes), "private file writes");
    set_mode(path, 0o600);
}

async fn wait_for_output(mut command: Command, scratch: &Path) -> Output {
    let capture = || must(tempfile::tempfile_in(scratch), "output capture opens");
    let read = |mut file: fs::File| {
        must(file.rewind(), "output capture rewinds");
        let mut bytes = Vec::new();
        must(file.read_to_end(&mut bytes), "output capture reads");
        bytes
    };
    let (stdout, stderr) = (capture(), capture());
    let mut child = must(
        command
            .stdout(must(stdout.try_clone(), "stdout clones"))
            .stderr(must(stderr.try_clone(), "stderr clones"))
            .spawn(),
        "configured bregctl starts",
    );
    let status = tokio::time::timeout(COMMAND_TIMEOUT, async {
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok::<_, std::io::Error>(status);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    if !matches!(&status, Ok(Ok(_))) {
        must(child.kill(), "unfinished bregctl killed");
        must(child.wait(), "terminated bregctl reaped");
    }
    let exit_status = match status {
        Ok(Ok(exit_status)) => exit_status,
        Ok(Err(_)) => panic!("bregctl exit status unavailable"),
        Err(_) => panic!("bregctl timed out"),
    };
    Output {
        status: exit_status,
        stdout: read(stdout),
        stderr: read(stderr),
    }
}

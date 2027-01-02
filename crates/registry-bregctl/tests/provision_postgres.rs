// SPDX-License-Identifier: Apache-2.0

//! `bregctl provision` against a real server, then `test`, `package`,
//! `apply` and the runtime on what it created.
//!
//! `PROVISION_TEST_DATABASE_URL` names a disposable PostgreSQL 17 superuser
//! URL with `sslmode=verify-full`, and `PROVISION_TEST_DATABASE_CA` the PEM
//! file its certificate chains to. A spatial package needs a server with
//! PostGIS (`products/breg/scripts/local-postgres-tls.sh` starts one). The
//! administrator sessions of this suite use verified TLS, so the server must
//! offer it. Without the variables the tests fail on the spot: a skipped
//! database test is not database verification.
#![cfg(feature = "postgres-test")]
#![allow(
    clippy::disallowed_methods,
    reason = "tests edit the fixture YAML they wrote themselves; they read no operator configuration"
)]

#[path = "../../registry-breg/tests/support/sealed_release.rs"]
mod sealed_release;
#[path = "../../registry-breg/tests/support/v062_register.rs"]
mod v062_register;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use registry_breg::migration::successor_plan_is_empty_with_predecessor;
use registry_breg::package::{
    load_package, load_predecessor_package, load_predecessor_rehearsal_baseline, prepare_package,
    PackageBuildRequest, PackageLoadContext, PackageMigrationPlanInput, PackageSourceFile,
    VerifiedPredecessorPackage,
};
use registry_breg::postgres::RegistryLockKey;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::package::{write_sum_file, PackageLimits};
use registry_platform_config::Posture;
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_provision::test_support::{connect_verified, provision_test_env};
use registry_platform_testing::{ReservedPort, TestActorKind, TestAuthorizationServer, TestClient};
use sealed_release::record_release;
use serde_json::{json, Value};
use uuid::Uuid;
use v062_register::{activate_as_v062, CONTINUATIONS};

const AUDIENCE: &str = "urn:example:applications";

fn private_file(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

const UNATTENDED_REFERENCE: &str = "pipeline-run-4711";

/// The options of an `apply` that runs with no person present: it names its
/// job and the package that is meant.
fn unattended_options(digest: &str) -> [&std::ffi::OsStr; 5] {
    [
        "--unattended".as_ref(),
        "--operator-reference".as_ref(),
        UNATTENDED_REFERENCE.as_ref(),
        "--expected-digest".as_ref(),
        digest.as_ref(),
    ]
}

/// Run the built binary with `--format json` and return its exit code and
/// report.
fn ctl(arguments: &[&std::ffi::OsStr]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json"])
        .args(arguments)
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{error}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap(), report)
}

fn ctl_ok(arguments: &[&std::ffi::OsStr]) -> Value {
    let (code, report) = ctl(arguments);
    assert_eq!(code, 0, "{report:#}");
    report
}

/// A project with one record type. A spatial project adds a polygon field,
/// which makes the generated schema need PostGIS.
fn project(root: &Path, spatial: bool) -> Value {
    let mut fields = vec![json!({
        "id": "owner", "type": "string", "required": true,
        "maximumLength": 80, "classification": "internal"
    })];
    let mut readable = vec!["owner"];
    if spatial {
        fields.push(json!({
            "id": "boundary", "type": "crs84-polygon", "precision": 9, "maximumPositions": 100,
            "bbox": {"west": "100.450000000", "south": "13.600000000",
                     "east": "100.700000000", "north": "13.900000000"},
            "required": true, "classification": "internal"
        }));
        readable.push("boundary");
    }
    let registry = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "provision-proof",
            "canonicalBaseIri": "https://synthetic.example.test/provision-proof",
            "version": "1",
            "defaultLanguage": "en"
        },
        "package": {"sourceRevision": "provision-proof"},
        "datasets": {"notes": {}},
        "recordTypes": {"note": {
            "primaryDataset": "notes", "route": "notes", "mutationMode": "mutable",
            "classification": "internal", "fields": fields
        }},
        "accessProfiles": {"writer": {
            "default": true,
            "principalClaim": "sub",
            "requiredScopes": ["applications:read"],
            "actorKind": "service",
            "requesterClients": ["application-reader"],
            "permissions": {"records": [{
                "recordType": "note",
                "operations": ["list"],
                "readableFields": readable,
                "rowBoundaries": "unrestricted"
            }]}
        }}
    });
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("registry.yaml"),
        serde_norway::to_string(&registry).unwrap(),
    )
    .unwrap();
    let journeys = json!({
        "apiVersion": "id.registrystack.org/formats/breg/journeys/v1",
        "kind": "BRegJourneys",
        "journeys": [{"id": "provision-proof", "steps": [{
            "id": "list", "recordType": "note", "accessProfile": "writer",
            "claims": {"principal": "fixture-reader", "scopes": ["applications:read"],
                       "actorKind": "service", "requesterClient": "application-reader",
                       "directClaims": {}},
            "request": {"type": "list"},
            "expect": {"outcome": "success", "status": 200, "count": 0}
        }]}]
    });
    std::fs::write(
        root.join("tests/journeys.yaml"),
        serde_norway::to_string(&journeys).unwrap(),
    )
    .unwrap();
    journeys
}

/// One deployment directory, the issuer its tokens come from, and the
/// superuser session that creates the roles `provision` is run from.
struct Deployment {
    directory: tempfile::TempDir,
    admin: tokio_postgres::Client,
    base_url: String,
    ca: Vec<u8>,
    issuer: TestAuthorizationServer,
    suffix: String,
    owner: String,
    owner_password: String,
    migration: String,
    runtime_role: String,
    passwords: [String; 2],
    /// Databases to drop at the end, and roles to drop after them.
    databases: Vec<String>,
}

impl Deployment {
    async fn new() -> Self {
        let (base_url, ca) = provision_test_env();
        let admin = connect_verified(&base_url, &ca, None).await;
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let secrets = directory.path().join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(directory.path().join("audit")).unwrap();
        private_file(&secrets.join("postgres-ca.pem"), &ca);
        private_file(
            &secrets.join("audit-key"),
            b"synthetic-audit-key-of-at-least-32-bytes",
        );
        private_file(
            &secrets.join("cursor-key"),
            b"synthetic-cursor-key-of-at-least-32-bytes",
        );
        let issuer = TestAuthorizationServer::builder()
            .with_signing_key(generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap())
            .client(
                TestClient::new("application-reader")
                    .with_resource(AUDIENCE)
                    .with_actor_kind(TestActorKind::Service),
            )
            .start()
            .await;
        let jwks = registry_platform_httputil::reqwest_client()
            .get(issuer.jwks_uri())
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        private_file(&secrets.join("jwks"), &jwks);
        let token = issuer.issue_access_token(
            "application-reader",
            "fixture-reader",
            AUDIENCE,
            "applications:read",
            chrono::Utc::now().timestamp() + 3600,
        );
        private_file(&secrets.join("fixture-token"), token.as_bytes());
        let credentials = json!({
            "apiVersion": "id.registrystack.org/formats/breg/schema-test-credentials/v1",
            "kind": "BRegSchemaTestCredentials",
            "bindings": [{"journeyId": "provision-proof", "stepId": "list",
                          "credential": {"type": "bearer", "tokenRef": "secret:file/fixture-token"}}]
        });
        std::fs::write(
            directory.path().join("credentials.yaml"),
            serde_norway::to_string(&credentials).unwrap(),
        )
        .unwrap();

        let suffix = Uuid::new_v4().simple().to_string()[..8].to_owned();
        let password = |purpose: &str| format!("{purpose}-{}", Uuid::new_v4().simple());
        let deployment = Self {
            owner: format!("breg_owner_{suffix}"),
            owner_password: password("owner"),
            migration: format!("breg_mig_{suffix}"),
            runtime_role: format!("breg_rt_{suffix}"),
            passwords: [password("migration"), password("runtime")],
            suffix,
            directory,
            admin,
            base_url,
            ca,
            issuer,
            databases: Vec::new(),
        };
        deployment
            .admin
            .batch_execute(&format!(
                "CREATE ROLE {} LOGIN PASSWORD '{}' NOSUPERUSER CREATEROLE CREATEDB",
                deployment.owner, deployment.owner_password
            ))
            .await
            .unwrap();
        deployment
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    /// A URL for `role` against this server and `database`.
    fn url(&self, role: &str, password: &str, database: &str) -> String {
        let base = registry_platform_provision::admin_config(&self.base_url, Some(&self.ca))
            .expect("PROVISION_TEST_DATABASE_URL is a valid administrator URL");
        format!(
            "postgresql://{role}:{password}@{}:{}/{database}",
            base.host(),
            base.port()
        )
    }

    /// Writes the runtime file `name` for `database` over `package`. The two
    /// database URLs are the only place the roles, the database and the
    /// passwords are written.
    fn write_runtime(&self, name: &str, database: &str, package: &Path, bind: &str) -> String {
        private_file(
            &self.path("secrets").join(format!("{name}-migration-url")),
            self.url(&self.migration, &self.passwords[0], database)
                .as_bytes(),
        );
        private_file(
            &self.path("secrets").join(format!("{name}-runtime-url")),
            self.url(&self.runtime_role, &self.passwords[1], database)
                .as_bytes(),
        );
        let runtime = json!({
            "apiVersion": "id.registrystack.org/formats/breg/runtime/v1",
            "kind": "BRegRuntimeConfig",
            "listener": {"bind": bind, "tlsTermination": "loopback-plaintext"},
            "identity": {"environment": "test", "instanceId": "provision-proof",
                         "databaseId": "provision-proof"},
            "secretProviders": {"file": {"root": self.path("secrets")}},
            "database": {
                "runtimeUrlRef": format!("secret:file/{name}-runtime-url"),
                "migrationUrlRef": format!("secret:file/{name}-migration-url"),
                "caBundleRef": "secret:file/postgres-ca.pem",
                "pool": {"maximumConnections": 4},
                "roles": {"migration": self.migration, "runtime": self.runtime_role}
            },
            "package": {"root": package},
            "authentication": {
                "oidc": {"issuers": {"primary": {
                    "issuer": self.issuer.issuer(), "audience": AUDIENCE,
                    "allowedAlgorithm": "ES256", "accessTokenType": "at+jwt",
                    "scopeClaim": "scope", "scopeSeparator": " ",
                    "allowedClients": ["application-reader"],
                    "maximumTokenLifetimeSeconds": 3600, "leewayMilliseconds": 0,
                    "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"}
                }}},
                "authorityClaims": {"principal": "sub"}
            },
            "audit": {"hashKeyRef": "secret:file/audit-key", "path": self.path("audit/breg.jsonl"), "retentionDays": 90},
            "cursor": {"secretRef": "secret:file/cursor-key"}
        });
        let file = self.path(&format!("{name}.yaml"));
        std::fs::write(&file, serde_norway::to_string(&runtime).unwrap()).unwrap();
        file.display().to_string()
    }

    fn admin_url_file(&self) -> String {
        let file = self.path("admin-url");
        private_file(
            &file,
            self.url(&self.owner, &self.owner_password, "postgres")
                .as_bytes(),
        );
        file.display().to_string()
    }

    /// `provision` as the operate page runs it, from the non-superuser owner.
    fn provision(&self, runtime: &str, package: Option<&Path>) -> (i32, Value) {
        self.provision_with_flag(runtime, package.map(|path| ("--package", path)))
    }

    fn provision_project(&self, runtime: &str, project: &Path) -> (i32, Value) {
        self.provision_with_source(runtime, None, Some(project))
    }

    fn provision_with_flag(&self, runtime: &str, source: Option<(&str, &Path)>) -> (i32, Value) {
        self.provision_with_source(runtime, source, None)
    }

    fn provision_with_source(
        &self,
        runtime: &str,
        flag_source: Option<(&str, &Path)>,
        project: Option<&Path>,
    ) -> (i32, Value) {
        let admin_file = self.admin_url_file();
        let fixed = [
            "provision",
            "--runtime-config",
            runtime,
            "--admin-url-file",
            &admin_file,
        ];
        let mut arguments: Vec<&std::ffi::OsStr> = fixed.iter().map(std::ffi::OsStr::new).collect();
        if let Some((flag, path)) = flag_source {
            arguments.push(flag.as_ref());
            arguments.push(path.as_os_str());
        }
        if let Some(project) = project {
            arguments.push(project.as_os_str());
        }
        let (code, report) = ctl(&arguments);
        for password in self.passwords.iter().chain([&self.owner_password]) {
            assert!(
                !report.to_string().contains(password.as_str()),
                "the report holds no password"
            );
        }
        (code, report)
    }

    /// The PostGIS objects a spatial `test` needs in an already provisioned
    /// rehearsal database: the operate page's statements, run by the
    /// superuser, because `provision` cannot plan them before a package
    /// exists to ask.
    async fn add_postgis(&self, database: &str) {
        let setup = connect_verified(&self.base_url, &self.ca, Some(database)).await;
        let migration = registry_breg::postgres::SqlIdentifier::parse(&self.migration).unwrap();
        let runtime = registry_breg::postgres::SqlIdentifier::parse(&self.runtime_role).unwrap();
        registry_breg::postgres::provision_postgis_prerequisites(&setup, &migration, &runtime)
            .await
            .unwrap();
    }

    /// Runs the statements the operate page selects for a database
    /// administrator: every `role.policy` step of a `--print-sql` report.
    async fn run_policy_role_statements(&self, database: &str, arguments: &[&std::ffi::OsStr]) {
        let mut command: Vec<&std::ffi::OsStr> = vec!["provision".as_ref()];
        command.extend(arguments);
        command.push("--print-sql".as_ref());
        let report = ctl_ok(&command);
        let script = report["statements"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|statement| {
                statement["step"]
                    .as_str()
                    .unwrap()
                    .starts_with("role.policy")
            })
            .map(|statement| format!("{};\n", statement["sql"].as_str().unwrap()))
            .collect::<String>();
        connect_verified(&self.base_url, &self.ca, Some(database))
            .await
            .batch_execute(&script)
            .await
            .unwrap_or_else(|error| panic!("{error:?}: {script}"));
    }

    /// Drops the policy roles a refused run created, so that the printed
    /// statements find none.
    async fn drop_policy_roles(&self) {
        let runtime = registry_breg::postgres::SqlIdentifier::parse(&self.runtime_role).unwrap();
        for role in registry_breg::postgres::list_derived_policy_roles(&self.admin, &runtime)
            .await
            .unwrap()
        {
            self.admin
                .batch_execute(&format!("DROP ROLE \"{role}\""))
                .await
                .unwrap();
        }
    }

    /// `test` then `package` over a rehearsal database, returning the
    /// package directory.
    fn build_package(&self, rehearsal_runtime: &str) -> PathBuf {
        let project = self.path("project");
        let receipt = self.path("receipt.json");
        let build = self.path("build");
        ctl_ok(&[
            "test".as_ref(),
            project.as_os_str(),
            "--runtime-config".as_ref(),
            rehearsal_runtime.as_ref(),
            "--credentials".as_ref(),
            self.path("credentials.yaml").as_os_str(),
            "--output".as_ref(),
            receipt.as_os_str(),
        ]);
        ctl_ok(&[
            "package".as_ref(),
            project.as_os_str(),
            "--test-receipt".as_ref(),
            receipt.as_os_str(),
            "--output".as_ref(),
            build.as_os_str(),
        ]);
        build.join("package")
    }
}

/// Removes the databases and roles the suite created, whether the test passed
/// or an assertion failed. The statements run on a thread of their own with a
/// fresh session, so they do not depend on the test's runtime, which may be
/// unwinding.
impl Drop for Deployment {
    fn drop(&mut self) {
        // Dropping a database waits for its sessions to end, which the
        // administrator session's statement timeout would cut short.
        let mut statements: Vec<String> = vec!["SET statement_timeout = 0".to_owned()];
        statements.extend(
            self.databases
                .iter()
                .map(|database| format!("DROP DATABASE IF EXISTS {database} WITH (FORCE)")),
        );
        statements.push(format!(
            "DROP ROLE IF EXISTS {}__spatial_bbox",
            self.runtime_role
        ));
        let runtime_role = self.runtime_role.clone();
        let migration_role = self.migration.clone();
        let owner_role = self.owner.clone();
        let (base_url, ca) = (self.base_url.clone(), self.ca.clone());
        let cleanup = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime for the cleanup")
                .block_on(async {
                    let admin = connect_verified(&base_url, &ca, None).await;
                    for statement in statements {
                        admin
                            .batch_execute(&statement)
                            .await
                            .unwrap_or_else(|error| {
                                panic!("cleanup statement `{statement}` failed: {error}")
                            });
                    }
                    for login in [&runtime_role, &migration_role] {
                        let derived = admin
                            .query(
                                "SELECT DISTINCT g.rolname::text \
                                   FROM pg_catalog.pg_auth_members m \
                                   JOIN pg_catalog.pg_roles member ON member.oid = m.member \
                                   JOIN pg_catalog.pg_roles g ON g.oid = m.roleid \
                                  WHERE member.rolname = $1 \
                                    AND (pg_catalog.starts_with(g.rolname, $2) \
                                         OR pg_catalog.starts_with(g.rolname, 'breg_p_'))",
                                &[login, &format!("{login}__p_")],
                            )
                            .await
                            .unwrap_or_else(|error| {
                                panic!("cleanup query for derived roles of `{login}` failed: {error}")
                            });
                        for row in derived {
                            let role: String = row.get(0);
                            admin
                                .batch_execute(&format!("DROP ROLE IF EXISTS \"{role}\""))
                                .await
                                .unwrap_or_else(|error| {
                                    panic!("cleanup statement for derived role `{role}` failed: {error}")
                                });
                        }
                    }
                    for role in [&runtime_role, &migration_role, &owner_role] {
                        admin
                            .batch_execute(&format!("DROP ROLE IF EXISTS {role}"))
                            .await
                            .unwrap_or_else(|error| {
                                panic!("cleanup statement `DROP ROLE IF EXISTS {role}` failed: {error}")
                            });
                    }
                });
        });
        if let Err(failure) = cleanup.join() {
            if std::thread::panicking() {
                eprintln!("the suite's databases and roles were not removed: {failure:?}");
            } else {
                std::panic::resume_unwind(failure);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_proposal_store_only_package_plans_and_applies_role_changes() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, false);
    let database = format!("breg_roles_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let rehearsal = deployment.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&rehearsal, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");

    let measured = ctl_ok(&[
        "test".as_ref(),
        project_root.as_os_str(),
        "--runtime-config".as_ref(),
        rehearsal.as_ref(),
        "--fingerprint-only".as_ref(),
    ]);
    let fingerprint = measured["schemaFingerprint"].as_str().unwrap();
    let prepare = |from_package_digest, schema_fingerprint: &str, migration_plan| {
        prepare_package(PackageBuildRequest {
            from_package_digest,
            compiler_source_revision: "provision-proof".into(),
            schema_fingerprint: schema_fingerprint.into(),
            project: PackageSourceFile {
                path: "source/registry.yaml".into(),
                bytes: std::fs::read(project_root.join("registry.yaml")).unwrap(),
            },
            modules: vec![],
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".into(),
                bytes: std::fs::read(project_root.join("tests/journeys.yaml")).unwrap(),
            },
            migration_plan,
        })
        .unwrap()
    };
    let archive = deployment.path("archive");
    let archive_fingerprint = format!("sha256:{}", "8".repeat(64));
    assert_ne!(archive_fingerprint, fingerprint);
    prepare(
        None,
        &archive_fingerprint,
        PackageMigrationPlanInput::InitialCompiledDdl,
    )
    .publish_to_directory(&archive)
    .unwrap();
    let context = PackageLoadContext {
        posture: Posture::Production,
    };
    let predecessor = load_predecessor_package(&archive, &context).unwrap();
    let package = deployment.path("package");
    prepare(
        Some(predecessor.package_digest().into()),
        fingerprint,
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(predecessor.migration_baseline().clone()),
        },
    )
    .publish_to_directory(&package)
    .unwrap();
    let target = load_package(&package, &context).unwrap();
    assert!(registry_breg::migration::successor_plan_is_empty(&target));
    assert!(!successor_plan_is_empty_with_predecessor(
        &target,
        &predecessor
    ));

    let runtime = deployment.write_runtime("activation", &database, &package, "127.0.0.1:0");
    let activation_args = |command: &'static str| -> [&std::ffi::OsStr; 5] {
        [
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            package.as_os_str(),
        ]
    };
    // Install the full current catalog on a fresh database. The target carries
    // only the engine-upgrade successor plan, so its early classification is
    // the same as if the historical upgrade had put it into service.
    let mut initial_args = activation_args("apply").to_vec();
    initial_args.push("--initial".as_ref());
    let initial = ctl_ok(&initial_args);
    assert_eq!(initial["activation"], "initial");

    let unchanged = ctl_ok(&activation_args("plan"));
    assert_eq!(unchanged["activation"], "none");
    assert_eq!(unchanged["pending"], false);
    assert_eq!(unchanged["appliesUnattended"], true, "{unchanged:#}");
    let unchanged = ctl_ok(&activation_args("apply"));
    assert_eq!(unchanged["change"], "none", "{unchanged:#}");
    assert_eq!(unchanged["activeActivationId"], initial["activationId"]);

    let mut config: Value =
        serde_norway::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
    config["database"]["roles"]["runtime"] = json!(deployment.migration);
    config["database"]["runtimeUrlRef"] = config["database"]["migrationUrlRef"].clone();
    std::fs::write(&runtime, serde_norway::to_string(&config).unwrap()).unwrap();

    let (code, single_provisioned) = deployment.provision(&runtime, Some(&package));
    assert_eq!(code, 0, "{single_provisioned:#}");

    let planned = ctl_ok(&activation_args("plan"));
    assert_eq!(planned["activation"], "role-change");
    assert_eq!(planned["pending"], true);
    assert_eq!(planned["roleMode"], "single");
    assert_eq!(planned["appliesUnattended"], false);
    assert_eq!(
        planned["unattendedReasons"],
        json!([{
            "code": "breg.unattended.role-mode-change",
            "path": "activation",
            "message": "apply would activate the active package again to change its database roles or restore its runtime grants"
        }])
    );
    let applied = ctl_ok(&activation_args("apply"));
    assert_eq!(applied["activation"], "role-change");
    assert_eq!(applied["packageDigest"], initial["packageDigest"]);
    assert_eq!(applied["schemaFingerprint"], initial["schemaFingerprint"]);
    assert_ne!(applied["activationId"], initial["activationId"]);
}

/// Restates a published package as an earlier release would have sealed it,
/// and closes the package again.
fn seal_as(package: &Path, release: &str) {
    let manifest_path = package.join("package.json");
    let mut envelope: Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    record_release(&mut envelope["manifest"], release);
    std::fs::write(&manifest_path, canonicalize_json(&envelope).unwrap()).unwrap();
    std::fs::remove_file(package.join("SHA256SUMS")).unwrap();
    write_sum_file(
        package,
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

/// A release outside this release's predecessor window: two minor lines
/// back, or the previous major line.
fn release_outside_the_window() -> String {
    let major: u64 = env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap();
    let minor: u64 = env!("CARGO_PKG_VERSION_MINOR").parse().unwrap();
    if minor >= 2 {
        format!("{major}.{}.0", minor - 2)
    } else {
        format!("{}.0.0", major - 1)
    }
}

/// An active package sealed by a release outside the predecessor window, which
/// this release rebuilds to the same bytes, is this release's own package:
/// `plan` with that package reports nothing pending. When the database lacks
/// an object this release's engine expects, `plan` and `doctor` both say so
/// before anything stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reproduced_active_package_from_an_earlier_release_plans_as_this_releases_own() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, false);
    let database = format!("breg_reproduced_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let rehearsal = deployment.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&rehearsal, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    let measured = ctl_ok(&[
        "test".as_ref(),
        project_root.as_os_str(),
        "--runtime-config".as_ref(),
        rehearsal.as_ref(),
        "--fingerprint-only".as_ref(),
    ]);
    let fingerprint = measured["schemaFingerprint"].as_str().unwrap();
    // The same project with one more optional field.
    let wider_root = deployment.path("wider");
    project(&wider_root, false);
    let mut wider: Value =
        serde_norway::from_str(&std::fs::read_to_string(wider_root.join("registry.yaml")).unwrap())
            .unwrap();
    wider["recordTypes"]["note"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(
            json!({"id": "remark", "type": "string", "maximumLength": 80,
            "classification": "internal"}),
        );
    let wider = serde_norway::to_string(&wider).unwrap();
    std::fs::write(wider_root.join("registry.yaml"), &wider).unwrap();
    let measured_wider = ctl_ok(&[
        "test".as_ref(),
        wider_root.as_os_str(),
        "--runtime-config".as_ref(),
        rehearsal.as_ref(),
        "--fingerprint-only".as_ref(),
    ]);
    let wider_fingerprint = measured_wider["schemaFingerprint"].as_str().unwrap();
    assert_ne!(wider_fingerprint, fingerprint);

    let package = deployment.path("package");
    prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "provision-proof".into(),
        schema_fingerprint: fingerprint.into(),
        project: PackageSourceFile {
            path: "source/registry.yaml".into(),
            bytes: std::fs::read(project_root.join("registry.yaml")).unwrap(),
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".into(),
            bytes: std::fs::read(project_root.join("tests/journeys.yaml")).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .unwrap()
    .publish_to_directory(&package)
    .unwrap();
    let release = release_outside_the_window();
    seal_as(&package, &release);

    let runtime = deployment.write_runtime("activation", &database, &package, "127.0.0.1:0");
    let activation_args = |command: &'static str| -> [&std::ffi::OsStr; 5] {
        [
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            package.as_os_str(),
        ]
    };
    let mut initial_args = activation_args("apply").to_vec();
    initial_args.push("--initial".as_ref());
    assert_eq!(ctl_ok(&initial_args)["activation"], "initial");

    let unchanged = ctl_ok(&activation_args("plan"));
    assert_eq!(unchanged["activation"], "none", "{unchanged:#}");
    assert_eq!(unchanged["pending"], false);
    assert_eq!(unchanged["appliesUnattended"], true, "{unchanged:#}");
    assert_eq!(unchanged["unattendedReasons"], json!([]));
    assert_eq!(unchanged["schemaFingerprint"], fingerprint);
    assert_eq!(unchanged["activeSchemaFingerprint"], fingerprint);

    // The same project rebuilt by this release against the active package is
    // a successor with no change and no statement, and applies unattended.
    let active = load_predecessor_package(
        &package,
        &PackageLoadContext {
            posture: Posture::Production,
        },
    )
    .expect("this release reads the package it reproduces as a baseline");
    let project_bytes = std::fs::read_to_string(project_root.join("registry.yaml")).unwrap();
    let successor_of =
        |predecessor: &VerifiedPredecessorPackage, project: &str, fingerprint: &str, name: &str| {
            let successor = deployment.path(name);
            prepare_package(PackageBuildRequest {
                from_package_digest: Some(predecessor.package_digest().into()),
                compiler_source_revision: "provision-proof".into(),
                schema_fingerprint: fingerprint.into(),
                project: PackageSourceFile {
                    path: "source/registry.yaml".into(),
                    bytes: project.as_bytes().to_vec(),
                },
                modules: vec![],
                fixture_journeys: PackageSourceFile {
                    path: "tests/journeys.yaml".into(),
                    bytes: std::fs::read(project_root.join("tests/journeys.yaml")).unwrap(),
                },
                migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
                    prior_baseline: Box::new(predecessor.migration_baseline().clone()),
                },
            })
            .unwrap()
            .publish_to_directory(&successor)
            .unwrap();
            successor
        };
    let rebuilt = successor_of(&active, &project_bytes, fingerprint, "rebuilt");
    let rebuild = ctl_ok(&[
        "plan".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
        "--package".as_ref(),
        rebuilt.as_os_str(),
    ]);
    assert_eq!(rebuild["activation"], "successor", "{rebuild:#}");
    assert_eq!(rebuild["migration"]["changeCount"], 0);
    assert_eq!(rebuild["migration"]["generatedStatementCount"], 0);
    assert_eq!(rebuild["appliesUnattended"], true, "{rebuild:#}");
    assert_eq!(rebuild["unattendedReasons"], json!([]));
    assert_eq!(rebuild["schemaFingerprint"], fingerprint);
    assert_eq!(rebuild["activeSchemaFingerprint"], fingerprint);

    // A source edit across the two releases changes packaged files, so it
    // needs a person. `apply --unattended` computes that answer itself,
    // refuses with every reason `plan` gives and changes nothing.
    let edited_project = project_bytes.replace(
        "    mutationMode: mutable\n",
        "    mutationMode: mutable\n    label: Notes\n",
    );
    assert_ne!(edited_project, project_bytes);
    let edited = successor_of(&active, &edited_project, fingerprint, "edited");
    let edited_args = |command: &'static str| -> Vec<&std::ffi::OsStr> {
        vec![
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            edited.as_os_str(),
        ]
    };
    let planned = ctl_ok(&edited_args("plan"));
    assert_eq!(planned["appliesUnattended"], false, "{planned:#}");
    let status_args: [&std::ffi::OsStr; 3] = [
        "status".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ];
    let before = ctl_ok(&status_args);
    let mut unattended = edited_args("apply");
    let edited_digest = planned["packageDigest"].as_str().unwrap();
    unattended.extend(unattended_options(edited_digest));
    let (code, refused) = ctl(&unattended);
    assert_eq!(code, 1, "{refused:#}");
    let codes = |entries: &Value| -> Vec<String> {
        entries
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["code"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        codes(&refused["diagnostics"]),
        codes(&planned["unattendedReasons"]),
        "{refused:#}"
    );
    assert!(
        codes(&refused["diagnostics"]).contains(&"breg.unattended.package-file-changed".to_owned()),
        "{refused:#}"
    );
    assert!(
        refused.to_string().contains("`source/registry.yaml`"),
        "{refused:#}"
    );
    assert_eq!(
        ctl_ok(&status_args),
        before,
        "a refused apply records nothing"
    );

    // Another marker on an installed row policy refuses the start. `plan`
    // and `doctor` name the policy and the next step. A rebuild across
    // releases cannot repair the marker unattended.
    let admin = connect_verified(&deployment.base_url, &deployment.ca, Some(&database)).await;
    let policy = admin
        .query_one(
            "SELECT pg_catalog.format('%I ON registry_data.%I', p.polname, c.relname),
                    'registry_data.' || c.relname || '.' || p.polname,
                    pg_catalog.obj_description(p.oid, 'pg_policy')
               FROM pg_catalog.pg_policy p
               JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'registry_data'
              ORDER BY p.polname COLLATE \"C\" LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    let (on, policy_name, marker): (String, String, String) =
        (policy.get(0), policy.get(1), policy.get(2));
    admin
        .batch_execute(&format!("COMMENT ON POLICY {on} IS 'breg/policy/v1/other'"))
        .await
        .unwrap();
    let outdated = ctl_ok(&activation_args("plan"));
    assert_eq!(outdated["pending"], false, "{outdated:#}");
    assert_eq!(outdated["appliesUnattended"], false, "{outdated:#}");
    let (code, doctor) = ctl(&[
        "doctor".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ]);
    assert_eq!(code, 1, "{doctor:#}");
    assert_eq!(
        codes(&outdated["unattendedReasons"]),
        ["breg.unattended.package-not-servable"]
    );
    assert!(
        doctor
            .to_string()
            .contains("startup.database.row-policies-outdated"),
        "{doctor:#}"
    );
    for report in [&outdated, &doctor] {
        let report = report.to_string();
        assert!(report.contains(&policy_name), "{report}");
        assert!(
            report.contains("The previous release still serves this database: start it again."),
            "{report}"
        );
        assert!(report.contains("build a successor package"), "{report}");
    }
    let before = ctl_ok(&status_args);
    let (code, refused) = ctl(&activation_args("apply"));
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(
        codes(&refused["diagnostics"]),
        ["apply.package.not-servable"]
    );
    assert!(
        refused.to_string().contains("build a successor package"),
        "{refused:#}"
    );
    assert_eq!(
        ctl_ok(&status_args),
        before,
        "a refused apply records nothing"
    );

    // The database lacks an index this release's engine owns, as it would
    // after an image swap to a release that adds one. Serving refuses it;
    // `plan` and `doctor` both say so while the old release still serves.
    let dropped_index: String = admin
        .query_one(
            "SELECT pg_catalog.pg_get_indexdef('registry_internal.registry_record_timer_generations_due_idx'::regclass)",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    admin
        .batch_execute("DROP INDEX registry_internal.registry_record_timer_generations_due_idx")
        .await
        .unwrap();
    let drifted = ctl_ok(&activation_args("plan"));
    assert_eq!(drifted["activation"], "none", "{drifted:#}");
    assert_eq!(drifted["pending"], false);
    assert_eq!(drifted["appliesUnattended"], false, "{drifted:#}");
    assert_eq!(
        drifted["unattendedReasons"][0]["code"],
        "breg.unattended.package-not-servable"
    );
    assert_eq!(
        drifted["unattendedReasons"][0]["path"],
        "activePackageDigest"
    );
    let (code, refused) = ctl(&activation_args("apply"));
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(
        codes(&refused["diagnostics"]),
        ["apply.package.not-servable"]
    );
    let (code, doctor) = ctl(&[
        "doctor".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ]);
    assert_eq!(code, 1, "{doctor:#}");
    assert!(
        doctor
            .to_string()
            .contains("startup.database.catalog-drift"),
        "{doctor:#}"
    );
    assert!(
        doctor
            .to_string()
            .contains("registry_record_timer_generations_due_idx"),
        "{doctor:#}"
    );
    admin.batch_execute(&dropped_index).await.unwrap();

    // Another release built the active package. A claim that names another database still needs a person,
    // and over a lost grant the activation does not begin at all.
    let rebuild_args = |command: &'static str| -> Vec<&std::ffi::OsStr> {
        vec![
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            rebuilt.as_os_str(),
        ]
    };
    let rebuild_digest = rebuild["packageDigest"].as_str().unwrap();
    let mut unattended = rebuild_args("apply");
    unattended.extend(unattended_options(rebuild_digest));
    let claim = "UPDATE registry_internal.registry_state SET database_oid =";
    let live: i64 = admin
        .query_one(
            "SELECT database_oid::bigint FROM registry_internal.registry_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    admin
        .batch_execute(&format!("{claim} 1 WHERE singleton"))
        .await
        .unwrap();
    let before = ctl_ok(&status_args);
    let planned = ctl_ok(&rebuild_args("plan"));
    assert_eq!(planned["activation"], "successor", "{planned:#}");
    assert!(
        planned["unattendedReasons"]
            .to_string()
            .contains("`bregctl instance-claim adopt`"),
        "{planned:#}"
    );
    let (code, refused) = ctl(&unattended);
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(
        codes(&refused["diagnostics"]),
        ["breg.unattended.package-not-servable"],
        "{refused:#}"
    );
    assert_eq!(ctl_ok(&status_args), before);
    admin
        .batch_execute(&format!("{claim} {live} WHERE singleton"))
        .await
        .unwrap();
    let before = ctl_ok(&status_args);
    let grant = "SELECT ON registry_internal.registry_state";
    let role = &deployment.runtime_role;
    admin
        .batch_execute(&format!("REVOKE {grant} FROM {role}"))
        .await
        .unwrap();
    for arguments in [&rebuild_args("plan"), &unattended] {
        let (code, refused) = ctl(arguments);
        assert_eq!(code, 1, "{refused:#}");
        assert_eq!(
            codes(&refused["diagnostics"]),
            ["apply.database.catalog-refused"]
        );
    }
    assert_eq!(ctl_ok(&status_args), before);
    admin
        .batch_execute(&format!("GRANT {grant} TO {role}"))
        .await
        .unwrap();

    // The trial notices the changed policy comment and rolls back. Restore
    // the marker before asking the job to activate an equal rebuild.
    let (code, refused) = ctl(&unattended);
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(
        codes(&refused["diagnostics"]),
        ["breg.unattended.engine-schema-change"],
        "{refused:#}"
    );
    assert_eq!(ctl_ok(&status_args), before);
    admin
        .batch_execute(&format!("COMMENT ON POLICY {on} IS '{marker}'"))
        .await
        .unwrap();

    // The rebuild applies with no person present, and names the job.
    let applied = ctl_ok(&unattended);
    assert_eq!(applied["activation"], "successor", "{applied:#}");
    assert_eq!(applied["packageDigest"], rebuild["packageDigest"]);

    // The audit journal names the job, as the keyed hash of its reference.
    let journal = std::fs::read_to_string(deployment.path("audit/breg.bregctl.jsonl")).unwrap();
    assert!(!journal.contains(UNATTENDED_REFERENCE));
    let activation = applied["activationId"].as_str().unwrap();
    let entries: Vec<&str> = journal
        .lines()
        .filter(|line| line.contains(&format!("\"activationId\":\"{activation}\"")))
        .collect();
    assert!(!entries.is_empty(), "the activation is in the journal");
    for entry in entries {
        assert!(entry.contains("\"operatorReference\":\""), "{entry}");
    }

    // It installs the computed policy, so `doctor` is clean and `breg`
    // starts.
    let installed: String = admin
        .query_one(
            "SELECT pg_catalog.obj_description(p.oid, 'pg_policy')
               FROM pg_catalog.pg_policy p
               JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
              WHERE 'registry_data.' || c.relname || '.' || p.polname = $1",
            &[&policy_name],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(installed, marker);
    let port = ReservedPort::new();
    let successor = deployment.write_runtime(
        "successor",
        &database,
        &rebuilt,
        &port.address().to_string(),
    );
    ctl_ok(&[
        "doctor".as_ref(),
        "--runtime-config".as_ref(),
        successor.as_ref(),
    ]);
    // Another package put in the same place while the answer is computed is
    // not the one the answer holds for, so `apply` refuses it by its digest.
    let active = load_predecessor_package(
        &rebuilt,
        &PackageLoadContext {
            posture: Posture::Production,
        },
    )
    .unwrap();
    let candidate = successor_of(&active, &wider, wider_fingerprint, "next");
    let context = PackageLoadContext {
        posture: Posture::Production,
    };
    let meant = load_package(&candidate, &context).unwrap();
    let other = successor_of(&active, &edited_project, fingerprint, "other");
    let status_args: [&std::ffi::OsStr; 3] = [
        "status".as_ref(),
        "--runtime-config".as_ref(),
        successor.as_ref(),
    ];
    let before = ctl_ok(&status_args);
    let place = deployment.path("candidate");
    std::fs::rename(&candidate, &place).unwrap();
    let holder = connect_verified(&deployment.base_url, &deployment.ca, Some(&database)).await;
    holder
        .batch_execute(
            "BEGIN; LOCK TABLE registry_internal.registry_state IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
    let replaced = {
        let (runtime, place) = (successor.clone(), place.clone());
        let digest = meant.package_digest().to_owned();
        tokio::task::spawn_blocking(move || {
            let mut arguments: Vec<&std::ffi::OsStr> = vec![
                "apply".as_ref(),
                "--runtime-config".as_ref(),
                runtime.as_ref(),
                "--package".as_ref(),
                place.as_os_str(),
            ];
            arguments.extend(unattended_options(&digest));
            ctl(&arguments)
        })
    };
    let mut waits = false;
    for _ in 0..200 {
        waits = holder
            .query_one(
                "SELECT EXISTS (
                     SELECT FROM pg_catalog.pg_locks
                      WHERE relation = 'registry_internal.registry_state'::regclass
                        AND NOT granted)",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        if waits {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(waits, "the answer is computed against the database");
    std::fs::rename(&place, &candidate).unwrap();
    std::fs::rename(&other, &place).unwrap();
    holder.batch_execute("ROLLBACK").await.unwrap();
    let (code, refused) = replaced.await.unwrap();
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(
        codes(&refused["diagnostics"]),
        ["apply.package.digest-mismatch"],
        "{refused:#}"
    );
    assert_eq!(
        ctl_ok(&status_args),
        before,
        "a refused apply records nothing"
    );

    let config = registry_breg::runtime_config::load_runtime_config(
        Path::new(&successor),
        registry_platform_config::DeclaredPosture {
            posture: Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    )
    .expect("the successor's runtime file loads");
    registry_breg::startup::prepare_loaded(config)
        .await
        .expect("breg starts over the policies the rebuild installed");

    // The package that was meant activates with no person present, and
    // `doctor` finds nothing to repair.
    let runtime = deployment.write_runtime("next", &database, &candidate, "127.0.0.1:0");
    let mut arguments: Vec<&std::ffi::OsStr> = vec![
        "apply".as_ref(),
        "--runtime-config".as_ref(),
        successor.as_ref(),
        "--package".as_ref(),
        candidate.as_os_str(),
    ];
    arguments.extend(unattended_options(meant.package_digest()));
    let applied = ctl_ok(&arguments);
    assert_eq!(applied["activation"], "successor", "{applied:#}");
    assert_eq!(applied["packageDigest"], meant.package_digest());
    ctl_ok(&[
        "doctor".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ]);
}

/// An update that stops half way is repeated with the same commands. Each
/// `apply` of the package the database already runs answers `change: none`
/// and names the activation that installed it, also with `--initial` and with
/// a runtime file that still names the replaced package. None of the repeats
/// starts an activation, and a runtime file that names any other package
/// stays refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_apply_answers_unchanged_at_every_step_of_an_update() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, false);
    let database = format!("breg_repeated_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let rehearsal = deployment.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&rehearsal, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    let source = std::fs::read_to_string(project_root.join("registry.yaml")).unwrap();
    let edited = |edit: fn(&mut Value)| {
        let mut project: Value = serde_norway::from_str(&source).unwrap();
        edit(&mut project["recordTypes"]["note"]);
        serde_norway::to_string(&project).unwrap()
    };
    let publish = |name: &str, source: &str, from, migration_plan| {
        let package = deployment.path(name);
        let root = deployment.path(&format!("{name}-project"));
        project(&root, false);
        std::fs::write(root.join("registry.yaml"), source).unwrap();
        let measured = ctl_ok(&[
            "test".as_ref(),
            root.as_os_str(),
            "--runtime-config".as_ref(),
            rehearsal.as_ref(),
            "--fingerprint-only".as_ref(),
        ]);
        let fingerprint = measured["schemaFingerprint"].as_str().unwrap();
        prepare_package(PackageBuildRequest {
            from_package_digest: from,
            compiler_source_revision: "provision-proof".into(),
            schema_fingerprint: fingerprint.into(),
            project: PackageSourceFile {
                path: "source/registry.yaml".into(),
                bytes: source.as_bytes().to_vec(),
            },
            modules: vec![],
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".into(),
                bytes: std::fs::read(project_root.join("tests/journeys.yaml")).unwrap(),
            },
            migration_plan,
        })
        .unwrap()
        .publish_to_directory(&package)
        .unwrap();
        package
    };
    let first = publish(
        "first",
        &source,
        None,
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let unrelated = publish(
        "unrelated",
        &edited(|note| note["label"] = json!("Other notes")),
        None,
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let active = load_predecessor_package(
        &first,
        &PackageLoadContext {
            posture: Posture::Production,
        },
    )
    .unwrap();
    // It adds one optional field, which needs no person.
    let successor = publish(
        "successor",
        &edited(|note| {
            note["fields"].as_array_mut().unwrap().push(json!({
                "id": "remark", "type": "string", "maximumLength": 80,
                "classification": "internal"
            }));
        }),
        Some(active.package_digest().into()),
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(active.migration_baseline().clone()),
        },
    );
    let runtime = deployment.write_runtime("activation", &database, &first, "127.0.0.1:0");
    let args = |command: &'static str, package: &Path, option: Option<&'static str>| {
        let mut args: Vec<std::ffi::OsString> = vec![
            command.into(),
            "--runtime-config".into(),
            (&runtime).into(),
            "--package".into(),
            package.into(),
        ];
        if option == Some("--unattended") {
            let context = PackageLoadContext {
                posture: Posture::Production,
            };
            let target = load_package(package, &context).unwrap();
            args.extend(unattended_options(target.package_digest()).map(Into::into));
        } else {
            args.extend(option.map(Into::into));
        }
        args
    };
    let run = |args: Vec<std::ffi::OsString>| {
        ctl(&args.iter().map(|arg| arg.as_os_str()).collect::<Vec<_>>())
    };
    let status = || {
        ctl_ok(&[
            "status".as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
        ])
    };
    let unchanged = |package: &Path, option, activated: &Value| {
        let before = status();
        let (code, report) = run(args("apply", package, option));
        assert_eq!(code, 0, "{report:#}");
        assert_eq!(report["change"], "none", "{report:#}");
        assert_eq!(report["applied"], false);
        assert_eq!(report["activation"], "none");
        assert_eq!(report["packageDigest"], activated["packageDigest"]);
        assert_eq!(report["activeActivationId"], activated["activationId"]);
        let entry = before["ledger"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["activationId"] == activated["activationId"])
            .unwrap();
        assert_eq!(report["activatedAt"], entry["appliedAt"]);
        assert!(report["activatedAt"].is_string());
        assert!(report.get("activationId").is_none(), "{report:#}");
        assert!(report.get("restartRequired").is_none(), "{report:#}");
        assert_eq!(status(), before, "an unchanged apply records no activation");
        report["nextStep"].as_str().unwrap().to_owned()
    };
    let refused = |args: Vec<std::ffi::OsString>, code: &str| {
        let before = status();
        let (exit, report) = run(args);
        assert_eq!(exit, 1, "{report:#}");
        assert_eq!(report["diagnostics"][0]["code"], code, "{report:#}");
        assert_eq!(status(), before, "a refused apply records nothing");
    };
    let restart = "Restart the service unless you know that it was restarted after this activation finished. Then run `bregctl doctor --runtime-config FILE`.";

    let (code, initial) = run(args("apply", &first, Some("--initial")));
    assert_eq!(code, 0, "{initial:#}");
    assert_eq!(initial["change"], "activate");
    assert_eq!(initial["applied"], true);
    let left = initial["nextStep"].as_str().unwrap();
    assert!(left.contains("`bregctl verify"), "{left}");
    assert!(initial.get("trialInstallation").is_none(), "{initial:#}");
    assert_eq!(unchanged(&first, Some("--initial"), &initial), restart);
    assert_eq!(unchanged(&first, None, &initial), restart);
    assert_eq!(unchanged(&first, Some("--unattended"), &initial), restart);

    let admin = connect_verified(&deployment.base_url, &deployment.ca, Some(&database)).await;
    let state = "SELECT ON registry_internal.registry_state";
    let role = &deployment.runtime_role;
    let granted = || async {
        admin
            .query_one(
                "SELECT pg_catalog.has_table_privilege($1, 'registry_internal.registry_state', 'SELECT')",
                &[role],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    };
    // A grant lost after the apply computed its answer, and before it takes
    // its lock to activate, is not in that answer: the apply refuses and gives
    // nothing back.
    let grant_lost_after_the_answer = || async {
        let before = status();
        let (code, refused) = apply_over_a_later_change(
            &deployment,
            &database,
            &successor,
            args("apply", &successor, Some("--unattended")),
            &format!("REVOKE {state} FROM {role}"),
        )
        .await;
        assert_eq!(code, 1, "{refused:#}");
        assert_eq!(
            refused["diagnostics"][0]["code"], "apply.plan.outdated",
            "{refused:#}"
        );
        assert_eq!(status(), before, "a refused apply records nothing");
        assert!(!granted().await, "a refused apply gives no grant back");
    };

    // A successor of the same release applies with no person present. One over
    // a database whose runtime role lost a grant needs a person, whether the
    // grant went before the answer or after it. The reason names the way out:
    // an apply of the active package gives the grant back, and then the
    // successor applies with no person present.
    let answer = || {
        let (code, planned) = run(args("plan", &successor, None));
        assert_eq!(code, 0, "{planned:#}");
        assert_eq!(planned["activation"], "successor", "{planned:#}");
        planned["unattendedReasons"].clone()
    };
    assert_eq!(answer(), json!([]));
    grant_lost_after_the_answer().await;
    let reasons = answer();
    assert_eq!(reasons.as_array().unwrap().len(), 1, "{reasons:#}");
    assert_eq!(reasons[0]["code"], "breg.unattended.package-not-servable");
    let reason = reasons[0]["message"].as_str().unwrap();
    assert!(reason.contains("lost a grant"), "{reason}");
    assert!(
        reason.contains("`bregctl apply` with the active package"),
        "{reason}"
    );
    refused(
        args("apply", &successor, Some("--unattended")),
        "breg.unattended.package-not-servable",
    );
    assert!(!granted().await, "a refused apply gives no grant back");
    let (code, restored) = run(args("apply", &first, None));
    assert_eq!(code, 0, "{restored:#}");
    assert_eq!(restored["change"], "activate");
    assert_eq!(restored["packageDigest"], initial["packageDigest"]);
    assert!(granted().await, "the active package gives its grant back");
    assert_eq!(answer(), json!([]));
    let (code, applied) = run(args("apply", &successor, Some("--unattended")));
    assert_eq!(code, 0, "{applied:#}");
    assert_eq!(applied["change"], "activate");
    assert_eq!(applied["activation"], "successor");

    // The runtime file still names the first package. The answer says what to
    // set, and `plan` agrees that nothing is pending.
    let next_step = unchanged(&successor, None, &applied);
    assert!(next_step.contains("`package.root`"), "{next_step}");
    assert!(
        next_step.contains("`package.expectedDigest`"),
        "{next_step}"
    );
    unchanged(&successor, Some("--unattended"), &applied);
    let (code, planned) = run(args("plan", &successor, None));
    assert_eq!(code, 0, "{planned:#}");
    assert_eq!(planned["activation"], "none", "{planned:#}");
    assert_eq!(planned["appliesUnattended"], true, "{planned:#}");
    assert_eq!(planned["activePackageDigest"], applied["packageDigest"]);
    // The first package is not the target any more.
    refused(args("apply", &first, None), "apply.package.active-mismatch");

    // A lost grant is an activation, which neither repeat starts.
    admin
        .batch_execute(&format!("REVOKE {state} FROM {role}"))
        .await
        .unwrap();
    refused(
        args("apply", &successor, None),
        "apply.package.active-mismatch",
    );
    refused(
        args("apply", &successor, Some("--initial")),
        "apply.initial.already-initialized",
    );
    admin
        .batch_execute(&format!("GRANT {state} TO {role}"))
        .await
        .unwrap();

    let point_at = |package: &Path| {
        let mut config: Value =
            serde_norway::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
        config["package"]["root"] = json!(package);
        std::fs::write(&runtime, serde_norway::to_string(&config).unwrap()).unwrap();
    };
    point_at(&unrelated);
    refused(
        args("apply", &successor, None),
        "apply.package.active-mismatch",
    );
    point_at(&successor);
    assert_eq!(unchanged(&successor, None, &applied), restart);

    // A row policy with another marker is all that differs, and this release
    // built the package: `plan` announces the repair, and the active package
    // applies again with no person present.
    let policy = admin
        .query_one(
            "SELECT pg_catalog.format('%I ON registry_data.%I', p.polname, c.relname),
                    'registry_data.' || c.relname || '.' || p.polname
               FROM pg_catalog.pg_policy p
               JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
               JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
              WHERE n.nspname = 'registry_data'
              ORDER BY p.polname COLLATE \"C\" LIMIT 1",
            &[],
        )
        .await
        .unwrap();
    let (on, name): (String, String) = (policy.get(0), policy.get(1));
    admin
        .batch_execute(&format!("COMMENT ON POLICY {on} IS 'breg/policy/v1/other'"))
        .await
        .unwrap();
    let doctor: [&std::ffi::OsStr; 3] = [
        "doctor".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ];
    let (code, outdated) = ctl(&doctor);
    assert_eq!(code, 1, "{outdated:#}");
    assert!(
        outdated
            .to_string()
            .contains("Run `bregctl apply` with it again"),
        "{outdated:#}"
    );
    let (code, planned) = run(args("plan", &successor, None));
    assert_eq!(code, 0, "{planned:#}");
    assert_eq!(planned["activation"], "role-change", "{planned:#}");
    assert_eq!(planned["pending"], true);
    assert_eq!(planned["repairedRowPolicies"], json!([name]));
    assert_eq!(planned["appliesUnattended"], true, "{planned:#}");

    // A grant lost beside it is not in the answer of the repair either.
    grant_lost_after_the_answer().await;
    admin
        .batch_execute(&format!("GRANT {state} TO {role}"))
        .await
        .unwrap();

    let (code, repaired) = run(args("apply", &successor, Some("--unattended")));
    assert_eq!(code, 0, "{repaired:#}");
    assert_eq!(repaired["change"], "activate");
    assert_eq!(repaired["repairedRowPolicies"], json!([name]));
    assert_eq!(repaired["packageDigest"], applied["packageDigest"]);
    ctl_ok(&doctor);
    unchanged(&successor, None, &repaired);
}

/// Runs an `apply --unattended` of `package`, and `statements` in a session of
/// their own after the command computed its answer and before it takes its lock
/// to activate. That session stays open until the command ends.
///
/// The command takes the apply lock three times for the answer, to read the
/// recorded state twice and to plan, before it takes it again to apply. The
/// lock goes to the waiting sessions in the order they asked for it, so two
/// sessions of this test let it through one at a time.
async fn apply_over_a_later_change(
    deployment: &Deployment,
    database: &str,
    package: &Path,
    arguments: Vec<std::ffi::OsString>,
    statements: &str,
) -> (i32, Value) {
    let session = || connect_verified(&deployment.base_url, &deployment.ca, Some(database));
    let context = PackageLoadContext {
        posture: Posture::Production,
    };
    let registry_id = load_package(package, &context)
        .unwrap()
        .manifest()
        .package_id
        .clone();
    let lock = RegistryLockKey::derive(&registry_id).unwrap().get();
    let (admin, first_gate, second_gate) = (session().await, session().await, session().await);
    let waiting = |expected: i64| {
        let admin = &admin;
        async move {
            for _ in 0..1500 {
                let count: i64 = admin
                    .query_one(
                        "SELECT count(*) FROM pg_catalog.pg_locks
                          WHERE locktype = 'advisory' AND NOT granted
                            AND database = (SELECT oid FROM pg_catalog.pg_database
                                             WHERE datname = pg_catalog.current_database())",
                        &[],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if count == expected {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            panic!("{expected} session(s) wait for the apply lock");
        }
    };
    let (take, give) = (
        "SELECT pg_catalog.pg_advisory_lock($1)",
        "SELECT pg_catalog.pg_advisory_unlock($1)",
    );
    first_gate.execute(take, &[&lock]).await.unwrap();
    let raced = tokio::task::spawn_blocking(move || {
        ctl(&arguments
            .iter()
            .map(|argument| argument.as_os_str())
            .collect::<Vec<_>>())
    });
    let (mut holds, mut next) = (&first_gate, &second_gate);
    for _ in 0..3 {
        waiting(1).await;
        let (taken, ()) = tokio::join!(async { next.execute(take, &[&lock]).await }, async {
            waiting(2).await;
            holds.execute(give, &[&lock]).await.unwrap();
        });
        taken.unwrap();
        std::mem::swap(&mut holds, &mut next);
    }
    holds.batch_execute(statements).await.unwrap();
    holds.execute(give, &[&lock]).await.unwrap();
    raced.await.unwrap()
}

async fn has_continuations(session: &tokio_postgres::Client) -> bool {
    session
        .query_one(
            "SELECT to_regclass($1::text) IS NOT NULL",
            &[&CONTINUATIONS],
        )
        .await
        .unwrap()
        .get(0)
}

async fn has_document_type(session: &tokio_postgres::Client) -> bool {
    session
        .query_one(
            "SELECT EXISTS (SELECT FROM information_schema.columns
              WHERE table_schema = 'registry_internal'
                AND table_name = 'registry_proposal_attachments'
                AND column_name = 'document_type' AND data_type = 'text' AND is_nullable = 'YES')",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

/// A frozen package the released v0.62.0 sealed.
fn sealed_by_v062(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!(
            "../registry-breg/tests/fixtures/v0.62.0-action-{name}/package"
        ))
        .canonicalize()
        .unwrap()
}

/// The register revision that `bregctl package` of v0.62.0 reported for the
/// frozen predecessor, and that BReg v0.62.0 served.
const V062_REVISION: &str =
    "sha256:b4346930071f40c0eb1b5da6228b388f40d39190ec23553e48f120bbcec098a5";

/// A test-only release inside the predecessor window, with no rehearsed step.
/// Keep the actual v0.62.0 seal for refusal checks. For the positive migration
/// assertions use a separate synthetic archive with the old schema and files.
const UNREHEARSED: &str = "0.63.9998";

fn unrehearsed_predecessor(deployment: &Deployment) -> PathBuf {
    let frozen = sealed_by_v062("predecessor");
    let archive = registry_breg::package::verify_shared_package(&frozen).unwrap();
    let root = deployment.path("unrehearsed");
    for name in archive.files().chain(["SHA256SUMS"]) {
        let target = root.join(name);
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::copy(frozen.join(name), target).unwrap();
    }
    seal_as(&root, UNREHEARSED);
    root
}

async fn activate_predecessor_as_v062(deployment: &Deployment, database: &str, root: &Path) {
    let context = PackageLoadContext {
        posture: Posture::Production,
    };
    let (package, registry) = load_predecessor_rehearsal_baseline(root, &context).unwrap();
    assert_eq!(package.compiler_release(), Some(UNREHEARSED));
    assert_eq!(
        package.package_digest(),
        registry_breg::package::verify_shared_package(root)
            .unwrap()
            .digest()
    );
    let url = deployment.url(&deployment.migration, &deployment.passwords[0], database);
    let migration = connect_verified(&url, &deployment.ca, None).await;
    let runtime = registry_breg::postgres::SqlIdentifier::parse(&deployment.runtime_role).unwrap();
    let identity = activate_as_v062(
        &migration,
        &runtime,
        "provision-proof",
        &registry,
        package.package_digest(),
        V062_REVISION,
    )
    .await;
    assert_eq!(identity.schema_fingerprint, package.schema_fingerprint());
}

/// What the engine records of its activations, and the tables it has.
async fn engine_state(session: &tokio_postgres::Client) -> Value {
    session
        .query_one(
            "SELECT jsonb_build_object(
                 'state', (SELECT jsonb_agg(to_jsonb(state) ORDER BY to_jsonb(state)::text)
                             FROM registry_internal.registry_state AS state),
                 'migrations', (SELECT jsonb_agg(to_jsonb(step) ORDER BY to_jsonb(step)::text)
                                  FROM registry_internal.registry_migrations AS step),
                 'tables', (SELECT jsonb_agg(relation.oid::regclass::text ORDER BY relation.oid)
                              FROM pg_catalog.pg_class AS relation
                             WHERE relation.relkind = 'r'
                               AND relation.relnamespace::regnamespace::text
                                   IN ('registry_internal', 'registry_data')))::text",
            &[],
        )
        .await
        .map(|row| serde_json::from_str(row.get(0)).unwrap())
        .unwrap()
}

/// `plan` and `apply` refuse `package` over `runtime`, name the way out and
/// change nothing.
async fn assert_rebuild_required(session: &tokio_postgres::Client, runtime: &str, package: &Path) {
    let before = engine_state(session).await;
    for command in ["plan", "apply"] {
        let (code, refused) = ctl(&[
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            package.as_os_str(),
        ]);
        assert_eq!(code, 1, "{refused:#}");
        let diagnostic = &refused["diagnostics"][0];
        assert_eq!(
            diagnostic["code"], "apply.package.build-mismatch",
            "{refused:#}"
        );
        let message = diagnostic["message"].as_str().unwrap();
        for step in ["bregctl test", "bregctl package", "--baseline-package"] {
            assert!(message.contains(step), "{step}: {message}");
        }
    }
    assert_eq!(engine_state(session).await, before);
}

/// The Actions whose prepared calls go on, with the register they were
/// prepared under.
async fn continued(session: &tokio_postgres::Client) -> Vec<(String, String)> {
    session
        .query(
            &format!("SELECT action_id, registry_revision FROM {CONTINUATIONS} ORDER BY action_id"),
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

/// Both Actions, with the register v0.62.0 served.
fn both_actions_continue_from_v062() -> Vec<(String, String)> {
    ["renew-permit", "request-permit"]
        .map(|action| (action.to_owned(), V062_REVISION.to_owned()))
        .to_vec()
}

/// Copies the project of `package` and answers it with the schema fingerprint
/// this release measures for it.
fn measured_by_this_release(deployment: &mut Deployment, package: &Path) -> (PathBuf, String) {
    let project_root = deployment.path("project");
    std::fs::create_dir_all(project_root.join("tests")).unwrap();
    std::fs::copy(
        package.join("source/registry.yaml"),
        project_root.join("registry.yaml"),
    )
    .unwrap();
    std::fs::copy(
        package.join("tests/journeys.yaml"),
        project_root.join("tests/journeys.yaml"),
    )
    .unwrap();
    let rehearsal_database = format!("breg_v062_test_{}", deployment.suffix);
    deployment.databases.push(rehearsal_database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let rehearsal = deployment.write_runtime(
        "rehearsal",
        &rehearsal_database,
        &empty_package,
        "127.0.0.1:0",
    );
    let (code, provisioned) = deployment.provision_project(&rehearsal, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    let measured = ctl_ok(&[
        "test".as_ref(),
        project_root.as_os_str(),
        "--runtime-config".as_ref(),
        rehearsal.as_ref(),
        "--fingerprint-only".as_ref(),
    ]);
    let fingerprint = measured["schemaFingerprint"].as_str().unwrap().to_owned();
    (project_root, fingerprint)
}

/// Seals `source` with this release as the successor of `active`.
fn publish_successor(
    active: &VerifiedPredecessorPackage,
    project_root: &Path,
    source: &str,
    fingerprint: &str,
    to: &Path,
) {
    let revision = source
        .lines()
        .find_map(|line| line.trim().strip_prefix("sourceRevision: "))
        .unwrap();
    prepare_package(PackageBuildRequest {
        from_package_digest: Some(active.package_digest().into()),
        compiler_source_revision: revision.into(),
        schema_fingerprint: fingerprint.into(),
        project: PackageSourceFile {
            path: "source/registry.yaml".into(),
            bytes: source.as_bytes().to_vec(),
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".into(),
            bytes: std::fs::read(project_root.join("tests/journeys.yaml")).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(active.migration_baseline().clone()),
        },
    })
    .unwrap()
    .publish_to_directory(to)
    .unwrap();
}

/// An operator who changes only the programs keeps the package v0.62.0 sealed.
/// This release refuses it and changes nothing. Separately, rebuild over a
/// synthetic predecessor to exercise the table, pending calls and role change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_untouched_v062_package_is_refused_and_the_rebuilt_one_upgrades() {
    let mut deployment = Deployment::new().await;
    let package = sealed_by_v062("predecessor");
    let (project_root, fingerprint) = measured_by_this_release(&mut deployment, &package);
    let database = format!("breg_v062_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let runtime = deployment.write_runtime("activation", &database, &package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&runtime, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    let baseline = unrehearsed_predecessor(&deployment);
    activate_predecessor_as_v062(&deployment, &database, &baseline).await;
    let session = connect_verified(&deployment.base_url, &deployment.ca, Some(&database)).await;

    let run = |command: &str, runtime: &str, package: &Path| {
        ctl_ok(&[
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            package.as_os_str(),
        ])
    };
    let before = engine_state(&session).await;
    let (code, refused) = ctl(&[
        "doctor".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ]);
    assert_eq!(code, 1, "{refused:#}");
    let refused = refused.to_string();
    assert!(refused.contains("startup.package.refused"), "{refused}");
    assert!(refused.contains("--baseline-package"), "{refused}");
    let (code, refused) = deployment.provision(&runtime, Some(&package));
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(engine_state(&session).await, before);
    assert_rebuild_required(&session, &runtime, &package).await;

    // Only the synthetic predecessor is eligible for the positive checks.
    let runtime = deployment.write_runtime("baseline", &database, &baseline, "127.0.0.1:0");
    let active = load_predecessor_package(
        &baseline,
        &PackageLoadContext {
            posture: Posture::Production,
        },
    )
    .unwrap();
    let source = std::fs::read_to_string(project_root.join("registry.yaml")).unwrap();
    let publish = |source: &str, to: &Path| {
        publish_successor(&active, &project_root, source, &fingerprint, to);
    };

    // A new hook that only informs stops nothing, so the plan names who gets
    // which field. The plan changes nothing.
    let constraints = "    constraints:\n";
    assert_eq!(source.matches(constraints).count(), 1);
    let informing = source.replace(
        constraints,
        &format!(
            "    hooks:\n      - {{id: issued, phase: after, trigger: created, \
             projection: [number, holder], \
             handler: {{type: url, destinationId: ministry}}}}\n{constraints}"
        ),
    );
    let with_hook = deployment.path("with-hook");
    publish(&informing, &with_hook);
    private_file(&deployment.path("secrets").join("event-key"), &[0x5a; 32]);
    let mut config: Value =
        serde_norway::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
    config["destinations"] = json!({"hooks": {"ministry": {
        "origin": "https://ministry.example/", "path": "/events",
        "networkProfile": "production-https", "dnsFamily": "dual-stack-strict",
        "allowedPrivateCidrs": [], "hmacSha256KeyRef": "secret:file/event-key",
        "classificationCeiling": "restricted",
        "deliveryCeilings": {"attemptTimeoutMilliseconds": 1000, "maximumAttempts": 3}
    }}});
    let runtime_with_hook = deployment.path("activation-with-hook.yaml");
    std::fs::write(
        &runtime_with_hook,
        serde_norway::to_string(&config).unwrap(),
    )
    .unwrap();
    let informed = ctl_ok(&[
        "plan".as_ref(),
        "--runtime-config".as_ref(),
        runtime_with_hook.as_os_str(),
        "--package".as_ref(),
        with_hook.as_os_str(),
    ]);
    assert_eq!(
        informed["newHookReceivers"],
        json!([{
            "destinationId": "ministry",
            "owner": {"type": "record-type", "recordType": "permit", "trigger": "created"},
            "hook": "issued",
            "fields": [
                {"field": "holder", "classification": "restricted"},
                {"field": "number", "classification": "internal"}
            ]
        }]),
        "{informed:#}"
    );
    assert!(informed.get("changedRulesAroundActions").is_none());
    assert!(informed.get("activeRulesUnreadable").is_none());

    let rebuilt = deployment.path("rebuilt");
    publish(&source, &rebuilt);
    let planned = run("plan", &runtime, &rebuilt);
    assert_eq!(planned["activation"], "successor", "{planned:#}");
    assert_eq!(planned["migration"]["changeCount"], 0);
    // A person looks at the engine's own change first.
    assert_eq!(planned["appliesUnattended"], false);
    // No upgrade from that release to this one was rehearsed, so nothing names
    // the table that the engine adds.
    let postgres_major: i32 = session
        .query_one(
            "SELECT current_setting('server_version_num')::integer / 10000",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let combination =
        format!("v{UNREHEARSED} on PostgreSQL {postgres_major} with the role mode `split`");
    for (code, named) in [
        ("breg.unattended.engine-schema-change", "schema fingerprint"),
        ("breg.unattended.release-not-proven", combination.as_str()),
    ] {
        assert!(
            planned["unattendedReasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason["code"] == code
                    && reason["message"].as_str().unwrap().contains(named)),
            "{code}: {planned:#}"
        );
    }
    let files: Vec<&str> = planned["unattendedReasons"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|reason| reason["code"] == "breg.unattended.package-file-changed")
        .map(|reason| reason["message"].as_str().unwrap())
        .collect();
    // The API of this release differs from the one v0.62.0 described.
    let expected = [
        "/openapi.json`",
        "/renew-permit.availability.response.schema.json`",
        "/request-permit.invoke.response.schema.json`",
        "metadata/registry.json`",
    ];
    assert_eq!(files.len(), expected.len(), "{planned:#}");
    for changed in expected {
        assert!(
            files.iter().any(|message| message.contains(changed)),
            "{changed}: {planned:#}"
        );
    }
    assert!(planned.get("newHookReceivers").is_none(), "{planned:#}");
    run("apply", &runtime, &rebuilt);
    assert_eq!(continued(&session).await, both_actions_continue_from_v062());

    // The upgraded register now serves with the migration role alone.
    let runtime = deployment.write_runtime("rebuilt", &database, &rebuilt, "127.0.0.1:0");
    let doctor = || {
        ctl_ok(&[
            "doctor".as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
        ])
    };
    doctor();
    let unchanged = run("plan", &runtime, &rebuilt);
    assert_eq!(unchanged["activation"], "none", "{unchanged:#}");
    assert_eq!(unchanged["appliesUnattended"], true, "{unchanged:#}");
    let mut config: Value =
        serde_norway::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
    config["database"]["roles"]["runtime"] = json!(deployment.migration);
    config["database"]["runtimeUrlRef"] = config["database"]["migrationUrlRef"].clone();
    std::fs::write(&runtime, serde_norway::to_string(&config).unwrap()).unwrap();
    let (code, provisioned) = deployment.provision(&runtime, Some(&rebuilt));
    assert_eq!(code, 0, "{provisioned:#}");
    let planned = run("plan", &runtime, &rebuilt);
    assert_eq!(planned["activation"], "role-change", "{planned:#}");
    let changed = run("apply", &runtime, &rebuilt);
    assert_eq!(changed["activation"], "role-change", "{changed:#}");
    assert_eq!(changed["packageDigest"], unchanged["packageDigest"]);
    assert_eq!(changed["schemaFingerprint"], unchanged["schemaFingerprint"]);
    assert_eq!(continued(&session).await, both_actions_continue_from_v062());
    doctor();
}

/// A restored copy is adopted, also when another release sealed its active
/// package. A copy restored without its grants or without its comments, or
/// taken in maintenance, is refused with the next step for that package.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_copy_is_adopted_and_a_refusal_names_the_next_step() {
    adopt_a_restored_copy(None).await;
    adopt_a_restored_copy(Some(&release_outside_the_window())).await;
}

/// `sealed_by` is the release that sealed the package, if not this one.
async fn adopt_a_restored_copy(sealed_by: Option<&str>) {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, false);
    let database = format!("breg_copy_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let rehearsal = deployment.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&rehearsal, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    let measured = ctl_ok(&[
        "test".as_ref(),
        project_root.as_os_str(),
        "--runtime-config".as_ref(),
        rehearsal.as_ref(),
        "--fingerprint-only".as_ref(),
    ]);
    let package = deployment.path("package");
    prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "provision-proof".into(),
        schema_fingerprint: measured["schemaFingerprint"].as_str().unwrap().into(),
        project: PackageSourceFile {
            path: "source/registry.yaml".into(),
            bytes: std::fs::read(project_root.join("registry.yaml")).unwrap(),
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".into(),
            bytes: std::fs::read(project_root.join("tests/journeys.yaml")).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .unwrap()
    .publish_to_directory(&package)
    .unwrap();
    if let Some(release) = sealed_by {
        seal_as(&package, release);
    }
    let runtime = deployment.write_runtime("copy", &database, &package, "127.0.0.1:0");
    ctl_ok(&[
        "apply".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
        "--package".as_ref(),
        package.as_os_str(),
        "--initial".as_ref(),
    ]);
    let session = connect_verified(&deployment.base_url, &deployment.ca, Some(&database)).await;
    let row = session
        .query_one(
            "SELECT (SELECT format('%I.%I', schemaname, viewname) FROM pg_views
                      WHERE schemaname = 'registry_source' ORDER BY 1 LIMIT 1),
                    (SELECT format('%I ON %I.%I', policyname, schemaname, tablename)
                       FROM pg_policies WHERE schemaname = 'registry_data' ORDER BY 1 LIMIT 1),
                    (SELECT obj_description(p.oid, 'pg_policy') FROM pg_policy p
                       JOIN pg_policies s ON s.policyname = p.polname
                        AND format('%I.%I', s.schemaname, s.tablename)::regclass = p.polrelid
                      WHERE s.schemaname = 'registry_data'
                      ORDER BY format('%I ON %I.%I', s.policyname, s.schemaname, s.tablename) LIMIT 1)",
            &[],
        )
        .await
        .unwrap();
    let (view, policy, comment): (String, String, String) = (row.get(0), row.get(1), row.get(2));
    let role = &deployment.runtime_role;
    // The claim names another database, and one definition differs.
    session
        .batch_execute(&format!(
            "UPDATE registry_internal.registry_state SET database_oid = 1;
             ALTER VIEW {view} SET (security_invoker = false)"
        ))
        .await
        .unwrap();
    let refused = |arguments: &[&str]| {
        let mut command: Vec<&std::ffi::OsStr> =
            arguments.iter().map(|word| word.as_ref()).collect();
        command.extend(["--runtime-config".as_ref(), runtime.as_ref()] as [&std::ffi::OsStr; 2]);
        let (code, report) = ctl(&command);
        assert_eq!(code, 1, "{report:#}");
        report["diagnostics"][0].clone()
    };
    let adopt = ["instance-claim", "adopt", "--acknowledge-original-retired"];
    let maintenance = "UPDATE registry_internal.registry_state SET maintenance_status = 'failed',
                              maintenance_target_package_digest = active_package_digest";
    let ready = "UPDATE registry_internal.registry_state SET maintenance_status = 'ready',
                        maintenance_target_package_digest = NULL";
    let (definitions_differ, policies_differ) = if sealed_by.is_none() {
        (
            "Find out who changed the database, or restore a backup taken under the active package",
            "If the instance claim names this database, run `bregctl apply` with the active package again",
        )
    } else {
        (
            "Keep the database stopped and ask for help",
            "run this command with the `bregctl` of the release that built the active package",
        )
    };
    for (change, undo, step) in [
        (
            format!("REVOKE SELECT ON {view} FROM \"{role}\""),
            format!("GRANT SELECT ON {view} TO \"{role}\""),
            "If the dump was restored with `--no-acl`, restore it again without that option",
        ),
        (
            format!("COMMENT ON POLICY {policy} IS NULL"),
            format!("COMMENT ON POLICY {policy} IS '{comment}'"),
            definitions_differ,
        ),
        (
            format!("COMMENT ON POLICY {policy} IS NULL; ALTER VIEW {view} SET (security_invoker = true)"),
            format!("COMMENT ON POLICY {policy} IS '{comment}'; ALTER VIEW {view} SET (security_invoker = false)"),
            policies_differ,
        ),
        (
            maintenance.to_owned(),
            ready.to_owned(),
            "Run `bregctl migration reconcile --apply` with the package that `bregctl status` names as the maintenance target. If that activates the package, point the runtime file to it. Then run this command again. If reconcile refuses, use a backup taken outside maintenance",
        ),
    ] {
        session.batch_execute(&change).await.unwrap();
        let finding = refused(&adopt);
        assert_eq!(
            finding["code"], "instance-claim.database.refused",
            "{finding:#}"
        );
        let message = finding["message"].as_str().unwrap();
        assert!(message.contains(step), "{change}: {message}");
        if change.starts_with("REVOKE") {
            let applied = refused(&["apply", "--package", &package.display().to_string()]);
            let message = applied["message"].as_str().unwrap();
            assert!(message.contains(step), "{message}");
        }
        session.batch_execute(&undo).await.unwrap();
    }
    assert_eq!(
        refused(&["doctor"])["code"],
        "startup.instance-claim.mismatch"
    );

    let adopted = ctl_ok(&[
        "instance-claim".as_ref(),
        "adopt".as_ref(),
        "--acknowledge-original-retired".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ]);
    assert_eq!(
        adopted["adoption"]["rewrittenDefinitions"],
        json!([{"kind": "view", "name": view.replace('"', "")}])
    );
    ctl_ok(&[
        "doctor".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ]);

    // The claim fits now, and a definition differs again.
    session
        .batch_execute(&format!("ALTER VIEW {view} SET (security_invoker = false)"))
        .await
        .unwrap();
    let finding = refused(&["doctor"]);
    assert_eq!(
        finding["code"], "startup.database.definitions-changed",
        "{finding:#}"
    );
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .contains("`bregctl instance-claim adopt`"),
        "{finding:#}"
    );
    session.batch_execute(maintenance).await.unwrap();
    let finding = refused(&["doctor"]);
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .contains("assess it with `bregctl migration reconcile`"),
        "{finding:#}"
    );
}

/// Another release built the active package, and a job applies the one that this
/// release builds from the same source. Both hold the same files and tables.
/// `plan` tries the installation and says that nobody is needed, and the apply
/// tries again before it changes anything. What the database would change beside
/// this release, and a trial that does not finish, stop both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuild_of_another_releases_package_applies_with_no_person_present() {
    let mut deployment = Deployment::new().await;
    // Every feature of this project has a request in the upgrade rehearsal.
    let covered = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/release-rebuild-mandates");
    let sources = deployment.path("sources");
    for (from, to) in [
        ("registry.yaml", "source/registry.yaml"),
        ("tests/journeys.yaml", "tests/journeys.yaml"),
    ] {
        let to = sources.join(to);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(covered.join(from), to).unwrap();
    }
    let (project_root, fingerprint) = measured_by_this_release(&mut deployment, &sources);
    let source = std::fs::read_to_string(project_root.join("registry.yaml")).unwrap();
    let database = format!("breg_rebuild_job_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let package = deployment.path("active");
    let runtime = deployment.write_runtime("activation", &database, &package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&runtime, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "release-rebuild-mandates-0.1.0".into(),
        schema_fingerprint: fingerprint.clone(),
        project: PackageSourceFile {
            path: "source/registry.yaml".into(),
            bytes: source.as_bytes().to_vec(),
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".into(),
            bytes: std::fs::read(project_root.join("tests/journeys.yaml")).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .unwrap()
    .publish_to_directory(&package)
    .unwrap();
    let release = release_outside_the_window();
    seal_as(&package, &release);
    ctl_ok(&[
        "apply".as_ref(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
        "--package".as_ref(),
        package.as_os_str(),
        "--initial".as_ref(),
    ]);
    let url = deployment.url(&deployment.migration, &deployment.passwords[0], &database);
    let migration = connect_verified(&url, &deployment.ca, None).await;
    let context = PackageLoadContext {
        posture: Posture::Production,
    };
    let active = load_predecessor_package(&package, &context).unwrap();
    assert_eq!(active.compiler_release(), Some(release.as_str()));
    let rebuilt = deployment.path("rebuilt");
    publish_successor(&active, &project_root, &source, &fingerprint, &rebuilt);

    let digest = load_package(&rebuilt, &context)
        .unwrap()
        .package_digest()
        .to_owned();
    let args = |command: &str, options: &[&std::ffi::OsStr]| -> Vec<std::ffi::OsString> {
        [
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            rebuilt.as_os_str(),
        ]
        .iter()
        .chain(options)
        .map(|argument| (*argument).to_owned())
        .collect()
    };
    let unattended = || args("apply", &unattended_options(&digest));
    let run = |arguments: Vec<std::ffi::OsString>| {
        ctl(&arguments
            .iter()
            .map(|argument| argument.as_os_str())
            .collect::<Vec<_>>())
    };
    let plan = || {
        let (code, planned) = run(args("plan", &[]));
        assert_eq!(code, 0, "{planned:#}");
        planned
    };
    // What an apply writes for people: the ledger and the audit trail.
    let recorded = || {
        let status = ctl_ok(&[
            "status".as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
        ]);
        let journal = deployment.path("audit/breg.bregctl.jsonl");
        (status, std::fs::read_to_string(journal).unwrap())
    };

    let mut answer = plan();
    assert_eq!(answer["activation"], "successor", "{answer:#}");
    assert_eq!(answer["migration"]["changeCount"], 0);
    assert_eq!(
        answer["schemaFingerprint"],
        answer["activeSchemaFingerprint"]
    );
    assert_eq!(answer["unattendedReasons"], json!([]), "{answer:#}");
    assert_eq!(answer["appliesUnattended"], true);
    assert!(answer.get("releaseDifferences").is_none(), "{answer:#}");
    let postgres_major: i32 = migration
        .query_one(
            "SELECT current_setting('server_version_num')::integer / 10000",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let rebuilt_from = json!({
        "activeRelease": release,
        "release": env!("CARGO_PKG_VERSION"),
        "sameSchema": true,
        "releaseStep": "not-rehearsed",
        "postgresMajor": postgres_major,
        "roleMode": "split",
        "featuresWithoutRequest": [],
    });
    assert_eq!(answer["releaseRebuild"], rebuilt_from);
    let trial = answer["trialInstallation"].take();
    assert_eq!(trial["outcome"], "passed", "{trial:#}");
    assert!(trial["milliseconds"].is_u64(), "{trial:#}");

    // A running backup reads every table. The plan is complete and says why it
    // has no answer.
    let tables: String = migration
        .query_one(
            "SELECT string_agg(format('%I.%I', schemaname, tablename), ', ')
               FROM pg_catalog.pg_tables WHERE schemaname LIKE 'registry\\_%'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let backup = format!("BEGIN; LOCK TABLE {tables} IN ACCESS SHARE MODE");
    migration.batch_execute(&backup).await.unwrap();
    let before = recorded();
    let mut held = plan();
    let reasons = held["unattendedReasons"].take();
    let codes = |findings: &Value| -> Vec<String> {
        findings
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["code"].as_str().unwrap().to_owned())
            .collect()
    };
    let not_finished = ["breg.unattended.trial-not-finished"];
    assert_eq!(codes(&reasons), not_finished, "{reasons:#}");
    assert_eq!(held["appliesUnattended"], false);
    let trial = held["trialInstallation"].take();
    assert_eq!(trial["outcome"], "not-finished", "{trial:#}");
    held["appliesUnattended"] = json!(true);
    held["unattendedReasons"] = json!([]);
    assert_eq!(held, answer, "the rest of the plan is the same");
    // A job at the hour of the backup stops, and nothing records it.
    let (exit, refused) = run(unattended());
    assert_eq!(exit, 1, "{refused:#}");
    assert_eq!(codes(&refused["diagnostics"]), not_finished, "{refused:#}");
    assert_eq!(recorded(), before);
    migration.batch_execute("ROLLBACK").await.unwrap();

    // Another backup, and a sorting order that changed, after the command had
    // its answer.
    for (change, code) in [
        (backup.as_str(), "apply.trial.not-finished"),
        (
            "UPDATE pg_catalog.pg_database SET datcollversion = 'older'
              WHERE datname = pg_catalog.current_database()",
            "apply.plan.outdated",
        ),
    ] {
        let (exit, refused) =
            apply_over_a_later_change(&deployment, &database, &rebuilt, unattended(), change).await;
        assert_eq!(exit, 1, "{refused:#}");
        let diagnostic = &refused["diagnostics"][0];
        assert_eq!(diagnostic["code"], code, "{refused:#}");
        assert!(
            diagnostic["message"]
                .as_str()
                .unwrap()
                .contains("No activation was started"),
            "{refused:#}"
        );
        assert_eq!(
            recorded(),
            before,
            "{code}: a refused apply records nothing"
        );
    }
    let (exit, refused) = run(unattended());
    assert_eq!(exit, 1, "{refused:#}");
    let owner = connect_verified(&deployment.base_url, &deployment.ca, Some(&database)).await;
    owner
        .batch_execute(&format!(
            "ALTER DATABASE {database} REFRESH COLLATION VERSION"
        ))
        .await
        .unwrap();

    let (exit, applied) = run(unattended());
    assert_eq!(exit, 0, "{applied:#}");
    assert_eq!(applied["change"], "activate", "{applied:#}");
    assert_eq!(applied["activation"], "successor");
    assert_eq!(applied["packageDigest"], digest.as_str());
    let after = recorded();
    assert_ne!(after.0, before.0);

    // The report and the journal say why no person was needed, and the report
    // says what is left for the job.
    assert_eq!(applied["releaseRebuild"], rebuilt_from);
    assert_eq!(applied["trialInstallation"]["outcome"], "passed");
    let next_step = applied["nextStep"].as_str().unwrap();
    for named in ["`package.root`", "`bregctl verify", "`/ready`"] {
        assert!(next_step.contains(named), "{next_step}");
    }
    let program = std::fs::read(env!("CARGO_BIN_EXE_bregctl")).unwrap();
    let said: Vec<Value> = after
        .1
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|entry| {
            entry
                .to_string()
                .contains(applied["activationId"].as_str().unwrap())
        })
        .map(|entry| entry["record"]["unattended"].clone())
        .collect();
    assert_eq!(said.len(), 2, "a request and its answer");
    for unattended in said {
        assert_eq!(
            unattended,
            json!({
                "activeRelease": release,
                "release": env!("CARGO_PKG_VERSION"),
                "programDigest": registry_platform_config::sha256_uri(&program),
                "packageFiles": "equal",
                "trialInstallation": "passed",
                "releaseStep": "not-rehearsed",
                "featuresWithoutRequest": 0,
            })
        );
    }

    let done = plan();
    assert_eq!(done["activation"], "none");
    for absent in ["releaseRebuild", "releaseDifferences", "trialInstallation"] {
        assert!(done.get(absent).is_none(), "{done:#}");
    }
}

/// A package v0.62.0 sealed waits while the operator moves to this release. It
/// is refused before anything changes. Built again on top of the active
/// package it activates and brings the engine's table.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_v062_package_is_refused_and_the_rebuilt_one_adds_the_table() {
    let mut deployment = Deployment::new().await;
    let first = unrehearsed_predecessor(&deployment);
    let waiting = sealed_by_v062("successor");
    let (project_root, fingerprint) = measured_by_this_release(&mut deployment, &waiting);
    let database = format!("breg_v062_next_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let runtime = deployment.write_runtime("first", &database, &first, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&runtime, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    activate_predecessor_as_v062(&deployment, &database, &first).await;
    let run = |command: &str, runtime: &str, package: &Path| {
        ctl_ok(&[
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            package.as_os_str(),
        ])
    };
    let doctor = |runtime: &str| {
        ctl(&[
            "doctor".as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
        ])
    };
    let session = connect_verified(&deployment.base_url, &deployment.ca, Some(&database)).await;

    assert_rebuild_required(&session, &runtime, &waiting).await;
    assert!(!has_continuations(&session).await);
    assert!(!has_document_type(&session).await);

    let context = PackageLoadContext {
        posture: Posture::Production,
    };
    let source = std::fs::read_to_string(project_root.join("registry.yaml")).unwrap();
    let publish = |active: &Path, name: &str| {
        let active = load_predecessor_package(active, &context).unwrap();
        let to = deployment.path(name);
        publish_successor(&active, &project_root, &source, &fingerprint, &to);
        to
    };
    let rebuilt = publish(&first, "rebuilt");
    let planned = run("plan", &runtime, &rebuilt);
    assert_eq!(planned["activation"], "successor", "{planned:#}");
    let applied = run("apply", &runtime, &rebuilt);
    assert_eq!(applied["activation"], "successor", "{applied:#}");
    assert_eq!(applied["schemaFingerprint"], fingerprint);
    assert!(has_document_type(&session).await);
    let runtime = deployment.write_runtime("rebuilt", &database, &rebuilt, "127.0.0.1:0");
    let (code, healthy) = doctor(&runtime);
    assert_eq!(code, 0, "{healthy:#}");
    assert_eq!(continued(&session).await, both_actions_continue_from_v062());

    // A difference elsewhere is not blamed on the table.
    let extra = "ALTER TABLE registry_internal.registry_state";
    session
        .batch_execute(&format!("{extra} ADD CONSTRAINT extra CHECK (true)"))
        .await
        .unwrap();
    let (code, differs) = doctor(&runtime);
    assert_eq!(code, 1, "{differs:#}");
    assert!(!differs.to_string().contains(CONTINUATIONS), "{differs:#}");
    session
        .batch_execute(&format!("{extra} DROP CONSTRAINT extra"))
        .await
        .unwrap();

    // The package of v0.62.0 is refused now too. So is a package that names an
    // earlier release and holds the files of the active one, because it changes
    // nothing.
    assert_rebuild_required(&session, &runtime, &waiting).await;
    let earlier = publish(&rebuilt, "earlier");
    seal_as(&earlier, "0.62.0");
    let before = engine_state(&session).await;
    for command in ["plan", "apply"] {
        let (code, refused) = ctl(&[
            command.as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            earlier.as_os_str(),
        ]);
        assert_eq!(code, 1, "{refused:#}");
        assert_eq!(
            refused["diagnostics"][0]["code"], "apply.package.empty-plan",
            "{refused:#}"
        );
    }
    assert_eq!(engine_state(&session).await, before);
    let (code, healthy) = doctor(&runtime);
    assert_eq!(code, 0, "{healthy:#}");

    // Lost, the table is what `doctor` names, with the way out.
    session
        .batch_execute(&format!("DROP TABLE {CONTINUATIONS}"))
        .await
        .unwrap();
    let (code, lost) = doctor(&runtime);
    assert_eq!(code, 1, "{lost:#}");
    let lost = lost.to_string();
    assert!(lost.contains("startup.database.catalog-drift"), "{lost}");
    assert!(lost.contains(CONTINUATIONS), "{lost}");
    assert!(
        lost.contains("build a package with your next change"),
        "{lost}"
    );

    // With a runtime grant lost too, an apply of the active package gives both
    // back. The list is empty then, so clients hold what they prepared.
    session
        .batch_execute(&format!(
            "REVOKE SELECT ON registry_internal.registry_state FROM \"{}\"",
            deployment.runtime_role
        ))
        .await
        .unwrap();
    run("apply", &runtime, &rebuilt);
    let (code, healthy) = doctor(&runtime);
    assert_eq!(code, 0, "{healthy:#}");
    let listed: i64 = session
        .query_one(&format!("SELECT count(*) FROM {CONTINUATIONS}"), &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(listed, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn junit_reports_the_passing_journey_and_the_failing_list_step() {
    let mut deployment = Deployment::new().await;
    let root = deployment.path("project");
    let mut journeys = project(&root, false);
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let mut run = |name: &str| {
        let database = format!("breg_junit_{name}_{}", deployment.suffix);
        deployment.databases.push(database.clone());
        let port = ReservedPort::new();
        let runtime =
            deployment.write_runtime(name, &database, &empty_package, &port.address().to_string());
        let (code, _) = deployment.provision_project(&runtime, &root);
        assert_eq!(code, 0, "provision the {name} rehearsal");
        let receipt = deployment.path(&format!("{name}-receipt.json"));
        let output = Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["test", "--format", "junit"])
            .arg(&root)
            .arg("--runtime-config")
            .arg(runtime)
            .arg("--credentials")
            .arg(deployment.path("credentials.yaml"))
            .arg("--output")
            .arg(&receipt)
            .output()
            .unwrap();
        (output, receipt)
    };

    let (passed, receipt) = run("passing");
    assert_eq!(passed.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&passed.stderr).contains("Fixture run passed. 1 journey."));
    assert!(
        passed.stdout
            == br#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="bregctl test" tests="1" failures="0" errors="0">
  <testsuite name="tests/journeys.yaml" tests="1" failures="0" errors="0" skipped="0">
    <testcase classname="tests/journeys.yaml" name="provision-proof"/>
  </testsuite>
</testsuites>
"#
    );
    let receipt: Value = serde_json::from_slice(&std::fs::read(receipt).unwrap()).unwrap();
    assert_eq!(receipt["successfulJourneyIds"], json!(["provision-proof"]));

    journeys["journeys"][0]["steps"][0]["expect"]["count"] = json!(1);
    std::fs::write(
        root.join("tests/journeys.yaml"),
        serde_norway::to_string(&journeys).unwrap(),
    )
    .unwrap();

    let (failed, receipt) = run("failing");
    assert_eq!(failed.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("test.step.failed"));
    assert!(stderr.contains("journeys[0].steps[0]"));
    assert!(
        failed.stdout
            == br#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="bregctl test" tests="1" failures="1" errors="0">
  <testsuite name="tests/journeys.yaml" tests="1" failures="1" errors="0" skipped="0">
    <testcase classname="tests/journeys.yaml" name="journeys[0].steps[0]">
      <failure message="the fixture expectation did not match"/>
    </testcase>
  </testsuite>
</testsuites>
"#
    );
    assert!(!receipt.try_exists().unwrap());
}

/// Adding a `temporal-non-overlap` constraint can run past
/// `migrationStatementMilliseconds` on a large table, after maintenance began.
/// The refusal names the setting. From there `migration reconcile --apply`
/// goes back to the active package, and the same `apply` with a higher limit
/// finishes the activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_apply_stopped_by_its_time_limit_goes_back_or_finishes_with_a_higher_limit() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, false);
    let database = format!("breg_limit_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let mut source: Value = serde_norway::from_str(
        &std::fs::read_to_string(project_root.join("registry.yaml")).unwrap(),
    )
    .unwrap();
    let note = &mut source["recordTypes"]["note"];
    for (id, required) in [("valid-from", true), ("valid-to", false)] {
        note["fields"].as_array_mut().unwrap().push(json!({
            "id": id, "type": "date", "required": required, "classification": "internal"
        }));
    }
    note["temporal"] = json!({"startField": "valid-from", "endField": "valid-to"});
    source["project"]["timezone"] = json!("UTC");
    source["accessProfiles"]["writer"]["permissions"]["records"][0]["readableFields"] =
        json!(["owner", "valid-from", "valid-to"]);
    std::fs::write(
        project_root.join("registry.yaml"),
        serde_norway::to_string(&source).unwrap(),
    )
    .unwrap();
    let rehearsal = deployment.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&rehearsal, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    let session = connect_verified(&deployment.base_url, &deployment.ca, Some(&database)).await;
    session
        .batch_execute("CREATE EXTENSION IF NOT EXISTS btree_gist")
        .await
        .unwrap();
    let publish = |name: &str, source: &Value, from, migration_plan| {
        let package = deployment.path(name);
        let root = deployment.path(&format!("{name}-project"));
        project(&root, false);
        let bytes = serde_norway::to_string(source).unwrap().into_bytes();
        std::fs::write(root.join("registry.yaml"), &bytes).unwrap();
        let measured = ctl_ok(&[
            "test".as_ref(),
            root.as_os_str(),
            "--runtime-config".as_ref(),
            rehearsal.as_ref(),
            "--fingerprint-only".as_ref(),
        ]);
        prepare_package(PackageBuildRequest {
            from_package_digest: from,
            compiler_source_revision: "provision-proof".into(),
            schema_fingerprint: measured["schemaFingerprint"].as_str().unwrap().into(),
            project: PackageSourceFile {
                path: "source/registry.yaml".into(),
                bytes,
            },
            modules: vec![],
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".into(),
                bytes: std::fs::read(root.join("tests/journeys.yaml")).unwrap(),
            },
            migration_plan,
        })
        .unwrap()
        .publish_to_directory(&package)
        .unwrap();
        package
    };
    let context = PackageLoadContext {
        posture: Posture::Production,
    };
    let first = publish(
        "first",
        &source,
        None,
        PackageMigrationPlanInput::InitialCompiledDdl,
    );
    let active = load_predecessor_package(&first, &context).unwrap();
    source["recordTypes"]["note"]["constraints"] = json!([{
        "id": "one-period", "type": "temporal-non-overlap", "scopeFields": ["owner"]
    }]);
    let successor = publish(
        "successor",
        &source,
        Some(active.package_digest().into()),
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(active.migration_baseline().clone()),
        },
    );
    let runtime = deployment.write_runtime("activation", &database, &first, "127.0.0.1:0");
    let run = |command: &[&'static str], package: &Path, options: &[&'static str]| {
        let mut args: Vec<&std::ffi::OsStr> = command.iter().map(|part| part.as_ref()).collect();
        args.extend::<[&std::ffi::OsStr; 4]>([
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--package".as_ref(),
            package.as_os_str(),
        ]);
        args.extend(
            options
                .iter()
                .map(|option| AsRef::<std::ffi::OsStr>::as_ref(*option)),
        );
        ctl(&args)
    };
    let set_limit = |milliseconds: u64| {
        let mut config: Value =
            serde_norway::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
        config["operationalTimeouts"] = json!({"migrationStatementMilliseconds": milliseconds});
        std::fs::write(&runtime, serde_norway::to_string(&config).unwrap()).unwrap();
    };
    let serves = || async {
        let config = registry_breg::runtime_config::load_runtime_config(
            Path::new(&runtime),
            registry_platform_config::DeclaredPosture {
                posture: Posture::Production,
                source: registry_platform_config::PostureSource::Default,
            },
        )
        .unwrap();
        registry_breg::startup::prepare_loaded(config).await.is_ok()
    };
    let (code, initial) = run(&["apply"], &first, &["--initial"]);
    assert_eq!(code, 0, "{initial:#}");
    assert!(serves().await, "the first package serves");

    // PostgreSQL takes minutes over a constraint of a large table. This one
    // has no rows, so the build waits instead.
    session
        .batch_execute(
            "CREATE FUNCTION public.slow_exclusion() RETURNS event_trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF pg_catalog.strpos(pg_catalog.current_query(), 'EXCLUDE USING gist') > 0 THEN
                 PERFORM pg_catalog.pg_sleep(5);
               END IF;
             END $$;
             CREATE EVENT TRIGGER slow_exclusion ON ddl_command_start
               WHEN TAG IN ('ALTER TABLE') EXECUTE FUNCTION public.slow_exclusion()",
        )
        .await
        .unwrap();
    set_limit(2_000);
    let operator: [&str; 2] = ["--operator-reference", "change-2026-015"];
    for go_back in [true, false] {
        let (code, stopped) = run(&["apply"], &successor, &[]);
        assert_eq!(code, 1, "{stopped:#}");
        let diagnostic = &stopped["diagnostics"][0];
        assert_eq!(diagnostic["code"], "apply.migration.statement-failed");
        let message = diagnostic["message"].as_str().unwrap();
        assert!(
            message.contains("operationalTimeouts.migrationStatementMilliseconds"),
            "{message}"
        );
        assert!(!serves().await, "a pinned activation does not serve");
        if !go_back {
            break;
        }
        let (code, assessed) = run(&["migration", "reconcile"], &successor, &operator);
        assert_eq!(code, 0, "{assessed:#}");
        assert_eq!(assessed["outcome"], "revertible", "{assessed:#}");
        let (code, reverted) = run(
            &["migration", "reconcile"],
            &successor,
            &[operator[0], operator[1], "--apply"],
        );
        assert_eq!(code, 0, "{reverted:#}");
        assert_eq!(reverted["applied"], true, "{reverted:#}");
        assert!(serves().await, "the previous package serves again");
    }

    set_limit(60_000);
    let (code, applied) = run(&["apply"], &successor, &[]);
    assert_eq!(code, 0, "{applied:#}");
    assert_eq!(applied["change"], "activate", "{applied:#}");
    let mut config: Value =
        serde_norway::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
    config["package"]["root"] = json!(successor);
    std::fs::write(&runtime, serde_norway::to_string(&config).unwrap()).unwrap();
    assert!(serves().await, "the new package serves");
}

/// `provision` over the rehearsal and the serving database, `test` and
/// `package` over the first, `apply` over the second, and the runtime
/// started over the runtime credential answers its readiness route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provision_then_apply_then_serve_with_split_roles() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, false);
    let (rehearsal, live) = (
        format!("breg_rehearsal_{}", deployment.suffix),
        format!("breg_live_{}", deployment.suffix),
    );
    deployment.databases = vec![rehearsal.clone(), live.clone()];
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();

    let rehearsal_runtime =
        deployment.write_runtime("rehearsal", &rehearsal, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&rehearsal_runtime, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    assert_eq!(provisioned["status"], "complete");
    assert_eq!(provisioned["executed"], true);
    assert_eq!(provisioned["roleMode"], "split");
    assert_eq!(provisioned["database"], rehearsal.as_str());
    let package = deployment.build_package(&rehearsal_runtime);

    let port = ReservedPort::new();
    let address = port.address();
    let live_runtime = deployment.write_runtime("live", &live, &package, &address.to_string());
    let (code, provisioned) = deployment.provision(&live_runtime, Some(&package));
    assert_eq!(code, 0, "{provisioned:#}");
    assert_eq!(provisioned["roleMode"], "split");
    assert_eq!(provisioned["database"], live.as_str());
    let (code, again) = deployment.provision(&live_runtime, Some(&package));
    assert_eq!(code, 0, "a second run converges: {again:#}");
    for statement in again["statements"].as_array().unwrap() {
        assert_ne!(
            statement["outcome"], "created",
            "a second run creates nothing: {statement}"
        );
    }

    let applied = ctl_ok(&[
        "apply".as_ref(),
        "--runtime-config".as_ref(),
        live_runtime.as_ref(),
        "--package".as_ref(),
        package.as_os_str(),
        "--initial".as_ref(),
    ]);
    assert_eq!(applied["activation"], "initial", "{applied:#}");

    let config = registry_breg::runtime_config::load_runtime_config(
        Path::new(&live_runtime),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    )
    .expect("the live runtime file loads");
    let prepared = registry_breg::startup::prepare_loaded(config)
        .await
        .expect("the runtime prepares over the runtime role");
    assert_eq!(
        format!("{:?}", prepared.role_mode()).to_lowercase(),
        "split",
        "the runtime serves on separate roles"
    );
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(registry_breg::startup::serve_until_shutdown(
        prepared,
        async move {
            let _ = stopped.await;
            Ok(())
        },
    ));
    let http = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let mut ready = false;
    for _ in 0..600 {
        if let Ok(response) = http.get(format!("http://{address}/ready")).send().await {
            if response.status().is_success() {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(ready, "the readiness route answers");
    stop.send(()).unwrap();
    server.await.unwrap().expect("the server stops cleanly");
}

/// A package with a polygon field needs PostGIS, and `CREATE EXTENSION
/// postgis` needs a superuser, so a non-superuser owner is told which
/// statement needs more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spatial_package_as_a_non_superuser_owner_names_the_postgis_statement() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, true);
    let (rehearsal, live) = (
        format!("breg_rehearsal_{}", deployment.suffix),
        format!("breg_live_{}", deployment.suffix),
    );
    deployment.databases = vec![rehearsal.clone(), live.clone()];
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();

    // The owner provisions the rehearsal database, then the superuser adds
    // the PostGIS objects `test` needs.
    let rehearsal_runtime =
        deployment.write_runtime("rehearsal", &rehearsal, &empty_package, "127.0.0.1:0");
    let (code, refused_rehearsal) = deployment.provision_project(&rehearsal_runtime, &project_root);
    assert_eq!(code, 1, "{refused_rehearsal:#}");
    assert_eq!(
        refused_rehearsal["diagnostics"][0]["path"], "extension.postgis",
        "{refused_rehearsal:#}"
    );
    deployment.add_postgis(&rehearsal).await;
    deployment.drop_policy_roles().await;
    let project_arguments: [&std::ffi::OsStr; 3] = [
        project_root.as_os_str(),
        "--runtime-config".as_ref(),
        rehearsal_runtime.as_ref(),
    ];
    deployment
        .run_policy_role_statements(&rehearsal, &project_arguments)
        .await;
    let (code, provisioned) = deployment.provision_project(&rehearsal_runtime, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    let package = deployment.build_package(&rehearsal_runtime);

    let live_runtime = deployment.write_runtime("live", &live, &package, "127.0.0.1:0");
    let (code, refused) = deployment.provision(&live_runtime, Some(&package));
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(refused["status"], "domain-refusal", "{refused:#}");
    let diagnostic = &refused["diagnostics"][0];
    assert_eq!(
        diagnostic["code"], "platform.provision.statement-needs-privilege",
        "{refused:#}"
    );
    assert_eq!(diagnostic["path"], "extension.postgis", "{refused:#}");

    // PostGIS without the grant for the policy roles, as a database
    // administrator who creates only the roles leaves it.
    deployment.add_postgis(&live).await;
    let apply: [&std::ffi::OsStr; 6] = [
        "apply".as_ref(),
        "--runtime-config".as_ref(),
        live_runtime.as_ref(),
        "--package".as_ref(),
        package.as_os_str(),
        "--initial".as_ref(),
    ];
    let (code, refused) = ctl(&apply);
    assert_eq!(code, 1, "{refused:#}");
    let diagnostic = &refused["diagnostics"][0];
    assert_eq!(
        diagnostic["code"], "apply.database.prerequisite-missing",
        "{refused:#}"
    );
    let message = diagnostic["message"].as_str().unwrap();
    assert!(
        message.contains("GRANT USAGE ON SCHEMA registry_spatial_ext")
            && message.contains(&deployment.runtime_role),
        "{message}"
    );
    let (code, refused) = deployment.provision(&live_runtime, Some(&package));
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(
        refused["diagnostics"][0]["path"], "role.policy-postgis",
        "{refused:#}"
    );

    // Roles belong to the server, and PostgreSQL drops none that the
    // rehearsal database still names in its policies and grants. Dropping it
    // waits for a checkpoint of the whole server, which the other tests of
    // this file keep busy, so this statement alone gets a longer deadline.
    // Each statement is sent on its own: PostgreSQL drops no database inside
    // a transaction block, and one batch is one.
    for statement in [
        "SET statement_timeout = '60s'",
        &format!("DROP DATABASE {rehearsal} WITH (FORCE)"),
        "RESET statement_timeout",
    ] {
        deployment.admin.batch_execute(statement).await.unwrap();
    }
    deployment.drop_policy_roles().await;
    let package_arguments: [&std::ffi::OsStr; 4] = [
        "--package".as_ref(),
        package.as_os_str(),
        "--runtime-config".as_ref(),
        live_runtime.as_ref(),
    ];
    deployment
        .run_policy_role_statements(&live, &package_arguments)
        .await;
    let applied = ctl_ok(&apply);
    assert_eq!(applied["activation"], "initial", "{applied:#}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provision_project_and_package_manage_policy_roles_and_report_retired_roles() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, false);
    let database = format!("breg_policy_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();

    let rehearsal_runtime =
        deployment.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = deployment.provision_project(&rehearsal_runtime, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    assert_eq!(provisioned["status"], "complete");
    let package = deployment.build_package(&rehearsal_runtime);

    let (code, from_package) = deployment.provision(&rehearsal_runtime, Some(&package));
    assert_eq!(code, 0, "{from_package:#}");
    for statement in from_package["statements"].as_array().unwrap() {
        assert_ne!(
            statement["outcome"], "created",
            "converge creates nothing: {statement}"
        );
    }

    // Create a synthetic retired derived policy role granted SET-only to runtime
    // (as a previous package would have left behind) and confirm provision
    // reports its DROP ROLE statement without executing DROP ROLE.
    let retired = format!("{}__p_0000000000000000", deployment.runtime_role);
    deployment
        .admin
        .batch_execute(&format!(
            "CREATE ROLE \"{retired}\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;\n\
             GRANT \"{retired}\" TO \"{}\" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;",
            deployment.runtime_role
        ))
        .await
        .unwrap();
    let (code, report) = deployment.provision(&rehearsal_runtime, Some(&package));
    assert_eq!(code, 0, "{report:#}");
    let retired_entries = report["retiredPolicyRoles"].as_array().unwrap();
    assert!(
        retired_entries.iter().any(|entry| {
            entry["roleName"] == retired.as_str()
                && entry["dropSql"] == format!("DROP ROLE \"{retired}\";")
        }),
        "{report:#}"
    );
    let still_exists: bool = deployment
        .admin
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)",
            &[&retired],
        )
        .await
        .unwrap()
        .get(0);
    assert!(still_exists, "provision must never DROP ROLE");

    // Verify INHERIT TRUE on a derived policy role causes refusal.
    deployment
        .admin
        .batch_execute(&format!(
            "GRANT \"{retired}\" TO \"{}\" WITH INHERIT TRUE, SET TRUE, ADMIN FALSE;",
            deployment.runtime_role
        ))
        .await
        .unwrap();
    let (code, refused) = deployment.provision(&rehearsal_runtime, Some(&package));
    assert_eq!(code, 1, "{refused:#}");
    assert_eq!(
        refused["diagnostics"][0]["code"],
        "platform.provision.role-membership-differs"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provision_project_single_role_mode_and_non_superuser_creator_admin_only() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, false);
    let database = format!("breg_policy_single_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();

    let runtime = deployment.write_runtime("single", &database, &empty_package, "127.0.0.1:0");
    let mut config: Value =
        serde_norway::from_str(&std::fs::read_to_string(&runtime).unwrap()).unwrap();
    config["database"]["roles"]["runtime"] = json!(deployment.migration);
    config["database"]["runtimeUrlRef"] = config["database"]["migrationUrlRef"].clone();
    std::fs::write(&runtime, serde_norway::to_string(&config).unwrap()).unwrap();

    let (code, report) = deployment.provision_project(&runtime, &project_root);
    assert_eq!(code, 0, "{report:#}");
    assert_eq!(report["roleMode"], "single");
    for role in report["policyRoles"].as_array().unwrap() {
        let name = role["roleName"].as_str().unwrap();
        let rows = deployment
            .admin
            .query(
                "SELECT m.rolname, a.admin_option, a.inherit_option, a.set_option \
                   FROM pg_catalog.pg_auth_members a \
                   JOIN pg_catalog.pg_roles r ON r.oid = a.roleid \
                   JOIN pg_catalog.pg_roles m ON m.oid = a.member \
                  WHERE r.rolname = $1",
                &[&name],
            )
            .await
            .unwrap();
        let owner_row = rows
            .iter()
            .find(|row| row.get::<_, String>(0) == deployment.owner)
            .unwrap();
        assert_eq!(
            (
                owner_row.get::<_, bool>(1),
                owner_row.get::<_, bool>(2),
                owner_row.get::<_, bool>(3)
            ),
            (true, false, false),
            "non-superuser owner must hold ADMIN-only on {name}"
        );
        let shared_rows: Vec<_> = rows
            .iter()
            .filter(|row| row.get::<_, String>(0) == deployment.migration)
            .collect();
        assert_eq!(shared_rows.len(), 1, "shared login granted once on {name}");
        assert_eq!(
            (
                shared_rows[0].get::<_, bool>(1),
                shared_rows[0].get::<_, bool>(2),
                shared_rows[0].get::<_, bool>(3),
            ),
            (false, false, true),
            "shared login holds SET-only on {name}"
        );
    }
}

/// Adds a second access profile that reads the `note` record type, or removes
/// it again when `present` is false.
fn set_auditor_profile(root: &Path, present: bool) {
    let file = root.join("registry.yaml");
    let mut registry: Value =
        serde_norway::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let profiles = registry["accessProfiles"].as_object_mut().unwrap();
    if present {
        let mut auditor = profiles["writer"].clone();
        auditor.as_object_mut().unwrap().remove("default");
        auditor["requiredScopes"] = json!(["applications:audit"]);
        profiles.insert("auditor".to_owned(), auditor);
    } else {
        profiles.remove("auditor");
    }
    std::fs::write(&file, serde_norway::to_string(&registry).unwrap()).unwrap();
}

/// A successor that removes a profile is rehearsed on a server that never
/// served the baseline. The rehearsal installs the baseline schema, whose
/// policies name the removed profile's role, so `provision` plans that role
/// from the baseline package.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_test_server_rehearses_a_successor_that_retires_a_profile() {
    let mut origin = Deployment::new().await;
    let origin_project = origin.path("project");
    project(&origin_project, false);
    set_auditor_profile(&origin_project, true);
    let database = format!("breg_origin_{}", origin.suffix);
    origin.databases.push(database.clone());
    let empty_package = origin.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let runtime = origin.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = origin.provision_project(&runtime, &origin_project);
    assert_eq!(code, 0, "{provisioned:#}");
    let baseline = origin.build_package(&runtime);

    // A second deployment names its own runtime login, so the server holds
    // none of the roles derived from it.
    let mut fresh = Deployment::new().await;
    let successor = fresh.path("project");
    project(&successor, false);
    set_auditor_profile(&successor, false);
    let database = format!("breg_fresh_{}", fresh.suffix);
    fresh.databases.push(database.clone());
    let empty_package = fresh.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let runtime = fresh.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, provisioned) = fresh.provision_project(&runtime, &successor);
    assert_eq!(code, 0, "{provisioned:#}");
    let reviewed = fresh.path("reviewed");
    ctl_ok(&[
        "migration".as_ref(),
        "draft".as_ref(),
        successor.as_os_str(),
        "--baseline-package".as_ref(),
        baseline.as_os_str(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
        "--output".as_ref(),
        reviewed.as_os_str(),
        "--id".as_ref(),
        "retire-auditor".as_ref(),
    ]);
    let receipt = fresh.path("receipt.json");
    let credentials = fresh.path("credentials.yaml");
    let rehearse: [&std::ffi::OsStr; 12] = [
        "test".as_ref(),
        successor.as_os_str(),
        "--baseline-package".as_ref(),
        baseline.as_os_str(),
        "--reviewed-migrations".as_ref(),
        reviewed.as_os_str(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
        "--credentials".as_ref(),
        credentials.as_os_str(),
        "--output".as_ref(),
        receipt.as_os_str(),
    ];

    // The successor's roles alone cannot install the baseline, and the
    // refusal names the command that provisions the rest.
    let (code, refused) = ctl(&rehearse);
    assert_eq!(code, 3, "{refused:#}");
    let diagnostic = &refused["diagnostics"][0];
    assert_eq!(
        diagnostic["code"], "migration.rehearsal.baseline-roles-missing",
        "{refused:#}"
    );
    let message = diagnostic["message"].as_str().unwrap();
    assert!(
        message.contains("bregctl provision PROJECT --baseline-package"),
        "{message}"
    );
    assert!(!receipt.exists(), "a refused rehearsal writes no receipt");

    let admin_file = fresh.admin_url_file();
    let provision = |arguments: &[&std::ffi::OsStr]| {
        let mut command: Vec<&std::ffi::OsStr> = vec![
            "provision".as_ref(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--admin-url-file".as_ref(),
            admin_file.as_ref(),
        ];
        command.extend(arguments);
        ctl(&command)
    };
    let (code, provisioned) = provision(&[
        successor.as_os_str(),
        "--baseline-package".as_ref(),
        baseline.as_os_str(),
    ]);
    assert_eq!(code, 0, "{provisioned:#}");
    let profiles: Vec<&str> = provisioned["policyRoles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["profileId"].as_str().unwrap())
        .collect();
    assert!(
        profiles.contains(&"writer") && profiles.contains(&"auditor"),
        "both packages' roles are planned: {provisioned:#}"
    );
    assert!(
        provisioned["retiredPolicyRoles"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "a role the rehearsal needs is not offered for DROP ROLE: {provisioned:#}"
    );

    let tested = ctl_ok(&rehearse);
    assert_eq!(tested["ok"], true, "{tested:#}");
    let build = fresh.path("build");
    ctl_ok(&[
        "package".as_ref(),
        successor.as_os_str(),
        "--baseline-package".as_ref(),
        baseline.as_os_str(),
        "--reviewed-migrations".as_ref(),
        reviewed.as_os_str(),
        "--test-receipt".as_ref(),
        receipt.as_os_str(),
        "--output".as_ref(),
        build.as_os_str(),
    ]);

    // The baseline answers only for a successor project of the same registry.
    let (code, alone) = provision(&["--baseline-package".as_ref(), baseline.as_os_str()]);
    assert_eq!(code, 2, "{alone:#}");
}

/// A spatial baseline needs PostGIS and its bbox role even when the successor
/// no longer does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_spatial_baseline_plans_postgis_for_a_plain_successor() {
    let mut deployment = Deployment::new().await;
    let project_root = deployment.path("project");
    project(&project_root, true);
    let database = format!("breg_spatial_{}", deployment.suffix);
    deployment.databases.push(database.clone());
    let empty_package = deployment.path("empty-package");
    std::fs::create_dir(&empty_package).unwrap();
    let runtime = deployment.write_runtime("rehearsal", &database, &empty_package, "127.0.0.1:0");
    let (code, refused) = deployment.provision_project(&runtime, &project_root);
    assert_eq!(code, 1, "{refused:#}");
    deployment.add_postgis(&database).await;
    deployment.drop_policy_roles().await;
    let project_arguments: [&std::ffi::OsStr; 3] = [
        project_root.as_os_str(),
        "--runtime-config".as_ref(),
        runtime.as_ref(),
    ];
    deployment
        .run_policy_role_statements(&database, &project_arguments)
        .await;
    let (code, provisioned) = deployment.provision_project(&runtime, &project_root);
    assert_eq!(code, 0, "{provisioned:#}");
    let baseline = deployment.build_package(&runtime);

    project(&project_root, false);
    let steps = |report: &Value| {
        report["statements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|statement| statement["step"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let plan = |extra: &[&std::ffi::OsStr]| {
        let mut command: Vec<&std::ffi::OsStr> = vec![
            "provision".as_ref(),
            project_root.as_os_str(),
            "--runtime-config".as_ref(),
            runtime.as_ref(),
            "--print-sql".as_ref(),
        ];
        command.extend(extra);
        steps(&ctl_ok(&command))
    };
    assert!(!plan(&[]).iter().any(|step| step == "extension.postgis"));
    assert!(plan(&["--baseline-package".as_ref(), baseline.as_os_str()])
        .iter()
        .any(|step| step == "extension.postgis"));
}

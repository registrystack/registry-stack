// SPDX-License-Identifier: Apache-2.0

//! The runtime role's grants through the real Adapter binary: a split role
//! starts with none and ends with exactly the privileges its deployment
//! requires, a single role issues no grant, a runtime URL that does not
//! connect stops startup before any grant, and a grant the migration role
//! cannot make stops it with the cause. A deployment that serves only reads
//! requires no table privilege, so it grants nothing.
//! Absence of `ADAPTER_TEST_DATABASE_URL` is a failure, never a skip.
#![cfg(feature = "postgres-test")]

#[allow(dead_code)]
#[path = "support/served/mod.rs"]
mod served_harness;

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use registry_adapter::payments::config::PaymentsConfig;
use registry_platform_config::LoadedRuntimeConfig;
use registry_platform_httpsec::{response_trace_id, TraceId};
use registry_platform_oidc::call_context::{
    ActingForContext, CallContextCall, CallContextFunction, CallContextPerson, CallContextService,
    CallContextSigner, CallContextSigningInput, SignedCallContext, ACTING_FOR_ACTOR_HEADER,
    ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_platform_testing::{access_token_test_key, jwks_from_private_jwk};
use served_harness::upstream::UpstreamDouble;
use served_harness::{Served, StderrLog, AUDIENCE, ISSUER, PASSWORD, USERNAME};

/// Exactly 32 bytes, the cursor key length.
const CURSOR_KEY: &str = "synthetic-cursor-key-0123456789!";
const RUNTIME_PASSWORD: &str = "synthetic-runtime-password";
/// Beside a payments configuration: the certificate the served process trusts.
const TRUSTED_CERTIFICATE: &str = "trusted-certificate.pem";

async fn connect(database: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(database, tokio_postgres::NoTls)
        .await
        .expect("connect the test schema");
    tokio::spawn(connection);
    client
}

async fn execute(database: &str, sql: &str) {
    connect(database)
        .await
        .batch_execute(sql)
        .await
        .expect("run the statement");
}

/// Migrate a fresh schema through one deployment, then stop it, so no
/// running sweeper sees the rows a test seeds afterwards.
async fn migrated_schema(upstream: &UpstreamDouble, project: &Path, runtime_id: &str) -> String {
    let migrating =
        Served::start_for_deployment(&upstream.url(""), project, runtime_id, None).await;
    let database = migrating.database.clone();
    drop(migrating);
    database
}

/// One `adapter` process whose runtime and migration roles differ.
struct SplitRoles {
    child: Child,
    stderr: StderrLog,
    port: u16,
    _directory: tempfile::TempDir,
    key: registry_platform_crypto::PrivateJwk,
}

impl Drop for SplitRoles {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl SplitRoles {
    /// Serve the example write project, migrating as the test database's
    /// own role and serving as `runtime_url`'s role.
    fn spawn(upstream_url: &str, migration_url: &str, runtime_url: &str) -> Self {
        Self::spawn_project(
            upstream_url,
            migration_url,
            runtime_url,
            &Served::example_project(),
            Some(&Served::example_profile()),
            "tracker",
        )
    }

    /// Serve `project` under `profile`, its one source endpoint `endpoint`
    /// pointed at `upstream_url`, with split migration and runtime roles.
    fn spawn_project(
        upstream_url: &str,
        migration_url: &str,
        runtime_url: &str,
        project: &Path,
        profile: Option<&Path>,
        endpoint: &str,
    ) -> Self {
        Self::spawn_launch(
            upstream_url,
            migration_url,
            runtime_url,
            Some((project, profile, endpoint)),
            None,
            "production",
            "",
        )
    }

    /// Serve `payments` (with the provider packs it pins) over split roles,
    /// beside the GovStack project when `facade` is given, alone when not.
    fn spawn_payments(
        migration_url: &str,
        runtime_url: &str,
        facade: Option<(&str, &Path)>,
        payments: &Path,
        packs: &[&Path],
    ) -> Self {
        Self::spawn_launch(
            facade.map_or("", |(upstream_url, _)| upstream_url),
            migration_url,
            runtime_url,
            facade.map(|(_, project)| (project, None, "tracker")),
            Some((payments, packs)),
            "development",
            "",
        )
    }

    fn spawn_launch(
        upstream_url: &str,
        migration_url: &str,
        runtime_url: &str,
        facade: Option<(&Path, Option<&Path>, &str)>,
        payments: Option<(&Path, &[&Path])>,
        posture: &str,
        context_config: &str,
    ) -> Self {
        let endpoints = match facade {
            Some((_, _, endpoint)) => format!(
                r#"endpoints:
  - endpoint: {endpoint}
    baseUrl: {upstream_url}
    credential:
      type: basic
      usernameRef: secret:env/TEST_UPSTREAM_USERNAME
      passwordRef: secret:env/TEST_UPSTREAM_PASSWORD
"#
            ),
            None => "endpoints: []\n".to_owned(),
        };
        let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let jwks = jwks_from_private_jwk(&key).to_string();
        let directory = private_scratch().expect("a scratch directory");
        let runtime = directory.path().join("runtime.yaml");
        let audit_directory = directory.path().join("audit");
        std::fs::create_dir(&audit_directory).expect("create the audit directory");
        std::fs::set_permissions(&audit_directory, std::fs::Permissions::from_mode(0o700))
            .expect("owner-only audit directory");
        let audit_path = audit_directory.join("audit.jsonl").display().to_string();
        std::fs::write(
            &runtime,
            format!(
                r#"apiVersion: id.registrystack.org/formats/adapter/runtime/v1alpha1
kind: AdapterRuntimeConfig
id: govstack-split-roles
{endpoints}listener:
  bind: 127.0.0.1:0
  tlsTermination: loopback-plaintext
database:
  runtimeUrlRef: secret:env/TEST_DB_RUNTIME_URL
  migrationUrlRef: secret:env/TEST_DB_MIGRATION_URL
  transport: loopback-plaintext
oidc:
  issuers:
    primary:
      issuer: {ISSUER}
      audience: {AUDIENCE}
      jwksSource:
        type: static
        documentRef: secret:env/TEST_JWKS
      allowedClients:
      - synthetic-client
allowedPrivateCidrs:
  - 192.168.0.0/16
audit:
  hashKeyRef: secret:env/TEST_AUDIT_KEY
  path: {audit_path}
  retentionDays: 90
idempotency:
  responseRetentionSeconds: 86400
cursorKeyRef: secret:env/TEST_CURSOR_KEY
{context_config}"#
            ),
        )
        .expect("write the runtime config");
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_adapter"));
        command.args(["serve", "--runtime-config"]).arg(&runtime);
        command.env_remove("REGISTRY_STACK_POSTURE");
        if let Some((project, profile, _)) = facade {
            command.arg("--project").arg(project);
            if !project.join("pack.yaml").exists() {
                command.arg("--pack").arg(Served::example_pack());
            }
            if let Some(profile) = profile.filter(|_| !project.join("profile.yaml").exists()) {
                command.arg("--profile").arg(profile);
            }
        }
        if let Some((payments, packs)) = payments {
            command
                .args(["--posture", posture, "--payments-config"])
                .arg(payments);
            for pack in packs {
                command.arg("--payment-provider-pack").arg(pack);
            }
            let authority = payments.with_file_name(TRUSTED_CERTIFICATE);
            if authority.exists() {
                command.env("SSL_CERT_FILE", authority);
            }
        }
        let mut child = command
            .env("TEST_UPSTREAM_USERNAME", USERNAME)
            .env("TEST_UPSTREAM_PASSWORD", PASSWORD)
            .env("TEST_DB_MIGRATION_URL", migration_url)
            .env("TEST_DB_RUNTIME_URL", runtime_url)
            .env("TEST_JWKS", &jwks)
            .env("TEST_CURSOR_KEY", CURSOR_KEY)
            .env("TEST_AUDIT_KEY", served_harness::AUDIT_KEY)
            .env("TEST_PAYMENT_TOKEN", "synthetic-payment-token")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the adapter binary starts");
        let stderr = StderrLog::drain(&mut child);
        Self {
            child,
            stderr,
            port: 0,
            _directory: directory,
            key,
        }
    }

    /// The stderr of an adapter that refuses to start; panics when it
    /// listens, or never exits.
    fn refusal(mut self) -> String {
        self.stderr.await_refusal(&mut self.child)
    }

    fn wait_until_listening(&mut self) {
        self.port = self.stderr.wait_for_service(&mut self.child);
    }
}

/// `database` with its user and password replaced by `role`'s.
fn as_role(database: &str, role: &str) -> String {
    let (scheme, rest) = database
        .split_once("://")
        .expect("the test database URL has a scheme");
    let (_, host) = rest
        .split_once('@')
        .expect("the test database URL names its user");
    format!("{scheme}://{role}:{RUNTIME_PASSWORD}@{host}")
}

/// A login role the test creates in the shared database, dropped with its
/// owned objects when the test ends.
async fn create_login_role(database: &str, role: &str) {
    execute(
        database,
        &format!("CREATE ROLE {role} LOGIN PASSWORD '{RUNTIME_PASSWORD}';"),
    )
    .await;
}

async fn drop_role(database: &str, role: &str) {
    execute(
        database,
        &format!(
            "REASSIGN OWNED BY {role} TO current_user; DROP OWNED BY {role}; DROP ROLE {role};"
        ),
    )
    .await;
}

async fn current_schema(database: &str) -> String {
    connect(database)
        .await
        .query_one("SELECT current_schema()", &[])
        .await
        .expect("read the migrated schema")
        .get(0)
}

#[tokio::test]
async fn a_split_runtime_role_with_no_grants_is_granted_what_it_needs() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), "govstack-grants").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    create_login_role(&database, &role).await;
    let runtime_url = as_role(&database, &role);

    let mut serving = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url);
    serving.wait_until_listening();
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::from([role.clone()]),
        "the runtime role received the grants"
    );
    drop(serving);
    drop_role(&database, &role).await;
}

/// The privileges `role` holds on every table of `schema`, by table, for the
/// seven table privileges PostgreSQL defines. Tables with none are omitted.
async fn table_privileges(
    database: &str,
    schema: &str,
    role: &str,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let rows = connect(database)
        .await
        .query(
            "SELECT c.relname, p.privilege \
             FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', \
                                     'REFERENCES', 'TRIGGER']) AS p(privilege) \
             WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') \
               AND has_table_privilege($2, c.oid, p.privilege) \
             ORDER BY c.relname, p.privilege",
            &[&schema, &role],
        )
        .await
        .expect("read the role's table privileges");
    let mut held = std::collections::BTreeMap::<String, Vec<String>>::new();
    for row in rows {
        held.entry(row.get(0)).or_default().push(row.get(1));
    }
    held
}

/// Every role that holds a privilege on a table or sequence of `schema` or on
/// the schema itself without owning it, by name, with `PUBLIC` for the
/// pseudo-role. A grantee that may pass the privilege on reads
/// `<name> WITH GRANT OPTION`. Unlike `has_table_privilege`, this reads the
/// ACLs, so a grant to `PUBLIC` is not mistaken for a grant to one role.
async fn acl_grantees(database: &str, schema: &str) -> std::collections::BTreeSet<String> {
    connect(database)
        .await
        .query(
            "SELECT (CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END) \
                    || (CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END) \
             FROM pg_class c \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             CROSS JOIN LATERAL aclexplode(c.relacl) a \
             WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'S') AND a.grantee <> c.relowner \
             UNION \
             SELECT (CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END) \
                    || (CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END) \
             FROM pg_namespace n \
             CROSS JOIN LATERAL aclexplode(n.nspacl) a \
             WHERE n.nspname = $1 AND a.grantee <> n.nspowner",
            &[&schema],
        )
        .await
        .expect("read the ACL grantees")
        .iter()
        .map(|row| row.get::<_, String>(0))
        .collect()
}

fn expected(grants: &[(&str, &[&str])]) -> std::collections::BTreeMap<String, Vec<String>> {
    grants
        .iter()
        .map(|(table, privileges)| {
            let mut privileges: Vec<String> = privileges.iter().map(|p| (*p).to_owned()).collect();
            privileges.sort();
            ((*table).to_owned(), privileges)
        })
        .collect()
}

/// Serve `project` with a split runtime role that starts with no grants, and
/// assert the role ends with exactly `grants` and `USAGE` (not `CREATE`) on
/// the schema.
async fn assert_serve_grants_exactly(
    project: &Path,
    profile: Option<&Path>,
    endpoint: &str,
    deployment: &str,
    grants: &[(&str, &[&str])],
) {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), deployment).await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    create_login_role(&database, &role).await;
    assert!(
        table_privileges(&database, &schema, &role).await.is_empty(),
        "the role starts with no table privilege"
    );
    let runtime_url = as_role(&database, &role);
    let mut serving = SplitRoles::spawn_project(
        &upstream.url(""),
        &database,
        &runtime_url,
        project,
        profile,
        endpoint,
    );
    serving.wait_until_listening();
    assert_eq!(
        table_privileges(&database, &schema, &role).await,
        expected(grants),
        "the runtime role holds exactly the privileges the deployment requires"
    );
    if grants.is_empty() {
        assert_eq!(
            acl_grantees(&database, &schema).await,
            std::collections::BTreeSet::new(),
            "a deployment that requires no privilege grants none"
        );
        drop(serving);
        drop_role(&database, &role).await;
        return;
    }
    let schema_privileges = connect(&database)
        .await
        .query_one(
            "SELECT has_schema_privilege($1, $2, 'USAGE'), has_schema_privilege($1, $2, 'CREATE')",
            &[&role, &schema],
        )
        .await
        .expect("read the schema privileges");
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::from([role.clone()]),
        "the runtime role is the only grantee, and PUBLIC gained nothing"
    );
    assert!(schema_privileges.get::<_, bool>(0), "USAGE on the schema");
    assert!(
        !schema_privileges.get::<_, bool>(1),
        "no CREATE on the schema"
    );
    drop(serving);
    drop_role(&database, &role).await;
}

const WRITE: [(&str, &[&str]); 2] = [
    (
        "adapter_idempotency_entries",
        &["SELECT", "INSERT", "UPDATE", "DELETE"],
    ),
    (
        "adapter_idempotency_resumes",
        &["SELECT", "INSERT", "UPDATE", "DELETE"],
    ),
];
const RECOVERY: [(&str, &[&str]); 2] = [
    (
        "adapter_idempotency_async_artifacts",
        &["SELECT", "INSERT", "UPDATE"],
    ),
    ("adapter_idempotency_resume_bindings", &["SELECT", "INSERT"]),
];

#[tokio::test]
async fn serve_grants_exactly_the_required_privileges() {
    // A read-only deployment that declares a database keeps no state in it,
    // so its runtime role needs no table privilege.
    assert_serve_grants_exactly(
        &Served::govstack_project(),
        None,
        "tracker",
        "grants-read",
        &[],
    )
    .await;

    // A synchronous write needs idempotent claims and response custody, and
    // no artifact fence.
    assert_serve_grants_exactly(
        &Served::example_project(),
        Some(&Served::example_profile()),
        "tracker",
        "grants-write",
        &WRITE,
    )
    .await;

    // A resumable write adds the artifact fence and the resume bindings.
    let resumable: Vec<_> = WRITE.iter().chain(&RECOVERY).copied().collect();
    let recovery_project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/facade-recovery");
    assert_serve_grants_exactly(
        &recovery_project,
        Some(&Served::example_profile()),
        "reference",
        "grants-resume",
        &resumable,
    )
    .await;
}

#[tokio::test]
async fn a_runtime_url_that_cannot_connect_fails_startup_before_any_grant() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), "grants-ghost").await;
    let schema = current_schema(&database).await;
    // The runtime URL names a role that does not exist.
    let runtime_url = as_role(&database, &format!("{schema}_absent"));

    let stderr = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url).refusal();
    assert!(stderr.contains("database runtime"), "{stderr}");
    assert!(!stderr.contains(RUNTIME_PASSWORD), "{stderr}");
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "no grant is made before the runtime credential works: {stderr}"
    );
}

#[tokio::test]
async fn a_runtime_url_naming_public_is_refused_and_grants_nothing() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), "grants-public").await;
    let schema = current_schema(&database).await;
    let runtime_url = as_role(&database, "public");

    let stderr = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url).refusal();
    assert!(!stderr.contains(RUNTIME_PASSWORD), "{stderr}");
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "no grant reached PUBLIC or any other role: {stderr}"
    );
}

#[tokio::test]
async fn a_runtime_role_with_members_is_granted_nothing_and_refused() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), "grants-members").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let member = format!("{schema}_member");
    create_login_role(&database, &role).await;
    create_login_role(&database, &member).await;
    execute(&database, &format!("GRANT {role} TO {member};")).await;
    let runtime_url = as_role(&database, &role);

    let stderr = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url).refusal();
    assert!(stderr.contains("the runtime role lacks"), "{stderr}");
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "an automatic grant is never made to a role others inherit from: {stderr}"
    );
    drop_role(&database, &member).await;
    drop_role(&database, &role).await;
}

/// The role that created the runtime role administers it, as in a database
/// built by the shared provisioning plan, so its membership does not stop the grant.
#[tokio::test]
async fn a_runtime_role_whose_only_member_administers_it_is_granted_its_privileges() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), "grants-admin").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let administrator = format!("{schema}_admin");
    create_login_role(&database, &role).await;
    create_login_role(&database, &administrator).await;
    execute(
        &database,
        &format!("GRANT {role} TO {administrator} WITH ADMIN OPTION;"),
    )
    .await;
    let runtime_url = as_role(&database, &role);

    let mut serving = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url);
    serving.wait_until_listening();
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::from([role.clone()]),
        "the runtime role received the grants"
    );
    drop(serving);
    drop_role(&database, &administrator).await;
    drop_role(&database, &role).await;
}

/// Create the runtime role the way the shared provisioning plan does: a
/// `LOGIN CREATEROLE` administrator creates it with `createrole_self_grant`
/// set to `set,inherit`. PostgreSQL then records two membership rows for the
/// administrator in the runtime role, one that carries ADMIN OPTION and one
/// that carries SET and INHERIT.
async fn create_provisioned_runtime_role(database: &str, runtime: &str, administrator: &str) {
    execute(
        database,
        &format!("CREATE ROLE {administrator} LOGIN CREATEROLE PASSWORD '{RUNTIME_PASSWORD}';"),
    )
    .await;
    execute(
        &as_role(database, administrator),
        &format!(
            "SET createrole_self_grant = 'set,inherit'; \
             CREATE ROLE {runtime} LOGIN PASSWORD '{RUNTIME_PASSWORD}';"
        ),
    )
    .await;
    let rows = connect(database)
        .await
        .query(
            "SELECT m.admin_option FROM pg_auth_members m \
             JOIN pg_roles r ON r.oid = m.roleid \
             JOIN pg_roles a ON a.oid = m.member \
             WHERE r.rolname = $1 AND a.rolname = $2 ORDER BY m.admin_option",
            &[&runtime, &administrator],
        )
        .await
        .expect("read the administrator's memberships");
    assert_eq!(
        rows.iter()
            .map(|row| row.get::<_, bool>(0))
            .collect::<Vec<_>>(),
        [false, true],
        "the administrator holds one ADMIN row and one plain row in the runtime role"
    );
}

/// The layout the shared provisioning plan builds, with the CREATEROLE administrator
/// as the runtime role's only member, still receives its grants. Pinned on
/// the two-row layout: a per-row test of ADMIN OPTION would count the
/// administrator's plain row and refuse every provisioned database.
#[tokio::test]
async fn a_provisioned_runtime_role_is_granted_its_privileges() {
    let upstream = UpstreamDouble::start();
    let database =
        migrated_schema(&upstream, &Served::govstack_project(), "grants-provisioned").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let administrator = format!("{schema}_admin");
    create_provisioned_runtime_role(&database, &role, &administrator).await;
    let runtime_url = as_role(&database, &role);

    let mut serving = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url);
    serving.wait_until_listening();
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::from([role.clone()]),
        "the runtime role received the grants"
    );
    drop(serving);
    drop_role(&database, &role).await;
    drop_role(&database, &administrator).await;
}

/// The provisioned layout plus one member that does not administer the role:
/// that member would inherit the grants, so none is made.
#[tokio::test]
async fn a_provisioned_runtime_role_with_a_plain_member_is_granted_nothing_and_refused() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), "grants-mixed").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let administrator = format!("{schema}_admin");
    let member = format!("{schema}_member");
    create_provisioned_runtime_role(&database, &role, &administrator).await;
    create_login_role(&database, &member).await;
    execute(&database, &format!("GRANT {role} TO {member};")).await;
    let runtime_url = as_role(&database, &role);

    let stderr = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url).refusal();
    assert!(stderr.contains("the runtime role lacks"), "{stderr}");
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "a plain member blocks the grant even beside an administrator: {stderr}"
    );
    drop_role(&database, &member).await;
    drop_role(&database, &role).await;
    drop_role(&database, &administrator).await;
}

/// A member that holds ADMIN OPTION but has members of its own reaches the
/// runtime role through them, so it does not make the grant safe.
#[tokio::test]
async fn an_administrator_with_members_of_its_own_blocks_the_grant() {
    let upstream = UpstreamDouble::start();
    let database =
        migrated_schema(&upstream, &Served::govstack_project(), "grants-admin-chain").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let administrator = format!("{schema}_admin");
    let behind = format!("{schema}_behind");
    create_login_role(&database, &role).await;
    create_login_role(&database, &administrator).await;
    create_login_role(&database, &behind).await;
    execute(
        &database,
        &format!(
            "GRANT {role} TO {administrator} WITH ADMIN OPTION; \
             GRANT {administrator} TO {behind};"
        ),
    )
    .await;
    let runtime_url = as_role(&database, &role);

    let stderr = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url).refusal();
    assert!(stderr.contains("the runtime role lacks"), "{stderr}");
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "an administrator that others inherit from blocks the grant: {stderr}"
    );
    drop_role(&database, &behind).await;
    drop_role(&database, &administrator).await;
    drop_role(&database, &role).await;
}

#[tokio::test]
async fn a_migration_role_that_does_not_own_the_tables_fails_startup_and_grants_nothing() {
    let upstream = UpstreamDouble::start();
    // A project that serves a write migrates the custody tables; a read-only
    // one would leave its declared database untouched.
    let database = migrated_schema(&upstream, &Served::example_project(), "grants-nonowner").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let migrator = format!("{schema}_migrator");
    create_login_role(&database, &role).await;
    create_login_role(&database, &migrator).await;
    // The migrator can use and read the schema but owns nothing and holds no
    // grant option, so PostgreSQL turns each of its GRANTs into a warning.
    execute(
        &database,
        &format!(
            "GRANT USAGE, CREATE ON SCHEMA {schema} TO {migrator}; \
             GRANT ALL ON ALL TABLES IN SCHEMA {schema} TO {migrator};"
        ),
    )
    .await;
    let migration_url = as_role(&database, &migrator);
    let runtime_url = as_role(&database, &role);

    let stderr = SplitRoles::spawn(&upstream.url(""), &migration_url, &runtime_url).refusal();
    assert!(
        stderr.contains("on adapter_idempotency_entries"),
        "{stderr}"
    );
    assert!(
        stderr.contains("the migration role does not own"),
        "{stderr}"
    );
    assert!(!stderr.contains(RUNTIME_PASSWORD), "{stderr}");
    assert!(
        !acl_grantees(&database, &schema).await.contains(&role),
        "a failed grant leaves nothing behind: {stderr}"
    );
    drop_role(&database, &migrator).await;
    drop_role(&database, &role).await;
}

/// The migration role owns the idempotency entries but not the resume table,
/// so the grant on the first succeeds and the check on the second fails:
/// nothing stays granted.
#[tokio::test]
async fn a_migration_role_that_owns_only_some_tables_grants_nothing() {
    let upstream = UpstreamDouble::start();
    // A project that serves a write migrates the custody tables; a read-only
    // one would leave its declared database untouched.
    let database = migrated_schema(&upstream, &Served::example_project(), "grants-partial").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let migrator = format!("{schema}_migrator");
    create_login_role(&database, &role).await;
    create_login_role(&database, &migrator).await;
    execute(
        &database,
        &format!(
            "GRANT USAGE, CREATE ON SCHEMA {schema} TO {migrator}; \
             GRANT ALL ON ALL TABLES IN SCHEMA {schema} TO {migrator}; \
             ALTER TABLE {schema}.adapter_idempotency_entries OWNER TO {migrator}; \
             ALTER TABLE {schema}.adapter_idempotency_schema_migrations OWNER TO {migrator};"
        ),
    )
    .await;
    let migration_url = as_role(&database, &migrator);
    let runtime_url = as_role(&database, &role);

    let stderr = SplitRoles::spawn_project(
        &upstream.url(""),
        &migration_url,
        &runtime_url,
        &Served::example_project(),
        Some(&Served::example_profile()),
        "tracker",
    )
    .refusal();
    assert!(
        stderr.contains("on adapter_idempotency_resumes"),
        "{stderr}"
    );
    assert!(
        !acl_grantees(&database, &schema).await.contains(&role),
        "the grants on the tables the migration role owns were rolled back: {stderr}"
    );
    drop_role(&database, &migrator).await;
    drop_role(&database, &role).await;
}

/// A start that finds every privilege in place writes no catalog row.
#[tokio::test]
async fn a_restart_with_every_grant_in_place_writes_no_grant() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), "grants-restart").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    create_login_role(&database, &role).await;
    let runtime_url = as_role(&database, &role);
    let catalog_versions = || async {
        connect(&database)
            .await
            .query(
                "SELECT c.relname::text, c.xmin::text FROM pg_class c \
                 JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') \
                 UNION ALL SELECT n.nspname::text, n.xmin::text FROM pg_namespace n \
                 WHERE n.nspname = $1 \
                 ORDER BY 1",
                &[&schema],
            )
            .await
            .expect("read the catalog row versions")
            .iter()
            .map(|row| (row.get::<_, String>(0), row.get::<_, String>(1)))
            .collect::<Vec<_>>()
    };

    let mut first = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url);
    first.wait_until_listening();
    drop(first);
    let granted = catalog_versions().await;
    let mut second = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url);
    second.wait_until_listening();
    drop(second);
    assert_eq!(
        catalog_versions().await,
        granted,
        "a restart rewrote a table or schema ACL"
    );
    drop_role(&database, &role).await;
}

/// The advisory-lock key the grant step takes, so two replicas starting
/// together do not rewrite the same catalog rows at once.
const GRANT_LOCK_KEY: i64 = 0x6164_6170_5f67_6e74;

#[tokio::test]
async fn the_grant_step_waits_for_the_grant_lock() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), "grants-lock").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    create_login_role(&database, &role).await;
    let runtime_url = as_role(&database, &role);
    let holder = connect(&database).await;
    holder
        .query_one("SELECT pg_advisory_lock($1)", &[&GRANT_LOCK_KEY])
        .await
        .expect("take the grant lock");

    let mut serving = SplitRoles::spawn(&upstream.url(""), &database, &runtime_url);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        serving
            .child
            .try_wait()
            .expect("poll the adapter")
            .is_none(),
        "the adapter exited while the grant lock was held"
    );
    serving.stderr.assert_not_listening();
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "the adapter granted before it held the grant lock"
    );
    // Occupy the port the old readiness probe would treat as the adapter.
    // The grant lock keeps the real adapter from reaching its listener.
    let stranger =
        TcpListener::bind(("127.0.0.1", serving.port)).expect("bind a different listener");
    let stranger_port = stranger.local_addr().expect("stranger address").port();
    let (started, waiting) = tokio::sync::oneshot::channel();
    let mut readiness = tokio::task::spawn_blocking(move || {
        started.send(()).expect("test is waiting");
        serving.wait_until_listening();
        serving
    });
    waiting.await.expect("start the readiness wait");
    let early = tokio::time::timeout(Duration::from_secs(1), &mut readiness).await;
    holder
        .query_one("SELECT pg_advisory_unlock($1)", &[&GRANT_LOCK_KEY])
        .await
        .expect("release the grant lock");
    assert!(
        early.is_err(),
        "readiness returned while the adapter still needed the grant lock"
    );
    let serving = readiness.await.expect("the adapter announces readiness");
    assert_ne!(
        serving.port, stranger_port,
        "readiness chose the unrelated listener"
    );
    drop(serving);
    drop(stranger);
    drop_role(&database, &role).await;
}

#[tokio::test]
async fn single_role_serve_issues_no_grant() {
    let upstream = UpstreamDouble::start();
    let base = std::env::var("ADAPTER_TEST_DATABASE_URL")
        .expect("ADAPTER_TEST_DATABASE_URL names a disposable PostgreSQL test server");
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the test clock is after the Unix epoch")
        .as_nanos();
    let schema = format!("adapter_single_{suffix}");
    let role = format!("{schema}_solo");
    let log = format!("{schema}_log");
    // An event trigger records the session role of every GRANT in the
    // database, so the test can observe a grant a single role issues to itself.
    // Other tests run GRANTs while it exists, and its own cleanup can drop the
    // log table under one of them, so the function ignores that one case.
    execute(
        &base,
        &format!(
            "CREATE SCHEMA {schema}; CREATE SCHEMA {log}; \
             CREATE TABLE {log}.grants (session_role text NOT NULL); \
             CREATE FUNCTION {log}.record() RETURNS event_trigger \
               LANGUAGE plpgsql SECURITY DEFINER AS $$ \
               BEGIN INSERT INTO {log}.grants VALUES (session_user); \
               EXCEPTION WHEN undefined_table THEN NULL; END $$; \
             CREATE EVENT TRIGGER {log}_trigger ON ddl_command_end \
               WHEN TAG IN ('GRANT') EXECUTE FUNCTION {log}.record(); \
             CREATE ROLE {role} LOGIN PASSWORD '{RUNTIME_PASSWORD}'; \
             GRANT USAGE, CREATE ON SCHEMA {schema} TO {role};"
        ),
    )
    .await;
    let separator = if base.contains('?') { '&' } else { '?' };
    let scoped = format!("{base}{separator}options=-csearch_path%3D{schema}");
    let single_url = as_role(&scoped, &role);
    let grants_by_role = || async {
        connect(&base)
            .await
            .query(
                &format!("SELECT count(*) FROM {log}.grants WHERE session_role = $1"),
                &[&role],
            )
            .await
            .expect("read the grant log")[0]
            .get::<_, i64>(0)
    };

    let mut serving = SplitRoles::spawn(&upstream.url(""), &single_url, &single_url);
    serving.wait_until_listening();
    assert_eq!(grants_by_role().await, 0, "a single role issues no grant");
    // Positive control: the trigger does see a grant the same role issues.
    execute(
        &single_url,
        "GRANT SELECT ON adapter_idempotency_schema_migrations TO PUBLIC;",
    )
    .await;
    assert_eq!(grants_by_role().await, 1, "the grant log records a grant");
    drop(serving);
    execute(
        &base,
        &format!(
            "DROP EVENT TRIGGER {log}_trigger; DROP OWNED BY {role}; DROP ROLE {role}; \
             DROP SCHEMA {schema} CASCADE; DROP SCHEMA {log} CASCADE;"
        ),
    )
    .await;
}

// Payment tables. The payment host's startup check requires the privileges
// below on the collection tables and, when `payments.yaml` declares a
// disbursement connection, on the G2P tables. These lists are retyped here on
// purpose: a change to the check must change them too.
const COLLECTIONS: [(&str, &[&str]); 3] = [
    ("adapter_payment_attempts", &["SELECT", "INSERT", "UPDATE"]),
    ("adapter_payment_commands", &["SELECT", "INSERT"]),
    ("adapter_payment_events", &["SELECT", "INSERT"]),
];
const DISBURSEMENTS: [(&str, &[&str]); 3] = [
    ("adapter_g2p_attempts", &["SELECT", "INSERT", "UPDATE"]),
    ("adapter_g2p_commands", &["SELECT", "INSERT"]),
    ("adapter_g2p_events", &["SELECT", "INSERT"]),
];
const COLLECTIONS_SEQUENCE: &str = "adapter_payment_events_sequence_seq";
const DISBURSEMENTS_SEQUENCE: &str = "adapter_g2p_events_sequence_seq";

const G2P_SCRIPT: &str = r#"
fn submit_request(intent, settings, acceptance) {
    #{pathParameters: #{}, query: #{}, headers: #{}, body: #{correlation: intent.correlationId}}
}
fn submit_response(intent, settings, acceptance, response) {
    #{correlationId: intent.correlationId, references: #{transfer: response.body.id}}
}
fn status_request(intent, settings, acceptance) {
    #{pathParameters: #{}, query: #{id: acceptance.references.transfer}, headers: #{}, body: ()}
}
fn status_response(intent, settings, acceptance, response) {
    #{
        correlationId: response.body.correlation,
        providerReference: response.body.id,
        state: "provider-confirmed",
        money: #{minorUnits: response.body.minorUnits, currency: response.body.currency, scale: 2},
        parties: [
            #{role: "funding", key: "ACCOUNT_ID", value: response.body.debit},
            #{role: "recipient", key: "MSISDN", value: response.body.credit}
        ]
    }
}
"#;

/// A `payments.yaml` with one simulator collection connection, and one bearer
/// disbursement connection when `disbursements`, with the provider pack the
/// second pins. Returns the configuration path and the packs to pass.
fn payments_fixture(
    directory: &Path,
    disbursements: bool,
) -> (std::path::PathBuf, Vec<std::path::PathBuf>) {
    std::fs::create_dir_all(directory.join("scripts")).expect("create the pack scripts directory");
    std::fs::write(directory.join("scripts/g2p.rhai"), G2P_SCRIPT).expect("write the script");
    let pack = format!(
        r#"apiVersion: id.registrystack.org/formats/adapter/payment-provider-pack/v1alpha1
kind: AdapterPaymentProviderPack
id: g2p-pay
version: '1'
connector: adapter-payment-http/v1
capabilities: [disbursement]
mapping:
  disbursement:
    auth: bearer
    submit:
      path: /disbursements
      request: {{file: scripts/g2p.rhai, entrypoint: submit_request}}
      response: {{file: scripts/g2p.rhai, entrypoint: submit_response}}
    status:
      path: /disbursements/status
      request: {{file: scripts/g2p.rhai, entrypoint: status_request}}
      response: {{file: scripts/g2p.rhai, entrypoint: status_response}}
  scripts:
    - path: scripts/g2p.rhai
      digest: {}
"#,
        registry_platform_config::sha256_uri(G2P_SCRIPT.as_bytes())
    );
    let pack_path = directory.join("pack.yaml");
    std::fs::write(&pack_path, &pack).expect("write the provider pack");
    let mut yaml = r#"apiVersion: id.registrystack.org/formats/adapter/payments/v1alpha1
kind: AdapterPayments
connections:
  - id: licence-fees
    institutionId: institution-a
    serviceId: licence-issuance
    allowedClients: [synthetic-client]
    requiredScope: payments:collect
    binding:
      simulation: true
      currency: USD
      currencyScale: 2
      providerCredentialRef: secret:env/TEST_PAYMENT_TOKEN
      providerCredentialIdentity: registry
      replayWindowSeconds: 3600
      provider:
        type: simulator
        connection:
          baseUrl: http://127.0.0.1:8099/
          tenant: pilot
          biller: ministry
          billerName: Ministry
          callbackUrl: https://programme.example.test/callback
          payerFiBic: SIMBANK
      registry:
        baseUrl: http://127.0.0.1:8080/
        recordType: service-fee-bill
        recordRoute: service-fee-bills
        readProfile: payment-adapter-reporter
        bindProfile: payment-adapter-binder
        receiptProfile: payment-adapter-reporter
        bindAction: bind-payment-attempt
        receiptAction: record-payment-receipt
        credentialRef: secret:env/TEST_PAYMENT_TOKEN
        credentialIdentity: payment-adapter
"#
    .to_owned();
    if disbursements {
        yaml.push_str(&format!(
            r#"disbursements:
  - id: cash-transfers
    allowedClients: [synthetic-client]
    requiredScope: payments:disburse
    binding:
      institutionId: ministry-social-protection
      serviceId: cash-transfer
      programmeId: cash-programme
      fundingAccountId: programme-account
      currency: KES
      currencyScale: 2
      providerPack:
        id: g2p-pay
        version: '1'
        digest: {}
      fundingPartyKey: ACCOUNT_ID
      recipientPartyKey: MSISDN
      provider:
        type: http
        revision: bearer-v1
        submitBaseUrl: https://disbursements.example.test/
        statusBaseUrl: https://disbursements.example.test/
        auth:
          type: bearer
          credentialIdentity: provider
          credentialRef: secret:env/TEST_PAYMENT_TOKEN
        settings: {{}}
      registry:
        baseUrl: https://breg.example.test/
        credentialIdentity: g2p-payment-adapter
        credentialRef: secret:env/TEST_PAYMENT_TOKEN
        recordRoute: disbursement-instructions
        recordType: disbursement-instruction
        readProfile: g2p-adapter-read
        bindAction: bind-payout-attempt
        bindProfile: g2p-adapter-bind
        reportAction: record-provider-confirmation
        reportProfile: g2p-adapter-report
"#,
            registry_platform_config::sha256_uri(pack.as_bytes())
        ));
    }
    let payments_path = directory.join("payments.yaml");
    std::fs::write(&payments_path, yaml).expect("write the payments configuration");
    std::fs::set_permissions(&payments_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (
        payments_path,
        if disbursements {
            vec![pack_path]
        } else {
            Vec::new()
        },
    )
}

/// Whether `role` holds USAGE on the sequence `name` of `schema`.
async fn sequence_usage(database: &str, schema: &str, name: &str, role: &str) -> bool {
    connect(database)
        .await
        .query_one(
            "SELECT has_sequence_privilege($1, to_regclass($2), 'USAGE')",
            &[&role, &format!("{schema}.{name}")],
        )
        .await
        .expect("read the sequence privilege")
        .get(0)
}

/// The tables `role` holds a privilege on, restricted to the payment host's
/// (`adapter_payment_*` and `adapter_g2p_*`).
async fn payment_table_privileges(
    database: &str,
    schema: &str,
    role: &str,
) -> std::collections::BTreeMap<String, Vec<String>> {
    table_privileges(database, schema, role)
        .await
        .into_iter()
        .filter(|(table, _)| {
            table.starts_with("adapter_payment_") || table.starts_with("adapter_g2p_")
        })
        .collect()
}

/// How a payment grant test serves: beside a GovStack project, or alone.
#[derive(Clone, Copy)]
enum PaymentHost {
    BesideFacade,
    Alone,
}

fn disbursement_token(serving: &SplitRoles) -> String {
    payment_token(serving, "payments:disburse")
}

fn payment_token(serving: &SplitRoles, scope: &str) -> String {
    payment_token_of(serving, "payment-workflow", scope)
}

fn payment_token_of(serving: &SplitRoles, subject: &str, scope: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    registry_platform_testing::sign_compact_jwt_with_key(
        &serving.key,
        "at+jwt",
        "canary-resource-key",
        serde_json::json!({
            "iss": ISSUER, "aud": AUDIENCE, "sub": subject,
            "client_id": "synthetic-client", "scope": scope,
            "iat": now, "exp": now + 300, "jti": uuid::Uuid::new_v4().to_string()
        }),
    )
}

async fn start_payment_refusals(
    host: PaymentHost,
    posture: &str,
    context_config: &str,
) -> (SplitRoles, tokio_postgres::Client) {
    let database = served_harness::schema_url().await;
    let directory = private_scratch().unwrap();
    let (payments, packs) = payments_fixture(directory.path(), true);
    std::fs::write(&payments, disbursement_only_config(&payments)).unwrap();
    let packs: Vec<_> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let project = Served::govstack_project();
    let facade = match host {
        PaymentHost::Alone => None,
        PaymentHost::BesideFacade => Some((project.as_path(), None, "tracker")),
    };
    let mut serving = SplitRoles::spawn_launch(
        &UpstreamDouble::start().url(""),
        &database,
        &database,
        facade,
        Some((&payments, &packs)),
        posture,
        context_config,
    );
    serving.wait_until_listening();
    (serving, connect(&database).await)
}

async fn assert_no_payment_rows(client: &tokio_postgres::Client) {
    for (table, _) in COLLECTIONS.into_iter().chain(DISBURSEMENTS) {
        assert_empty_table(client, table).await;
    }
}

async fn assert_empty_table(client: &tokio_postgres::Client, table: &str) {
    let row = client
        .query_one(&format!("SELECT count(*) FROM {table}"), &[])
        .await
        .expect("count rows");
    assert_eq!(row.get::<_, i64>(0), 0, "refusal wrote to {table}");
}

async fn assert_payment_refusal(
    serving: &SplitRoles,
    bearer: &str,
    headers: &[(&str, &str)],
    expected_status: u16,
    failed_check: Option<&str>,
) -> TraceId {
    // A malformed id would itself return 422 before the access row is written.
    let response = served_request_with_headers(
        serving.port,
        "GET",
        "/v1/payments/cash-transfers/disbursements/00000000-0000-4000-8000-000000000002",
        Some(bearer),
        headers,
    )
    .await;
    assert_payment_problem(response, expected_status, failed_check)
}

fn assert_payment_problem(
    (status, head, body): (u16, String, String),
    expected_status: u16,
    failed_check: Option<&str>,
) -> TraceId {
    let code = match expected_status {
        401 => "adapter.payment.authentication-required",
        403 => "adapter.payment.forbidden",
        404 => "adapter.payment.not-found",
        422 => "adapter.payment.invalid-request",
        _ => panic!("unexpected payment refusal status"),
    };
    assert_eq!(status, expected_status, "{code}");
    let mut expected = serde_json::json!({
        "type": format!("https://id.registrystack.org/problems/registry-adapter/{code}"),
        "title": code,
        "status": expected_status,
        "code": code,
    });
    if let Some(check) = failed_check {
        expected["failedCheck"] = serde_json::json!(check);
    }
    let body: serde_json::Value = serde_json::from_str(&body).expect("payment problem");
    assert!(
        body == expected,
        "unexpected {code} problem or refusal detail"
    );
    let fields = response_headers(&head);
    if status == 401 {
        assert!(fields["www-authenticate"] == registry_platform_httpsec::bearer_challenge());
    } else {
        assert!(!fields.contains_key("www-authenticate"));
    }
    response_trace_id(&fields).expect("one valid payment traceparent")
}

fn response_headers(head: &str) -> http::HeaderMap {
    let mut fields = http::HeaderMap::new();
    for line in head.lines().skip(1) {
        let (name, value) = line.split_once(':').expect("response header");
        fields.append(
            name.parse::<http::HeaderName>().expect("header name"),
            value.trim().parse().expect("header value"),
        );
    }
    fields
}

const PARTY: &str = "00000000-0000-4000-8000-000000000001";
const PARTY_HEADERS: [(&str, &str); 2] = [
    (ACTING_FOR_HEADER, PARTY),
    (ACTING_FOR_ACTOR_HEADER, "synthetic-actor"),
];
const INVALID_CONTEXT: (&str, &str) = (TXN_TOKEN_HEADER, "invalid-context");

#[tokio::test]
async fn payment_refusal_checks_bearer_then_context_then_party() {
    let keys = private_scratch().unwrap();
    let (config, signer) = Served::call_context_config(keys.path());
    let forged = Served::forged_token();
    for host in [PaymentHost::Alone, PaymentHost::BesideFacade] {
        for posture in ["production", "development"] {
            let (serving, client) = start_payment_refusals(host, posture, &config).await;
            let bearer = disbursement_token(&serving);
            let development = posture == "development";
            let operation = development.then_some("operation");
            let input = CallContextSigningInput {
                call_id: uuid::Uuid::new_v4().simple().to_string(),
                audience: AUDIENCE.to_owned(),
                call: CallContextCall::DirectPageParty {
                    person: CallContextPerson {
                        sign_in_issuer: "https://signin.example.test".to_owned(),
                        subject: "synthetic-page-user".to_owned(),
                        sign_in: "staff".to_owned(),
                    },
                    acting_for: ActingForContext {
                        register: "synthetic-register".to_owned(),
                        party: PARTY.to_owned(),
                    },
                },
            };
            let signed = signer
                .sign(&input, &bearer, 60)
                .await
                .expect("sign context");
            let context = (TXN_TOKEN_HEADER, signed.as_str());
            for party in PARTY_HEADERS {
                let invalid = [INVALID_CONTEXT, party];
                assert_payment_refusal(
                    &serving,
                    &forged,
                    &invalid,
                    401,
                    development.then_some("token-signature"),
                )
                .await;
                assert_payment_refusal(&serving, &bearer, &invalid, 422, None).await;
                assert_payment_refusal(&serving, &bearer, &[party], 403, operation).await;
                // The signature must verify before the party header can trigger a 403.
                assert_payment_refusal(&serving, &bearer, &[context, party], 403, operation).await;
            }
            assert_payment_refusal(&serving, &bearer, &[context], 422, None).await;
            assert_no_payment_rows(&client).await;
        }
    }
}

#[tokio::test]
async fn payment_refusal_rejects_either_party_header_without_a_context_key() {
    for host in [PaymentHost::Alone, PaymentHost::BesideFacade] {
        for posture in ["production", "development"] {
            let (serving, client) = start_payment_refusals(host, posture, "").await;
            let bearer = disbursement_token(&serving);
            let check = (posture == "development").then_some("operation");
            for party in PARTY_HEADERS {
                assert_payment_refusal(&serving, &bearer, &[party], 403, check).await;
                assert_payment_refusal(&serving, &bearer, &[INVALID_CONTEXT, party], 403, check)
                    .await;
            }
            assert_no_payment_rows(&client).await;
        }
    }
}

#[tokio::test]
async fn payment_refusal_traceparent_continues_a_valid_trace_or_generates_one() {
    let forged = Served::forged_token();
    let inbound = (
        "traceparent",
        "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
    );
    for host in [PaymentHost::Alone, PaymentHost::BesideFacade] {
        let (serving, client) = start_payment_refusals(host, "production", "").await;
        let missing = assert_payment_refusal(&serving, &forged, &[], 401, None).await;
        let invalid =
            assert_payment_refusal(&serving, &forged, &[("traceparent", "invalid")], 401, None)
                .await;
        assert!(missing != invalid, "each refusal needs a fresh trace");
        let continued = assert_payment_refusal(&serving, &forged, &[inbound], 401, None).await;
        assert!(
            continued.as_str() == "0123456789abcdef0123456789abcdef",
            "payment refusal lost the inbound trace"
        );
        assert_no_payment_rows(&client).await;
    }
}

/// The lookup says that this caller has no saved command under the key. It says
/// the same about the command of another caller, and something else about a
/// connection that does not exist.
#[tokio::test]
async fn a_disbursement_receipt_lookup_without_a_saved_command_is_unresolved() {
    use registry_platform_config::Posture;

    let database = served_harness::schema_url().await;
    let directory = private_scratch().unwrap();
    let (payments, packs) = payments_fixture(directory.path(), true);
    let yaml = disbursement_only_config(&payments);
    std::fs::write(&payments, &yaml).unwrap();
    let packs: Vec<_> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let posture = Posture::Production;
    let mut serving = SplitRoles::spawn_launch(
        "",
        &database,
        &database,
        None,
        Some((&payments, &packs)),
        posture.as_str(),
        "",
    );
    serving.wait_until_listening();
    let saved = "command-key";
    let (_, _, request) = seed_bound_disbursement(&database, &yaml, posture, saved).await;
    let body = serde_json::to_string(&request).unwrap();
    let before = disbursement_events(&database).await.len();

    let owner = disbursement_token(&serving);
    let other = payment_token_of(&serving, "another-workflow", "payments:disburse");
    let unscoped = payment_token(&serving, "payments:collect");
    let mut kinds = Vec::new();
    for (connection, token, key, status, problem) in [
        (
            "cash-transfers",
            &owner,
            "unused-key",
            404,
            "receipt-unresolved",
        ),
        ("cash-transfers", &other, saved, 404, "receipt-unresolved"),
        ("cash-transfers", &owner, saved, 409, "recovery-held"),
        ("cash-transfers", &unscoped, "unused-key", 403, "forbidden"),
        ("no-such-connection", &owner, "unused-key", 404, "not-found"),
    ] {
        let (answered, _, answer) = served_request_with_body(
            serving.port,
            "POST",
            &format!("/v1/payments/{connection}/disbursements/receipt"),
            Some(token),
            &[("idempotency-key", key)],
            &body,
        )
        .await;
        assert_eq!(answered, status, "{connection} {key}: {answer}");
        let answer: serde_json::Value = serde_json::from_str(&answer).expect("payment problem");
        assert_eq!(answer["code"], format!("adapter.payment.{problem}"));
        kinds.push(format!(
            "request-disbursement-receipt.adapter.payment.{problem}"
        ));
    }
    let audited: Vec<String> = payment_events(&database)
        .await
        .iter()
        .map(|row| row.get("kind"))
        .collect();
    assert_eq!(audited, kinds, "each lookup leaves one access row");
    assert_eq!(
        disbursement_events(&database).await.len(),
        before,
        "a lookup changes no disbursement"
    );
}

#[tokio::test]
async fn g2p_denial_and_failed_access_rows_record_the_verified_context() {
    use registry_adapter::payments::model::digest;
    use serde_json::json;
    use uuid::Uuid;

    let keys = private_scratch().unwrap();
    let (config, signer) = Served::call_context_config(keys.path());
    let principal = digest(&[ISSUER, "synthetic-client", "payment-workflow"]).unwrap();
    let declaration = served_harness::digest_of(b"synthetic payment lookup");
    let person = CallContextPerson {
        sign_in_issuer: "https://signin.example.test".to_owned(),
        subject: "synthetic-page-user".to_owned(),
        sign_in: "staff".to_owned(),
    };
    let call = CallContextCall::PersonFunction {
        person: person.clone(),
        function: CallContextFunction {
            service: "portal".to_owned(),
            function: "payment-lookup".to_owned(),
            declaration_digest: declaration.clone(),
        },
        service_role: Some("reader".to_owned()),
        acting_for: None,
    };
    let inbound = "0123456789abcdef0123456789abcdef";
    let traceparent = format!("00-{inbound}-0123456789abcdef-01");
    for host in [PaymentHost::Alone, PaymentHost::BesideFacade] {
        let (mut serving, client) = start_payment_refusals(host, "production", &config).await;
        // The bearer lacks the disbursement scope. The fixture has no collection
        // connection, so that lookup fails inside the service and goes through finish.
        let bearer = payment_token(&serving, "payments:collect");
        let id = Uuid::new_v4();
        let mut private = vec![
            bearer.clone(),
            person.subject.clone(),
            person.sign_in_issuer.clone(),
            declaration.clone(),
            "payment-lookup".to_owned(),
            "payment-workflow".to_owned(),
        ];
        let mut expected = Vec::new();
        for (resource, status, kind, attempt) in [
            (
                "cash-transfers/disbursements",
                403,
                "read-disbursement.adapter.payment.forbidden",
                Uuid::nil(),
            ),
            (
                "licence-fees/collections",
                404,
                "read.adapter.payment.not-found",
                id,
            ),
        ] {
            let path = format!("/v1/payments/{resource}/{id}");
            for (with_context, with_trace) in
                [(true, true), (true, false), (false, true), (false, false)]
            {
                let mut headers = Vec::new();
                let signed;
                let context = if with_context {
                    let input = CallContextSigningInput {
                        call_id: Uuid::new_v4().simple().to_string(),
                        audience: AUDIENCE.to_owned(),
                        call: call.clone(),
                    };
                    signed = signer
                        .sign(&input, &bearer, 60)
                        .await
                        .expect("sign context");
                    headers.push((TXN_TOKEN_HEADER, signed.as_str()));
                    private.push(signed.as_str().to_owned());
                    private.push(input.call_id.clone());
                    Some(json!({
                        "callId": input.call_id, "callerKind": "person", "via": "page",
                        "signIn": "staff", "function": "payment-lookup",
                        "declarationDigest": declaration, "serviceRole": "reader"
                    }))
                } else {
                    None
                };
                if with_trace {
                    headers.push(("traceparent", traceparent.as_str()));
                }
                let response = served_request_with_headers(
                    serving.port,
                    "GET",
                    &path,
                    Some(&bearer),
                    &headers,
                )
                .await;
                assert!(
                    private.iter().all(|value| !response.1.contains(value)),
                    "private data in refusal headers"
                );
                let trace = assert_payment_problem(response, status, None);
                assert_eq!(
                    trace.as_str() == inbound,
                    with_trace,
                    "wrong effective trace"
                );
                expected.push((kind, attempt, context, trace));
            }
        }

        serving.child.kill().expect("stop payment host");
        serving.child.wait().expect("wait for payment host");
        let log = serving.stderr.read_to_end();
        assert!(
            private.iter().all(|value| !log.contains(value)),
            "private data in payment logs"
        );
        let rows = client
            .query(
                "SELECT deployment, posture, kind, attempt_id, principal, call_context, trace_id
                 FROM adapter_payment_events ORDER BY sequence",
                &[],
            )
            .await
            .expect("read payment access events");
        assert_eq!(rows.len(), expected.len(), "one access row per refusal");
        for (row, (kind, attempt, context, trace)) in rows.iter().zip(expected) {
            assert!(row.get::<_, &str>("deployment") == "govstack-split-roles");
            assert!(row.get::<_, &str>("posture") == "production");
            assert!(row.get::<_, &str>("kind") == kind, "expected {kind}");
            assert!(
                row.get::<_, Uuid>("attempt_id") == attempt,
                "wrong attempt for {kind}"
            );
            assert!(row.get::<_, &str>("principal") == principal);
            assert!(
                row.get::<_, Option<serde_json::Value>>("call_context") == context,
                "wrong context for {kind}"
            );
            assert!(
                row.get::<_, Option<&str>>("trace_id") == Some(trace.as_str()),
                "wrong trace for {kind}"
            );
        }
        for (table, _) in COLLECTIONS.into_iter().chain(DISBURSEMENTS) {
            if table != "adapter_payment_events" {
                assert_empty_table(&client, table).await;
            }
        }
    }
}

/// Serve payments over a split runtime role that starts with no grants, and
/// assert it ends holding exactly the privileges the payment host requires:
/// the collection tables, and the G2P tables when `disbursements`, plus USAGE
/// on the schema and the events sequences, and nothing else anywhere.
async fn assert_payments_grants_exactly(host: PaymentHost, disbursements: bool, deployment: &str) {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), deployment).await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    create_login_role(&database, &role).await;
    let directory = private_scratch().expect("a scratch directory");
    let (payments, packs) = payments_fixture(directory.path(), disbursements);
    let packs: Vec<&Path> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let runtime_url = as_role(&database, &role);
    let upstream_url = upstream.url("");
    let govstack = Served::govstack_project();
    let facade = match host {
        PaymentHost::BesideFacade => Some((upstream_url.as_str(), govstack.as_path())),
        PaymentHost::Alone => None,
    };
    let mut serving =
        SplitRoles::spawn_payments(&database, &runtime_url, facade, &payments, &packs);
    serving.wait_until_listening();
    if matches!(host, PaymentHost::BesideFacade) {
        let (status, ready) = served_get(serving.port, "/ready", None).await;
        assert_eq!(status, 200, "{ready}");
        assert_eq!(
            ready["developmentSettings"],
            serde_json::json!([{
                "code": "adapter.posture.payment-simulator",
                "pointer": "/connections/0/binding/provider",
                "file": "payments.yaml"
            }])
        );
    }

    let mut required: Vec<(&str, &[&str])> = COLLECTIONS.to_vec();
    if disbursements {
        required.extend(DISBURSEMENTS);
    }
    // Beside a project the facade's own tables are granted too. The facade
    // grant tests cover those, so this reads the payment tables only.
    assert_eq!(
        payment_table_privileges(&database, &schema, &role).await,
        expected(&required),
        "the runtime role holds exactly the payment privileges the host requires"
    );
    assert!(sequence_usage(&database, &schema, COLLECTIONS_SEQUENCE, &role).await);
    assert_eq!(
        sequence_usage(&database, &schema, DISBURSEMENTS_SEQUENCE, &role).await,
        disbursements,
        "the G2P sequence is granted when a disbursement connection is declared, not before"
    );
    let schema_privileges = connect(&database)
        .await
        .query_one(
            "SELECT has_schema_privilege($1, $2, 'USAGE'), has_schema_privilege($1, $2, 'CREATE')",
            &[&role, &schema],
        )
        .await
        .expect("read the schema privileges");
    assert!(schema_privileges.get::<_, bool>(0), "USAGE on the schema");
    assert!(
        !schema_privileges.get::<_, bool>(1),
        "no CREATE on the schema"
    );
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::from([role.clone()]),
        "the runtime role is the only grantee, and PUBLIC gained nothing"
    );
    drop(serving);
    drop_role(&database, &role).await;
}

#[tokio::test]
async fn serve_grants_the_collection_tables_beside_a_project() {
    assert_payments_grants_exactly(PaymentHost::BesideFacade, false, "grants-pay-facade").await;
}

#[tokio::test]
async fn serve_grants_the_g2p_tables_when_disbursements_are_declared_beside_a_project() {
    assert_payments_grants_exactly(PaymentHost::BesideFacade, true, "grants-g2p-facade").await;
}

#[tokio::test]
async fn the_payments_only_host_grants_the_collection_tables_and_schema_usage() {
    assert_payments_grants_exactly(PaymentHost::Alone, false, "grants-pay-alone").await;
}

#[tokio::test]
async fn the_payments_only_host_grants_the_g2p_tables_when_disbursements_are_declared() {
    assert_payments_grants_exactly(PaymentHost::Alone, true, "grants-g2p-alone").await;
}

#[tokio::test]
async fn the_payments_only_host_names_the_development_refusal_check() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(
        &upstream,
        &Served::govstack_project(),
        "payments-refusal-check",
    )
    .await;
    let directory = private_scratch().unwrap();
    let (payments, packs) = payments_fixture(directory.path(), false);
    let packs: Vec<&Path> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let mut serving = SplitRoles::spawn_payments(&database, &database, None, &payments, &packs);
    serving.wait_until_listening();
    let (ready, headers, body) = served_request(serving.port, "GET", "/ready", None).await;
    assert_eq!(ready, 200, "{body}");
    assert!(
        headers.contains("\r\nregistry-posture: development"),
        "{headers}"
    );
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["posture"], "development");
    assert_eq!(
        body["developmentSettings"],
        serde_json::json!([{
            "code": "adapter.posture.payment-simulator",
            "pointer": "/connections/0/binding/provider",
            "file": "payments.yaml"
        }])
    );
    let (status, body) = served_get(
        serving.port,
        "/v1/payments/licence-fees/collections/synthetic",
        None,
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body["failedCheck"], "credential-missing", "{body}");
}

/// One role on both sessions owns the payment tables and issues no grant.
#[tokio::test]
async fn a_single_role_payments_host_issues_no_grant() {
    let upstream = UpstreamDouble::start();
    let database =
        migrated_schema(&upstream, &Served::govstack_project(), "grants-pay-single").await;
    let schema = current_schema(&database).await;
    let directory = private_scratch().expect("a scratch directory");
    let (payments, packs) = payments_fixture(directory.path(), true);
    let packs: Vec<&Path> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let mut serving = SplitRoles::spawn_payments(&database, &database, None, &payments, &packs);
    serving.wait_until_listening();
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "no role other than the owner holds anything"
    );
    drop(serving);
}

/// A runtime role with a plain member inherits what it is granted, so the
/// payment tables are granted nothing and startup refuses as it does without
/// the grant step.
#[tokio::test]
async fn a_payments_runtime_role_with_members_is_granted_nothing_and_refused() {
    let upstream = UpstreamDouble::start();
    let database =
        migrated_schema(&upstream, &Served::govstack_project(), "grants-pay-members").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let member = format!("{schema}_member");
    create_login_role(&database, &role).await;
    create_login_role(&database, &member).await;
    execute(&database, &format!("GRANT {role} TO {member};")).await;
    let directory = private_scratch().expect("a scratch directory");
    let (payments, packs) = payments_fixture(directory.path(), true);
    let packs: Vec<&Path> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let runtime_url = as_role(&database, &role);

    let stderr =
        SplitRoles::spawn_payments(&database, &runtime_url, None, &payments, &packs).refusal();
    assert!(
        stderr.contains("payment runtime role lacks required table or sequence privileges"),
        "{stderr}"
    );
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "an automatic grant is never made to a role others inherit from: {stderr}"
    );
    drop_role(&database, &member).await;
    drop_role(&database, &role).await;
}

/// A migration role that owns the facade tables but not a payment table
/// cannot make that grant: the whole transaction rolls back and the refusal
/// names the privilege and the table.
#[tokio::test]
async fn a_migration_role_that_does_not_own_a_payment_table_fails_startup_and_grants_nothing() {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(
        &upstream,
        &Served::govstack_project(),
        "grants-pay-nonowner",
    )
    .await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let migrator = format!("{schema}_migrator");
    create_login_role(&database, &role).await;
    create_login_role(&database, &migrator).await;
    let directory = private_scratch().expect("a scratch directory");
    let (payments, packs) = payments_fixture(directory.path(), false);
    let packs: Vec<&Path> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let migration_url = as_role(&database, &migrator);
    let runtime_url = as_role(&database, &role);
    // Create the payment tables as the test database's own role first, so the
    // migrator owns none of them. The payments-only host then migrates as the
    // migrator, which finds them in place.
    let mut alone = SplitRoles::spawn_payments(&database, &database, None, &payments, &packs);
    alone.wait_until_listening();
    drop(alone);
    execute(
        &database,
        &format!(
            "GRANT USAGE, CREATE ON SCHEMA {schema} TO {migrator}; \
             GRANT ALL ON ALL TABLES IN SCHEMA {schema} TO {migrator}; \
             GRANT ALL ON ALL SEQUENCES IN SCHEMA {schema} TO {migrator};"
        ),
    )
    .await;

    let stderr =
        SplitRoles::spawn_payments(&migration_url, &runtime_url, None, &payments, &packs).refusal();
    assert!(
        stderr.contains("SELECT, INSERT, UPDATE on adapter_payment_attempts"),
        "{stderr}"
    );
    assert!(
        stderr.contains("the migration role does not own"),
        "{stderr}"
    );
    assert!(!stderr.contains(RUNTIME_PASSWORD), "{stderr}");
    assert!(
        !acl_grantees(&database, &schema).await.contains(&role),
        "a failed grant leaves nothing behind: {stderr}"
    );
    drop_role(&database, &migrator).await;
    drop_role(&database, &role).await;
}

/// A payments configuration the host refuses (a credential reference that
/// resolves to nothing) settles before any database work, so nothing is
/// granted, beside a project or alone.
async fn assert_refused_payments_grant_nothing(host: PaymentHost, deployment: &str) {
    let upstream = UpstreamDouble::start();
    let database = migrated_schema(&upstream, &Served::govstack_project(), deployment).await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    create_login_role(&database, &role).await;
    let directory = private_scratch().expect("a scratch directory");
    let (payments, packs) = payments_fixture(directory.path(), true);
    let refused = std::fs::read_to_string(&payments)
        .expect("read the payments configuration")
        .replace(
            "secret:env/TEST_PAYMENT_TOKEN",
            "secret:env/TEST_PAYMENT_ABSENT",
        );
    std::fs::write(&payments, refused).expect("write the refused configuration");
    let packs: Vec<&Path> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let runtime_url = as_role(&database, &role);
    let upstream_url = upstream.url("");
    let govstack = Served::govstack_project();
    let facade = match host {
        PaymentHost::BesideFacade => Some((upstream_url.as_str(), govstack.as_path())),
        PaymentHost::Alone => None,
    };

    let stderr =
        SplitRoles::spawn_payments(&database, &runtime_url, facade, &payments, &packs).refusal();
    assert!(
        stderr.contains("a payment credential could not be resolved"),
        "{stderr}"
    );
    assert_eq!(
        acl_grantees(&database, &schema).await,
        std::collections::BTreeSet::new(),
        "a refused payments configuration grants nothing: {stderr}"
    );
    drop_role(&database, &role).await;
}

#[tokio::test]
async fn a_refused_payments_configuration_grants_nothing_beside_a_project() {
    assert_refused_payments_grant_nothing(PaymentHost::BesideFacade, "grants-refused-facade").await;
}

#[tokio::test]
async fn a_refused_payments_configuration_grants_nothing_when_served_alone() {
    assert_refused_payments_grant_nothing(PaymentHost::Alone, "grants-refused-alone").await;
}

/// The payment grants share the facade tables' transaction: the migration role
/// owns the facade tables but not the payment tables, so the facade grants,
/// which would succeed alone, roll back with the payment ones.
#[tokio::test]
async fn payment_grants_commit_with_the_facade_grants_or_not_at_all() {
    let upstream = UpstreamDouble::start();
    let database =
        migrated_schema(&upstream, &Served::govstack_project(), "grants-pay-atomic").await;
    let schema = current_schema(&database).await;
    let role = format!("{schema}_runtime");
    let migrator = format!("{schema}_migrator");
    create_login_role(&database, &role).await;
    create_login_role(&database, &migrator).await;
    let directory = private_scratch().expect("a scratch directory");
    let (payments, packs) = payments_fixture(directory.path(), false);
    let packs: Vec<&Path> = packs.iter().map(std::path::PathBuf::as_path).collect();
    // Create the payment tables as the test database's own role, then hand
    // every other table to the migrator.
    let mut creator = SplitRoles::spawn_payments(&database, &database, None, &payments, &packs);
    creator.wait_until_listening();
    drop(creator);
    execute(
        &database,
        &format!(
            "GRANT USAGE, CREATE ON SCHEMA {schema} TO {migrator}; \
             GRANT ALL ON ALL TABLES IN SCHEMA {schema} TO {migrator}; \
             GRANT ALL ON ALL SEQUENCES IN SCHEMA {schema} TO {migrator}; \
             DO $$ DECLARE t text; BEGIN \
               FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = '{schema}' \
                 AND tablename NOT LIKE 'adapter\\_payment\\_%' AND tablename NOT LIKE 'adapter\\_g2p\\_%' \
               LOOP EXECUTE format('ALTER TABLE {schema}.%I OWNER TO {migrator}', t); END LOOP; \
             END $$;"
        ),
    )
    .await;
    let migration_url = as_role(&database, &migrator);
    let runtime_url = as_role(&database, &role);
    let upstream_url = upstream.url("");
    let govstack = Served::govstack_project();

    let stderr = SplitRoles::spawn_payments(
        &migration_url,
        &runtime_url,
        Some((upstream_url.as_str(), govstack.as_path())),
        &payments,
        &packs,
    )
    .refusal();
    assert!(stderr.contains("on adapter_payment_attempts"), "{stderr}");
    assert!(
        !acl_grantees(&database, &schema).await.contains(&role),
        "the facade grants rolled back with the payment ones: {stderr}"
    );
    drop_role(&database, &migrator).await;
    drop_role(&database, &role).await;
}

async fn served_get(port: u16, path: &str, bearer: Option<&str>) -> (u16, serde_json::Value) {
    let (status, _, body) = served_request(port, "GET", path, bearer).await;
    (status, serde_json::from_str(&body).unwrap())
}

async fn served_request(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
) -> (u16, String, String) {
    let (status, head, body) = served_request_with_headers(port, method, path, bearer, &[]).await;
    (status, head.to_ascii_lowercase(), body)
}

async fn served_request_with_headers(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    headers: &[(&str, &str)],
) -> (u16, String, String) {
    served_request_with_body(port, method, path, bearer, headers, "").await
}

async fn served_request_with_body(
    port: u16,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut request =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    if let Some(token) = bearer {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if !body.is_empty() {
        request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    request.push_str("\r\n");
    request.push_str(body);
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        stream.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    (
        head.split_whitespace().nth(1).unwrap().parse().unwrap(),
        head.to_owned(),
        body.to_owned(),
    )
}

#[tokio::test]
async fn payments_only_probes_follow_the_payment_store() {
    assert_payment_probes(PaymentHost::Alone).await;
}

#[tokio::test]
async fn combined_probes_follow_the_configured_payment_store() {
    assert_payment_probes(PaymentHost::BesideFacade).await;
}

async fn assert_payment_probes(host: PaymentHost) {
    use registry_platform_httputil::probe::{HEALTH_BODY, HEALTH_PATH, READY_PATH};

    const READY: &str = r#"{"developmentSettings":[],"posture":"production","status":"ready"}"#;
    const NOT_READY: &str = r#"{"status":"not-ready"}"#;
    let upstream = UpstreamDouble::start();
    let upstream_url = upstream.url("");
    let project = Served::govstack_project();
    let database = migrated_schema(&upstream, &project, "payment-probes").await;
    let role = format!("{}_runtime", current_schema(&database).await);
    create_login_role(&database, &role).await;
    let runtime_url = as_role(&database, &role);
    let directory = private_scratch().unwrap();
    let (payments, packs) = payments_fixture(directory.path(), true);
    let yaml = disbursement_only_config(&payments)
        .replace(
            "https://disbursements.example.test/",
            &format!("{upstream_url}/"),
        )
        .replace(
            "https://breg.example.test/",
            &format!("{}/", upstream_url.replacen("http:", "https:", 1)),
        );
    std::fs::write(&payments, yaml).unwrap();
    let packs: Vec<_> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let facade = match host {
        PaymentHost::Alone => None,
        PaymentHost::BesideFacade => Some((project.as_path(), None, "tracker")),
    };
    let mut serving = SplitRoles::spawn_launch(
        &upstream_url,
        &database,
        &runtime_url,
        facade,
        Some((&payments, &packs)),
        "production",
        "",
    );
    serving.wait_until_listening();
    let probe = |method, path| served_request(serving.port, method, path, None);
    let assert_json =
        |(status, head, body): (u16, String, String), expected, expected_body: &str| {
            assert_eq!(status, expected, "{head}\n{body}");
            assert!(
                head.contains("\r\ncontent-type: application/json"),
                "{head}"
            );
            assert!(head.contains("\r\ncache-control: no-store"), "{head}");
            assert!(!head.contains("\r\nregistry-posture:"), "{head}");
            assert!(!head.contains("\r\nx-registry-request-id:"), "{head}");
            assert_eq!(body, expected_body);
        };
    for (path, body) in [(HEALTH_PATH, HEALTH_BODY), (READY_PATH, READY)] {
        assert_json(probe("GET", path).await, 200, body);
        assert_json(probe("HEAD", path).await, 200, "");
        let (status, head, body) = probe("POST", path).await;
        assert_eq!(status, 405);
        assert!(head.contains("\r\nallow: get"), "{head}");
        assert!(head.contains("\r\ncache-control: no-store"), "{head}");
        assert!(body.is_empty(), "{body}");
    }

    let app = "/v1/payments/cash-transfers/disbursements/invalid-id";
    let (status, _) = served_get(serving.port, app, None).await;
    assert_eq!(status, 401);
    let token = disbursement_token(&serving);
    let (status, body) = served_get(serving.port, app, Some(&token)).await;
    assert_eq!(status, 422, "{body}");

    execute(
        &database,
        &format!("REVOKE USAGE ON SEQUENCE {DISBURSEMENTS_SEQUENCE} FROM {role}"),
    )
    .await;
    assert_json(probe("GET", READY_PATH).await, 503, NOT_READY);
    execute(
        &database,
        &format!("GRANT USAGE ON SEQUENCE {DISBURSEMENTS_SEQUENCE} TO {role}"),
    )
    .await;
    assert_json(probe("GET", READY_PATH).await, 200, READY);
    execute(
        &database,
        &format!("REVOKE INSERT ON TABLE adapter_payment_events FROM {role}"),
    )
    .await;
    assert_json(probe("GET", READY_PATH).await, 503, NOT_READY);
    execute(
        &database,
        &format!("GRANT INSERT ON TABLE adapter_payment_events TO {role}"),
    )
    .await;

    let missing = format!(
        "/v1/payments/cash-transfers/disbursements/{}",
        uuid::Uuid::new_v4()
    );
    assert_eq!(served_get(serving.port, &missing, None).await.0, 401);
    let (status, body) = served_get(serving.port, &missing, Some(&token)).await;
    assert_eq!(status, 404, "the guarded store lookup completes: {body}");

    execute(&database, &format!("ALTER ROLE {role} NOLOGIN")).await;
    execute(
        &database,
        &format!("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{role}'"),
    )
    .await;
    assert_json(probe("GET", READY_PATH).await, 503, NOT_READY);
    assert_json(probe("HEAD", READY_PATH).await, 503, "");
    assert_json(probe("GET", HEALTH_PATH).await, 200, HEALTH_BODY);
    assert_eq!(
        upstream.request_count(),
        0,
        "probes never reach a source or provider"
    );
    drop(serving);
    drop_role(&database, &role).await;
}

fn disbursement_only_config(payments: &Path) -> String {
    let yaml = std::fs::read_to_string(payments).unwrap();
    let collections = yaml.find("connections:").unwrap();
    let disbursements = yaml.find("disbursements:").unwrap();
    format!(
        "{}connections: []\n{}",
        &yaml[..collections],
        &yaml[disbursements..]
    )
}

fn load_payments_fixture(
    yaml: &str,
    posture: registry_platform_config::Posture,
) -> LoadedRuntimeConfig<PaymentsConfig> {
    use registry_adapter::payments::config::{API_VERSION, KIND};
    use registry_platform_config::{
        DeclaredPosture, PostureSource, RuntimeConfigLoader, RuntimeEnvelope,
    };

    RuntimeConfigLoader::new(
        RuntimeEnvelope {
            api_version: API_VERSION,
            kind: KIND,
        },
        DeclaredPosture {
            posture,
            source: PostureSource::Flag,
        },
    )
    .parse_str::<PaymentsConfig>(yaml, |_| None)
    .unwrap()
}

async fn signed_payment_context(
    signer: &CallContextSigner,
    token: &str,
) -> (SignedCallContext, serde_json::Value) {
    use serde_json::json;
    use uuid::Uuid;

    let declaration = served_harness::digest_of(b"synthetic payment lookup");
    let input = CallContextSigningInput {
        call_id: Uuid::new_v4().simple().to_string(),
        audience: AUDIENCE.to_owned(),
        call: CallContextCall::ServiceFunction {
            service: CallContextService::Machine {
                client: "synthetic-client".to_owned(),
                caller_role: None,
            },
            function: CallContextFunction {
                service: "portal".to_owned(),
                function: "payment-lookup".to_owned(),
                declaration_digest: declaration.clone(),
            },
            service_role: Some("reader".to_owned()),
        },
    };
    let signed = signer.sign(&input, token, 60).await.expect("sign context");
    (
        signed,
        json!({
            "callId": input.call_id, "callerKind": "service", "via": "machine",
            "function": "payment-lookup", "declarationDigest": declaration, "serviceRole": "reader"
        }),
    )
}

fn assert_payment_event(
    row: &tokio_postgres::Row,
    id: uuid::Uuid,
    kind: &str,
    posture: registry_platform_config::Posture,
    context: Option<&serde_json::Value>,
    trace: Option<&TraceId>,
) {
    assert!(
        row.get::<_, uuid::Uuid>("attempt_id") == id,
        "wrong attempt for {kind}"
    );
    assert!(row.get::<_, &str>("kind") == kind, "expected {kind}");
    assert_eq!(row.get::<_, &str>("posture"), posture.as_str());
    assert!(
        row.get::<_, Option<serde_json::Value>>("call_context")
            .as_ref()
            == context,
        "wrong context for {kind}"
    );
    assert!(
        row.get::<_, Option<&str>>("trace_id") == trace.map(TraceId::as_str),
        "wrong trace for {kind}"
    );
}

fn collection_candidate(
    loaded: &LoadedRuntimeConfig<PaymentsConfig>,
    request: &registry_payment_protocol::RequestCollection,
) -> registry_adapter::payments::model::Attempt {
    use registry_adapter::payments::model::{digest, Attempt, BillSnapshot};
    use registry_payment_protocol::Money;

    let connection = loaded.config.connections[0].clone();
    let bill = BillSnapshot {
        bill_id: request.bill_id,
        bill_version: request.bill_version,
        bill_digest: "a".repeat(64),
        institution_id: connection.institution_id,
        service_id: connection.service_id,
        request_id: "request1".to_owned(),
        tariff_id: "permit-fee".to_owned(),
        tariff_version: 1,
        tariff_digest: "b".repeat(64),
        payer_id: "payer1".to_owned(),
        payer_financial_address: "synthetic-payer".to_owned(),
        money: Money {
            value: "25.00".to_owned(),
            currency: "USD".to_owned(),
            scale: 2,
        },
        simulation: true,
    };
    let binding = connection.binding;
    Attempt {
        id: uuid::Uuid::new_v4(),
        connection: connection.id,
        principal: digest(&[ISSUER, "synthetic-client", "payment-workflow"]).unwrap(),
        bill_snapshot_digest: bill.digest().unwrap(),
        binding_revision: binding.revision(loaded.development.as_ref()).unwrap(),
        provider_command: bill
            .provider_command(&binding, loaded.development.as_ref())
            .unwrap(),
        bill,
        binding,
        provider_command_digest: None,
        bind_action: None,
        bound: false,
        first_send_at: None,
        transfer_id: None,
        provider_acceptance: None,
        observation: None,
        report_action: None,
        decision_recorded: false,
        receipt_digest: None,
        receipt: None,
    }
}

async fn reserve_collection(
    database: &str,
    loaded: LoadedRuntimeConfig<PaymentsConfig>,
    request: &registry_payment_protocol::RequestCollection,
    key: &str,
) -> registry_adapter::payments::model::Attempt {
    use registry_adapter::payments::{model::digest, store::PaymentStore};

    let attempt = collection_candidate(&loaded, request);
    let manager = deadpool_postgres::Manager::new(database.parse().unwrap(), tokio_postgres::NoTls);
    let pool = deadpool_postgres::Pool::builder(manager).build().unwrap();
    let store = PaymentStore::new(
        pool,
        "govstack-split-roles".to_owned(),
        loaded.posture.posture(),
    )
    .with_development(loaded.development);
    store
        .reserve(&attempt, key, &digest(request).unwrap())
        .await
        .unwrap()
}

fn start_collection(
    directory: &Path,
    database: &str,
    provider: &UpstreamDouble,
    listener: &tokio::net::TcpListener,
) -> (
    SplitRoles,
    CallContextSigner,
    LoadedRuntimeConfig<PaymentsConfig>,
) {
    use registry_platform_config::Posture;

    let (config, signer) = Served::call_context_config(directory);
    let (payments, _) = payments_fixture(directory, false);
    let registry = format!("http://{}/", listener.local_addr().unwrap());
    let yaml = std::fs::read_to_string(&payments)
        .unwrap()
        .replace("http://127.0.0.1:8099/", &provider.url("/"))
        .replace("http://127.0.0.1:8080/", &registry);
    std::fs::write(&payments, &yaml).unwrap();
    let posture = Posture::Development;
    let mut serving = SplitRoles::spawn_launch(
        "",
        database,
        database,
        None,
        Some((&payments, &[])),
        posture.as_str(),
        &config,
    );
    serving.wait_until_listening();
    (serving, signer, load_payments_fixture(&yaml, posture))
}

fn accept_collection(
    provider: &UpstreamDouble,
    command: &registry_payment_simulator_connector::ProviderCommand,
) {
    use serde_json::json;
    use served_harness::upstream::Response;

    provider.respond_with_headers(
        Response::json(
            200,
            &json!({
                "responseCode": "00", "responseDescription": "accepted",
                "requestID": command.request_id, "rtpId": command.rtp_id,
                "transferRequestId": "transfer-1"
            })
            .to_string(),
        ),
        vec![("x-payment-simulator".to_owned(), "synthetic".to_owned())],
    );
}

const BILL_TRACE: (&str, &str) = (
    "traceparent",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
);

fn bill_record(
    id: uuid::Uuid,
    data: &serde_json::Map<String, serde_json::Value>,
) -> impl axum::response::IntoResponse {
    use serde_json::json;

    let revision = match data["paymentState"].as_str().unwrap() {
        "due-unbound" => "1",
        "attempt-bound" => "2",
        "paid" => "3",
        _ => panic!("unexpected fixture bill state"),
    };
    registry_record("service-fee-bill", id, revision, json!(data))
}

fn registry_record(
    record_type: &str,
    id: uuid::Uuid,
    revision: &str,
    data: serde_json::Value,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    use serde_json::json;

    let link = format!("<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/{record_type}>; rel=\"describedby\"");
    (
        [
            BILL_TRACE,
            ("etag", "\"breg-record\""),
            ("link", link.as_str()),
        ],
        axum::Json(json!({
            "meta": {"registryId": "registry", "datasetId": "fees", "recordTypeId": record_type},
            "data": {"recordId": id, "revisionId": revision, "domainData": data}
        })),
    )
        .into_response()
}

/// A loopback HTTPS listener. Its certificate is written to `certificate`,
/// so that only a process that trusts that file completes the handshake.
struct TlsListener {
    listener: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
}

impl TlsListener {
    async fn bind(certificate: &Path) -> Self {
        use base64::Engine as _;
        use tokio_rustls::rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig};

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        std::fs::write(
            certificate,
            format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                base64::engine::general_purpose::STANDARD.encode(cert.der())
            ),
        )
        .unwrap();
        let config = ServerConfig::builder_with_provider(registry_platform_crypto::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
        Self {
            listener: tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
            acceptor: std::sync::Arc::new(config).into(),
        }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, address) = self.listener.accept().await.unwrap();
        let stream = self.acceptor.accept(stream).await;
        (stream.expect("the client trusts the register"), address)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

async fn payment_events(database: &str) -> Vec<tokio_postgres::Row> {
    connect(database)
        .await
        .query(
            "SELECT attempt_id, kind, posture, call_context, trace_id
             FROM adapter_payment_events ORDER BY sequence",
            &[],
        )
        .await
        .expect("read payment events")
}

#[tokio::test]
async fn served_collection_transitions_and_reads_record_each_verified_context_and_trace() {
    use registry_adapter::payments::registry::binding_inputs;
    use registry_payment_protocol::RequestCollection;
    use registry_platform_config::Posture;
    use serde_json::json;
    use served_harness::upstream::Response;
    use uuid::Uuid;

    let database = served_harness::schema_url().await;
    let directory = private_scratch().unwrap();
    let provider = UpstreamDouble::start();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (serving, signer, loaded) =
        start_collection(directory.path(), &database, &provider, &listener);
    let posture = Posture::Development;

    // Reserve outside HTTP. The served retry recovers an already bound bill.
    let request = RequestCollection {
        bill_id: Uuid::new_v4(),
        bill_version: 1,
    };
    let key = "collection-command";
    let attempt = reserve_collection(&database, loaded, &request, key).await;
    let id = attempt.id;

    let mut data = binding_inputs(&attempt).unwrap();
    data.insert("paymentState".to_owned(), json!("attempt-bound"));
    let peer = axum::Router::new().route(
        "/v1/records/service-fee-bills/{id}",
        axum::routing::get(move || async move { bill_record(request.bill_id, &data) }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, peer).await.unwrap() });

    let command = attempt
        .provider_command
        .simulator()
        .expect("expected simulator");
    accept_collection(&provider, command);
    let token = payment_token(&serving, "payments:collect");
    let base = "/v1/payments/licence-fees/collections";
    let body = serde_json::to_string(&request).unwrap();
    let mut expected = Vec::new();
    for (command_body, path, status, kinds) in [
        (
            Some((key, body.as_str())),
            base.to_owned(),
            202,
            &[
                "binding.recovered",
                "provider.dispatching",
                "provider.accepted",
                "request.released",
            ][..],
        ),
        (
            Some((key, body.as_str())),
            format!("{base}/receipt"),
            200,
            &["request-receipt.released"][..],
        ),
        (
            None,
            format!("{base}/{id}"),
            200,
            &["provider.observed", "read.released"][..],
        ),
    ] {
        if command_body.is_none() {
            provider.respond_with_headers(
                Response::json(
                    200,
                    &json!({
                        "transferRequestId": "transfer-1", "RequestId": command.request_id,
                        "rtpId": command.rtp_id, "billId": command.bill_id,
                        "amount": 25, "currency": "USD", "requestStatus": "PND",
                        "paymentStatus": "PENDING", "lastUpdateDate": 1
                    })
                    .to_string(),
                ),
                vec![
                    ("x-payment-simulator".to_owned(), "synthetic".to_owned()),
                    ("x-correlationid".to_owned(), command.request_id.clone()),
                ],
            );
        }
        let (reported, context, trace) =
            signed_collection_request(serving.port, &signer, &token, &path, command_body, status)
                .await;
        assert!(reported == id, "wrong collection");
        for kind in kinds {
            expected.push((*kind, context.clone(), trace.clone()));
        }
    }
    server.abort();
    let calls = provider.requests();
    assert_eq!(calls.len(), 2, "one submission and one observation");
    for call in calls {
        assert!(
            call.header("traceparent").is_none() && call.header("tracestate").is_none(),
            "provider received trace headers"
        );
    }

    let rows = payment_events(&database).await;
    assert_eq!(rows.len(), 1 + expected.len());
    assert_payment_event(&rows[0], id, "attempt.reserved", posture, None, None);
    for (row, (kind, context, trace)) in rows[1..].iter().zip(expected) {
        assert_payment_event(row, id, kind, posture, Some(&context), Some(&trace));
    }
}

fn collection_action(
    id: &str,
    profile: &str,
    fields: &serde_json::Map<String, serde_json::Value>,
) -> serde_json::Value {
    use serde_json::json;

    let inputs: Vec<_> = fields
        .iter()
        .map(|(name, value)| {
            let field = if value.is_boolean() {
                json!({"type": "boolean"})
            } else if value.is_number() {
                json!({"type": "int64"})
            } else {
                json!({"type": "string", "minimumLength": 1, "maximumLength": 128})
            };
            json!({
                "id": name.to_ascii_lowercase(), "apiName": name, "fieldType": field,
                "schema": {}, "required": true, "nullable": false, "classification": "internal"
            })
        })
        .collect();
    let route = format!("/v1/actions/{id}");
    json!({
        "id": id, "apiName": id.replace('-', "_"), "route": route,
        "revision": served_harness::digest_of(id.as_bytes()), "display": {},
        "execution": {"mode": "immediate"}, "inputMode": "fixed", "inputs": inputs,
        "referenceInputs": [], "requiredConditionKeys": [], "resultEffects": [],
        "access": {"selectedProfile": profile},
        "routes": {"invoke": {
            "method": "POST", "path": route, "requiresIdempotencyKey": true,
            "operationId": format!("actions.{id}.invoke"),
            "inputSchema": format!("action-{id}-invoke-input"),
            "responseSchema": format!("action-{id}-invoke-response")
        }},
        "bounds": {"maximumTargets": 1, "maximumFieldMutations": 32, "maximumSnapshotBytes": 16384}
    })
}

fn collection_registry(candidates: &[registry_adapter::payments::model::Attempt]) -> axum::Router {
    use axum::{
        extract::Path,
        routing::{get, post},
        Json,
    };
    use registry_adapter::payments::registry::binding_inputs;
    use serde_json::{json, Value};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use uuid::Uuid;

    let mut bills: BTreeMap<_, _> = candidates
        .iter()
        .map(|candidate| (candidate.bill.bill_id, binding_inputs(candidate).unwrap()))
        .collect();
    let fields = bills.values().next().expect("at least one bill");
    let bind = collection_action("bind-payment-attempt", "payment-adapter-binder", fields);
    let mut receipt_fields = fields.clone();
    for name in ["paymentReceiptId", "providerReference", "receiptDigest"] {
        receipt_fields.insert(name.to_owned(), json!("string"));
    }
    let receipt = collection_action(
        "record-payment-receipt",
        "payment-adapter-reporter",
        &receipt_fields,
    );
    let metadata = json!({
        "id": "registry", "version": "1", "metadataVersion": "2",
        "revision": served_harness::digest_of(b"synthetic bill registry"),
        "recordTypes": [], "operations": [], "actions": [bind, receipt]
    });

    // The bill only becomes bound or paid when the Adapter invokes the Action.
    for fields in bills.values_mut() {
        fields.remove("paymentAttemptId");
        fields.remove("providerBindingRevision");
        fields.insert("paymentState".to_owned(), json!("due-unbound"));
    }
    let bills = Arc::new(Mutex::new(bills));
    let reader = Arc::clone(&bills);
    axum::Router::new()
        .route(
            "/v1/registry",
            get(move || async move { ([BILL_TRACE], Json(metadata)) }),
        )
        .route(
            "/v1/records/service-fee-bills/{id}",
            get(move |Path(id): Path<Uuid>| async move {
                bill_record(id, &reader.lock().unwrap()[&id])
            }),
        )
        .route(
            "/v1/actions/{action}",
            post(
                move |Path(action): Path<String>, Json(body): Json<Value>| async move {
                    let state = match action.as_str() {
                        "bind-payment-attempt" => "attempt-bound",
                        "record-payment-receipt" => "paid",
                        _ => panic!("unexpected bill Action"),
                    };
                    let id: Uuid = serde_json::from_value(body["input"]["billId"].clone()).unwrap();
                    let mut bills = bills.lock().unwrap();
                    let bill = bills.get_mut(&id).expect("known bill");
                    bill.extend(body["input"].as_object().unwrap().clone());
                    bill.insert("paymentState".to_owned(), json!(state));
                    (
                        [BILL_TRACE],
                        Json(json!({
                            "action": action, "applicationId": uuid::Uuid::new_v4(), "results": {}
                        })),
                    )
                },
            ),
        )
}

async fn signed_payment_request(
    port: u16,
    signer: &CallContextSigner,
    token: &str,
    path: &str,
    command: Option<(&str, &str)>,
    status: u16,
) -> (String, serde_json::Value, TraceId) {
    let (signed, context) = signed_payment_context(signer, token).await;
    let inbound = uuid::Uuid::new_v4().simple().to_string();
    let traceparent = format!("00-{inbound}-0123456789abcdef-01");
    let mut headers = vec![
        (TXN_TOKEN_HEADER, signed.as_str()),
        ("traceparent", traceparent.as_str()),
        ("tracestate", "fixture=synthetic"),
    ];
    let (method, body) = if let Some((key, body)) = command {
        headers.push(("idempotency-key", key));
        ("POST", body)
    } else {
        ("GET", "")
    };
    let (actual, head, response) =
        served_request_with_body(port, method, path, Some(token), &headers, body).await;
    assert_eq!(actual, status);
    let trace = response_trace_id(&response_headers(&head)).expect("one valid payment traceparent");
    assert!(trace.as_str() == inbound, "payment trace did not continue");
    (response, context, trace)
}

async fn signed_collection_request(
    port: u16,
    signer: &CallContextSigner,
    token: &str,
    path: &str,
    command: Option<(&str, &str)>,
    status: u16,
) -> (uuid::Uuid, serde_json::Value, TraceId) {
    let (response, context, trace) =
        signed_payment_request(port, signer, token, path, command, status).await;
    let result: serde_json::Value = serde_json::from_str(&response).expect("payment response");
    let id = result["collectionId"]
        .as_str()
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
        .filter(|id| result["collectionId"] == serde_json::json!(id))
        .expect("collection identifier");
    (id, context, trace)
}

const COLLECTION_REQUEST_EVENTS: [&str; 6] = [
    "attempt.reserved",
    "binding.prepared",
    "binding.verified",
    "provider.dispatching",
    "provider.accepted",
    "request.released",
];

#[tokio::test]
async fn payment_rows_and_response_share_one_trace_and_continue_a_valid_inbound_one() {
    use registry_payment_protocol::{CollectionAccepted, RequestCollection};
    use registry_platform_config::Posture;
    use std::collections::HashSet;
    use uuid::Uuid;

    let database = served_harness::schema_url().await;
    let directory = private_scratch().unwrap();
    let provider = UpstreamDouble::start();
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let (serving, signer, loaded) =
        start_collection(directory.path(), &database, &provider, &listener);
    let token = payment_token(&serving, "payments:collect");
    let inbound = "0123456789abcdef0123456789abcdef";
    let valid = format!("00-{inbound}-0123456789abcdef-01");
    // A zero parent id invalidates the header even with a usable trace id.
    let invalid = format!("00-{inbound}-0000000000000000-01");
    let parents = [Some(&valid), Some(&valid), Some(&invalid), None];
    let requests = parents.map(|_| RequestCollection {
        bill_id: Uuid::new_v4(),
        bill_version: 1,
    });
    let candidates = requests
        .each_ref()
        .map(|request| collection_candidate(&loaded, request));
    let peer = collection_registry(&candidates);
    let server = tokio::spawn(async move { axum::serve(listener, peer).await.unwrap() });

    let mut attempts = HashSet::new();
    let mut generated = HashSet::new();
    let mut expected = Vec::new();
    for ((request, candidate), parent) in requests.iter().zip(&candidates).zip(parents) {
        accept_collection(&provider, candidate.provider_command.simulator().unwrap());
        let (signed, context) = signed_payment_context(&signer, &token).await;
        let key = request.bill_id.to_string();
        let mut headers = vec![
            (TXN_TOKEN_HEADER, signed.as_str()),
            ("idempotency-key", key.as_str()),
        ];
        if let Some(parent) = parent {
            headers.push(("traceparent", parent.as_str()));
        }
        let (status, head, body) = served_request_with_body(
            serving.port,
            "POST",
            "/v1/payments/licence-fees/collections",
            Some(&token),
            &headers,
            &serde_json::to_string(request).unwrap(),
        )
        .await;
        assert_eq!(status, 202);
        let accepted: CollectionAccepted =
            serde_json::from_str(&body).expect("accepted collection");
        assert!(accepted.bill_id == request.bill_id, "wrong bill");
        assert!(
            attempts.insert(accepted.collection_id),
            "distinct bills shared an attempt"
        );
        let trace =
            response_trace_id(&response_headers(&head)).expect("one valid payment traceparent");
        if parent == Some(&valid) {
            assert!(trace.as_str() == inbound, "payment trace did not continue");
        } else {
            assert!(
                trace.as_str() != inbound && generated.insert(trace.clone()),
                "expected a fresh trace"
            );
        }
        expected.push((accepted.collection_id, context, trace));
    }
    server.abort();

    let rows = payment_events(&database).await;
    let mut rows = rows.iter();
    for (id, context, trace) in expected {
        for kind in COLLECTION_REQUEST_EVENTS {
            let row = rows.next().unwrap_or_else(|| panic!("missing {kind}"));
            assert_payment_event(
                row,
                id,
                kind,
                Posture::Development,
                Some(&context),
                Some(&trace),
            );
        }
    }
    assert!(rows.next().is_none(), "unexpected collection event");
}

#[tokio::test]
async fn served_collection_request_and_receipt_record_their_own_context_and_trace() {
    use registry_payment_protocol::RequestCollection;
    use registry_platform_config::Posture;
    use serde_json::json;
    use served_harness::upstream::Response;
    use uuid::Uuid;

    let database = served_harness::schema_url().await;
    let directory = private_scratch().unwrap();
    let provider = UpstreamDouble::start();
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let (serving, signer, loaded) =
        start_collection(directory.path(), &database, &provider, &listener);
    let request = RequestCollection {
        bill_id: Uuid::new_v4(),
        bill_version: 1,
    };
    // Only the bill and simulator command are known up front. The HTTP request
    // reserves the actual attempt and supplies its identity to the bind Action.
    let candidate = collection_candidate(&loaded, &request);
    let peer = collection_registry(std::slice::from_ref(&candidate));
    let server = tokio::spawn(async move { axum::serve(listener, peer).await.unwrap() });
    let command = candidate
        .provider_command
        .simulator()
        .expect("expected simulator");
    accept_collection(&provider, command);

    let token = payment_token(&serving, "payments:collect");
    let base = "/v1/payments/licence-fees/collections";
    let body = serde_json::to_string(&request).unwrap();
    let (id, request_context, request_trace) = signed_collection_request(
        serving.port,
        &signer,
        &token,
        base,
        Some(("collection-command", &body)),
        202,
    )
    .await;

    provider.respond_with_headers(
        Response::json(
            200,
            &json!({
                "transferRequestId": "transfer-1", "RequestId": command.request_id,
                "rtpId": command.rtp_id, "billId": command.bill_id,
                "amount": 25, "currency": "USD", "requestStatus": "COM",
                "paymentStatus": "PAID", "PaymentReferenceID": "SIM-1", "lastUpdateDate": 1
            })
            .to_string(),
        ),
        vec![
            ("x-payment-simulator".to_owned(), "synthetic".to_owned()),
            ("x-correlationid".to_owned(), command.request_id.clone()),
        ],
    );
    // Neither a transaction token nor a traceparent accompanies the observation.
    let (status, head, _) = served_request_with_headers(
        serving.port,
        "GET",
        &format!("{base}/{id}"),
        Some(&token),
        &[],
    )
    .await;
    assert_eq!(status, 200);
    let read_trace = response_trace_id(&response_headers(&head)).expect("generated payment trace");
    assert!(
        read_trace != request_trace,
        "observation reused the request trace"
    );

    let (reported, receipt_context, receipt_trace) = signed_collection_request(
        serving.port,
        &signer,
        &token,
        &format!("{base}/{id}/record-receipt"),
        Some(("receipt-command", &json!({"collectionId": id}).to_string())),
        200,
    )
    .await;
    server.abort();
    assert!(reported == id, "receipt for a different collection");

    let rows = payment_events(&database).await;
    let mut rows = rows.iter();
    for (context, trace, kinds) in [
        (
            Some(&request_context),
            &request_trace,
            &COLLECTION_REQUEST_EVENTS[..],
        ),
        (
            None,
            &read_trace,
            &["provider.observed", "read.released"][..],
        ),
        (
            Some(&receipt_context),
            &receipt_trace,
            &[
                "receipt.prepared",
                "receipt.recorded",
                "record-receipt.released",
            ][..],
        ),
    ] {
        for kind in kinds {
            let row = rows.next().unwrap_or_else(|| panic!("missing {kind}"));
            assert_payment_event(row, id, kind, Posture::Development, context, Some(trace));
        }
    }
    assert!(rows.next().is_none(), "unexpected collection event");
}

async fn signed_confirmation_request(
    port: u16,
    signer: &CallContextSigner,
    token: &str,
    attempt: &registry_adapter::payments::g2p_model::G2pAttempt,
    status: u16,
) -> (String, serde_json::Value, TraceId) {
    let path = format!(
        "/v1/payments/{}/disbursements/{}/record-provider-confirmation",
        attempt.connection, attempt.id
    );
    let body = serde_json::json!({"disbursementId": attempt.id}).to_string();
    signed_payment_request(
        port,
        signer,
        token,
        &path,
        Some(("confirmation-command", &body)),
        status,
    )
    .await
}

#[tokio::test]
async fn served_disbursement_submit_records_verified_context_and_trace() {
    use axum::extract::{Path, RawQuery};
    use registry_payment_protocol::{DisbursementAccepted, PaymentProblem, PaymentProblemCode};
    use registry_platform_config::Posture;
    use serde_json::json;
    use served_harness::upstream::Response;
    use std::sync::{Arc, Mutex};

    let database = served_harness::schema_url().await;
    let directory = private_scratch().unwrap();
    let (config, signer) = Served::call_context_config(directory.path());
    let (payments, packs) = payments_fixture(directory.path(), true);
    let provider = UpstreamDouble::start();
    let upstream = UpstreamDouble::start();
    let register = TlsListener::bind(&payments.with_file_name(TRUSTED_CERTIFICATE)).await;
    let yaml = disbursement_only_config(&payments)
        .replace("https://disbursements.example.test/", &provider.url("/"))
        .replace(
            "https://breg.example.test/",
            &format!("https://{}/", register.listener.local_addr().unwrap()),
        );
    std::fs::write(&payments, &yaml).unwrap();
    let packs: Vec<_> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let posture = Posture::Production;
    let mut serving = SplitRoles::spawn_launch(
        &upstream.url(""),
        &database,
        &database,
        Some((&Served::govstack_project(), None, "tracker")),
        Some((&payments, &packs)),
        posture.as_str(),
        &config,
    );
    serving.wait_until_listening();

    let key = "command-key";
    let (_, bound, request) = seed_bound_disbursement(&database, &yaml, posture, key).await;
    let token = disbursement_token(&serving);

    // The register shows the instruction as bound to the seeded attempt.
    let mut data = serde_json::to_value(&bound.instruction).unwrap();
    data.as_object_mut().unwrap().remove("recordId");
    data["disbursementState"] = json!("attempt-bound");
    data["payoutAttemptId"] = json!(bound.id);
    data["providerBindingRevision"] = json!(bound.binding_revision);
    let register_reads = Arc::new(Mutex::new(Vec::new()));
    let reads = register_reads.clone();
    let records = axum::Router::new().route(
        "/v1/records/disbursement-instructions/{id}",
        axum::routing::get(
            move |Path(id): Path<uuid::Uuid>, RawQuery(query): RawQuery| async move {
                reads.lock().unwrap().push((id, query));
                registry_record("disbursement-instruction", id, "2", data)
            },
        ),
    );
    let register = tokio::spawn(async move { axum::serve(register, records).await.unwrap() });

    // A bound attempt has no provider result to report.
    let (response, context, trace) =
        signed_confirmation_request(serving.port, &signer, &token, &bound, 409).await;
    let problem: PaymentProblem = serde_json::from_str(&response).expect("held confirmation");
    assert!(problem == PaymentProblem::from(PaymentProblemCode::RecoveryHeld));
    assert_eq!(provider.request_count(), 0);
    assert_eq!(upstream.request_count(), 0);
    assert!(register_reads.lock().unwrap().is_empty());
    let access = payment_events(&database).await;
    assert_eq!(access.len(), 1);
    assert_payment_event(
        &access[0],
        bound.id,
        "record-provider-confirmation.adapter.payment.recovery-held",
        posture,
        Some(&context),
        Some(&trace),
    );
    assert_eq!(disbursement_events(&database).await.len(), 2);

    // Resume after the BReg binding. Dispatch and acceptance are the POST's state changes.
    provider.respond_with(vec![Response::json(200, r#"{"id":"provider-reference"}"#)]);
    let (response, context, trace) = signed_payment_request(
        serving.port,
        &signer,
        &token,
        &format!("/v1/payments/{}/disbursements", bound.connection),
        Some((key, &serde_json::to_string(&request).unwrap())),
        202,
    )
    .await;
    let accepted: DisbursementAccepted =
        serde_json::from_str(&response).expect("accepted disbursement");
    let id = accepted.disbursement_id;
    assert!(id == bound.id, "wrong disbursement attempt");

    assert_eq!(
        *register_reads.lock().unwrap(),
        [(
            bound.instruction.record_id,
            Some("accessProfile=g2p-adapter-read".to_owned())
        )],
        "one read of the instruction before the submission"
    );
    let calls = provider.requests();
    assert_eq!(calls.len(), 1, "one provider submission");
    assert_eq!(calls[0].method, "POST");
    for name in [TXN_TOKEN_HEADER, "traceparent", "tracestate"] {
        assert!(calls[0].header(name).is_none(), "provider received {name}");
    }

    let access = payment_events(&database).await;
    assert_eq!(access.len(), 2);
    assert_payment_event(
        &access[1],
        id,
        "request-disbursement.released",
        posture,
        Some(&context),
        Some(&trace),
    );
    let events = disbursement_events(&database).await;
    assert_eq!(events.len(), 4);
    assert_payment_event(&events[0], id, "g2p.attempt-reserved", posture, None, None);
    assert_payment_event(&events[1], id, "g2p.instruction-bound", posture, None, None);
    for (row, kind) in events[2..]
        .iter()
        .zip(["g2p.dispatch-started", "g2p.provider-accepted"])
    {
        assert_payment_event(row, id, kind, posture, Some(&context), Some(&trace));
    }
    register.abort();
}

async fn seed_bound_disbursement(
    database: &str,
    yaml: &str,
    posture: registry_platform_config::Posture,
    command_key: &str,
) -> (
    registry_adapter::payments::g2p_store::G2pStore,
    registry_adapter::payments::g2p_model::G2pAttempt,
    registry_payment_protocol::RequestDisbursement,
) {
    use registry_adapter::payments::{
        g2p_model::{
            canonical_digest, DisbursementInstruction, G2pAttempt, PreparedG2pRegistryAction,
        },
        g2p_store::G2pStore,
        model::digest,
        provider_mapping::{PaymentEndpointRole, PaymentHttpMethod, PreparedProviderRequest},
    };
    use serde_json::json;
    use uuid::Uuid;

    let loaded = load_payments_fixture(yaml, posture);
    let connection = loaded.config.disbursements.into_iter().next().unwrap();
    let binding = connection.binding;
    let record_id = Uuid::new_v4();
    let instruction = DisbursementInstruction {
        record_id,
        instruction_id: Uuid::new_v4(),
        instruction_version: 1,
        instruction_digest: "a".repeat(64),
        institution_id: binding.institution_id.clone(),
        service_id: binding.service_id.clone(),
        programme_id: binding.programme_id.clone(),
        cycle_id: "cycle-1".to_owned(),
        beneficiary_id: "beneficiary-1".to_owned(),
        beneficiary_destination: "254700000002".to_owned(),
        funding_account_id: binding.funding_account_id.clone(),
        amount_minor: 100_000,
        currency: binding.currency.clone(),
        currency_scale: binding.currency_scale,
    };
    let intent = binding.provider_intent(&instruction).unwrap();
    let prepared = PreparedProviderRequest {
        provider_pack: binding.provider_pack.clone(),
        role: PaymentEndpointRole::DisbursementSubmit,
        method: PaymentHttpMethod::Post,
        path: "/disbursements".to_owned(),
        query: Default::default(),
        headers: Default::default(),
        body: Some(
            registry_platform_canonical_json::canonicalize_json(&json!({
                "correlation": intent.correlation_id
            }))
            .unwrap(),
        ),
    };
    const CLIENT: &str = "synthetic-client";
    const SUBJECT: &str = "payment-workflow";
    let principal = digest(&[ISSUER, CLIENT, SUBJECT]).unwrap();
    let attempt = G2pAttempt::new(
        Uuid::new_v4(),
        connection.id,
        principal,
        instruction,
        binding,
        prepared,
        PreparedG2pRegistryAction {
            action: "bind-payout-attempt".to_owned(),
            key: "binding-key".to_owned(),
            inputs: Default::default(),
            evidence: "prepared".to_owned(),
        },
    )
    .unwrap();

    let manager = deadpool_postgres::Manager::new(database.parse().unwrap(), tokio_postgres::NoTls);
    let pool = deadpool_postgres::Pool::builder(manager).build().unwrap();
    let store = G2pStore::new(pool, "govstack-split-roles".to_owned(), posture);
    let request = registry_payment_protocol::RequestDisbursement {
        instruction_record_id: record_id,
        instruction_version: attempt.instruction.instruction_version,
    };
    let mut identity = serde_json::to_value(&request).unwrap();
    identity["domain"] = json!("registry-adapter/g2p-request/v1");
    let request_digest = canonical_digest(&identity).unwrap();
    let saved = store
        .reserve(&attempt, command_key, &request_digest)
        .await
        .unwrap();
    let bound = store
        .record_bound(&saved.connection, &saved.principal, saved.id)
        .await
        .unwrap();
    (store, bound, request)
}

async fn disbursement_events(database: &str) -> Vec<tokio_postgres::Row> {
    connect(database)
        .await
        .query(
            "SELECT attempt_id, kind, posture, call_context, trace_id
             FROM adapter_g2p_events ORDER BY sequence",
            &[],
        )
        .await
        .expect("read disbursement events")
}

async fn served_disbursement_status(
    posture: registry_platform_config::Posture,
    development_peer: bool,
    context: Option<(&str, &CallContextSigner)>,
) {
    use registry_adapter::payments::provider_mapping::ProviderAcceptance;
    use registry_platform_config::Posture;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    let upstream = UpstreamDouble::start();
    let database = migrated_schema(
        &upstream,
        &Served::govstack_project(),
        "marked-payment-peer",
    )
    .await;
    let directory = private_scratch().unwrap();
    let (payments, packs) = payments_fixture(directory.path(), true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/", listener.local_addr().unwrap());
    let yaml =
        disbursement_only_config(&payments).replace("https://disbursements.example.test/", &base);
    std::fs::write(&payments, &yaml).unwrap();
    let packs: Vec<_> = packs.iter().map(std::path::PathBuf::as_path).collect();
    let (config, signer) = context.unzip();
    let mut serving = SplitRoles::spawn_launch(
        "",
        &database,
        &database,
        None,
        Some((&payments, &packs)),
        posture.as_str(),
        config.unwrap_or_default(),
    );
    serving.wait_until_listening();
    let command_key = "command-key";
    let (store, saved, request) =
        seed_bound_disbursement(&database, &yaml, posture, command_key).await;
    let id = saved.id;
    let connection = &saved.connection;
    let principal = saved.principal;
    let intent = saved.provider_intent;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    store
        .begin_dispatch(connection, &principal, id, i64::try_from(now).unwrap())
        .await
        .unwrap();
    store
        .record_acceptance(
            connection,
            &principal,
            id,
            ProviderAcceptance {
                correlation_id: intent.correlation_id.clone(),
                references: [("transfer".to_owned(), "provider-reference".to_owned())].into(),
            },
        )
        .await
        .unwrap();

    let calls = Arc::new(Mutex::new(Vec::new()));
    let stub_calls = calls.clone();
    let response = json!({
        "correlation": intent.correlation_id,
        "id": "provider-reference",
        "minorUnits": "100000", "currency": "KES",
        "debit": "programme-account", "credit": "254700000002",
        "private": "opaque-provider-response"
    });
    let peer = axum::Router::new().route(
        "/disbursements/status",
        axum::routing::get(move |headers: axum::http::HeaderMap| {
            stub_calls
                .lock()
                .unwrap()
                .push(headers.contains_key("traceparent") || headers.contains_key("tracestate"));
            let response = response.clone();
            async move {
                let mut headers = axum::http::HeaderMap::new();
                if development_peer {
                    headers.insert(
                        "Registry-Posture",
                        axum::http::HeaderValue::from_static("development"),
                    );
                }
                (headers, axum::Json(response))
            }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, peer).await.unwrap() });
    let token = disbursement_token(&serving);
    let inbound = "0123456789abcdef0123456789abcdef";
    let traceparent = format!("00-{inbound}-0123456789abcdef-01");
    let mut headers = Vec::new();
    let signed;
    let expected_context = if let Some(signer) = signer {
        let (token_context, expected) = signed_payment_context(signer, &token).await;
        signed = token_context;
        headers.extend([
            (TXN_TOKEN_HEADER, signed.as_str()),
            ("traceparent", traceparent.as_str()),
            ("tracestate", "fixture=synthetic"),
        ]);
        Some(expected)
    } else {
        None
    };
    let (status, head, body) = served_request_with_headers(
        serving.port,
        "GET",
        &format!("/v1/payments/{connection}/disbursements/{id}"),
        Some(&token),
        &headers,
    )
    .await;
    let trace = response_trace_id(&response_headers(&head)).expect("one valid payment traceparent");
    if signer.is_some() {
        assert!(trace.as_str() == inbound, "payment trace did not continue");
    }
    let body: serde_json::Value = serde_json::from_str(&body).expect("payment response");
    let access_kind = match posture {
        Posture::Production if development_peer => {
            assert_eq!(status, 503);
            assert!(body["title"] == "adapter.payment.unavailable");
            assert!(!body.to_string().contains("opaque-provider-response"));
            "read-disbursement.adapter.payment.unavailable"
        }
        Posture::Development | Posture::Production => {
            assert_eq!(status, 200);
            "read-disbursement.released"
        }
    };
    // Looking up the original command has its own context and trace, but must
    // neither observe the provider again nor append another G2P event.
    let receipt = if let Some(signer) = signer {
        let (signed, context) = signed_payment_context(signer, &token).await;
        let (status, head, body) = served_request_with_body(
            serving.port,
            "POST",
            &format!("/v1/payments/{connection}/disbursements/receipt"),
            Some(&token),
            &[
                (TXN_TOKEN_HEADER, signed.as_str()),
                ("idempotency-key", command_key),
            ],
            &serde_json::to_string(&request).unwrap(),
        )
        .await;
        assert_eq!(status, 200);
        let accepted: registry_payment_protocol::DisbursementAccepted =
            serde_json::from_str(&body).expect("disbursement receipt");
        assert!(accepted.disbursement_id == id, "wrong disbursement receipt");
        let receipt_trace =
            response_trace_id(&response_headers(&head)).expect("generated payment trace");
        assert!(
            receipt_trace != trace,
            "lookup reused the observation trace"
        );
        Some((context, receipt_trace))
    } else {
        None
    };
    let access = payment_events(&database).await;
    assert_eq!(access.len(), 1 + usize::from(receipt.is_some()));
    let assert_event = |row: &tokio_postgres::Row, kind: &str, request: bool| {
        assert_payment_event(
            row,
            id,
            kind,
            posture,
            expected_context.as_ref().filter(|_| request),
            request.then_some(&trace),
        );
    };
    assert_event(&access[0], access_kind, true);
    if let Some((context, trace)) = receipt {
        assert_payment_event(
            &access[1],
            id,
            "request-disbursement-receipt.released",
            posture,
            Some(&context),
            Some(&trace),
        );
    }
    let events = disbursement_events(&database).await;
    let seeded = [
        "g2p.attempt-reserved",
        "g2p.instruction-bound",
        "g2p.dispatch-started",
        "g2p.provider-accepted",
    ];
    assert_eq!(events.len(), seeded.len() + usize::from(status == 200));
    for (row, kind) in events.iter().zip(seeded) {
        assert_event(row, kind, false);
    }
    if status == 200 {
        assert_event(&events[seeded.len()], "g2p.provider-observed", true);
    }

    if let Some(signer) = signer {
        use registry_adapter::payments::{
            g2p_model::PreparedG2pRegistryAction, g2p_registry::confirmation_inputs,
        };
        use registry_payment_protocol::ProviderConfirmation;

        // Seed both transitions outside HTTP. The POST only returns an already
        // recorded confirmation, without reporting to the registry.
        let observed = store.get_scoped(connection, &principal, id).await.unwrap();
        let action = PreparedG2pRegistryAction {
            action: observed.binding.registry.report_action.clone(),
            key: format!("g2p-confirm-{id}"),
            inputs: confirmation_inputs(&observed).unwrap(),
            evidence: "prepared".to_owned(),
        };
        store
            .prepare_confirmation(connection, &principal, id, action)
            .await
            .unwrap();
        store
            .record_confirmation(connection, &principal, id)
            .await
            .unwrap();
        let recorded = disbursement_events(&database).await;
        let added = &recorded[events.len()..];
        assert_eq!(added.len(), 2);
        assert_event(&added[0], "g2p.confirmation-prepared", false);
        assert_event(&added[1], "g2p.confirmation-recorded", false);

        let (response, context, trace) =
            signed_confirmation_request(serving.port, signer, &token, &observed, 200).await;
        let confirmation: ProviderConfirmation =
            serde_json::from_str(&response).expect("recorded confirmation");
        confirmation.validate().unwrap();
        let instruction = &observed.instruction;
        assert!(confirmation.disbursement_id == id);
        assert!(confirmation.instruction_record_id == instruction.record_id);
        assert!(confirmation.instruction_id == instruction.instruction_id);
        assert_eq!(
            confirmation.instruction_version,
            instruction.instruction_version
        );
        assert!(confirmation.binding_revision == observed.binding_revision);
        assert!(!confirmation.simulation);
        assert!(confirmation.money.value == instruction.amount());
        assert!(confirmation.money.currency == instruction.currency);
        assert_eq!(confirmation.money.scale, instruction.currency_scale);
        assert!(confirmation.provider_reference == "provider-reference");
        assert!(Some(confirmation.provider_result_digest) == observed.provider_result_digest);

        let after = payment_events(&database).await;
        assert_eq!(after.len(), access.len() + 1);
        assert_payment_event(
            &after[access.len()],
            id,
            "record-provider-confirmation.released",
            posture,
            Some(&context),
            Some(&trace),
        );
        assert_eq!(disbursement_events(&database).await.len(), recorded.len());
    }
    server.abort();
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        [false],
        "expected one provider call without trace headers"
    );
}

#[tokio::test]
async fn served_production_refuses_a_development_payment_peer_opaquely() {
    served_disbursement_status(registry_platform_config::Posture::Production, true, None).await;
}

#[tokio::test]
async fn served_development_accepts_a_development_payment_peer() {
    served_disbursement_status(registry_platform_config::Posture::Development, true, None).await;
}

#[tokio::test]
async fn served_production_records_disbursement_observation_posture() {
    served_disbursement_status(registry_platform_config::Posture::Production, false, None).await;
}

#[tokio::test]
async fn served_disbursement_access_and_observation_share_verified_context_and_trace() {
    let keys = private_scratch().unwrap();
    let (config, signer) = Served::call_context_config(keys.path());
    served_disbursement_status(
        registry_platform_config::Posture::Production,
        false,
        Some((&config, &signer)),
    )
    .await;
}

fn private_scratch() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt as _;

    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)
}

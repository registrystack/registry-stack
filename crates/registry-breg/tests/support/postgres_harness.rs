// SPDX-License-Identifier: Apache-2.0

use std::{env, str::FromStr, time::Duration};

use registry_breg::audit::{test_support::AuditCapture, RegistryAudit};
use registry_breg::postgres::{
    provision_managed_schemas, ConnectionConfig, PoolBounds, SqlIdentifier,
};
use registry_platform_audit::AuditProfile;
use serde_json::Value;
use tokio::task::JoinHandle;
use tokio_postgres::{Client, Config, NoTls};
use zeroize::Zeroizing;

/// Long enough that a busy machine never fails a request here. A test about a
/// connection the pool cannot give states its own bound.
const POOL_TIMEOUT: Duration = Duration::from_secs(30);

pub struct TestDatabase {
    admin_root: Config,
    pub admin: Client,
    admin_task: JoinHandle<()>,
    #[allow(dead_code)] // Individual integration targets use different fixture identities.
    pub migration_config: ConnectionConfig,
    pub runtime_config: ConnectionConfig,
    #[allow(dead_code)] // Only the TLS-specific integration target uses this configuration.
    pub tls_runtime_config: ConnectionConfig,
    pub migration_role: SqlIdentifier,
    pub runtime_role: SqlIdentifier,
    pub intruder_role: SqlIdentifier,
    database: SqlIdentifier,
    migration_raw: Config,
    runtime_raw: Config,
    audit: AuditCapture,
    activation_audit: AuditCapture,
    activation_profile: AuditProfile,
}

impl TestDatabase {
    pub async fn create(pool_size: usize) -> Self {
        Self::create_in(pool_size, POOL_TIMEOUT, "").await
    }

    /// A disposable database whose collation and character classification
    /// are `locale`, whatever the server default is, for proving that
    /// generated SQL does not depend on the database's text ordering.
    #[allow(dead_code)] // Only collation-sensitive integration targets use this.
    pub async fn create_with_locale(pool_size: usize, locale: &str) -> Self {
        let literal = locale.replace('\'', "''");
        Self::create_in(
            pool_size,
            POOL_TIMEOUT,
            &format!(" TEMPLATE template0 LC_COLLATE '{literal}' LC_CTYPE '{literal}'"),
        )
        .await
    }

    /// A disposable database whose encoding is deliberately unsupported, for
    /// proving activation refuses it with fresh-database recovery guidance.
    #[allow(dead_code)] // Only encoding-sensitive integration targets use this.
    pub async fn create_with_encoding(pool_size: usize, encoding: &str) -> Self {
        let literal = encoding.replace('\'', "''");
        Self::create_in(
            pool_size,
            POOL_TIMEOUT,
            &format!(" TEMPLATE template0 ENCODING '{literal}' LC_COLLATE 'C' LC_CTYPE 'C'"),
        )
        .await
    }

    /// A disposable database whose runtime pool gives up after `wait` when
    /// every connection is in use, for proving what an exhausted pool does.
    #[allow(dead_code)] // Only the pool exhaustion tests use this.
    pub async fn create_with_checkout_wait(pool_size: usize, wait: Duration) -> Self {
        Self::create_in(pool_size, wait, "").await
    }

    async fn create_in(pool_size: usize, checkout_wait: Duration, database_options: &str) -> Self {
        let url = env::var("BREG_TEST_DATABASE_URL")
            .expect("BREG_TEST_DATABASE_URL is required for the real PostgreSQL kernel test");
        let admin_root =
            Config::from_str(&url).expect("BREG_TEST_DATABASE_URL must be a valid PostgreSQL URL");
        let suffix = unique_suffix();
        let database = SqlIdentifier::parse(&format!("breg_test_{suffix}"))
            .expect("generated database identifier is valid");
        let migration_role = SqlIdentifier::parse(&format!("breg_migration_{suffix}"))
            .expect("generated migration role identifier is valid");
        let runtime_role = SqlIdentifier::parse(&format!("breg_runtime_{suffix}"))
            .expect("generated runtime role identifier is valid");
        let intruder_role = SqlIdentifier::parse(&format!("breg_intruder_{suffix}"))
            .expect("generated intruder role identifier is valid");
        let fresh_secret = || {
            registry_platform_crypto::random_base64url(32)
                .expect("generate independent fixture material")
        };
        let migration_password = Zeroizing::new(fresh_secret());
        let runtime_password = Zeroizing::new(fresh_secret());
        let activation_profile =
            AuditProfile::production_from_secret_bytes(Zeroizing::new(fresh_secret().into_bytes()))
                .expect("the fixture activation audit profile is keyed");

        let (root, root_task) = connect(admin_root.clone()).await;
        let create_roles = Zeroizing::new(format!(
            "{};\n{};\n\
             CREATE ROLE \"{}\" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;",
            migration_role
                .login_sql_for_test(migration_password.as_bytes())
                .as_str(),
            runtime_role
                .login_sql_for_test(runtime_password.as_bytes())
                .as_str(),
            intruder_role.as_str(),
        ));
        assert!(
            root.batch_execute(&create_roles).await.is_ok(),
            "test administrator can create isolated roles"
        );
        drop(create_roles);
        root.batch_execute(&format!(
            "CREATE DATABASE \"{}\"{database_options};",
            database.as_str()
        ))
        .await
        .expect("test administrator can create an isolated database");
        root_task.abort();

        let mut database_admin_config = admin_root.clone();
        database_admin_config.dbname(database.as_str());
        let (admin, admin_task) = connect(database_admin_config).await;
        admin
            .batch_execute(&format!(
                "REVOKE ALL ON DATABASE \"{}\" FROM PUBLIC;\n\
                 GRANT CONNECT, TEMPORARY ON DATABASE \"{}\" TO \"{}\";
                 GRANT CONNECT ON DATABASE \"{}\" TO \"{}\";",
                database.as_str(),
                database.as_str(),
                migration_role.as_str(),
                database.as_str(),
                runtime_role.as_str(),
            ))
            .await
            .expect("test administrator can constrain database privileges");
        provision_managed_schemas(&admin, &migration_role)
            .await
            .expect("test administrator can provision managed schemas");

        let bounds = PoolBounds::new(pool_size, checkout_wait, POOL_TIMEOUT, POOL_TIMEOUT)
            .expect("test pool bounds are valid");
        let migration_raw =
            role_config(&admin_root, &database, &migration_role, &migration_password);
        let migration_config = ConnectionConfig::from_test_config(migration_raw.clone(), bounds)
            .expect("migration test configuration is valid");
        let runtime_raw = role_config(&admin_root, &database, &runtime_role, &runtime_password);
        let runtime_config = ConnectionConfig::from_test_config(runtime_raw.clone(), bounds)
            .expect("runtime test configuration is valid");
        let tls_runtime_config = ConnectionConfig::require_tls_config(runtime_raw.clone(), bounds)
            .expect("TLS runtime test configuration is valid");
        Self {
            admin_root,
            admin,
            admin_task,
            migration_config,
            runtime_config,
            tls_runtime_config,
            migration_role,
            runtime_role,
            intruder_role,
            database,
            migration_raw,
            runtime_raw,
            audit: AuditCapture::default(),
            activation_audit: AuditCapture::default(),
            activation_profile,
        }
    }

    #[allow(dead_code)] // The operator startup target opens its connection from the runtime file.
    pub fn runtime_raw_config(&self) -> Config {
        self.runtime_raw.clone()
    }

    /// An audit handle whose entries land in this database's capture. Every
    /// handle a test builds shares the one capture, so entries from several
    /// services read back in append order.
    #[allow(dead_code)] // Not every integration target builds services directly.
    pub fn audit(&self, profile: AuditProfile) -> RegistryAudit {
        self.audit.audit(profile)
    }

    /// The audit handle a package apply records through, under a keyed
    /// profile. Its entries land in a capture of their own, so a test that
    /// reads a service's journal reads no activation entry.
    #[allow(dead_code)] // Not every integration target applies a package.
    pub fn activation_audit(&self) -> RegistryAudit {
        self.activation_audit.audit(self.activation_profile.clone())
    }

    /// The capture behind [`Self::activation_audit`], for failure injection.
    #[allow(dead_code)] // Only the activation audit tests inject refusals.
    pub fn activation_audit_capture(&self) -> &AuditCapture {
        &self.activation_audit
    }

    /// The record of every activation audit entry accepted so far.
    #[allow(dead_code)] // Not every integration target reads activation audit entries.
    pub fn activation_audit_entries(&self) -> Vec<Value> {
        let entries = self.activation_audit.entries();
        assert_audit_identity_goldens(&entries);
        entries
    }

    /// The capture behind [`Self::audit`], for failure injection.
    #[allow(dead_code)] // Only the audit failure tests inject refusals.
    pub fn audit_capture(&self) -> &AuditCapture {
        &self.audit
    }

    /// Every audit entry accepted so far, as whole envelopes.
    #[allow(dead_code)] // Not every integration target reads audit entries.
    pub fn audit_entries(&self) -> Vec<Value> {
        let entries = self.audit.entries();
        assert_audit_identity_goldens(&entries);
        entries
    }

    /// Assert that every audit request accepted so far has exactly one
    /// response, written after it under the same schema and correlation.
    /// The only response allowed without a request is a refusal for a
    /// correlation that never opened one: a request refused before its
    /// attempt was recorded. An empty journal fails, since it proves no
    /// pairing at all.
    #[allow(dead_code)] // Not every integration target reads audit entries.
    pub fn assert_every_audit_request_answered_once(&self) {
        assert_every_audit_request_answered_once(&self.audit.entries());
    }

    /// Wait until the audit capture holds at least `count` entries, then wait
    /// a little longer so an entry written late, such as a second answer to
    /// one attempt, is in the journal returned.
    #[allow(dead_code)] // Only the commit-cancellation tests wait on late entries.
    pub async fn wait_for_audit_entries(&self, count: usize) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while self.audit.entries().len() < count {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the audit journal never reached {count} entries"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        self.audit_entries()
    }

    /// Make every COMMIT of a transaction that inserted into
    /// `registry_data."{table}"` sleep for one second in a deferred trigger,
    /// so a test can act while that COMMIT is in flight.
    #[allow(dead_code)] // Only the commit-cancellation tests slow a commit.
    pub async fn slow_commits_inserting_into(&self, table: &str) {
        self.admin
            .batch_execute(&format!(
                "CREATE FUNCTION public.test_slow_commit()
                   RETURNS trigger LANGUAGE plpgsql AS $$
                 BEGIN PERFORM pg_sleep(1); RETURN NULL; END $$;
                 GRANT EXECUTE ON FUNCTION public.test_slow_commit() TO PUBLIC;
                 CREATE CONSTRAINT TRIGGER test_slow_commit
                   AFTER INSERT ON registry_data.\"{table}\"
                   DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
                   EXECUTE FUNCTION public.test_slow_commit();"
            ))
            .await
            .expect("administrator installs the deferred slow commit");
    }

    /// Wait until a session of this database is sleeping in the deferred
    /// trigger [`Self::slow_commits_inserting_into`] installs, during its
    /// COMMIT.
    #[allow(dead_code)] // Only the commit-cancellation tests slow a commit.
    pub async fn wait_for_slowed_commit(&self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let sleeping: bool = self
                .admin
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_stat_activity
                      WHERE datname = current_database()
                        AND query = 'COMMIT' AND wait_event = 'PgSleep')",
                    &[],
                )
                .await
                .expect("administrator reads session activity")
                .get(0);
            if sleeping {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no COMMIT reached the deferred slow trigger"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The record of every audit entry accepted so far.
    #[allow(dead_code)] // Not every integration target reads audit entries.
    pub fn audit_records(&self) -> Vec<Value> {
        self.audit
            .entries()
            .into_iter()
            .map(|mut entry| entry["record"].take())
            .collect()
    }

    pub fn migration_raw_config(&self) -> Config {
        self.migration_raw.clone()
    }

    #[allow(dead_code)] // Not every integration target needs a migration-role session.
    pub async fn connect_migration(&self) -> (Client, JoinHandle<()>) {
        connect(self.migration_raw_config()).await
    }

    #[allow(dead_code)]
    pub async fn connect_admin(&self) -> (Client, JoinHandle<()>) {
        let mut config = self.admin_root.clone();
        config.dbname(self.database.as_str());
        connect(config).await
    }

    /// Reuse the exact fixture migration credentials against another disposable
    /// database, for proving endpoint/identity separation with identical roles.
    #[allow(dead_code)] // Only binding tests use this shared-harness helper.
    pub async fn connect_migration_to(&self, database: &str) -> (Client, JoinHandle<()>) {
        let mut config = self.migration_raw.clone();
        config.dbname(database);
        connect(config).await
    }

    #[allow(dead_code)] // Only binding tests use this shared-harness helper.
    pub fn migration_config_for_database(&self, database: &str) -> ConnectionConfig {
        let mut config = self.migration_raw.clone();
        config.dbname(database);
        ConnectionConfig::from_test_config(
            config,
            PoolBounds::new(1, POOL_TIMEOUT, POOL_TIMEOUT, POOL_TIMEOUT).unwrap(),
        )
        .unwrap()
    }

    #[allow(dead_code)] // Only role-scoped integration tests call this directly.
    pub async fn provision_policy_roles(&self, registry: &registry_breg::model::CompiledRegistry) {
        let required = registry_breg::postgres::required_policy_roles(registry, &self.runtime_role);
        registry_breg::postgres::provision_policy_roles(&self.admin, &self.runtime_role, &required)
            .await
            .expect("test administrator can provision derived policy roles");
        // The grant follows the PostGIS install, as `bregctl provision` orders
        // them. Without the schema the product names PostGIS as missing.
        let postgis: bool = self
            .admin
            .query_one(
                "SELECT pg_catalog.to_regnamespace('registry_spatial_ext') IS NOT NULL",
                &[],
            )
            .await
            .expect("test administrator reads the schemas")
            .get(0);
        if registry.ddl().requires_postgis && postgis {
            registry_breg::postgres::grant_policy_roles_postgis_usage(&self.admin, &required)
                .await
                .expect("test administrator owns the PostGIS schema");
        }
    }

    /// Gives the first compiled row policy another marker, which is what an
    /// activation that installs the computed policies repairs. Returns the
    /// policy as a report names it.
    #[allow(dead_code)] // Only activation integration targets repair a policy.
    pub async fn outdate_a_row_policy(&self, registry: &registry_breg::CompiledRegistry) -> String {
        let (table, policy) = registry
            .ddl()
            .tables
            .iter()
            .find_map(|table| Some((&table.physical_name, &table.policies.first()?.name)))
            .expect("the managed data has a row policy");
        self.admin
            .batch_execute(&format!(
                "COMMENT ON POLICY \"{policy}\" ON registry_data.\"{table}\"
                 IS 'breg/policy/v1/other'"
            ))
            .await
            .expect("test administrator owns the policy");
        format!("registry_data.{table}.{policy}")
    }

    /// The statement that switches a transaction to a derived policy role, as
    /// the runtime does. The login role alone reaches no governed row, so a
    /// proof that a row is hidden or a write refused must run it first.
    #[allow(dead_code)] // Only tests that query as the runtime login use it.
    pub fn set_policy_role(
        &self,
        kind: registry_breg::generated_ddl::PolicyRoleKind,
        profile: &str,
    ) -> String {
        format!(
            "SET LOCAL ROLE \"{}\"",
            registry_breg::postgres::policy_role_name(&self.runtime_role, kind, profile).as_str()
        )
    }

    /// The runtime login and every policy role it may switch to, as a grantee
    /// list. A test that takes a Record table privilege away must name them
    /// all, because the policy role does the work.
    #[allow(dead_code)] // Only tests that inject a privilege fault use it.
    pub async fn runtime_grantees(&self) -> String {
        let mut roles =
            registry_breg::postgres::list_derived_policy_roles(&self.admin, &self.runtime_role)
                .await
                .expect("test administrator lists the derived policy roles");
        roles.push(self.runtime_role.as_str().to_owned());
        roles
            .iter()
            .map(|role| format!("\"{role}\""))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Puts back the delivery tables an earlier release installed: at most 20
    /// attempts, and no index for the destination loops.
    #[allow(dead_code)] // Only the upgrade tests start from the earlier limits.
    pub async fn reinstall_earlier_delivery_tables(&self) {
        self.admin
            .batch_execute(
                "ALTER TABLE registry_internal.registry_webhook_deliveries
                     DROP CONSTRAINT registry_webhook_deliveries_maximum_attempts_bounded_v2,
                     ADD CONSTRAINT registry_webhook_deliveries_maximum_attempts_check
                         CHECK (maximum_attempts BETWEEN 1 AND 20);
                 ALTER TABLE registry_internal.registry_webhook_delivery_state
                     DROP CONSTRAINT registry_webhook_delivery_state_attempt_bounded_v2,
                     ADD CONSTRAINT registry_webhook_delivery_state_attempt_check
                         CHECK (attempt BETWEEN 0 AND 20);
                 DROP INDEX registry_internal.registry_webhook_delivery_state_queue_idx;",
            )
            .await
            .expect("fixture reinstalls the earlier delivery tables");
    }

    pub async fn cleanup(self) {
        let mut derived =
            registry_breg::postgres::list_derived_policy_roles(&self.admin, &self.runtime_role)
                .await
                .unwrap_or_default();
        let migration_derived =
            registry_breg::postgres::list_derived_policy_roles(&self.admin, &self.migration_role)
                .await
                .unwrap_or_default();
        for role in migration_derived {
            if !derived.contains(&role) {
                derived.push(role);
            }
        }
        let bbox = registry_breg::postgres::spatial_bbox_role(&self.runtime_role);
        self.admin_task.abort();
        let (root, root_task) = connect(self.admin_root).await;
        root.batch_execute(&format!(
            "DROP DATABASE \"{}\" WITH (FORCE);",
            self.database.as_str(),
        ))
        .await
        .expect("isolated PostgreSQL test database can be removed");
        for role in derived {
            root.batch_execute(&format!("DROP ROLE IF EXISTS \"{role}\";"))
                .await
                .expect("derived policy test role can be removed");
        }
        root.batch_execute(&format!(
            "DROP ROLE IF EXISTS \"{}\"; DROP ROLE \"{}\"; DROP ROLE \"{}\"; DROP ROLE \"{}\";",
            bbox.as_str(),
            self.intruder_role.as_str(),
            self.runtime_role.as_str(),
            self.migration_role.as_str(),
        ))
        .await
        .expect("isolated PostgreSQL test roles can be removed");
        root_task.abort();
    }
}

fn role_config(
    admin: &Config,
    database: &SqlIdentifier,
    role: &SqlIdentifier,
    password: &str,
) -> Config {
    let mut config = admin.clone();
    config.dbname(database.as_str());
    config.user(role.as_str());
    config.password(password);
    config
}

async fn connect(config: Config) -> (Client, JoinHandle<()>) {
    let (client, connection) = config
        .connect(NoTls)
        .await
        .expect("real PostgreSQL test connection succeeds");
    let task = tokio::spawn(async move {
        let _ = connection.await;
    });
    (client, task)
}

/// A random suffix for the database and role names. Several modules of one
/// test binary include this file, each copy with its own statics, so a counter
/// here would repeat across copies, and the clock does not separate two
/// copies that read it within the same tick. A random value needs no state
/// shared between the copies or between test processes on one server.
fn unique_suffix() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Assert that every audit request in `entries` has exactly one response,
/// written after it under the same schema and correlation. The only response
/// allowed without a request is a refusal for a correlation that never opened
/// one: a request refused before its attempt was recorded. An empty journal
/// fails, since it proves no pairing at all.
#[allow(dead_code)] // Not every integration target checks audit request pairing.
pub fn assert_every_audit_request_answered_once(entries: &[Value]) {
    assert!(
        !entries.is_empty(),
        "the audit journal is empty, so no request pairing is checked"
    );
    let mut open = std::collections::BTreeMap::<(String, String), usize>::new();
    for entry in entries {
        let key = (
            entry["schema"].as_str().unwrap_or_default().to_owned(),
            entry["correlation"].as_str().unwrap_or_default().to_owned(),
        );
        match entry["phase"].as_str() {
            Some("request") => *open.entry(key).or_default() += 1,
            Some("response") => match open.get_mut(&key) {
                Some(pending) if *pending > 0 => *pending -= 1,
                None if entry["record"]["phase"] == "refusal" => {}
                _ => panic!(
                    "a response answers no open request (schema={}, correlation={}, record_phase={:?}, entries={})",
                    key.0,
                    key.1,
                    entry["record"]["phase"].as_str(),
                    entries.len(),
                ),
            },
            other => panic!(
                "an audit entry has no pairing phase {other:?} (schema={}, correlation={}, entries={})",
                key.0,
                key.1,
                entries.len(),
            ),
        }
    }
    let unanswered: Vec<_> = open.iter().filter(|(_, pending)| **pending > 0).collect();
    assert!(
        unanswered.is_empty(),
        "audit requests without a response: {unanswered:?} (entries={})",
        entries.len(),
    );
}

/// Compare only the changed audit identity projection; the owning journeys
/// separately assert event-specific values, hash references, and outcomes.
pub fn assert_audit_identity_goldens(entries: &[Value]) {
    let goldens: Value =
        serde_json::from_str(include_str!("../fixtures/audit-identity-goldens.json"))
            .expect("audit identity goldens parse");
    for entry in entries {
        let record = &entry["record"];
        if let Some(revision) = record.get("packageRevision") {
            let revision = revision
                .as_str()
                .expect("packageRevision is a digest string");
            assert!(
                revision.starts_with("sha256:") && revision.len() == 71,
                "packageRevision must carry a package digest: {entry}"
            );
            assert!(revision[7..].bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
        for field in ["activationId", "authorityActivationId"] {
            if let Some(id) = record.get(field) {
                assert!(
                    uuid::Uuid::parse_str(id.as_str().expect("activation is a UUID string"))
                        .is_ok(),
                    "{field} must carry an activation UUID: {entry}"
                );
            }
        }
        let schema = entry["schema"].as_str().expect("audit schema");
        let key = if schema == "breg-access-log/v2" {
            format!("{schema}/{}", entry["phase"].as_str().expect("audit phase"))
        } else {
            schema.to_owned()
        };
        if let Some(expected_fields) = goldens.get(&key) {
            let actual_fields = ["activationId", "authorityActivationId", "packageRevision"]
                .into_iter()
                .filter(|field| record.get(*field).is_some())
                .collect::<Vec<_>>();
            assert_eq!(
                serde_json::json!(actual_fields),
                *expected_fields,
                "audit identity projection golden for {key}: {entry}"
            );
        }
    }
}

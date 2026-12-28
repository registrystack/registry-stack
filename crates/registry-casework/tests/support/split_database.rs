// SPDX-License-Identifier: Apache-2.0
//! The database every Casework PostgreSQL fixture opens: one isolated schema with the two logins
//! an operator provisions, brought up by the same apply `caseworkctl` runs.
//!
//! `runtime_store` connects as the runtime login, which holds only what that apply granted it. A
//! test that needs the migration login asks for `migration_store` by name, and one that seeds or
//! reads tables directly asks for `connect_admin`.

use registry_casework::{
    ActivationCandidate, ApplyRequest, CaseworkAudit, DatabaseConfig, PostgresStore,
};
use registry_casework_core::CaseworkProject;
use registry_platform_config::{DatabaseTransport, Gated, Posture, SecretProvider, SecretResolver};
use registry_platform_testing::SplitLogins;

pub struct SplitDatabase {
    pub logins: SplitLogins,
    /// The runtime and migration references, each naming its own login.
    pub config: DatabaseConfig,
}

impl SplitDatabase {
    /// A migrated schema on the disposable server `base` names. The apply ran, so its grants
    /// stand, and its ledger row is gone, so a test can activate a package of its own.
    pub async fn create(base: &str, prefix: &str) -> Self {
        let logins = SplitLogins::create(base, prefix).await;
        let database = Self {
            config: DatabaseConfig {
                runtime_url_ref: secret_reference(&logins.runtime_role, &logins.runtime_url),
                migration_url_ref: secret_reference(&logins.migration_role, &logins.migration_url),
                ca_bundle_ref: None,
                transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
            },
            logins,
        };
        let project = CaseworkProject::from_slice(include_bytes!(
            "../../../../products/casework/examples/standalone-decision/casework.yaml"
        ))
        .expect("the standalone example project");
        database
            .migration_store()
            .with_audit(CaseworkAudit::capture().0)
            .apply_activation(
                &database.logins.runtime_role,
                &ActivationCandidate {
                    posture: Posture::Production,
                    database_id: "casework-split-database",
                    package_digest:
                        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    project: &project,
                    providers: &[],
                    completion_destinations: &[],
                    document_store: false,
                },
                &ApplyRequest::default(),
            )
            .await
            .expect("the migration login applies and grants the runtime login its privileges");
        database
            .connect_admin()
            .await
            .batch_execute("DELETE FROM casework_activations")
            .await
            .expect("the test administrator empties the activation ledger");
        database
    }

    /// The store runtime code uses, as the runtime login.
    pub fn runtime_store(&self) -> PostgresStore {
        PostgresStore::connect_runtime(&self.config, &secrets(), None).expect("the runtime store")
    }

    /// The store of the operator commands that hold the migration credential.
    pub fn migration_store(&self) -> PostgresStore {
        PostgresStore::connect_migration(&self.config, &secrets(), None)
            .expect("the migration store")
    }

    /// A superuser connection, to seed and to read results.
    pub async fn connect_admin(&self) -> tokio_postgres::Client {
        self.logins.connect_admin().await
    }
}

fn secrets() -> SecretResolver {
    SecretResolver::new([SecretProvider::Environment], "/no-file-secrets")
        .expect("the test resolver")
}

/// Each role name is new, so no two fixtures of one process share a variable.
fn secret_reference(role: &str, url: &str) -> String {
    let name = role.to_ascii_uppercase();
    std::env::set_var(&name, url);
    format!("secret:env/{name}")
}

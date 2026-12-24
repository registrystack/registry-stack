//! Opening the credential status ledger at startup.
//!
//! The runtime opens the ledger only when the runtime file has a
//! `credentialStatus` block and a requirement declares `credentialStatus`.
//! It migrates the schema through the migration URL, then builds the
//! issuance and reserved pools from the runtime URL and proves the runtime
//! URL with one connection. Both URLs are secret references in the shared
//! platform database block, checked by the shared transport rule, so a
//! plaintext transport dials only the addresses its check accepted. No error
//! names a URL, a host or a key.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use registry_platform_config::{
    DatabaseConfig, DatabaseMember, DatabaseTransport, DevelopmentWitness,
};

use super::error::StatusError;
use super::keys::{HolderDigestKeyRing, PseudonymKeyRing};
use super::ledger::{LedgerConfig, ListPolicy, StatusLedger};
use super::pools::{
    IssuancePool, ReservedPool, DEFAULT_ISSUANCE_POOL_SIZE, DEFAULT_RESERVED_POOL_SIZE,
};
use super::publisher::{PublicationSettings, StatusListPublisher};
use super::schema::{SchemaName, DEFAULT_SCHEMA};
use super::{DEFAULT_CLOCK_SKEW, DEFAULT_SIGNING_TRANSACTION_DEADLINE};
use crate::config::CredentialStatusRuntimeConfig;
use crate::secrets::SecretResolver;

/// How long a pool waits for, opens or recycles a connection.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// The open credential status ledger: its pools, the publisher of its lists,
/// and the deadline every status-required issuance runs under.
pub struct CredentialStatus {
    ledger: Arc<StatusLedger>,
    issuance: IssuancePool,
    reserved: ReservedPool,
    publisher: Arc<StatusListPublisher>,
    unheld_pseudonym_keys: BTreeSet<i32>,
}

impl std::fmt::Debug for CredentialStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CredentialStatus")
            .field("ledger", &self.ledger)
            .field("issuance", &self.issuance)
            .field("reserved", &self.reserved)
            .finish_non_exhaustive()
    }
}

impl CredentialStatus {
    /// Migrate the ledger, register the current pseudonym key version and open
    /// the pools. A version lower than a registered one is refused.
    /// `provider_id` is the bundle's HTTPS provider origin: status lists are
    /// published under it and it is the issuer of every list token.
    pub async fn open(
        config: &CredentialStatusRuntimeConfig,
        provider_id: &str,
        pseudonym_keys: PseudonymKeyRing,
        holder_digest_keys: HolderDigestKeyRing,
        secrets: &SecretResolver,
        witness: Option<&DevelopmentWitness>,
    ) -> Result<Self, StatusError> {
        let list_maximum_age =
            Duration::from_secs(u64::from(config.list_maximum_age_days.get()) * 86_400);
        let ledger = Arc::new(StatusLedger::new(LedgerConfig {
            schema: SchemaName::new(DEFAULT_SCHEMA)?,
            public_origin: provider_id.to_owned(),
            list_policy: ListPolicy::new(list_maximum_age)?,
            pseudonym_keys,
            holder_digest_keys,
            clock_skew: DEFAULT_CLOCK_SKEW,
        })?);
        let database = &config.database;
        let migration = ReservedPool::new(pool(
            database,
            secrets,
            witness,
            DatabaseMember::MigrationUrl,
            1,
        )?);
        let reserved = ReservedPool::new(pool(
            database,
            secrets,
            witness,
            DatabaseMember::RuntimeUrl,
            DEFAULT_RESERVED_POOL_SIZE,
        )?);
        ledger.migrate(&migration, &reserved).await?;
        drop(migration);
        ledger.register_pseudonym_key(&reserved).await?;
        let unheld_pseudonym_keys = ledger.unheld_pseudonym_key_versions(&reserved).await?;
        let issuance = IssuancePool::new(pool(
            database,
            secrets,
            witness,
            DatabaseMember::RuntimeUrl,
            DEFAULT_ISSUANCE_POOL_SIZE,
        )?);
        let publisher = Arc::new(StatusListPublisher::new(
            Arc::clone(&ledger),
            reserved.clone(),
            PublicationSettings::from_config(provider_id, config),
        ));
        Ok(Self {
            ledger,
            issuance,
            reserved,
            publisher,
            unheld_pseudonym_keys,
        })
    }

    #[must_use]
    pub fn ledger(&self) -> &StatusLedger {
        &self.ledger
    }

    #[must_use]
    pub fn issuance(&self) -> &IssuancePool {
        &self.issuance
    }

    #[must_use]
    pub fn reserved(&self) -> &ReservedPool {
        &self.reserved
    }

    #[must_use]
    pub fn publisher(&self) -> &Arc<StatusListPublisher> {
        &self.publisher
    }

    /// What to tell the operator when live credentials were issued under
    /// pseudonym key versions this process's ring lacked when it opened the
    /// ledger: no source change or reconciliation run can reach them.
    #[must_use]
    pub fn unheld_pseudonym_keys_warning(&self) -> Option<String> {
        if self.unheld_pseudonym_keys.is_empty() {
            return None;
        }
        let versions: Vec<String> = self
            .unheld_pseudonym_keys
            .iter()
            .map(ToString::to_string)
            .collect();
        Some(format!(
            "live credentials were issued under status pseudonym key versions this process does \
             not hold: {}; keep those keys under credentialStatus.pseudonymKeys.retained",
            versions.join(", ")
        ))
    }

    /// The deadline one status-required issuance runs under, from taking
    /// its connection to its commit.
    #[must_use]
    pub const fn signing_deadline(&self) -> Duration {
        DEFAULT_SIGNING_TRANSACTION_DEADLINE
    }
}

/// A pool of `size` connections to the URL `member` names.
fn pool(
    config: &DatabaseConfig,
    secrets: &SecretResolver,
    witness: Option<&DevelopmentWitness>,
    member: DatabaseMember,
    size: usize,
) -> Result<Pool, StatusError> {
    let reference = match member {
        DatabaseMember::MigrationUrl => &config.migration_url_ref,
        _ => &config.runtime_url_ref,
    };
    let url = secrets.resolve(reference).map_err(|_| {
        StatusError::Configuration("a credentialStatus database URL secret could not be resolved")
    })?;
    let url = std::str::from_utf8(url.expose_secret()).map_err(|_| {
        StatusError::Configuration("a credentialStatus database URL is not UTF-8 text")
    })?;
    let postgres =
        registry_platform_postgres::parse_runtime_url(url, config, witness).map_err(|_| {
            StatusError::Configuration(
                "a credentialStatus database URL is refused by its transport",
            )
        })?;
    if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
        return Err(StatusError::Configuration(
            "a credentialStatus database URL must name a user and a database",
        ));
    }
    let (transport, mut postgres) = registry_platform_postgres::postgres_connection(
        config,
        postgres,
        witness,
        &registry_platform_config::resolve_database_host,
    )
    .map_err(|_| {
        StatusError::Configuration("a credentialStatus database host is refused by its transport")
    })?;
    registry_platform_postgres::set_socket_defaults(&mut postgres);
    let verified_tls = transport == DatabaseTransport::VerifiedTls;
    postgres.ssl_mode(if verified_tls {
        tokio_postgres::config::SslMode::Require
    } else {
        tokio_postgres::config::SslMode::Disable
    });
    let manager_config = ManagerConfig {
        recycling_method: RecyclingMethod::Verified,
    };
    let manager = if verified_tls {
        Manager::from_config(postgres, tls_connector(config, secrets)?, manager_config)
    } else {
        Manager::from_config(postgres, tokio_postgres::NoTls, manager_config)
    };
    Pool::builder(manager)
        .max_size(size)
        .wait_timeout(Some(CONNECTION_TIMEOUT))
        .create_timeout(Some(CONNECTION_TIMEOUT))
        .recycle_timeout(Some(CONNECTION_TIMEOUT))
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|_| StatusError::Configuration("the credentialStatus database pool is refused"))
}

/// The verifying TLS connector: the configured CA bundle, or the platform's
/// native roots when none is configured.
fn tls_connector(
    config: &DatabaseConfig,
    secrets: &SecretResolver,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, StatusError> {
    let refused = || StatusError::Configuration("the credentialStatus database trust is refused");
    registry_platform_crypto::tls::install_default_provider().map_err(|_| refused())?;
    if let Some(reference) = &config.ca_bundle_ref {
        let certificate = secrets.resolve_public_document(reference).map_err(|_| {
            StatusError::Configuration("the credentialStatus caBundleRef could not be resolved")
        })?;
        let roots = registry_platform_postgres::pem_root_store(certificate.expose_secret())
            .map_err(|_| {
                StatusError::Configuration("the credentialStatus caBundleRef is not a PEM bundle")
            })?;
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(tokio_postgres_rustls::MakeRustlsConnect::new(client))
    } else {
        tokio_postgres_rustls::MakeRustlsConnect::with_native_certs()
            .map(|connector| connector.0)
            .map_err(|_| refused())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_config::SecretProvider;

    #[test]
    fn the_ledger_connector_installs_the_shared_hybrid_first_provider() {
        let config: DatabaseConfig = serde_json::from_value(serde_json::json!({
            "runtimeUrlRef": "secret:env/STATUS_RUNTIME_URL",
            "migrationUrlRef": "secret:env/STATUS_MIGRATION_URL",
        }))
        .expect("database block");
        let secrets = SecretResolver::new([SecretProvider::Environment], "").expect("resolver");
        assert!(tls_connector(&config, &secrets).is_ok());
        let installed = rustls::crypto::CryptoProvider::get_default().expect("a provider");
        assert_eq!(
            installed.kx_groups.first().map(|group| group.name()),
            Some(registry_platform_crypto::tls::PREFERRED_KEY_EXCHANGE_GROUP)
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The instance claim: which physical database a Registry serves from.
//!
//! A logical restore (`pg_dump` and `pg_restore`, or a copy into another
//! database or cluster) carries every row into a database with another
//! physical identity. Were the copy to serve beside the original, the two
//! would be divergent writers of one Registry: each would accept writes and
//! commit revisions from the same history, each would admit imports under the
//! import authorities the backup carried open, and each would deliver the
//! same outbox work.
//!
//! The claim is the part of the Registry state row naming the physical
//! identity the Registry serves from: the cluster's system identifier and the
//! database oid, with an epoch and the time the claim was recorded. An
//! activation records the database it runs in when the state row carries no
//! claim yet, so the first activation of a Registry claims its database. An
//! activation into a database whose state row already carries a claim leaves
//! it as it stands, so a restored copy keeps the claim of its original and
//! refuses to serve until an operator adopts it. The serving runtime compares
//! the claim with the database it is connected to at startup and on every
//! readiness probe, and refuses by name when they differ.
//! An operator makes a copy the Registry's database with an explicit adoption,
//! which moves the claim, raises its epoch, supersedes every open import
//! authority, and moves native Record timers into adoption hold in one
//! transaction. Once that commits, the operator audit names the claim it
//! replaced. Timer work remains held until an audited timer-operator resume.
//!
//! The system identifier comes from `pg_control_system()`, which PostgreSQL
//! grants to every role by default but a managed service may withhold. When
//! the role reading it holds no `EXECUTE` privilege on it, the identifier is
//! absent, a claim is recorded without it, and a claim or a connection
//! without it compares the database oid alone. The oid still tells another
//! database in the same cluster apart, but a copy restored into a fresh
//! cluster can reach the same oid, so the oid alone is the weaker check.
//!
//! The runtime role reads the claim and cannot change it. Operator tooling is
//! not refused on a copy, so a copy can be inspected, verified, and adopted.
//!
//! A physical copy (a base backup, point-in-time recovery, a storage snapshot,
//! or a promoted replica) keeps the system identifier and the database oid,
//! so the claim cannot tell it from its original. Fencing the original before
//! a physical copy serves remains the operator's work. Adopting a database the
//! claim already names claims it again, which supersedes every import
//! authority the restore reopened.

use serde::Serialize;
use tokio_postgres::GenericClient;

const DATABASE_OID: &str = "SELECT oid
                              FROM pg_catalog.pg_database
                             WHERE datname = pg_catalog.current_database()";

/// Whether the connected role may call `pg_control_system()`. A function
/// privilege is checked when a statement starts, before any branch of it
/// runs, so the identifier is read by a second statement only when this one
/// answers true.
const SYSTEM_IDENTIFIER_READABLE: &str = "SELECT COALESCE(
         pg_catalog.has_function_privilege(
             pg_catalog.to_regprocedure('pg_catalog.pg_control_system()'),
             'EXECUTE'),
         false)";

const SYSTEM_IDENTIFIER: &str = "SELECT system_identifier FROM pg_catalog.pg_control_system()";

/// The physical identity of one PostgreSQL database.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceIdentity {
    /// The cluster's system identifier, in decimal, or `None` when the role
    /// that read it may not call `pg_control_system()`. It is a 64-bit value,
    /// so it is written as a string to survive readers that hold numbers as
    /// doubles.
    pub system_identifier: Option<String>,
    pub database_oid: u32,
}

impl InstanceIdentity {
    /// Whether a recorded claim names this database: the oids agree, and so
    /// do the system identifiers when both sides carry one.
    fn named_by(&self, claim: &InstanceIdentity) -> bool {
        self.database_oid == claim.database_oid
            && match (&self.system_identifier, &claim.system_identifier) {
                (Some(live), Some(claimed)) => live == claimed,
                _ => true,
            }
    }
}

/// Whether the claim names the database a connection reached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ClaimCheck {
    Current,
    Mismatch,
    /// No database was ever recorded. The next activation records this one.
    Unrecorded,
    Unavailable,
}

/// Record the database the calling transaction runs in as the Registry's
/// claim, only when the state row carries no claim yet. A state row that
/// already names a database keeps it, so a restored copy keeps the claim of
/// its original. The state row must already exist.
pub(crate) async fn record_if_unclaimed(
    migration: &impl GenericClient,
) -> Result<(), tokio_postgres::Error> {
    let live = live_identity(migration).await?;
    migration
        .execute(
            "UPDATE registry_internal.registry_state
                SET system_identifier = $1::text::bigint,
                    database_oid = $2,
                    epoch = epoch + 1,
                    claimed_at = transaction_timestamp()
              WHERE singleton AND database_oid IS NULL",
            &[&live.system_identifier, &live.database_oid],
        )
        .await?;
    Ok(())
}

/// Compare the claim with the database the connection reached. No claim names
/// this database when the state row has none, or there is no state row.
pub(crate) async fn check(client: &impl GenericClient) -> ClaimCheck {
    let Ok(live) = live_identity(client).await else {
        return ClaimCheck::Unavailable;
    };
    let row = match client
        .query_opt(
            "SELECT system_identifier, database_oid
               FROM registry_internal.registry_state
              WHERE singleton AND database_oid IS NOT NULL",
            &[],
        )
        .await
    {
        Ok(row) => row,
        Err(_) => return ClaimCheck::Unavailable,
    };
    let Some(row) = row else {
        return ClaimCheck::Unrecorded;
    };
    match identity_from(&row) {
        Ok(claim) if live.named_by(&claim) => ClaimCheck::Current,
        Ok(_) => ClaimCheck::Mismatch,
        Err(_) => ClaimCheck::Unavailable,
    }
}

async fn live_identity(
    client: &impl GenericClient,
) -> Result<InstanceIdentity, tokio_postgres::Error> {
    let database_oid = client.query_one(DATABASE_OID, &[]).await?.try_get(0)?;
    let readable: bool = client
        .query_one(SYSTEM_IDENTIFIER_READABLE, &[])
        .await?
        .try_get(0)?;
    let system_identifier = if readable {
        Some(
            client
                .query_one(SYSTEM_IDENTIFIER, &[])
                .await?
                .try_get::<_, i64>(0)?
                .to_string(),
        )
    } else {
        None
    };
    Ok(InstanceIdentity {
        system_identifier,
        database_oid,
    })
}

/// The identity a claim row records, from its first two columns.
fn identity_from(row: &tokio_postgres::Row) -> Result<InstanceIdentity, tokio_postgres::Error> {
    Ok(InstanceIdentity {
        system_identifier: row
            .try_get::<_, Option<i64>>(0)?
            .map(|value| value.to_string()),
        database_oid: row.try_get(1)?,
    })
}

#[cfg(feature = "tooling")]
pub use operator::{
    InstanceClaim, InstanceClaimAdoption, InstanceClaimError, InstanceClaimService,
    InstanceClaimStatus,
};

#[cfg(feature = "tooling")]
mod operator {
    use std::path::Path;
    use std::time::Duration;

    use chrono::{DateTime, Utc};
    use registry_platform_audit::AuditEntry;
    use serde::Serialize;
    use serde_json::{json, Value};
    use tokio_postgres::{GenericClient, Transaction};
    use uuid::Uuid;

    use super::{identity_from, live_identity, InstanceIdentity};
    use crate::audit::RegistryAudit;
    use crate::history_maintenance::{lock_registry, HistoryMaintenanceError};
    use crate::migration::RowPolicyRemedy;
    use crate::model::CompiledRegistry;
    use crate::postgres::{
        verify_catalog_after_restore, verify_catalog_identity_for_catalog, verify_migration_role,
        ConnectionConfig, ExpectedManagedCatalog, ExpectedRegistryIdentity, PostgresKernelError,
        RegistryLockKey, RewrittenDefinition, SqlIdentifier, SUPPORTED_TIMER_PROTOCOL_VERSION,
    };
    use crate::startup::StartupError;

    const AUDIT_SCHEMA: &str = "breg-instance-claim-audit/v1";
    const AUDIT_OPERATION_ID: &str = "breg.instance_claim.adopt";

    const DATABASE_CHANGED: &str =
        "Find out who changed the database, or restore a backup taken under the active package";

    /// Value-free refusal of an instance claim operation.
    #[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
    pub enum InstanceClaimError {
        #[error("{}", crate::migration::posture_mismatch_message(*.recorded))]
        PostureMismatch {
            recorded: registry_platform_config::Posture,
            declared: registry_platform_config::Posture,
        },
        #[error("the instance claim is unavailable")]
        Unavailable,
        #[error("another session held the exclusive migration lock past the lock timeout")]
        MigrationLockHeld,
        /// The package the runtime file names was refused before any
        /// database was reached. The message names the rule and the fix, such
        /// as an `expectedDigest` pin the package root does not match, and
        /// never a secret.
        #[error("{0}")]
        PackageRefused(String),
        /// The database is not in the state of the active package. The message
        /// names what differs and the next step.
        #[error("{0}")]
        DatabaseRefused(String),
    }

    impl InstanceClaimError {
        /// `built_by_this_release` says whether this release built the active
        /// package.
        fn from_startup(error: StartupError, built_by_this_release: bool) -> Self {
            match error {
                StartupError::PostureMismatch { recorded, declared } => {
                    Self::PostureMismatch { recorded, declared }
                }
                StartupError::DatabaseCatalogDrift { objects } => Self::DatabaseRefused(format!(
                    "the managed database catalog differs from the active package at: {}. {DATABASE_CHANGED}",
                    objects.join(", ")
                )),
                StartupError::RowPoliciesOutdated { policies, remedy } => {
                    let otherwise = match (remedy, built_by_this_release) {
                        (RowPolicyRemedy::FindTheChange, true) => DATABASE_CHANGED,
                        (RowPolicyRemedy::FindTheChange, false) => {
                            "Other definitions differ too. Keep the database stopped and ask for help"
                        }
                        (_, true) => {
                            "If the instance claim names this database, run `bregctl apply` with the active package again, which installs them"
                        }
                        (_, false) => {
                            "Otherwise run this command with the `bregctl` of the release that built the active package, and start `breg` of that release"
                        }
                    };
                    Self::DatabaseRefused(format!(
                        "the installed row policies differ from the ones this release computes for the active package: {}. The check wrote nothing. If the dump was restored with `--no-comments`, restore it again without that option. {otherwise}",
                        policies.join(", ")
                    ))
                }
                StartupError::RuntimeGrantsMissing => Self::DatabaseRefused(
                    "the runtime role lacks grants that the active package gives it. The check wrote nothing. If the dump was restored with `--no-acl`, restore it again without that option. Otherwise run `bregctl apply` with the active package, which gives them back. Then run this command again"
                        .to_owned(),
                ),
                StartupError::DatabaseInMaintenance => Self::DatabaseRefused(
                    "the database is in maintenance after an apply that did not finish. The check wrote nothing. Run `bregctl migration reconcile --apply` with the package that `bregctl status` names as the maintenance target. If that activates the package, point the runtime file to it. Then run this command again. If reconcile refuses, use a backup taken outside maintenance"
                        .to_owned(),
                ),
                StartupError::DatabaseIndexInvalid { index, repair } => Self::DatabaseRefused(
                    crate::migration::index_repair_message(&index, &repair),
                ),
                _ => Self::Unavailable,
            }
        }

        /// The refusal of a catalog comparison. `differs` is the text for a
        /// schema fingerprint that alone differs.
        fn from_catalog(error: PostgresKernelError, differs: &str) -> Self {
            match error {
                PostgresKernelError::SchemaFingerprintMismatch { .. } => {
                    Self::DatabaseRefused(differs.to_owned())
                }
                PostgresKernelError::CatalogInvariant(finding) => {
                    Self::DatabaseRefused(format!("{finding}. {DATABASE_CHANGED}"))
                }
                PostgresKernelError::Statement(failure) => {
                    let next = match failure.sqlstate.as_deref() {
                        // lock_not_available
                        Some("55P03") => {
                            "Stop everything else that uses the database, and run the adopt again".to_owned()
                        }
                        // query_canceled: the statement timeout.
                        Some("57014") => {
                            "Stop everything else that uses the database, raise `operationalTimeouts.migrationStatementMilliseconds`, and run the adopt again".to_owned()
                        }
                        Some(code) if code.starts_with("23") => {
                            format!("A row breaks this rule of the active package. {DATABASE_CHANGED}")
                        }
                        _ => DATABASE_CHANGED.to_owned(),
                    };
                    Self::DatabaseRefused(format!(
                        "a definition of the active package could not be written again: {failure}. Nothing was adopted. {next}"
                    ))
                }
                _ => Self::Unavailable,
            }
        }
    }

    /// The recorded claim.
    #[derive(Clone, Debug, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct InstanceClaim {
        #[serde(flatten)]
        pub identity: InstanceIdentity,
        pub epoch: i64,
        pub claimed_at: DateTime<Utc>,
    }

    /// The recorded claim beside the database the connection reached.
    #[derive(Clone, Debug, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct InstanceClaimStatus {
        pub live: InstanceIdentity,
        pub claim: Option<InstanceClaim>,
        pub matches: bool,
    }

    /// The claim an adoption replaced, the one it recorded, the import
    /// authorities it superseded because the copy carried them open, and the
    /// definitions it wrote again because their text differed from the active
    /// package's.
    #[derive(Clone, Debug, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct InstanceClaimAdoption {
        pub previous: Option<InstanceClaim>,
        pub current: InstanceClaim,
        pub superseded_import_authorities: Vec<uuid::Uuid>,
        pub rewritten_definitions: Vec<RewrittenDefinition>,
    }

    /// Package-bound operator boundary used by `bregctl instance-claim`.
    ///
    /// The same runtime configuration, package, database identity, catalog,
    /// roles, and Registry lock close before a claim is read or moved, and an
    /// adoption appends to the operator companion of the configured audit
    /// destination.
    pub struct InstanceClaimService {
        expected: ExpectedRegistryIdentity,
        expected_catalog: ExpectedManagedCatalog,
        registry: CompiledRegistry,
        lock_key: RegistryLockKey,
        migration_connection: ConnectionConfig,
        runtime_connection: ConnectionConfig,
        migration_role: SqlIdentifier,
        runtime_role: SqlIdentifier,
        lock_timeout: Duration,
        statement_timeout: Duration,
        audit: RegistryAudit,
    }

    impl InstanceClaimService {
        pub async fn from_runtime_config(
            path: &Path,
            posture: registry_platform_config::DeclaredPosture,
        ) -> Result<Self, InstanceClaimError> {
            if !path.is_absolute() {
                return Err(InstanceClaimError::Unavailable);
            }
            let config = crate::runtime_config::load_runtime_config(path, posture)
                .map_err(|_| InstanceClaimError::Unavailable)?;
            // The runtime file's package pin and the package closure close
            // before any database call, as they do for the serving runtime.
            let shared = config
                .verify_package_envelope()
                .map_err(|error| InstanceClaimError::PackageRefused(error.to_string()))?;
            let package = crate::package::load_package_with_verified_envelope(
                config.package().root(),
                &config.package_load_context(),
                &shared,
            )
            .map_err(|error| {
                InstanceClaimError::PackageRefused(format!(
                    "the runtime package was refused: {error}"
                ))
            })?;
            let audit = RegistryAudit::open_companion(&config)
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let runtime_connection = config
                .runtime_database_connection_config()
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let pool = runtime_connection
                .build_pool()
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let mut client = pool
                .get()
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let built_by_this_release = package.built_by_this_release();
            let startup = crate::startup::prepare_loaded_claim(
                package,
                config.identity().database_id(),
                &mut client,
                config.database().roles().migration(),
                config.database().roles().runtime(),
            )
            .await
            .map_err(|error| InstanceClaimError::from_startup(error, built_by_this_release))?;
            Ok(Self {
                expected: startup.expected_identity().clone(),
                expected_catalog: startup.expected_catalog().clone(),
                registry: startup.package().registry().clone(),
                lock_key: startup.lock_key(),
                migration_connection: config
                    .migration_database_connection_config()
                    .map_err(|_| InstanceClaimError::Unavailable)?,
                runtime_connection,
                migration_role: config.database().roles().migration().clone(),
                runtime_role: config.database().roles().runtime().clone(),
                lock_timeout: config.operational_timeouts().migration_lock,
                statement_timeout: config.operational_timeouts().migration_statement,
                audit,
            })
        }

        #[cfg(feature = "postgres-test")]
        #[doc(hidden)]
        #[allow(clippy::too_many_arguments)]
        #[must_use]
        pub fn new_for_test(
            expected: ExpectedRegistryIdentity,
            expected_catalog: ExpectedManagedCatalog,
            lock_key: RegistryLockKey,
            migration_connection: ConnectionConfig,
            runtime_connection: ConnectionConfig,
            migration_role: SqlIdentifier,
            runtime_role: SqlIdentifier,
            audit: RegistryAudit,
            registry: CompiledRegistry,
        ) -> Self {
            Self {
                expected,
                expected_catalog,
                registry,
                lock_key,
                migration_connection,
                runtime_connection,
                migration_role,
                runtime_role,
                lock_timeout: Duration::from_secs(5),
                statement_timeout: Duration::from_secs(10),
                audit,
            }
        }

        /// Read the claim and the identity of the database the runtime role
        /// reaches, in a read-only transaction that first closes the catalog
        /// identity.
        pub async fn status(&self) -> Result<InstanceClaimStatus, InstanceClaimError> {
            let pool = self
                .runtime_connection
                .build_pool()
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let mut client = pool
                .get()
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let pg_client: &mut tokio_postgres::Client = &mut client;
            let transaction = pg_client
                .build_transaction()
                .read_only(true)
                .start()
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            self.set_local_timeouts(&transaction).await?;
            verify_catalog_identity_for_catalog(
                &transaction,
                &self.expected,
                &self.expected_catalog,
                &self.migration_role,
                &self.runtime_role,
            )
            .await
            .map_err(|error| {
                InstanceClaimError::from_catalog(
                    error,
                    "the schema fingerprint of the database differs from the active package. A restore from pg_dump can change the text of a definition and not its meaning. If this database is a restored copy and its original is retired, run `bregctl instance-claim adopt`, which writes these definitions again and compares once more. Otherwise find out who changed the database",
                )
            })?;
            let status = read_status(&transaction, false).await?;
            transaction
                .commit()
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            Ok(status)
        }

        /// Make the connected database the one the claim names.
        ///
        /// A request entry is accepted before any database work, so an audit
        /// outage moves nothing. Under the Registry lock, the claim then names
        /// this database and its epoch rises by one, the definitions whose text
        /// a logical restore changed hold the active package's again where the
        /// catalog differs only in them, and every open import
        /// authority is superseded and Record timers are rebound to the new
        /// epoch in adoption hold, in one transaction. Once it commits, each
        /// supersession's transition record and the response naming the claim
        /// replaced and the authorities superseded are appended. Timer work
        /// remains held until an audited timer-operator resume. An adoption
        /// that ends without a response, as after a commit error, writes the
        /// unfinished outcome.
        ///
        /// A claim that already names this database is claimed again the same
        /// way. That is the step after a physical restore, which keeps the
        /// system identifier and the oid and so reopens every authority
        /// closed after the backup point.
        pub async fn adopt(&self) -> Result<InstanceClaimAdoption, InstanceClaimError> {
            if !crate::audit::profile_is_keyed(self.audit.profile()) {
                return Err(InstanceClaimError::Unavailable);
            }
            let correlation = Uuid::new_v4().to_string();
            let request = json!({
                "phase": "attempt",
                "operationId": AUDIT_OPERATION_ID,
                "packageRevision": self.expected.package_digest,
            });
            let mut attempt = self
                .audit
                .begin(
                    AuditEntry::request(AUDIT_SCHEMA, correlation, request.clone()),
                    outcome_record(&request, "unfinished"),
                )
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let pool = self
                .migration_connection
                .build_pool()
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let mut client = match pool.get().await {
                Ok(client) => client,
                Err(_) => {
                    respond_refused(&mut attempt, &request, "failed").await;
                    return Err(InstanceClaimError::Unavailable);
                }
            };
            let mut pending = Vec::new();
            let adopted = match self.adopt_in_transaction(&mut client, &mut pending).await {
                Ok(adopted) => adopted,
                Err(error) => {
                    respond_refused(&mut attempt, &request, "failed").await;
                    return Err(error);
                }
            };
            // A commit error leaves the attempt unanswered, so it records the
            // unfinished outcome when dropped.
            let (adoption, record) = adopted.commit().await?;
            crate::import_authority::append_transitions(&self.audit, pending)
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            attempt
                .respond(record)
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            Ok(adoption)
        }

        async fn adopt_in_transaction<'c>(
            &self,
            client: &'c mut tokio_postgres::Client,
            pending: &mut Vec<Value>,
        ) -> Result<Adopted<'c>, InstanceClaimError> {
            verify_migration_role(client, &self.migration_role)
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            let transaction = client
                .transaction()
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            self.set_local_timeouts(&transaction).await?;
            lock_registry(&transaction, self.lock_key)
                .await
                .map_err(|error| match error {
                    HistoryMaintenanceError::MigrationLockHeld => {
                        InstanceClaimError::MigrationLockHeld
                    }
                    _ => InstanceClaimError::Unavailable,
                })?;
            let rewritten = verify_catalog_after_restore(
                &transaction,
                &self.registry,
                &self.expected,
                &self.expected_catalog,
                &self.migration_role,
                &self.runtime_role,
            )
            .await
            .map_err(|error| {
                InstanceClaimError::from_catalog(
                    error,
                    &format!("the schema fingerprint of the database differs from the active package, also after the definitions that a restore can change were written again. Nothing was adopted. {DATABASE_CHANGED}"),
                )
            })?;
            let (mut adoption, mut record) =
                adopt_in(&transaction, pending, &self.expected).await?;
            record["rewrittenDefinitions"] = json!(rewritten);
            adoption.rewritten_definitions = rewritten;
            Ok(Adopted {
                transaction,
                adoption,
                record,
            })
        }

        async fn set_local_timeouts(
            &self,
            transaction: &Transaction<'_>,
        ) -> Result<(), InstanceClaimError> {
            transaction
                .query_one(
                    "SELECT set_config('lock_timeout', $1, true),
                            set_config('statement_timeout', $2, true)",
                    &[
                        &format!("{}ms", self.lock_timeout.as_millis()),
                        &format!("{}ms", self.statement_timeout.as_millis()),
                    ],
                )
                .await
                .map(|_| ())
                .map_err(|_| InstanceClaimError::Unavailable)
        }
    }

    /// An adoption written and not yet committed.
    struct Adopted<'c> {
        transaction: Transaction<'c>,
        adoption: InstanceClaimAdoption,
        record: Value,
    }

    impl Adopted<'_> {
        async fn commit(self) -> Result<(InstanceClaimAdoption, Value), InstanceClaimError> {
            self.transaction
                .commit()
                .await
                .map_err(|_| InstanceClaimError::Unavailable)?;
            Ok((self.adoption, self.record))
        }
    }

    /// The response of an adoption that committed nothing: the request's
    /// fields with `outcome`.
    fn outcome_record(request: &Value, outcome: &str) -> Value {
        let mut record = request.clone();
        if let Some(fields) = record.as_object_mut() {
            fields.insert("phase".to_owned(), json!("terminal"));
            fields.insert("outcome".to_owned(), json!(outcome));
        }
        record
    }

    async fn respond_refused(
        attempt: &mut registry_platform_audit::AuditRequest,
        request: &Value,
        outcome: &str,
    ) {
        if attempt
            .respond(outcome_record(request, outcome))
            .await
            .is_err()
        {
            tracing::error!("the instance claim adoption's response audit entry was not recorded");
        }
    }

    pub(crate) async fn read_status(
        client: &impl GenericClient,
        lock: bool,
    ) -> Result<InstanceClaimStatus, InstanceClaimError> {
        let live = live_identity(client)
            .await
            .map_err(|_| InstanceClaimError::Unavailable)?;
        let row = client
            .query_opt(
                if lock {
                    "SELECT system_identifier, database_oid, epoch, claimed_at
                       FROM registry_internal.registry_state
                      WHERE singleton AND database_oid IS NOT NULL
                      FOR UPDATE"
                } else {
                    "SELECT system_identifier, database_oid, epoch, claimed_at
                       FROM registry_internal.registry_state
                      WHERE singleton AND database_oid IS NOT NULL"
                },
                &[],
            )
            .await
            .map_err(|_| InstanceClaimError::Unavailable)?;
        let claim = row.map(|row| claim_from(&row)).transpose()?;
        let matches = claim
            .as_ref()
            .is_some_and(|claim| live.named_by(&claim.identity));
        Ok(InstanceClaimStatus {
            live,
            claim,
            matches,
        })
    }

    /// Move the claim to the connected database inside the caller's
    /// transaction, which already holds the Registry lock, rebind Record
    /// timers to its new epoch in adoption hold, and supersede every open
    /// import authority, collecting each transition record into `pending`.
    /// Returns the response record to append once the transaction commits.
    pub(crate) async fn adopt_in(
        transaction: &Transaction<'_>,
        pending: &mut Vec<Value>,
        expected: &ExpectedRegistryIdentity,
    ) -> Result<(InstanceClaimAdoption, Value), InstanceClaimError> {
        let status = read_status(transaction, true).await?;
        // A claim that already names this database is a re-claim after a
        // physical restore, which keeps the system identifier and the oid.
        let event = if status.matches {
            "reclaimed"
        } else {
            "adopted"
        };
        let row = transaction
            .query_one(
                "UPDATE registry_internal.registry_state
                    SET system_identifier = $1::text::bigint,
                        database_oid = $2,
                        epoch = epoch + 1,
                        claimed_at = transaction_timestamp()
                  WHERE singleton
                 RETURNING system_identifier, database_oid, epoch, claimed_at",
                &[&status.live.system_identifier, &status.live.database_oid],
            )
            .await
            .map_err(|_| InstanceClaimError::Unavailable)?;
        let current = claim_from(&row)?;
        let rebound = transaction
            .execute(
                "UPDATE registry_internal.registry_record_timer_control
                    SET bound_instance_epoch=$1,
                        control_epoch=control_epoch+1,
                        control_state='adoption-hold',
                        updated_at=clock_timestamp()
                  WHERE singleton AND protocol_version=$2",
                &[&current.epoch, &SUPPORTED_TIMER_PROTOCOL_VERSION],
            )
            .await
            .map_err(|_| InstanceClaimError::Unavailable)?;
        if rebound != 1 {
            return Err(InstanceClaimError::Unavailable);
        }
        let superseded_import_authorities = crate::import_authority::supersede_every_open(
            transaction,
            pending,
            &expected.activation_id,
        )
        .await
        .map_err(|_| InstanceClaimError::Unavailable)?;
        let record = json!({
            "phase": "terminal",
            "outcome": "committed",
            "event": event,
            "operationId": AUDIT_OPERATION_ID,
            "packageRevision": expected.package_digest,
            "previous": status.claim.as_ref().map(audit_claim),
            "current": audit_claim(&current),
            "supersededImportAuthorities": superseded_import_authorities
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        });
        Ok((
            InstanceClaimAdoption {
                previous: status.claim,
                current,
                superseded_import_authorities,
                rewritten_definitions: Vec::new(),
            },
            record,
        ))
    }

    fn audit_claim(claim: &InstanceClaim) -> Value {
        json!({
            "systemIdentifier": claim.identity.system_identifier,
            "databaseOid": claim.identity.database_oid,
            "epoch": claim.epoch,
        })
    }

    fn claim_from(row: &tokio_postgres::Row) -> Result<InstanceClaim, InstanceClaimError> {
        let unavailable = |_| InstanceClaimError::Unavailable;
        Ok(InstanceClaim {
            identity: identity_from(row).map_err(unavailable)?,
            epoch: row.try_get(2).map_err(unavailable)?,
            claimed_at: row.try_get(3).map_err(unavailable)?,
        })
    }
}

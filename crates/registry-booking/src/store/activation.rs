//! The activation ledger and the one transaction that accepts a package.
//!
//! A database serves the verified Booking package its ledger names: the
//! `scheduling_activations` row with the greatest `apply_order`. Only
//! `bookingctl apply` writes that ledger, with the migration credential,
//! and it migrates the schema, adopts the deployment identity, publishes the
//! policy, and records the row in one transaction under the migration lock.
//! Startup, `bookingctl plan`, and `bookingctl status` read it and write
//! nothing.

use registry_platform_config::Posture;
use std::future::Future;

use registry_booking_core::BookingPolicy;
use registry_platform_activation::{
    self as platform_activation, KnownTrigger, Layout, NewActivation,
};
use registry_platform_hooks::delivery::BlockedDeliveries;
use tokio_postgres::GenericClient;
use uuid::Uuid;

use super::{
    check_policy_publication, current_schema_in, lock_publication, mark_allocation_writer,
    publish_policy, refuse_combined_conflicts, refuse_pre_1_0_schema, PolicyPublication,
    PostgresStore, StoreError, Witness, ACTIVATION_POSTURE_MIGRATION, BOOKING_MIGRATION,
    INTENT_EVENT_PRODUCT_MIGRATION, MIGRATION_LOCK_KEY, SCHEMA_VERSIONS,
};

/// Supported SQL in application order. Keep the version ledger and dispatcher
/// aligned: adding a known version without its implementation must not compile.
const SUPPORTED_MIGRATIONS: [(i64, &str); SCHEMA_VERSIONS.len()] = [
    (200, BOOKING_MIGRATION),
    (201, ACTIVATION_POSTURE_MIGRATION),
    (202, INTENT_EVENT_PRODUCT_MIGRATION),
];
const _: () = {
    let mut index = 0;
    while index < SCHEMA_VERSIONS.len() {
        assert!(SUPPORTED_MIGRATIONS[index].0 == SCHEMA_VERSIONS[index]);
        index += 1;
    }
};

/// Said wherever the effective role mode is `single`.
pub use registry_platform_activation::{Activation, RoleMode, SINGLE_ROLE_STATEMENT};

/// The Booking activation ledger's layout, which the hook worker's
/// identity check and test fixtures read the record through.
#[must_use]
pub fn activation_layout() -> Layout {
    const WRITER_TRIGGERS: &[KnownTrigger] = &[
        KnownTrigger {
            relation: "scheduling_claims",
            trigger: "scheduling_claims_allocation_writer_v2",
            function: "scheduling_require_allocation_writer_v2",
        },
        KnownTrigger {
            relation: "scheduling_claim_allocations",
            trigger: "scheduling_claim_allocations_writer_v2",
            function: "scheduling_require_allocation_writer_v2",
        },
        KnownTrigger {
            relation: "scheduling_pool_members",
            trigger: "scheduling_pool_members_allocation_writer_v2",
            function: "scheduling_require_allocation_writer_v2",
        },
        KnownTrigger {
            relation: "scheduling_pools",
            trigger: "scheduling_pools_allocation_writer_v2",
            function: "scheduling_require_allocation_writer_v2",
        },
        KnownTrigger {
            relation: "scheduling_supply",
            trigger: "scheduling_supply_allocation_writer_v2",
            function: "scheduling_require_allocation_writer_v2",
        },
        KnownTrigger {
            relation: "scheduling_windows",
            trigger: "scheduling_windows_allocation_writer_v2",
            function: "scheduling_require_allocation_writer_v2",
        },
        KnownTrigger {
            relation: "scheduling_window_revision_heads",
            trigger: "scheduling_window_revision_heads_allocation_writer_v2",
            function: "scheduling_require_allocation_writer_v2",
        },
        KnownTrigger {
            relation: "scheduling_meta",
            trigger: "scheduling_meta_allocation_writer_v2",
            function: "scheduling_require_allocation_writer_v2",
        },
        KnownTrigger {
            relation: "scheduling_attendance_observations",
            trigger: "scheduling_attendance_observations_writer_v1",
            function: "scheduling_require_attendance_writer_v1",
        },
    ];
    // The prefix selects relations for the existing split-role grants.
    // Both fresh installs and upgrades use the same migration-owned names.
    Layout::new(
        "scheduling",
        "scheduling_activations",
        "scheduling_schema_migrations",
        WRITER_TRIGGERS,
        true,
    )
    .expect("the Booking activation layout uses static PostgreSQL identifiers")
    .with_sequence_select()
}

fn platform_error(error: platform_activation::Error) -> StoreError {
    match error {
        platform_activation::Error::Database(error) => error.into(),
        platform_activation::Error::UnsupportedPostgres => StoreError::UnsupportedPostgres,
        platform_activation::Error::InvalidLayout | platform_activation::Error::Corrupt => {
            StoreError::Corrupt
        }
    }
}

/// The schema versions a database holds, and the ones this release would
/// still apply.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SchemaState {
    pub applied: Vec<i64>,
    pub pending: Vec<i64>,
}

impl SchemaState {
    /// Refuse a version this release does not know: one below the
    /// baseline was left by an earlier pre-1.0 release, a newer one belongs to a later
    /// release, and an unknown one in between is a damaged ledger.
    pub fn check(&self) -> Result<(), StoreError> {
        self.check_against(&SCHEMA_VERSIONS)?;
        // Validate the complete pending plan before any migration is dispatched.
        // A version is applied at most once, in the supported ledger order.
        if self.pending.windows(2).any(|pair| pair[0] >= pair[1])
            || self
                .pending
                .iter()
                .any(|version| !SCHEMA_VERSIONS.contains(version) || self.applied.contains(version))
        {
            return Err(StoreError::Corrupt);
        }
        Ok(())
    }

    fn check_against(&self, known: &[i64]) -> Result<(), StoreError> {
        refuse_pre_1_0_schema(&self.applied)?;
        let newest = known[known.len() - 1];
        for version in &self.applied {
            if !known.contains(version) {
                return Err(if *version > newest {
                    StoreError::SchemaNewer { version: *version }
                } else {
                    StoreError::Corrupt
                });
            }
        }
        Ok(())
    }

    /// The greatest applied version, or zero on an empty database.
    #[must_use]
    pub fn current(&self) -> i64 {
        self.applied.iter().copied().max().unwrap_or(0)
    }
}

/// The deployment identity and policy the database serves now.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeployedPolicy {
    pub project_id: String,
    pub policy_revision: i64,
    pub policy_digest: String,
    /// The database identity the active activation names, empty before the
    /// first activation.
    pub database_id: String,
    /// The package digest the active activation names, empty before the
    /// first activation.
    pub package_digest: String,
}

/// The activation a records swap answers to: the database identity and the
/// package the operator's configuration names.
#[derive(Clone, Copy, Debug)]
pub struct ActivePackage<'a> {
    pub posture: Posture,
    pub database_id: &'a str,
    pub package_digest: &'a str,
}

/// Everything one apply records.
#[derive(Clone, Debug)]
pub struct ActivationRequest<'a> {
    pub posture: Posture,
    pub activation_id: Uuid,
    pub package_digest: &'a str,
    pub database_id: &'a str,
    pub policy: &'a BookingPolicy,
    pub operator_reference_hash: Option<&'a str>,
    pub backup_references: &'a [String],
    /// `split` when the runtime and migration credentials are different
    /// users, so apply grants the runtime role the service's privileges and
    /// withholds the ledger's. The mode recorded is the one the runtime role
    /// holds after those grants.
    pub role_mode: RoleMode,
    /// The PostgreSQL user the runtime credential connects as.
    pub runtime_role: &'a str,
}

/// What one apply did.
#[derive(Clone, Debug)]
pub struct ActivationOutcome {
    /// The package's row in the ledger: the one this apply recorded, or the
    /// active one when `recorded` is false.
    pub activation: Activation,
    /// Whether this apply recorded an activation. False when the database is
    /// already at the target, and then this apply changed nothing.
    pub recorded: bool,
    pub schema_versions_applied: Vec<i64>,
    pub publication: PolicyPublication,
    /// Whether this apply claimed an unadopted database for the policy's
    /// project id.
    pub project_id_adopted: bool,
    /// Retained hook deliveries captured for a recipient the accepted
    /// package's destinations do not have. The worker holds them back.
    pub blocked_hook_deliveries: Vec<BlockedDeliveries>,
}

/// What an apply of the candidate would do, read without writing.
#[derive(Debug)]
pub struct ActivationPlan {
    pub active: Option<Activation>,
    pub schema: SchemaState,
    pub deployed: Option<DeployedPolicy>,
    /// The policy publication apply would make. Absent while schema versions
    /// the policy check reads are still pending: apply runs the check inside
    /// its transaction once they are applied.
    pub publication: Option<PolicyPublication>,
    /// Whether retained hook deliveries were compared with the candidate's
    /// destinations. Absent when the database retains no hook state.
    pub retained_hook_bindings_verified: Option<bool>,
    /// Retained hook deliveries captured for a recipient the candidate's
    /// destinations do not have. An apply is not refused for them.
    pub blocked_hook_deliveries: Vec<BlockedDeliveries>,
    /// Every refusal apply would raise that is known without writing.
    pub refusals: Vec<StoreError>,
    /// The PostgreSQL user the planning credential connects as.
    pub runtime_role: String,
    /// The role mode that user holds over the ledger now, or none before
    /// the first apply created it.
    pub effective_role_mode: Option<RoleMode>,
    /// Whether an apply of the candidate would record an activation: false
    /// whenever the plan names a refusal.
    pub changes_pending: bool,
}

/// The shared code used when the database and process postures differ.
pub const POSTURE_MISMATCH: &str = "platform.activation.posture-mismatch";

pub fn posture_mismatch(recorded: Posture, declared: Posture) -> Option<StoreError> {
    let (message, action) = match (recorded, declared) {
        (Posture::Production, Posture::Development) => (
            "this database was activated in the production posture; a development process never opens it",
            "Start it as production. To develop, use a fresh database: a fresh apply is the way.",
        ),
        (Posture::Development, Posture::Production) => (
            "this database was activated in the development posture; development data and settings are never promoted in place",
            "Create a fresh database and apply the package as production: a fresh apply is the way.",
        ),
        (Posture::Production, Posture::Production)
        | (Posture::Development, Posture::Development) => return None,
    };
    Some(StoreError::PostureMismatch { message, action })
}

impl PostgresStore {
    /// The active package, or none on a database no apply has accepted.
    pub async fn active_activation(&self) -> Result<Option<Activation>, StoreError> {
        let client = self.client().await?;
        active_activation_in(&**client).await
    }

    /// Refuse unless the ledger names this deployment and package.
    pub async fn check_active_package(
        &self,
        expected: &ActivePackage<'_>,
    ) -> Result<Activation, StoreError> {
        let client = self.client().await?;
        check_active_package_in(&**client, expected).await
    }

    /// Every accepted package, oldest first. A credential that cannot read
    /// the ledger is refused, because the ledger would read as empty.
    pub async fn activation_history(&self) -> Result<Vec<Activation>, StoreError> {
        let client = self.client().await?;
        if let Some(schema) = unreadable_ledger_in(&**client).await? {
            return Err(StoreError::LedgerUnreadable { schema });
        }
        platform_activation::activation_history(&**client, &activation_layout())
            .await
            .map_err(platform_error)
    }

    /// The PostgreSQL user this store's credential connects as.
    pub async fn current_user(&self) -> Result<String, StoreError> {
        let client = self.client().await?;
        Ok(client
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0))
    }

    /// The role mode this store's credential holds over the activation
    /// ledger, or none before the first apply created it.
    pub async fn effective_role_mode(&self) -> Result<Option<RoleMode>, StoreError> {
        let client = self.client().await?;
        let user: String = client
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0);
        role_mode_in(&**client, &user, None).await
    }

    /// The refusal naming how this store's credential, a role other than the
    /// migration role, can still write the ledger indirectly, or none when it
    /// cannot.
    pub async fn split_weakness(&self) -> Result<Option<StoreError>, StoreError> {
        let client = self.client().await?;
        let user: String = client
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0);
        split_weakness_in(&**client, &user).await
    }

    /// The refusal naming a split runtime credential that no longer holds
    /// every grant apply issues it, or none when it does.
    pub async fn missing_runtime_grants(&self) -> Result<Option<StoreError>, StoreError> {
        let client = self.client().await?;
        let user: String = client
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0);
        Ok(
            (!grants_current_in(&**client, &user, Some(RoleMode::Split)).await?)
                .then_some(StoreError::RuntimeGrantsMissing(user)),
        )
    }

    /// Accept one package in one transaction under the migration lock:
    /// refuse a foreign database before any statement changes anything, then
    /// migrate, adopt the project id, publish the policy, in split mode
    /// grant the runtime role the service's privileges without the ledger's,
    /// and record the ledger row with the role mode those grants leave it.
    /// When the package is already active, no refusal applies, and nothing in
    /// the database differs from the target, the outcome names the active
    /// ledger row and nothing is written.
    ///
    /// `blocked_retained` names the retained hook deliveries the candidate's
    /// destinations block. It runs on its own connection against the committed
    /// state, before this transaction takes the publication locks or runs a
    /// migration, because it reads the activation record and
    /// the delivery tables those statements lock.
    pub async fn activate<F, Fut>(
        &self,
        request: &ActivationRequest<'_>,
        blocked_retained: F,
    ) -> Result<ActivationOutcome, StoreError>
    where
        F: FnOnce(DeployedPolicy) -> Fut,
        Fut: Future<Output = Result<Vec<BlockedDeliveries>, StoreError>>,
    {
        let mut client = self.client().await?;
        let transaction = client.transaction().await?;
        mark_allocation_writer(&transaction).await?;
        transaction
            .execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
            .await?;

        let schema = schema_state_in(&*transaction).await?;
        let active = active_activation_in(&*transaction).await?;
        let migration_role: String = transaction
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0);
        let mut at_target = false;
        if let Some(active) = &active {
            if let Some(error) = posture_mismatch(active.posture, request.posture) {
                return Err(error);
            }
            if active.database_id != request.database_id {
                return Err(StoreError::DatabaseIdMismatch);
            }
            // A weakened split is named before any statement, since an
            // object the runtime role owns can also refuse the migration
            // role's own reads; the check after the grants covers the first
            // apply, which creates the ledger it reads.
            if request.role_mode == RoleMode::Split {
                if let Some(weakened) =
                    split_weakness_in(&*transaction, request.runtime_role).await?
                {
                    return Err(weakened);
                }
            }
            let mode_now =
                role_mode_in(&*transaction, request.runtime_role, Some(&migration_role)).await?;
            let grants_current =
                grants_current_in(&*transaction, request.runtime_role, mode_now).await?;
            at_target = already_active(
                active,
                request.package_digest,
                request.runtime_role,
                mode_now,
                grants_current,
                &schema,
            );
        }
        if request.role_mode == RoleMode::Split {
            if let Some(weakened) =
                default_trigger_grant_in(&*transaction, Some(request.runtime_role)).await?
            {
                return Err(weakened);
            }
        }
        schema.check()?;
        let deployed = deployed_policy_in(&*transaction, active.as_ref()).await?;
        let mut blocked_hook_deliveries = Vec::new();
        if let Some(deployed) = &deployed {
            refuse_foreign_project_id(deployed, request.policy)?;
            if retains_hook_state(deployed, &schema) {
                blocked_hook_deliveries = blocked_retained(deployed.clone()).await?;
            }
        }
        if let Some(activation) = active.filter(|_| at_target) {
            // The policy the database serves must be this package's too, as
            // startup requires.
            if !deployed.is_some_and(|deployed| {
                deployed.project_id == *request.policy.project.id
                    && deployed.policy_digest == request.policy.policy_digest()
            }) {
                return Err(StoreError::Corrupt);
            }
            let publication =
                check_policy_publication(&transaction, self.observed_now(), request.policy).await?;
            transaction.rollback().await?;
            return Ok(ActivationOutcome {
                activation,
                recorded: false,
                schema_versions_applied: Vec::new(),
                publication,
                project_id_adopted: false,
                blocked_hook_deliveries,
            });
        }

        // Lock order: the migration advisory lock, then every supply anchor
        // and the meta row, then the schema migrations. A capacity
        // transaction takes one anchor and then the meta row, so the
        // publication locks come before any migration DDL lock and a
        // migration never holds a table while it waits on an anchor. The
        // retained-binding check above runs before them on its own
        // connection, because it reads the activation record and the
        // delivery tables those statements lock. A
        // database without the supply and meta tables has no anchor to wait
        // on, so its publication locks are taken once migrations create them.
        let publication_locked = publication_tables_exist(&*transaction).await?;
        if publication_locked {
            lock_publication(&transaction).await?;
        }
        let schema_versions_applied = apply_migrations_in(&transaction).await?;
        if !publication_locked {
            lock_publication(&transaction).await?;
        }
        let project_id_adopted = transaction
            .execute(
                "UPDATE scheduling_meta SET scheduling_id=$1, updated_at=now() \
                 WHERE singleton AND scheduling_id=''",
                &[&&*request.policy.project.id],
            )
            .await?
            == 1;
        let stored_id: String = transaction
            .query_one(
                "SELECT scheduling_id FROM scheduling_meta WHERE singleton",
                &[],
            )
            .await?
            .get(0);
        if stored_id != *request.policy.project.id {
            return Err(StoreError::DeploymentIdentity);
        }
        let publication =
            check_policy_publication(&transaction, self.observed_now(), request.policy).await?;
        publish_policy(
            &transaction,
            &publication,
            request.policy,
            &policy_pool_ids(request.policy),
        )
        .await?;

        if request.role_mode == RoleMode::Split {
            grant_runtime_role(&transaction, request.runtime_role).await?;
            if let Some(weakened) = split_weakness_in(&*transaction, request.runtime_role).await? {
                return Err(weakened);
            }
        }
        // The mode recorded is the authority the runtime role holds once the
        // grants are issued, which a membership or a superuser attribute can
        // make single even when the two credentials are different users.
        let role_mode = role_mode_in(&*transaction, request.runtime_role, Some(&migration_role))
            .await?
            .ok_or(StoreError::Corrupt)?;
        let activation = platform_activation::append_activation(
            &*transaction,
            &activation_layout(),
            &NewActivation {
                activation_id: request.activation_id,
                package_digest: request.package_digest,
                database_id: request.database_id,
                operator_reference_hash: request.operator_reference_hash,
                backup_references: request.backup_references,
                role_mode,
                posture: request.posture,
                runtime_role: Some(request.runtime_role),
            },
        )
        .await
        .map_err(platform_error)?;
        // The activation takes every supply anchor, so its commit is read
        // back like a records swap when its acknowledgment is lost.
        let committed = self
            .commit_capacity(
                transaction,
                None,
                Witness::Activation(request.activation_id),
            )
            .await;
        self.finish_publication(client, committed).await?;
        Ok(ActivationOutcome {
            activation,
            recorded: true,
            schema_versions_applied,
            publication,
            project_id_adopted,
            blocked_hook_deliveries,
        })
    }

    /// What `activate` would do with the candidate, read in one read-only
    /// snapshot. Every refusal known without writing is collected rather
    /// than returned, so one plan names them all; only a database that
    /// cannot be read is an error.
    pub async fn plan_activation<F, Fut>(
        &self,
        database_id: &str,
        package_digest: &str,
        policy: &BookingPolicy,
        posture: Posture,
        blocked_retained: F,
    ) -> Result<ActivationPlan, StoreError>
    where
        F: FnOnce(DeployedPolicy) -> Fut,
        Fut: Future<Output = Result<Vec<BlockedDeliveries>, StoreError>>,
    {
        let mut client = self.client().await?;
        let transaction = client
            .build_transaction()
            .read_only(true)
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .start()
            .await?;
        if let Some(schema) = unreadable_ledger_in(&*transaction).await? {
            return Err(StoreError::LedgerUnreadable { schema });
        }
        let mut refusals = Vec::new();

        let schema = schema_state_in(&*transaction).await?;
        let active = active_activation_in(&*transaction).await?;
        let runtime_role: String = transaction
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0);
        let effective_role_mode = role_mode_in(&*transaction, &runtime_role, None).await?;
        if let Some(weakened) = split_weakness_in(&*transaction, &runtime_role).await? {
            refusals.push(weakened);
        }
        if let Some(weakened) = default_trigger_grant_in(&*transaction, None).await? {
            refusals.push(weakened);
        }
        let mut changes_pending = true;
        if let Some(active) = &active {
            if let Some(error) = posture_mismatch(active.posture, posture) {
                refusals.push(error);
            }
            if active.database_id != database_id {
                refusals.push(StoreError::DatabaseIdMismatch);
            }
            let grants_current =
                grants_current_in(&*transaction, &runtime_role, effective_role_mode).await?;
            if already_active(
                active,
                package_digest,
                &runtime_role,
                effective_role_mode,
                grants_current,
                &schema,
            ) {
                changes_pending = false;
                refusals.push(StoreError::PackageAlreadyActive {
                    digest: active.package_digest.clone(),
                });
            }
        }
        if let Err(refusal) = schema.check() {
            refusals.push(refusal);
            return Ok(ActivationPlan {
                active,
                schema,
                deployed: None,
                publication: None,
                retained_hook_bindings_verified: None,
                blocked_hook_deliveries: Vec::new(),
                refusals,
                runtime_role,
                effective_role_mode,
                changes_pending: false,
            });
        }
        let deployed = deployed_policy_in(&*transaction, active.as_ref()).await?;
        let mut retained_hook_bindings_verified = None;
        let mut blocked_hook_deliveries = Vec::new();
        if let Some(deployed) = &deployed {
            if let Err(refusal) = refuse_foreign_project_id(deployed, policy) {
                refusals.push(refusal);
            }
            if retains_hook_state(deployed, &schema) {
                let blocked = blocked_retained(deployed.clone()).await;
                retained_hook_bindings_verified = Some(blocked.is_ok());
                match blocked {
                    Ok(blocked) => blocked_hook_deliveries = blocked,
                    Err(refusal) => refusals.push(refusal),
                }
            }
        }
        let publication = if deployed.is_none() {
            // An empty database holds no windows or commitments to answer
            // for; apply publishes the candidate over the seeded revision.
            match refuse_combined_conflicts(policy, &[]) {
                Ok(()) => Some(PolicyPublication {
                    stored_revision: 1,
                    stored_digest: String::new(),
                    policy_digest: policy.policy_digest(),
                    advances: true,
                }),
                Err(refusal) => {
                    refusals.push(refusal);
                    None
                }
            }
        } else if schema.pending.is_empty() {
            match check_policy_publication(&transaction, self.observed_now(), policy).await {
                Ok(publication) => Some(publication),
                Err(refusal) if refusal.is_activation_refusal() => {
                    refusals.push(refusal);
                    None
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        transaction.rollback().await?;
        // An apply records an activation only when it would meet no refusal.
        let changes_pending = changes_pending && refusals.is_empty();
        Ok(ActivationPlan {
            active,
            schema,
            deployed,
            publication,
            retained_hook_bindings_verified,
            blocked_hook_deliveries,
            refusals,
            runtime_role,
            effective_role_mode,
            changes_pending,
        })
    }
}

/// Whether the ledger, the schema, and the runtime role leave an apply of the
/// candidate nothing to change: it is the active
/// package, this release has no schema version left to apply, and the
/// runtime credential is the role the ledger recorded, holding the role mode
/// the ledger recorded. The active package is accepted again otherwise,
/// because apply is the only command that migrates, and the only one that
/// grants a rotated runtime role, moves a deployment to split mode, or
/// reissues grants someone widened.
fn already_active(
    active: &Activation,
    package_digest: &str,
    runtime_role: &str,
    role_mode: Option<RoleMode>,
    grants_current: bool,
    schema: &SchemaState,
) -> bool {
    active.package_digest == package_digest
        && schema.pending.is_empty()
        && active.runtime_role.as_deref() == Some(runtime_role)
        && role_mode == Some(active.role_mode)
        && grants_current
}

/// Whether `role` still holds every grant apply issues a split runtime role:
/// USAGE on the schema, SELECT on every `scheduling_*` table, INSERT,
/// UPDATE, and DELETE on every one but the ledger and the schema history,
/// use of every `scheduling_*` sequence, and EXECUTE on every `scheduling_*`
/// function, and the same on the platform hook delivery objects Booking
/// installs in its schema. Another application's objects in the same schema
/// are neither granted nor required. Moving an object's ownership
/// back to the migration role drops the grants the runtime role held on it,
/// and a reapply is what restores them. True in single role mode, where
/// apply issues no grants.
async fn grants_current_in(
    client: &impl GenericClient,
    role: &str,
    role_mode: Option<RoleMode>,
) -> Result<bool, StoreError> {
    if role_mode != Some(RoleMode::Split) {
        return Ok(true);
    }
    let schema = current_schema_in(client).await?;
    let delivery = registry_platform_hooks::delivery_schema::object_names(&schema);
    let current_user: String = client
        .query_one("SELECT current_user::text", &[])
        .await?
        .get(0);
    platform_activation::observe_role(
        client,
        &activation_layout(),
        (current_user != role).then_some(role),
        &delivery,
    )
    .await
    .map_err(platform_error)?
    .map(|observation| observation.grants_current)
    .ok_or(StoreError::Corrupt)
}

/// The role mode `role` holds over the activation ledger, or none before
/// the first apply created it. It is `single` when the role can insert,
/// update, delete, or truncate ledger or schema history rows, by a table or
/// a column privilege, is or holds
/// the ledger's owner, the schema's owner, or `migration_role`, is a
/// superuser or bypasses row security, or can write the ledger indirectly
/// as [`split_weakness_in`] describes; `split` otherwise.
async fn role_mode_in(
    client: &impl GenericClient,
    role: &str,
    migration_role: Option<&str>,
) -> Result<Option<RoleMode>, StoreError> {
    let layout = activation_layout();
    if !platform_activation::relation_exists(client, layout.ledger_relation())
        .await
        .map_err(platform_error)?
    {
        return Ok(None);
    }
    let schema = current_schema_in(client).await?;
    let delivery = registry_platform_hooks::delivery_schema::object_names(&schema);
    platform_activation::observe_role(client, &layout, migration_role.map(|_| role), &delivery)
        .await
        .map_err(platform_error)
        .map(|observation| observation.map(|observation| observation.mode))
}

/// How `role`, a role other than the ledger's owner, can still write the
/// ledger although apply revoked its writes: it owns, or holds a role that
/// owns, the Booking schema or a `scheduling_*` relation or function in
/// it, it holds TRIGGER on a `scheduling_*` relation, or it holds CREATE on
/// the schema. Each lets it attach code that runs as the migration role
/// inside a later apply, such as a deferred constraint trigger on a table
/// apply writes. A trigger already attached to a `scheduling_*` table
/// weakens the split the same way unless it is one of the exact
/// migration-owned writer fences, because revoking the power that
/// attached it leaves it in place. None
/// when the ledger does not exist yet, when `role` is or holds the ledger's
/// owner or is a superuser (single role mode), or when nothing holds.
async fn split_weakness_in(
    client: &impl GenericClient,
    role: &str,
) -> Result<Option<StoreError>, StoreError> {
    if allocation_fence_installed_in(client).await?
        && (!allocation_fence_intact_in(client).await?
            || !attendance_fence_intact_in(client).await?)
    {
        return Ok(Some(StoreError::SplitRoleWeakened(
            "a Booking writer fence differs from the exact migration-owned function and trigger definitions; restore those definitions from the release migrations, then rerun the command that refused"
                .to_owned(),
        )));
    }
    let Some(weakness) =
        platform_activation::first_authority_weakness(client, &activation_layout(), role)
            .await
            .map_err(platform_error)?
    else {
        return Ok(None);
    };
    let runtime = weakness.runtime_role;
    let schema = weakness.schema;
    let migration = weakness.migration_role;
    // Moving ownership takes the runtime role's grants on the corrected
    // objects with it, so only that fix needs an apply to reissue them.
    const THEN_APPLY: &str =
        "then run `bookingctl apply --runtime-config FILE` to reissue the runtime role's grants";
    let (cause, fix, then) = match weakness.cause {
        platform_activation::AuthorityCause::OwnedObjects { owners, statements } => (
            format!(
                "{} own Booking objects in the schema {schema}",
                owners.join(", ")
            ),
            statements.join("; "),
            THEN_APPLY,
        ),
        platform_activation::AuthorityCause::TriggerPrivilege { relation, grantee } => (
            format!("it holds TRIGGER on {relation}"),
            format!("REVOKE TRIGGER ON {relation} FROM {grantee}"),
            THEN_RERUN,
        ),
        platform_activation::AuthorityCause::SchemaCreate { grantee } => (
            format!("it holds CREATE on the Booking schema {schema}"),
            format!("REVOKE CREATE ON SCHEMA {schema} FROM {grantee}"),
            THEN_RERUN,
        ),
        platform_activation::AuthorityCause::AttachedTriggers(attached) => {
            let mut listed = Vec::with_capacity(attached.len());
            let mut drops = Vec::with_capacity(attached.len());
            for trigger in attached {
                listed.push(format!("{} on {}", trigger.name, trigger.relation));
                drops.push(format!(
                    "DROP TRIGGER {} ON {}",
                    trigger.name, trigger.relation
                ));
            }
            return Ok(Some(StoreError::SplitRoleWeakened(format!(
                "the Booking tables carry triggers outside the exact migration-owned allowlist ({}), which run as the migration role {migration} inside an apply, so the runtime role {runtime} is not separated from it; run `{}` as a database administrator, {THEN_RERUN}",
                listed.join(", "),
                drops.join("; ")
            ))));
        }
    };
    Ok(Some(StoreError::SplitRoleWeakened(format!(
        "the runtime role {runtime} is not separated from the migration role {migration}: {cause}, so it can write the activation ledger indirectly; run `{fix}` as a database administrator, {then}"
    ))))
}

const ALLOCATION_FENCE_BODY: &str = r#"
BEGIN
    IF current_setting('registry_scheduling.allocation_writer', true) IS DISTINCT FROM 'v2' THEN
        RAISE EXCEPTION 'the Scheduling writer predates atomic allocations'
            USING ERRCODE = '55000';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
"#;

async fn allocation_fence_installed_in(client: &impl GenericClient) -> Result<bool, StoreError> {
    Ok(client
        .query_one(
            "SELECT CASE WHEN current_schema() IS NULL THEN false ELSE \
             to_regclass(format('%I.scheduling_claim_allocations', current_schema())) IS NOT NULL END",
            &[],
        )
        .await?
        .get(0))
}

async fn allocation_fence_intact_in(client: &impl GenericClient) -> Result<bool, StoreError> {
    let expected = [
        (
            "scheduling_claims",
            "scheduling_claims_allocation_writer_v2",
            31_i16,
        ),
        (
            "scheduling_claim_allocations",
            "scheduling_claim_allocations_writer_v2",
            31,
        ),
        (
            "scheduling_pool_members",
            "scheduling_pool_members_allocation_writer_v2",
            31,
        ),
        (
            "scheduling_pools",
            "scheduling_pools_allocation_writer_v2",
            31,
        ),
        (
            "scheduling_supply",
            "scheduling_supply_allocation_writer_v2",
            31,
        ),
        (
            "scheduling_windows",
            "scheduling_windows_allocation_writer_v2",
            31,
        ),
        (
            "scheduling_window_revision_heads",
            "scheduling_window_revision_heads_allocation_writer_v2",
            31,
        ),
        (
            "scheduling_meta",
            "scheduling_meta_allocation_writer_v2",
            27,
        ),
    ];
    writer_fence_intact_in(
        client,
        "scheduling_require_allocation_writer_v2",
        ALLOCATION_FENCE_BODY,
        &expected,
    )
    .await
}

const ATTENDANCE_FENCE_BODY: &str = r#"
BEGIN
    IF current_setting('registry_scheduling.attendance_writer', true) IS DISTINCT FROM 'v1' THEN
        RAISE EXCEPTION 'attendance observations are owned by the Scheduling attendance transaction';
    END IF;
    IF TG_OP <> 'INSERT' THEN
        RAISE EXCEPTION 'attendance observations are append-only';
    END IF;
    RETURN NEW;
END;
"#;

async fn attendance_fence_intact_in(client: &impl GenericClient) -> Result<bool, StoreError> {
    writer_fence_intact_in(
        client,
        "scheduling_require_attendance_writer_v1",
        ATTENDANCE_FENCE_BODY,
        &[(
            "scheduling_attendance_observations",
            "scheduling_attendance_observations_writer_v1",
            31,
        )],
    )
    .await
}

async fn writer_fence_intact_in(
    client: &impl GenericClient,
    function_name: &str,
    expected_body: &str,
    expected: &[(&str, &str, i16)],
) -> Result<bool, StoreError> {
    let function = client
        .query_opt(
            "SELECT p.prosrc, l.lanname, p.prosecdef, p.provolatile::text, p.pronargs, \
                    p.prorettype='trigger'::regtype, r.rolname = tr.rolname, p.proconfig IS NULL, p.oid \
             FROM pg_proc AS p \
             JOIN pg_namespace AS n ON n.oid=p.pronamespace \
             JOIN pg_language AS l ON l.oid=p.prolang \
             JOIN pg_roles AS r ON r.oid=p.proowner \
             JOIN pg_class AS t ON t.oid=to_regclass(format('%I.scheduling_claims', current_schema())) \
             JOIN pg_roles AS tr ON tr.oid=t.relowner \
             WHERE n.nspname=current_schema() \
               AND p.proname=$1 AND p.pronargs=0",
            &[&function_name],
        )
        .await?;
    let Some(function) = function else {
        return Ok(false);
    };
    if function.get::<_, String>(0).trim() != expected_body.trim()
        || function.get::<_, String>(1) != "plpgsql"
        || function.get::<_, bool>(2)
        || function.get::<_, String>(3) != "v"
        || function.get::<_, i16>(4) != 0
        || !function.get::<_, bool>(5)
        || !function.get::<_, bool>(6)
        || !function.get::<_, bool>(7)
    {
        return Ok(false);
    }
    let function_oid: u32 = function.get(8);
    let rows = client
        .query(
            "SELECT t.relname, g.tgname, g.tgtype, g.tgenabled::text, g.tgnargs, \
                    g.tgqual IS NULL, g.tgattr::text = '' \
             FROM pg_trigger AS g \
             JOIN pg_class AS t ON t.oid=g.tgrelid \
             JOIN pg_namespace AS n ON n.oid=t.relnamespace \
             JOIN pg_proc AS p ON p.oid=g.tgfoid \
             WHERE n.nspname=current_schema() AND NOT g.tgisinternal \
               AND g.tgfoid=$1 AND p.pronamespace=n.oid \
             ORDER BY t.relname, g.tgname",
            &[&function_oid],
        )
        .await?;
    if rows.len() != expected.len() {
        return Ok(false);
    }
    Ok(expected.iter().all(|(relation, trigger, kind)| {
        rows.iter().any(|row| {
            row.get::<_, String>(0) == *relation
                && row.get::<_, String>(1) == *trigger
                && row.get::<_, i16>(2) == *kind
                && row.get::<_, String>(3) == "O"
                && row.get::<_, i16>(4) == 0
                && row.get::<_, bool>(5)
                && row.get::<_, bool>(6)
        })
    }))
}

/// What follows a fix that only takes a privilege or a trigger away.
const THEN_RERUN: &str = "then rerun the command that refused, or run `bookingctl plan --runtime-config FILE` to confirm";

/// The refusal naming a default privilege of the migration role that
/// grants `role` TRIGGER on the tables a migration creates, directly,
/// through PUBLIC, or through a role it holds, or none when no such
/// default exists. Apply checks it before any migration: the grants it
/// issues never take TRIGGER away, and a table a refused first apply
/// created does not survive to have it revoked.
///
/// Apply names the runtime `role`. A plan connects as that role and gives none.
async fn default_trigger_grant_in(
    client: &impl GenericClient,
    role: Option<&str>,
) -> Result<Option<StoreError>, StoreError> {
    let Some(grant) =
        platform_activation::default_trigger_grant(client, &activation_layout(), role)
            .await
            .map_err(platform_error)?
    else {
        return Ok(None);
    };
    let runtime = grant.runtime_role;
    let migration = grant.migration_role;
    let scope = grant.scope;
    let grantee = grant.grantee;
    Ok(Some(StoreError::SplitRoleWeakened(format!(
        "the runtime role {runtime} is not separated from the migration role {migration}: a default privilege grants {grantee} TRIGGER on every table {migration} creates, so a migration would hand it a table it can attach a trigger to; run `ALTER DEFAULT PRIVILEGES FOR ROLE {migration}{scope} REVOKE TRIGGER ON TABLES FROM {grantee}` as a database administrator, {THEN_RERUN}"
    ))))
}

/// Whether the tables the publication locks read exist yet.
async fn publication_tables_exist(client: &impl GenericClient) -> Result<bool, StoreError> {
    Ok(client
        .query_one(
            "SELECT to_regclass('scheduling_supply') IS NOT NULL \
                 AND to_regclass('scheduling_meta') IS NOT NULL",
            &[],
        )
        .await?
        .get(0))
}

/// Refuse a database another deployment adopted. An empty id is a database
/// no deployment has adopted yet.
fn refuse_foreign_project_id(
    deployed: &DeployedPolicy,
    policy: &BookingPolicy,
) -> Result<(), StoreError> {
    if deployed.project_id.is_empty() || deployed.project_id == *policy.project.id {
        Ok(())
    } else {
        Err(StoreError::DeploymentIdentity)
    }
}

/// Whether the database may retain hook events a candidate must still
/// deliver: a policy was published and the delivery tables exist.
fn retains_hook_state(deployed: &DeployedPolicy, schema: &SchemaState) -> bool {
    !deployed.policy_digest.is_empty() && schema.applied.contains(&SCHEMA_VERSIONS[0])
}

/// The pool anchors the policy's exact-time offerings name, sorted and
/// without repeats.
#[must_use]
pub fn policy_pool_ids(policy: &BookingPolicy) -> Vec<String> {
    let mut ids: Vec<String> = policy
        .offerings
        .iter()
        .filter_map(|offering| offering.exact_time.as_ref().map(|exact| exact.pool.clone()))
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

/// The schema holding the activation ledger this connection's search path
/// reaches first, when this connection's role cannot read that ledger: it
/// lacks USAGE on the schema, which hides the ledger so the database would
/// read as empty, or SELECT on `scheduling_activations` or
/// `scheduling_schema_migrations`, as a rotated runtime role does before
/// apply grants it. `pg_class` names the ledger whatever the role may use.
pub(super) async fn unreadable_ledger_in(
    client: &impl GenericClient,
) -> Result<Option<String>, StoreError> {
    platform_activation::unreadable_ledger(client, &activation_layout())
        .await
        .map_err(platform_error)
}

/// Refuse unless the ledger's latest row names `expected`: a database never
/// activated, another database identity, or another active package.
pub(super) async fn check_active_package_in(
    client: &impl GenericClient,
    expected: &ActivePackage<'_>,
) -> Result<Activation, StoreError> {
    platform_activation::check_active_package(
        client,
        &activation_layout(),
        expected.database_id,
        expected.package_digest,
        expected.posture,
    )
    .await
    .map_err(|error| match error {
        platform_activation::ActivePackageError::NotActivated => StoreError::NotActivated,
        platform_activation::ActivePackageError::DatabaseIdMismatch => {
            StoreError::DatabaseIdMismatch
        }
        platform_activation::ActivePackageError::PackageNotActive { active, candidate } => {
            StoreError::PackageNotActive { active, candidate }
        }
        platform_activation::ActivePackageError::PostureMismatch { recorded, declared } => {
            posture_mismatch(recorded, declared).expect("different postures")
        }
        platform_activation::ActivePackageError::Activation(error) => platform_error(error),
    })
}

async fn active_activation_in(
    client: &impl GenericClient,
) -> Result<Option<Activation>, StoreError> {
    platform_activation::active_activation(client, &activation_layout())
        .await
        .map_err(platform_error)
}

async fn deployed_policy_in(
    client: &impl GenericClient,
    active: Option<&Activation>,
) -> Result<Option<DeployedPolicy>, StoreError> {
    let exists: bool = client
        .query_one("SELECT to_regclass('scheduling_meta') IS NOT NULL", &[])
        .await?
        .get(0);
    if !exists {
        return Ok(None);
    }
    let row = client
        .query_one(
            "SELECT scheduling_id, policy_revision, policy_digest FROM scheduling_meta WHERE singleton",
            &[],
        )
        .await?;
    Ok(Some(DeployedPolicy {
        project_id: row.get(0),
        policy_revision: row.get(1),
        policy_digest: row.get(2),
        database_id: active.map_or_else(String::new, |active| active.database_id.clone()),
        package_digest: active.map_or_else(String::new, |active| active.package_digest.clone()),
    }))
}

/// The schema versions this database holds and the ones still pending. A
/// database no migration has touched holds none. A ledger a pre-1.0 release
/// left is refused by name here, before any caller reads another ledger.
pub(super) async fn schema_state_in(
    client: &impl GenericClient,
) -> Result<SchemaState, StoreError> {
    let state = platform_activation::schema_state(client, &activation_layout(), &SCHEMA_VERSIONS)
        .await
        .map_err(platform_error)?;
    refuse_pre_1_0_schema(&state.applied)?;
    Ok(SchemaState {
        applied: state.applied,
        pending: state.pending,
    })
}

/// Apply every pending schema version inside the caller's transaction, in
/// ledger order, and return the versions applied. The caller holds the
/// migration lock; nothing here commits.
pub(super) async fn apply_migrations_in(
    transaction: &deadpool_postgres::Transaction<'_>,
) -> Result<Vec<i64>, StoreError> {
    transaction
        .batch_execute(registry_platform_postgres::migration_lock_timeout_sql())
        .await?;
    transaction
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS scheduling_schema_migrations (\
             version bigint PRIMARY KEY CHECK (version > 0),\
             applied_at timestamptz NOT NULL);",
        )
        .await?;
    let state = schema_state_in(&**transaction).await?;
    state.check()?;
    for (version, sql) in SUPPORTED_MIGRATIONS
        .iter()
        .filter(|(version, _)| state.pending.contains(version))
    {
        transaction.batch_execute(sql).await?;
        let schema = current_schema_in(&**transaction).await?;
        registry_platform_hooks::delivery_schema::install(&**transaction, &schema).await?;
        transaction
            .execute(
                "INSERT INTO scheduling_schema_migrations(version,applied_at) VALUES($1,now()) ON CONFLICT(version) DO NOTHING",
                &[version],
            )
            .await?;
    }
    Ok(state.pending)
}

/// Give the runtime role what the service needs and nothing that writes a
/// ledger. Only `scheduling_*` tables, views, sequences, and functions and
/// the platform hook delivery objects Booking installs are granted, so an
/// object another application keeps in a shared schema such as `public`
/// stays out of the runtime's reach. The statements are
/// idempotent, so every split-mode apply reissues them and a table a later
/// migration adds is covered.
async fn grant_runtime_role(
    transaction: &deadpool_postgres::Transaction<'_>,
    runtime_role: &str,
) -> Result<(), StoreError> {
    let schema = current_schema_in(&**transaction).await?;
    let delivery = registry_platform_hooks::delivery_schema::object_names(&schema);
    platform_activation::grant_runtime_role(
        &**transaction,
        &activation_layout(),
        runtime_role,
        &delivery,
    )
    .await
    .map_err(platform_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_newer_schema_version_names_the_release_that_applied_it() {
        let state = SchemaState {
            applied: SCHEMA_VERSIONS.iter().copied().chain([299]).collect(),
            pending: Vec::new(),
        };
        assert!(matches!(
            state.check(),
            Err(StoreError::SchemaNewer { version: 299 })
        ));
        let damaged = SchemaState {
            applied: vec![200, 202],
            pending: Vec::new(),
        };
        assert!(matches!(
            damaged.check_against(&[200, 201, 203]),
            Err(StoreError::Corrupt)
        ));
    }

    #[test]
    fn the_baseline_is_version_200_and_later_versions_increase() {
        assert_eq!(SCHEMA_VERSIONS[0], 200);
        assert!(crate::store::versions_start_at_baseline_and_increase(
            &SCHEMA_VERSIONS
        ));
        assert!(crate::store::versions_start_at_baseline_and_increase(&[
            200, 201
        ]));
        assert!(!crate::store::versions_start_at_baseline_and_increase(&[1]));
        assert!(!crate::store::versions_start_at_baseline_and_increase(&[
            100
        ]));
        assert!(!crate::store::versions_start_at_baseline_and_increase(&[
            200, 200
        ]));
    }

    #[test]
    fn every_ledger_below_the_baseline_is_a_named_pre_1_0_refusal() {
        let beta_range: Vec<i64> = (1..=13).collect();
        for applied in [
            vec![1],
            vec![1, 2],
            beta_range,
            vec![19],
            vec![1, 100],
            vec![100],
        ] {
            let state = SchemaState {
                applied: applied.clone(),
                pending: Vec::new(),
            };
            let refusal = state
                .check()
                .expect_err("a pre-1.0 migration ledger is not an accepted baseline");
            assert!(matches!(
                &refusal,
                StoreError::Pre1_0Schema { versions } if versions == &applied
            ));
            let message = refusal.to_string();
            assert!(message.contains("pre-1.0 schema"), "{message}");
            assert!(message.contains("fresh database"), "{message}");
        }
        for applied in [vec![], vec![200], vec![200, 201]] {
            SchemaState {
                applied,
                pending: Vec::new(),
            }
            .check()
            .expect("an empty or current 1.0 ledger is accepted");
        }
    }

    #[test]
    fn supported_pending_migrations_preserve_fresh_and_current_schema_states() {
        for state in [
            SchemaState::default(),
            SchemaState {
                applied: vec![],
                pending: vec![200, 201, 202],
            },
            SchemaState {
                applied: vec![200],
                pending: vec![201, 202],
            },
            SchemaState {
                applied: vec![200, 201],
                pending: vec![202],
            },
            SchemaState {
                applied: vec![200, 201, 202],
                pending: vec![],
            },
        ] {
            state
                .check()
                .expect("a fresh or current schema is supported");
        }
    }

    #[test]
    fn unsupported_or_repeated_pending_migrations_are_refused_before_apply() {
        for state in [
            SchemaState {
                applied: vec![],
                pending: vec![199],
            },
            SchemaState {
                applied: vec![],
                pending: vec![203],
            },
            SchemaState {
                applied: vec![],
                pending: vec![200, 201, 202, 203],
            },
            SchemaState {
                applied: vec![],
                pending: vec![201, 200],
            },
            SchemaState {
                applied: vec![],
                pending: vec![200, 200],
            },
            SchemaState {
                applied: vec![200],
                pending: vec![200],
            },
        ] {
            assert!(
                matches!(state.check(), Err(StoreError::Corrupt)),
                "{state:?}"
            );
        }
    }

    #[test]
    fn a_pending_schema_names_plan_then_apply() {
        let message = StoreError::SchemaPending {
            pending: vec![8, 9],
        }
        .to_string();
        assert!(message.contains("pending versions 8, 9"), "{message}");
        assert!(
            message.contains(
                "`bookingctl plan --runtime-config FILE` then `bookingctl apply --runtime-config FILE`"
            ),
            "{message}"
        );
    }
}

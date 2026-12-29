// SPDX-License-Identifier: Apache-2.0
//! Transactional package activation and runtime-role enforcement.

use registry_platform_activation::{
    self as platform, Activation, DatabaseIdCheck, Layout, NewActivation, PlanKind, RoleMode,
    RoleObservation,
};
use registry_platform_audit::{AuditRequest, OperatorReference};
use registry_platform_config::Posture;
use serde::Serialize;
use serde_json::json;
use thiserror::Error;
use uuid::Uuid;

use crate::audit::NotificationsAudit;
use crate::store::{
    migrate_in, pre_1_0_schema_refusal, PostgresStore, StoreError, MIGRATIONS, MIGRATION_LOCK_KEY,
};

const MAX_BACKUPS: usize = 16;

pub(crate) fn layout() -> Layout {
    // Match the installed tables and the prefix used for runtime-role grants.
    Layout::new(
        "messaging",
        "messaging_activations",
        "messaging_schema_migrations",
        &[],
        false,
    )
    .expect("static Notifications activation identifiers")
}

pub(crate) fn platform_error(error: platform::Error) -> StoreError {
    match error {
        platform::Error::Database(error) => error.into(),
        platform::Error::UnsupportedPostgres => StoreError::UnsupportedPostgres,
        platform::Error::InvalidLayout | platform::Error::Corrupt => StoreError::SchemaVersion,
    }
}

fn known_schema_versions() -> Vec<i64> {
    MIGRATIONS.iter().map(|(version, _)| *version).collect()
}

fn schema_history_refusal(schema: &platform::SchemaState) -> Option<ActivationRefusal> {
    if let Some(refusal) = pre_1_0_schema_refusal(&schema.applied) {
        return Some(ActivationRefusal::new(
            RefusalCode::SchemaInvalid,
            "database",
            refusal.to_string(),
        ));
    }
    let known = known_schema_versions();
    let unexpected = schema
        .applied
        .iter()
        .enumerate()
        .find_map(|(index, version)| (known.get(index) != Some(version)).then_some(*version))?;
    if known.last().is_some_and(|latest| unexpected > *latest) {
        Some(ActivationRefusal::new(
            RefusalCode::SchemaNewer,
            "database",
            format!(
                "the database schema contains version {unexpected}, which is newer than this Notifications release"
            ),
        ))
    } else {
        Some(ActivationRefusal::new(
            RefusalCode::SchemaInvalid,
            "database",
            format!(
                "the database schema history is not an ordered prefix of this Notifications release at version {unexpected}"
            ),
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ActivationChange {
    None,
    Activate,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationPlan {
    pub package_digest: String,
    pub active_digest: Option<String>,
    pub change: ActivationChange,
    pub database_id: DatabaseIdCheck,
    pub plan_kind: PlanKind,
    pub pending_schema_versions: Vec<i64>,
    pub runtime_role_mode: Option<RoleMode>,
    pub grants_current: Option<bool>,
    pub refusals: Vec<ActivationRefusal>,
    /// Whether nothing here needs a person: true exactly when `change` is
    /// `none`. It is computed against this database and never taken from
    /// the caller.
    pub applies_unattended: bool,
    /// Why the plan needs a person; empty exactly when `applies_unattended`.
    pub unattended_reasons: Vec<UnattendedReason>,
}

/// One reason a plan needs a person. The path names the plan member that
/// shows the cause.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnattendedReason {
    pub code: &'static str,
    pub path: &'static str,
    pub message: &'static str,
}

/// Notifications classifies no change inside a package, so a plan applies
/// unattended only when there is nothing to apply. `change` is `none`
/// exactly when this list is empty. `active` is the active package's digest
/// and recorded role mode, and `role` the runtime role as the plan observed
/// it. An active package whose runtime role was not observed is never
/// current. `ledger_owner` is whether the runtime role owns the activation
/// ledger, as the migration role does.
fn unattended_reasons(
    active: Option<(&str, RoleMode)>,
    package_digest: &str,
    pending_schema_versions: &[i64],
    refusals: &[ActivationRefusal],
    role: Option<RoleObservation>,
    ledger_owner: bool,
) -> Vec<UnattendedReason> {
    let mut reasons = Vec::new();
    let mut reason = |code, path, message| {
        reasons.push(UnattendedReason {
            code,
            path,
            message,
        });
    };
    match active {
        None => reason(
            "notifications.unattended.initial-activation",
            "activeDigest",
            "the database has no active package; its first activation is a person's decision",
        ),
        Some((active, _)) if active != package_digest => reason(
            "notifications.unattended.package-changed",
            "packageDigest",
            "the package is not the active package; a changed template or access profile changes what is sent and who may send it",
        ),
        Some(_) => {}
    }
    if !pending_schema_versions.is_empty() {
        reason(
            "notifications.unattended.schema-migration-pending",
            "pendingSchemaVersions",
            "apply would run schema migrations, whose locks the plan does not assess",
        );
    }
    // Stale grants are listed as a refusal, but apply repairs them; they
    // have their own reason below.
    if refusals
        .iter()
        .any(|refusal| refusal.code != "notificationsctl.activation.grants-stale")
    {
        reason(
            "notifications.unattended.apply-refused",
            "refusals",
            "apply would refuse this package; read refusals",
        );
    }
    if let (Some((_, recorded)), Some(role)) = (active, role) {
        if role.mode != recorded {
            reason(
                "notifications.unattended.role-mode-change",
                "runtimeRoleMode",
                "apply would record an activation because the runtime role's mode differs from the one the active activation records",
            );
        }
    }
    // Apply treats a runtime role other than the ledger's owner as split. It
    // reissues the grants, then records the split-role mode or refuses the
    // authority the role keeps, so such a role observed single-role is never
    // nothing to apply.
    if role.is_some_and(|role| role.mode == RoleMode::Single) && !ledger_owner {
        reason(
            "notifications.unattended.runtime-role-authority",
            "runtimeRoleMode",
            "the runtime role can write the activation ledger but is not the migration role that owns it, so apply would reissue its grants, then record the split-role mode or refuse the authority it keeps",
        );
    }
    match role {
        None if active.is_some() => reason(
            "notifications.unattended.runtime-role-unobserved",
            "runtimeRoleMode",
            "the plan could not observe the runtime role, so it cannot show the role's mode and grants are current",
        ),
        Some(role) if !role.grants_current => reason(
            "notifications.unattended.grants-stale",
            "grantsCurrent",
            "apply would reissue the runtime role's grants",
        ),
        _ => {}
    }
    reasons
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationStatus {
    pub active: Option<Activation>,
    pub history: Vec<Activation>,
    pub schema_version: Option<i64>,
    pub runtime_role_mode: Option<RoleMode>,
    pub grants_current: Option<bool>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationApplied {
    pub activation: Activation,
    pub schema_versions_applied: Vec<i64>,
    pub recorded: bool,
}

platform::refusal_codes! {
    /// Every reason plan or apply refuses an activation.
    pub enum RefusalCode {
        SchemaInvalid = "notificationsctl.activation.schema-invalid",
        SchemaNewer = "notificationsctl.activation.schema-newer",
        InvalidReference = "notificationsctl.activation.invalid-reference",
        LedgerUnreadable = "notificationsctl.activation.ledger-unreadable",
        DatabaseIdMismatch = "notificationsctl.activation.database-id-mismatch",
        RoleModeWeakened = "notificationsctl.activation.role-mode-weakened",
        GrantsStale = "notificationsctl.activation.grants-stale",
        PostureMismatch = "platform.activation.posture-mismatch",
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationRefusal {
    pub code: &'static str,
    pub path: &'static str,
    pub message: String,
}

impl ActivationRefusal {
    fn new(code: RefusalCode, path: &'static str, message: impl Into<String>) -> Self {
        Self {
            code: code.as_str(),
            path,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApplyRequest {
    pub operator_reference: Option<String>,
    pub backup_references: Vec<String>,
}

/// Parse one `--operator-reference` value under the shared grammar,
/// preserving the accepted text unchanged.
pub fn parse_operator_reference(value: &str) -> Result<String, String> {
    OperatorReference::parse(value)
        .map(|reference| reference.as_str().to_owned())
        .map_err(|error| error.to_string())
}

impl ApplyRequest {
    fn validate(&self) -> Result<(), ActivationError> {
        let mut refusals = Vec::new();
        if let Some(value) = self.operator_reference.as_deref() {
            if let Err(error) = OperatorReference::parse(value) {
                refusals.push(ActivationRefusal::new(
                    RefusalCode::InvalidReference,
                    "arguments",
                    error.to_string(),
                ));
            }
        }
        if self.backup_references.len() > MAX_BACKUPS
            || self
                .backup_references
                .iter()
                .any(|value| !valid_backup_text(value))
        {
            refusals.push(ActivationRefusal::new(
                RefusalCode::InvalidReference,
                "arguments",
                "backup references must be non-empty, free of control characters, at most 256 bytes, with at most 16 backups",
            ));
        }
        if refusals.is_empty() {
            Ok(())
        } else {
            Err(ActivationError::Refused(refusals))
        }
    }
}

#[derive(Debug, Error)]
pub enum ActivationError {
    #[error("{message}")]
    PostureMismatch {
        message: &'static str,
        action: &'static str,
    },
    #[error("the Notifications package activation was refused")]
    Refused(Vec<ActivationRefusal>),
    #[error("package {package_digest} is active as activation {activation_id}, but its audit response was not accepted; restore the audit destination and confirm with `notificationsctl status --runtime-config FILE`")]
    AppliedUnaudited {
        activation_id: Uuid,
        package_digest: String,
    },
    #[error("the Notifications activation outcome is unknown; confirm activation {activation_id} with `notificationsctl status --runtime-config FILE`")]
    OutcomeUnknown { activation_id: Uuid },
    #[error("the Notifications database has no active package; run `notificationsctl plan --runtime-config FILE` then `notificationsctl apply --runtime-config FILE`")]
    NotActivated,
    #[error("identity.databaseId does not match the database activation ledger")]
    DatabaseIdMismatch,
    #[error("the configured package is not active; run `notificationsctl plan --runtime-config FILE` then `notificationsctl apply --runtime-config FILE`")]
    PackageNotActive,
    #[error("the runtime credential has gained authority over the activation boundary; restore the split-role boundary, then apply again")]
    RoleModeWeakened,
    #[error("the runtime credential is missing required grants; run `notificationsctl apply --runtime-config FILE` with the migration credential")]
    GrantsStale,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the Notifications activation audit failed: {0}")]
    Audit(String),
}

impl From<tokio_postgres::Error> for ActivationError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Store(StoreError::Query(error))
    }
}

/// The shared code used when the database and process postures differ.
pub const POSTURE_MISMATCH: &str = RefusalCode::PostureMismatch.as_str();

pub fn posture_mismatch(recorded: Posture, declared: Posture) -> Option<ActivationError> {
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
    Some(ActivationError::PostureMismatch { message, action })
}

pub async fn plan(
    store: &PostgresStore,
    database_id: &str,
    package_digest: &str,
    posture: Posture,
) -> Result<ActivationPlan, ActivationError> {
    let mut client = store.client().await?;
    // One snapshot, so an apply that commits while the plan runs cannot
    // change the ledger, the schema, and the runtime role between reads.
    let tx = client
        .build_transaction()
        .read_only(true)
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .start()
        .await?;
    if platform::unreadable_ledger(&*tx, &layout())
        .await
        .map_err(platform_error)?
        .is_some()
    {
        return Err(ActivationError::Refused(vec![ActivationRefusal::new(
            RefusalCode::LedgerUnreadable,
            "database.runtimeUrlRef",
            "the runtime credential cannot read the activation ledger; run notificationsctl apply with the migration credential",
        )]));
    }
    let schema = platform::schema_state(&*tx, &layout(), &known_schema_versions())
        .await
        .map_err(platform_error)?;
    let active = platform::active_activation(&*tx, &layout())
        .await
        .map_err(platform_error)?;
    if let Some(error) = active
        .as_ref()
        .and_then(|active| posture_mismatch(active.posture, posture))
    {
        return Err(error);
    }
    let observation = platform::observe_role(&*tx, &layout(), None, &[])
        .await
        .map_err(platform_error)?;
    let database_id_check = platform::database_id_check(active.as_ref(), database_id);
    let mut refusals = Vec::new();
    if database_id_check == DatabaseIdCheck::Differs {
        refusals.push(ActivationRefusal::new(
            RefusalCode::DatabaseIdMismatch,
            "identity.databaseId",
            "the database belongs to another deployment",
        ));
    }
    if let Some(refusal) = schema_history_refusal(&schema) {
        refusals.push(refusal);
    }
    // Apply refuses a split runtime role that can reach the ledger through
    // code that runs as the migration role, whatever mode the ledger
    // records. Before the first apply the ledger names no migration role,
    // so the check starts once the runtime role is observed against it.
    let mut stray = Vec::new();
    let mut ledger_owner = true;
    if observation.is_some() {
        // Apply treats a runtime role that is not the migration role, the
        // ledger's owner, as split, a member of it or a superuser alike.
        ledger_owner = platform::owns_ledger(&*tx, &layout())
            .await
            .map_err(platform_error)?;
        stray = platform::stray_authority(&*tx, &layout(), None)
            .await
            .map_err(platform_error)?;
    }
    if !stray.is_empty() {
        refusals.push(ActivationRefusal::new(
            RefusalCode::RoleModeWeakened,
            "database.runtimeUrlRef",
            format!(
                "the runtime role has migration authority; apply these corrections first: {}",
                stray.join("; ")
            ),
        ));
    }
    if let (Some(active), Some(role)) = (&active, observation) {
        if active.role_mode == RoleMode::Split && role.mode == RoleMode::Single {
            if stray.is_empty() {
                refusals.push(ActivationRefusal::new(
                    RefusalCode::RoleModeWeakened,
                    "database.runtimeUrlRef",
                    "the runtime credential gained authority over the activation boundary; restore split-role ownership and apply again",
                ));
            }
        } else if role.mode == RoleMode::Split && !role.grants_current {
            refusals.push(ActivationRefusal::new(
                RefusalCode::GrantsStale,
                "database.runtimeUrlRef",
                "the runtime credential is missing required grants; apply the package again",
            ));
        }
    }
    let active_digest = active.as_ref().map(|row| row.package_digest.clone());
    let grants_current = observation.map(|role| role.grants_current);
    let unattended_reasons = unattended_reasons(
        active
            .as_ref()
            .map(|row| (row.package_digest.as_str(), row.role_mode)),
        package_digest,
        &schema.pending,
        &refusals,
        observation,
        ledger_owner,
    );
    let change = if unattended_reasons.is_empty() {
        ActivationChange::None
    } else {
        ActivationChange::Activate
    };
    let result = ActivationPlan {
        package_digest: package_digest.to_owned(),
        active_digest,
        change,
        database_id: database_id_check,
        plan_kind: if active.is_some() {
            PlanKind::Successor
        } else {
            PlanKind::Initial
        },
        pending_schema_versions: schema.pending,
        runtime_role_mode: observation.map(|role| role.mode),
        grants_current,
        refusals,
        applies_unattended: unattended_reasons.is_empty(),
        unattended_reasons,
    };
    tx.commit().await?;
    Ok(result)
}

pub async fn status(store: &PostgresStore) -> Result<ActivationStatus, ActivationError> {
    let mut client = store.client().await?;
    let tx = client.build_transaction().read_only(true).start().await?;
    if platform::unreadable_ledger(&*tx, &layout())
        .await
        .map_err(platform_error)?
        .is_some()
    {
        return Err(ActivationError::Refused(vec![ActivationRefusal::new(
            RefusalCode::LedgerUnreadable,
            "database.runtimeUrlRef",
            "the runtime credential cannot read the activation ledger; run notificationsctl apply with the migration credential",
        )]));
    }
    let schema = platform::schema_state(&*tx, &layout(), &known_schema_versions())
        .await
        .map_err(platform_error)?;
    let history = platform::activation_history(&*tx, &layout())
        .await
        .map_err(platform_error)?;
    let active = history.last().cloned();
    let observation = platform::observe_role(&*tx, &layout(), None, &[])
        .await
        .map_err(platform_error)?;
    let result = ActivationStatus {
        active,
        history,
        schema_version: schema.current(),
        runtime_role_mode: observation.map(|role| role.mode),
        grants_current: observation.map(|role| role.grants_current),
    };
    tx.commit().await?;
    Ok(result)
}

pub async fn apply(
    migration: &PostgresStore,
    runtime_role: &str,
    database_id: &str,
    package_digest: &str,
    request: &ApplyRequest,
    audit: &NotificationsAudit,
    posture: Posture,
) -> Result<ActivationApplied, ActivationError> {
    request.validate()?;
    let activation_id = Uuid::new_v4();
    let mut audit_request = audit
        .begin(json!({
            "event": "notifications.package.activation.requested",
            "packageDigest": package_digest,
            "activationId": activation_id,
        }))
        .await
        .map_err(|error| ActivationError::Audit(error.to_string()))?;
    let mut client = migration.client().await?;
    let tx = client.transaction().await?;
    tx.query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
        .await?;
    let schema = platform::schema_state(&*tx, &layout(), &known_schema_versions())
        .await
        .map_err(platform_error)?;
    if let Some(refusal) = schema_history_refusal(&schema) {
        let refusals = vec![refusal];
        drop(tx);
        respond_refused(&mut audit_request, activation_id, package_digest, &refusals).await?;
        return Err(ActivationError::Refused(refusals));
    }
    let migration_role: String = tx.query_one("SELECT current_user::text", &[]).await?.get(0);
    let split = migration_role != runtime_role;
    let current_active = platform::active_activation(&*tx, &layout())
        .await
        .map_err(platform_error)?;
    if let Some(error @ ActivationError::PostureMismatch { message, .. }) = current_active
        .as_ref()
        .and_then(|active| posture_mismatch(active.posture, posture))
    {
        let refusal = ActivationRefusal::new(RefusalCode::PostureMismatch, "database", message);
        drop(tx);
        respond_refused(
            &mut audit_request,
            activation_id,
            package_digest,
            &[refusal],
        )
        .await?;
        return Err(error);
    }
    if platform::database_id_check(current_active.as_ref(), database_id) == DatabaseIdCheck::Differs
    {
        let refusals = vec![ActivationRefusal::new(
            RefusalCode::DatabaseIdMismatch,
            "identity.databaseId",
            "the database belongs to another deployment",
        )];
        drop(tx);
        respond_refused(&mut audit_request, activation_id, package_digest, &refusals).await?;
        return Err(ActivationError::Refused(refusals));
    }
    if split {
        let stray = platform::stray_authority(&*tx, &layout(), Some(runtime_role))
            .await
            .map_err(platform_error)?;
        if !stray.is_empty() {
            let refusals = vec![ActivationRefusal::new(
                RefusalCode::RoleModeWeakened,
                "database.runtimeUrlRef",
                format!(
                    "the runtime role has migration authority; apply these corrections first: {}",
                    stray.join("; ")
                ),
            )];
            drop(tx);
            respond_refused(&mut audit_request, activation_id, package_digest, &refusals).await?;
            return Err(ActivationError::Refused(refusals));
        }
    }
    let schema_versions_applied = migrate_in(&tx).await?;
    // Observed before granting: a reapply that restores stale grants is a
    // change, recorded as a new activation like any other.
    let grants_were_current = !split
        || platform::observe_role(&*tx, &layout(), Some(runtime_role), &[])
            .await
            .map_err(platform_error)?
            .is_some_and(|role| role.grants_current);
    let (role_mode, grants_current, readable) = if split {
        platform::grant_runtime_role(&*tx, &layout(), runtime_role, &[])
            .await
            .map_err(platform_error)?;
        platform::observe_role(&*tx, &layout(), Some(runtime_role), &[])
            .await
            .map_err(platform_error)?
            .map_or((RoleMode::Single, false, false), |role| {
                (role.mode, role.grants_current, role.readable)
            })
    } else {
        (RoleMode::Single, true, true)
    };
    if role_mode == RoleMode::Single && split || !grants_current || !readable {
        let refusals = vec![ActivationRefusal::new(
            RefusalCode::RoleModeWeakened,
            "database.runtimeUrlRef",
            "the runtime role retains activation authority or lacks the complete runtime grants",
        )];
        drop(tx);
        respond_refused(&mut audit_request, activation_id, package_digest, &refusals).await?;
        return Err(ActivationError::Refused(refusals));
    }
    if schema_versions_applied.is_empty()
        && grants_were_current
        && current_active.as_ref().is_some_and(|active| {
            active.package_digest == package_digest
                && active.database_id == database_id
                && active.role_mode == role_mode
        })
    {
        let activation = current_active.expect("checked as present");
        tx.commit().await?;
        audit_request
            .respond(json!({
                "event": "notifications.package.activation.finished",
                "activationId": activation_id,
                "activeActivationId": activation.activation_id,
                "packageDigest": activation.package_digest,
                "planKind": activation.plan_kind.as_str(),
                "roleMode": activation.role_mode.as_str(),
                "applied": false,
                "outcome": "unchanged",
            }))
            .await
            .map_err(|_| ActivationError::AppliedUnaudited {
                activation_id: activation.activation_id,
                package_digest: package_digest.to_owned(),
            })?;
        return Ok(ActivationApplied {
            activation,
            schema_versions_applied,
            recorded: false,
        });
    }
    let operator_reference_hash = request
        .operator_reference
        .as_deref()
        .map(|value| audit.activation_reference(activation_id, value))
        .transpose()
        .map_err(|error| ActivationError::Audit(error.to_string()))?;
    let activation = platform::append_activation(
        &*tx,
        &layout(),
        &NewActivation {
            activation_id,
            package_digest,
            database_id,
            operator_reference_hash: operator_reference_hash.as_deref(),
            backup_references: &request.backup_references,
            role_mode,
            posture,
            runtime_role: None,
        },
    )
    .await
    .map_err(platform_error)?;
    if let Err(_commit_error) = tx.commit().await {
        let recorded = match migration.client().await {
            Ok(readback) => platform::activation_recorded(&**readback, &layout(), activation_id)
                .await
                .ok(),
            Err(_) => None,
        };
        if recorded != Some(true) {
            return Err(ActivationError::OutcomeUnknown { activation_id });
        }
    }
    audit_request
        .respond(json!({
            "event": "notifications.package.activation.finished",
            "activationId": activation.activation_id,
            "packageDigest": activation.package_digest,
            "predecessorPackageDigest": activation.predecessor_package_digest,
            "planKind": activation.plan_kind.as_str(),
            "roleMode": activation.role_mode.as_str(),
            "operatorReferenceHash": activation.operator_reference_hash,
            "schemaVersionsApplied": schema_versions_applied,
            "applied": true,
            "outcome": "applied",
        }))
        .await
        .map_err(|_| ActivationError::AppliedUnaudited {
            activation_id,
            package_digest: package_digest.to_owned(),
        })?;
    Ok(ActivationApplied {
        activation,
        schema_versions_applied,
        recorded: true,
    })
}

pub async fn check_runtime(
    store: &PostgresStore,
    database_id: &str,
    package_digest: &str,
    posture: Posture,
) -> Result<Activation, ActivationError> {
    store.ready().await?;
    let client = store.client().await?;
    let active =
        platform::check_active_package(&**client, &layout(), database_id, package_digest, posture)
            .await
            .map_err(|error| match error {
                platform::ActivePackageError::NotActivated => ActivationError::NotActivated,
                platform::ActivePackageError::DatabaseIdMismatch => {
                    ActivationError::DatabaseIdMismatch
                }
                platform::ActivePackageError::PackageNotActive { .. } => {
                    ActivationError::PackageNotActive
                }
                platform::ActivePackageError::PostureMismatch { recorded, declared } => {
                    posture_mismatch(recorded, declared).expect("different postures")
                }
                platform::ActivePackageError::Activation(error) => {
                    ActivationError::Store(platform_error(error))
                }
            })?;
    let role = platform::observe_role(&**client, &layout(), None, &[])
        .await
        .map_err(platform_error)?
        .ok_or(ActivationError::GrantsStale)?;
    if active.role_mode == RoleMode::Split && role.mode != RoleMode::Split {
        return Err(ActivationError::RoleModeWeakened);
    }
    if role.mode == RoleMode::Split && (!role.grants_current || !role.readable) {
        return Err(ActivationError::GrantsStale);
    }
    Ok(active)
}

async fn respond_refused(
    audit_request: &mut AuditRequest,
    activation_id: Uuid,
    package_digest: &str,
    refusals: &[ActivationRefusal],
) -> Result<(), ActivationError> {
    audit_request
        .respond(json!({
            "event": "notifications.package.activation.finished",
            "activationId": activation_id,
            "packageDigest": package_digest,
            "outcome": "refused",
            "refusals": refusals.iter().map(|refusal| refusal.code).collect::<Vec<_>>(),
        }))
        .await
        .map_err(|error| ActivationError::Audit(error.to_string()))
}

fn valid_backup_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use std::io;

    use registry_platform_audit::{
        operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS, AuditProfile, AuditWriter,
        InvalidOperatorReference,
    };
    use zeroize::Zeroizing;

    use super::{
        platform, schema_history_refusal, ActivationError, ApplyRequest, Posture, Uuid, MAX_BACKUPS,
    };
    use crate::audit::NotificationsAudit;

    fn spaced_backup() -> String {
        let value = format!("snapshot {}", "x".repeat(256 - 9));
        assert_eq!(value.len(), 256);
        value
    }

    fn apply_req(operator: Option<&str>, backups: Vec<String>) -> ApplyRequest {
        ApplyRequest {
            operator_reference: operator.map(str::to_owned),
            backup_references: backups,
        }
    }

    fn assert_invalid_ref(
        case: &str,
        result: Result<(), ActivationError>,
        expect_operator_guidance: bool,
        leak: Option<&str>,
    ) {
        let Err(ActivationError::Refused(refusals)) = result else {
            panic!("expected refusal: {case}");
        };
        let [refusal] = refusals.as_slice() else {
            panic!("expected one refusal: {case}");
        };
        let guidance = InvalidOperatorReference.to_string();
        assert!(
            refusal.code == "notificationsctl.activation.invalid-reference"
                && !refusal.path.is_empty()
                && refusal.message.contains(&guidance) == expect_operator_guidance
                && leak.is_none_or(|token| !refusal.message.contains(token)),
            "{case}"
        );
    }

    fn schema(applied: &[i64]) -> platform::SchemaState {
        platform::SchemaState {
            applied: applied.to_vec(),
            pending: Vec::new(),
        }
    }

    #[test]
    fn schema_history_accepts_every_known_prefix() {
        for applied in [&[][..], &[100][..]] {
            assert!(schema_history_refusal(&schema(applied)).is_none());
        }
    }

    #[test]
    fn schema_history_names_pre_1_0_fresh_install_recovery() {
        let beta_range: Vec<i64> = (1..=13).collect();
        for applied in [
            &[1][..],
            &[1, 2][..],
            &beta_range[..],
            &[19][..],
            &[19, 200][..],
        ] {
            let refusal =
                schema_history_refusal(&schema(applied)).expect("a pre-1.0 schema refuses");
            assert_eq!(refusal.code, "notificationsctl.activation.schema-invalid");
            assert!(
                refusal.message.contains("pre-1.0 schema"),
                "{}",
                refusal.message
            );
            assert!(
                refusal.message.contains("fresh database"),
                "{}",
                refusal.message
            );
        }
    }

    #[test]
    fn schema_history_names_a_newer_version() {
        let newer = schema_history_refusal(&schema(&[100, 199])).expect("a newer version");
        assert_eq!(newer.code, "notificationsctl.activation.schema-newer");
        assert!(newer.message.contains("version 199"));
    }

    /// Nothing to apply is the only plan that needs no person, and every
    /// other plan names each of its causes.
    #[test]
    fn a_plan_applies_unattended_only_when_nothing_is_pending() {
        use super::{
            unattended_reasons, ActivationRefusal, RefusalCode, RoleMode, RoleObservation,
        };
        let codes = |active: Option<&str>,
                     pending: &[i64],
                     refusals: &[ActivationRefusal],
                     grants: Option<bool>| {
            let role = grants.map(|grants_current| RoleObservation {
                mode: RoleMode::Split,
                grants_current,
                readable: true,
            });
            unattended_reasons(
                active.map(|digest| (digest, RoleMode::Split)),
                "sha256:a",
                pending,
                refusals,
                role,
                true,
            )
            .into_iter()
            .map(|reason| reason.code)
            .collect::<Vec<_>>()
        };
        assert!(codes(Some("sha256:a"), &[], &[], Some(true)).is_empty());
        // An active package whose runtime role the plan could not observe
        // is not recognised as current.
        assert_eq!(
            codes(Some("sha256:a"), &[], &[], None),
            ["notifications.unattended.runtime-role-unobserved"]
        );
        assert_eq!(
            codes(None, &[100], &[], None),
            [
                "notifications.unattended.initial-activation",
                "notifications.unattended.schema-migration-pending"
            ]
        );
        assert_eq!(
            codes(Some("sha256:b"), &[], &[], Some(true)),
            ["notifications.unattended.package-changed"]
        );
        let refusal = ActivationRefusal::new(
            RefusalCode::DatabaseIdMismatch,
            "identity.databaseId",
            "another deployment",
        );
        assert_eq!(
            codes(Some("sha256:a"), &[], &[refusal], Some(false)),
            [
                "notifications.unattended.apply-refused",
                "notifications.unattended.grants-stale"
            ]
        );
        let stale = ActivationRefusal::new(
            RefusalCode::GrantsStale,
            "database.runtimeUrlRef",
            "apply the package again",
        );
        assert_eq!(
            codes(Some("sha256:a"), &[], &[stale], Some(false)),
            ["notifications.unattended.grants-stale"]
        );
        // A runtime role whose mode differs from the recorded one is a
        // change apply records, even with every grant current.
        let moved = unattended_reasons(
            Some(("sha256:a", RoleMode::Single)),
            "sha256:a",
            &[],
            &[],
            Some(RoleObservation {
                mode: RoleMode::Split,
                grants_current: true,
                readable: true,
            }),
            true,
        );
        assert_eq!(
            moved
                .iter()
                .map(|reason| (reason.code, reason.path))
                .collect::<Vec<_>>(),
            [(
                "notifications.unattended.role-mode-change",
                "runtimeRoleMode"
            )]
        );
        // A single-role runtime role is current only as the ledger's owner.
        // Apply treats any other role as split.
        let single = |ledger_owner| {
            unattended_reasons(
                Some(("sha256:a", RoleMode::Single)),
                "sha256:a",
                &[],
                &[],
                Some(RoleObservation {
                    mode: RoleMode::Single,
                    grants_current: true,
                    readable: true,
                }),
                ledger_owner,
            )
            .into_iter()
            .map(|reason| reason.code)
            .collect::<Vec<_>>()
        };
        assert!(single(true).is_empty());
        assert_eq!(
            single(false),
            ["notifications.unattended.runtime-role-authority"]
        );
    }

    #[test]
    fn apply_request_validates_operator_reference_with_shared_grammar() {
        let max_op = format!(
            "A.b_c:d/e#f-{}",
            "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - 12)
        );
        assert_eq!(max_op.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS);
        for (case, value) in [
            ("absent", None),
            ("1-lower", Some("a")),
            ("1-digit", Some("7")),
            ("1-upper", Some("Z")),
            ("mixed-case-punctuation", Some("A.b_c:d/e#f-g")),
            ("64-char", Some(max_op.as_str())),
        ] {
            let request = apply_req(value, Vec::new());
            assert!(
                request.validate().is_ok() && request.operator_reference.as_deref() == value,
                "{case}"
            );
        }

        let backup = spaced_backup();
        let too_long = format!("A{}", "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS));
        assert_eq!(too_long.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS + 1);
        let canary = "op-canary-9f2a1d";
        let spaced = format!("change {canary}");
        let refuse = |case: &str, value: &str| {
            let trimmed = value.trim();
            let leak = value
                .contains(canary)
                .then_some(canary)
                .or_else(|| (!trimmed.is_empty()).then_some(trimmed));
            assert_invalid_ref(
                case,
                apply_req(Some(value), vec![backup.clone()]).validate(),
                true,
                leak,
            );
        };
        for mark in ['.', '_', ':', '/', '#', '-'] {
            refuse(&format!("lead-{mark}"), &format!("{mark}CHG-42"));
        }
        for (case, value) in [
            ("blank", ""),
            ("65-char", too_long.as_str()),
            ("internal-space", spaced.as_str()),
            ("lead-space", " CHG-42"),
            ("trail-space", "CHG-42 "),
            ("lead-tab", "\tCHG-42"),
            ("trail-tab", "CHG-42\t"),
            ("newline", "change\n42"),
            ("cr", "CHG-42\r"),
            ("nul", "CHG\u{0}42"),
            ("non-ascii-trail", "CHG-é"),
            ("non-ascii-lead", "Ö1"),
            ("non-ascii-zwsp", "CHG-42\u{200b}"),
            ("disallowed-punct", "CHG@42"),
        ] {
            refuse(case, value);
        }
    }

    #[test]
    fn apply_request_validates_backups_independently_of_operator_reference() {
        let (backup, op) = (spaced_backup(), Some("OPS-1042"));
        for (case, operator, count, text) in [
            ("spaced-256-no-op", None, 1, backup.as_str()),
            ("spaced-256-with-op", op, 1, backup.as_str()),
            ("non-ascii-punct", op, 1, "snapshot @ backup-é 1"),
            ("max-16", op, MAX_BACKUPS, backup.as_str()),
        ] {
            let req = apply_req(operator, vec![text.to_owned(); count]);
            assert!(req.validate().is_ok(), "{case}");
        }

        let too_long = "x".repeat(257);
        let canary = "backup-canary-4b1c";
        let control = format!("{canary}\nline");
        for (case, count, text) in [
            ("blank-backup", 1, ""),
            ("257-byte-backup", 1, too_long.as_str()),
            ("control-newline-backup", 1, control.as_str()),
            ("control-nul-backup", 1, "snap\u{0}1"),
            ("17-backups", MAX_BACKUPS + 1, "snapshot 1"),
        ] {
            let leak = text
                .contains(canary)
                .then_some(canary)
                .or_else(|| (!text.is_empty()).then_some(text));
            let res = apply_req(Some("OPS-1042"), vec![text.to_owned(); count]).validate();
            assert_invalid_ref(case, res, false, leak);
        }
    }

    #[test]
    fn activation_operator_reference_preserves_keyed_activation_scoped_hash() {
        let profile =
            AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![7u8; 32])).unwrap();
        let keys = profile.key_hasher();
        let audit = NotificationsAudit::new(
            AuditWriter::from_line_sink(Box::new(io::sink()), Posture::Production),
            keys.clone(),
        );
        let (first, second) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let value = "Ops.2026_12:inc/1#42-A";
        let hashed = audit.activation_reference(first, value).unwrap();
        let expected = keys
            .audit_reference_hash(
                "messaging-activation-reference-v1",
                &first.to_string(),
                value,
            )
            .unwrap();
        assert_eq!(hashed, expected);
        assert!(hashed.starts_with("hmac-sha256:") && !hashed.contains(value));
        assert_ne!(hashed, audit.activation_reference(second, value).unwrap());
        assert_ne!(
            hashed,
            audit
                .activation_reference(first, &value.to_ascii_lowercase())
                .unwrap()
        );
    }
}

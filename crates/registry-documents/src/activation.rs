// SPDX-License-Identifier: Apache-2.0
//! Transactional package activation and runtime-role enforcement.
//!
//! `documentsctl apply` applies the schema over the migration credential
//! and records the deployed package in the `documents_activations` ledger,
//! inside one transaction under the migration lock. `serve` and every
//! operator command that touches documents refuse a database whose newest
//! ledger row does not name the deployed package and this deployment's
//! `identity.databaseId`.

use registry_platform_activation::{
    self as platform, Activation, DatabaseIdCheck, Layout, NewActivation, PlanKind, RoleMode,
};
use registry_platform_audit::AuditRequest;
use serde::Serialize;
use serde_json::json;
use thiserror::Error;
use uuid::Uuid;

use registry_platform_config::Posture;

use crate::audit::{DocumentsAudit, PACKAGE_ACTIVATION_EVENT};
use crate::erasure::held_condition;
use crate::package::LoadedPackage;
use crate::store::{migrate_in, PostgresStore, StoreError, MIGRATIONS, MIGRATION_LOCK_KEY};

const MAX_BACKUPS: usize = 16;

pub(crate) fn layout() -> Layout {
    Layout::new(
        "documents",
        "documents_activations",
        "documents_schema_migrations",
        &[],
        false,
    )
    .expect("static Document Store activation identifiers")
}

/// The platform hook delivery objects the schema carries beside the
/// `documents_*` relations. The runtime role is granted, and its grants are
/// observed, over these exactly as over the Document Store's own tables.
/// A connection that resolves no schema is refused by name: the objects
/// live in the schema apply ran in, and there is none to name them in.
async fn delivery_objects(
    client: &impl tokio_postgres::GenericClient,
) -> Result<Vec<String>, StoreError> {
    let schema: Option<String> = client
        .query_one("SELECT current_schema()", &[])
        .await?
        .try_get(0)?;
    let schema = schema.ok_or(StoreError::SchemaUnresolved)?;
    Ok(registry_platform_hooks::delivery_schema::object_names(
        &schema,
    ))
}

/// Observe the connection's own role, or `role`, over the activation
/// boundary and every delivery object. `None` before the first apply: there
/// is no ledger and no delivery object to observe yet, and a runtime role
/// provisioned with nothing but `CONNECT` resolves no schema until apply
/// grants it one.
async fn observe(
    client: &impl tokio_postgres::GenericClient,
    role: Option<&str>,
) -> Result<Option<platform::RoleObservation>, StoreError> {
    if !platform::relation_exists(client, layout().ledger_relation())
        .await
        .map_err(platform_error)?
    {
        return Ok(None);
    }
    platform::observe_role(client, &layout(), role, &delivery_objects(client).await?)
        .await
        .map_err(platform_error)
}

fn platform_error(error: platform::Error) -> StoreError {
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
    let known = known_schema_versions();
    let unexpected = schema
        .applied
        .iter()
        .enumerate()
        .find_map(|(index, version)| (known.get(index) != Some(version)).then_some(*version))?;
    if known.last().is_some_and(|latest| unexpected > *latest) {
        Some(ActivationRefusal::new(
            RefusalCode::SchemaNewer,
            "/database",
            format!(
                "the database schema contains version {unexpected}, which is newer than this Document Store release"
            ),
        ))
    } else {
        Some(ActivationRefusal::new(
            RefusalCode::SchemaInvalid,
            "/database",
            format!(
                "the database schema history is not an ordered prefix of this Document Store release at version {unexpected}"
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
    /// What an operator should know that does not refuse the package.
    pub warnings: Vec<ActivationRefusal>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationStatus {
    pub active: Option<Activation>,
    pub history: Vec<Activation>,
    pub schema_version: Option<i64>,
    pub runtime_role_mode: Option<RoleMode>,
    pub grants_current: Option<bool>,
    pub findings: Vec<ActivationRefusal>,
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
        SchemaNewer = "documentsctl.activation.schema-newer",
        SchemaInvalid = "documentsctl.activation.schema-invalid",
        PostureMismatch = "platform.activation.posture-mismatch",
        RoleModeWeakened = "documentsctl.activation.role-mode-weakened",
        PolicyUndeclared = "documentsctl.activation.policy-undeclared",
        LedgerUnreadable = "documentsctl.activation.ledger-unreadable",
        DatabaseIdMismatch = "documentsctl.activation.database-id-mismatch",
        GrantsStale = "documentsctl.activation.grants-stale",
        InvalidReference = "documentsctl.activation.invalid-reference",
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationRefusal {
    pub code: &'static str,
    pub path: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_action: Option<&'static str>,
}

impl ActivationRefusal {
    fn new(code: RefusalCode, path: &'static str, message: impl Into<String>) -> Self {
        Self {
            code: code.as_str(),
            path,
            message: message.into(),
            suggested_action: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApplyRequest {
    pub operator_reference: Option<String>,
    pub backup_references: Vec<String>,
}

#[derive(Debug, Error)]
pub enum ActivationError {
    #[error("the Document Store package activation was refused")]
    Refused(Vec<ActivationRefusal>),
    #[error("package {package_digest} is active as activation {activation_id}, but its audit response was not accepted; restore the audit destination and confirm with `documentsctl status --runtime-config FILE`")]
    AppliedUnaudited {
        activation_id: Uuid,
        package_digest: String,
    },
    #[error("the Document Store activation outcome is unknown; confirm activation {activation_id} with `documentsctl status --runtime-config FILE`")]
    OutcomeUnknown { activation_id: Uuid },
    #[error("the Document Store database has no active package; run `documentsctl plan --runtime-config FILE` then `documentsctl apply --runtime-config FILE`")]
    NotActivated,
    #[error("identity.databaseId does not match the database activation ledger")]
    DatabaseIdMismatch,
    #[error("the configured package is not active; run `documentsctl plan --runtime-config FILE` then `documentsctl apply --runtime-config FILE`")]
    PackageNotActive,
    #[error("platform.activation.posture-mismatch: {message} {action}")]
    PostureMismatch {
        message: &'static str,
        action: &'static str,
    },
    #[error("the runtime credential has gained authority over the activation boundary; restore the split-role boundary, then apply again")]
    RoleModeWeakened,
    #[error("the runtime credential is missing required grants; run `documentsctl apply --runtime-config FILE` with the migration credential")]
    GrantsStale,
    /// The runtime role cannot use the schema the activation ledger is in,
    /// or cannot read the ledger, so whether a package is active is
    /// unknown rather than absent.
    #[error("the runtime credential cannot read the activation ledger: its role lacks usage on the schema or read access to the ledger; restore the runtime role's grants by running `documentsctl apply --runtime-config FILE` with the migration credential")]
    LedgerUnreadable,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("the Document Store activation audit failed: {0}")]
    Audit(String),
}

impl ActivationError {
    /// The code of a refusal that names the database's activation state, the
    /// same `documentsctl` reports for it; `None` for an activation step that
    /// failed rather than was refused.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NotActivated => Some("documentsctl.activation.not-activated"),
            Self::DatabaseIdMismatch => Some("documentsctl.activation.database-id-mismatch"),
            Self::PostureMismatch { .. } => Some("platform.activation.posture-mismatch"),
            Self::PackageNotActive => Some("documentsctl.activation.package-not-active"),
            Self::RoleModeWeakened => Some("documentsctl.activation.role-mode-weakened"),
            Self::GrantsStale => Some("documentsctl.activation.grants-stale"),
            Self::LedgerUnreadable => Some("documentsctl.activation.ledger-unreadable"),
            Self::Refused(_)
            | Self::AppliedUnaudited { .. }
            | Self::OutcomeUnknown { .. }
            | Self::Store(_)
            | Self::Audit(_) => None,
        }
    }
}

impl From<tokio_postgres::Error> for ActivationError {
    fn from(error: tokio_postgres::Error) -> Self {
        Self::Store(StoreError::Query(error))
    }
}

fn posture_mismatch(recorded: Posture, declared: Posture) -> Option<ActivationError> {
    let (message, action) = match (recorded, declared) {
        (Posture::Production, Posture::Development) => (
            "this database was activated in the production posture; a development process never opens it",
            "Start it as production. To develop, use a fresh database: a fresh apply is the way.",
        ),
        (Posture::Development, Posture::Production) => (
            "this database was activated in the development posture; development data and settings are never promoted in place",
            "Create a fresh database and apply the package as production: a fresh apply is the way.",
        ),
        _ => return None,
    };
    Some(ActivationError::PostureMismatch { message, action })
}

fn posture_finding(active: &Activation, declared: Posture) -> Option<ActivationRefusal> {
    let ActivationError::PostureMismatch { message, action } =
        posture_mismatch(active.posture, declared)?
    else {
        unreachable!("posture_mismatch returns only posture errors");
    };
    let mut finding = ActivationRefusal::new(
        RefusalCode::PostureMismatch,
        "/database/runtimeUrlRef",
        message,
    );
    finding.suggested_action = Some(action);
    Some(finding)
}

/// The refusal of a runtime role that can reach the ledger through code that
/// runs as the migration role, with the statements that take that away.
fn stray_authority_refusal(corrections: &[String]) -> ActivationRefusal {
    ActivationRefusal::new(
        RefusalCode::RoleModeWeakened,
        "/database/runtimeUrlRef",
        format!(
            "the runtime role has migration authority; apply these corrections first: {}",
            corrections.join("; ")
        ),
    )
}

/// Every document policy `package` does not declare that still holds
/// documents, each with its count. A document counts while one of its
/// versions is held, as [`held_condition`] tells it.
async fn undeclared_policies(
    client: &impl tokio_postgres::GenericClient,
    package: &LoadedPackage,
) -> Result<Vec<ActivationRefusal>, StoreError> {
    let declared: Vec<&str> = package
        .project
        .document_policies
        .keys()
        .map(|id| id.as_str())
        .collect();
    let held = held_condition("version");
    client
        .query(
            &format!(
                "SELECT document.policy_id, count(DISTINCT document.document_id)
                   FROM documents_documents AS document
                   JOIN documents_versions AS version
                     ON version.document_id = document.document_id
                  WHERE document.policy_id <> ALL($1)
                    AND {held}
                  GROUP BY document.policy_id
                  ORDER BY document.policy_id"
            ),
            &[&declared],
        )
        .await?
        .iter()
        .map(|row| {
            let policy: String = row.try_get(0)?;
            let documents: i64 = row.try_get(1)?;
            let noun = if documents == 1 { "document" } else { "documents" };
            Ok(ActivationRefusal::new(
                RefusalCode::PolicyUndeclared,
                "/package",
                format!(
                    "the package does not declare document policy \"{policy}\", which still holds {documents} {noun}"
                ),
            ))
        })
        .collect()
}

/// What applying `package` would change. A policy it drops while documents
/// are held under it refuses the package, unless the package is already
/// active: then it drops nothing and the finding is a warning.
pub async fn plan(
    store: &PostgresStore,
    database_id: &str,
    package: &LoadedPackage,
) -> Result<ActivationPlan, ActivationError> {
    let package_digest = package.digest.as_str();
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
            "/database/runtimeUrlRef",
            "the runtime credential cannot read the activation ledger; run documentsctl apply with the migration credential",
        )]));
    }
    let schema = platform::schema_state(&*tx, &layout(), &known_schema_versions())
        .await
        .map_err(platform_error)?;
    let active = platform::active_activation(&*tx, &layout())
        .await
        .map_err(platform_error)?;
    let observation = observe(&*tx, None).await?;
    let database_id_check = platform::database_id_check(active.as_ref(), database_id);
    let mut refusals: Vec<_> = active
        .as_ref()
        .and_then(|active| posture_finding(active, store.posture))
        .into_iter()
        .collect();
    if database_id_check == DatabaseIdCheck::Differs {
        refusals.push(ActivationRefusal::new(
            RefusalCode::DatabaseIdMismatch,
            "/identity/databaseId",
            "the database belongs to another deployment",
        ));
    }
    if let Some(refusal) = schema_history_refusal(&schema) {
        refusals.push(refusal);
    }
    // Before the first apply the ledger names no migration role, so the check
    // starts once the runtime role is observed against it.
    let stray = if observation.is_some() {
        platform::stray_authority(&*tx, &layout(), None)
            .await
            .map_err(platform_error)?
    } else {
        Vec::new()
    };
    if !stray.is_empty() {
        refusals.push(stray_authority_refusal(&stray));
    }
    if let (Some(active), Some(role)) = (&active, observation) {
        if active.role_mode == RoleMode::Split && role.mode == RoleMode::Single && stray.is_empty()
        {
            refusals.push(ActivationRefusal::new(
                RefusalCode::RoleModeWeakened,
                "/database/runtimeUrlRef",
                "the runtime credential gained authority over the activation boundary; restore split-role ownership and apply again",
            ));
        } else if role.mode == RoleMode::Split && !role.grants_current {
            refusals.push(ActivationRefusal::new(
                RefusalCode::GrantsStale,
                "/database/runtimeUrlRef",
                "the runtime credential is missing required grants; apply the package again",
            ));
        }
    }
    let active_digest = active.as_ref().map(|row| row.package_digest.clone());
    // Before the first apply there is no document to read, and without its
    // grants the runtime role may not read them; `apply` counts in any case.
    let mut warnings = Vec::new();
    if active.is_some() && observation.is_some_and(|role| role.grants_current) {
        let undeclared = undeclared_policies(&*tx, package).await?;
        if active_digest.as_deref() == Some(package_digest) {
            warnings = undeclared;
        } else {
            refusals.extend(undeclared);
        }
    }
    // Apply reissues the grants of every runtime role but the ledger's owner,
    // then records the mode the role is left with. So a role whose mode is not
    // the recorded one, or that can write a ledger it does not own, is a change.
    let role_settled = match (&active, observation) {
        (Some(active), Some(role)) => {
            role.mode == active.role_mode
                && role.grants_current
                && (role.mode == RoleMode::Split
                    || platform::owns_ledger(&*tx, &layout())
                        .await
                        .map_err(platform_error)?)
        }
        _ => false,
    };
    let change = if active_digest.as_deref() == Some(package_digest)
        && schema.pending.is_empty()
        && refusals.is_empty()
        && role_settled
    {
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
        grants_current: observation.map(|role| role.grants_current),
        refusals,
        warnings,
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
            "/database/runtimeUrlRef",
            "the runtime credential cannot read the activation ledger; run documentsctl apply with the migration credential",
        )]));
    }
    let schema = platform::schema_state(&*tx, &layout(), &known_schema_versions())
        .await
        .map_err(platform_error)?;
    let history = platform::activation_history(&*tx, &layout())
        .await
        .map_err(platform_error)?;
    let active = history.last().cloned();
    let observation = observe(&*tx, None).await?;
    let result = ActivationStatus {
        findings: active
            .as_ref()
            .and_then(|active| posture_finding(active, store.posture))
            .into_iter()
            .collect(),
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
    package: &LoadedPackage,
    request: &ApplyRequest,
    audit: &DocumentsAudit,
) -> Result<ActivationApplied, ActivationError> {
    let package_digest = package.digest.as_str();
    if request.backup_references.len() > MAX_BACKUPS
        || request
            .operator_reference
            .as_ref()
            .is_some_and(|value| !valid_operator_text(value))
        || request
            .backup_references
            .iter()
            .any(|value| !valid_operator_text(value))
    {
        return Err(ActivationError::Refused(vec![ActivationRefusal::new(
            RefusalCode::InvalidReference,
            "/arguments",
            "operator references must be non-empty, free of control characters, at most 256 bytes, with at most 16 backups",
        )]));
    }
    let activation_id = Uuid::new_v4();
    let mut audit_request = audit
        .begin(
            PACKAGE_ACTIVATION_EVENT,
            json!({
                "event": PACKAGE_ACTIVATION_EVENT,
                "packageDigest": package_digest,
                "activationId": activation_id,
            }),
        )
        .await
        .map_err(|error| ActivationError::Audit(error.to_string()))?;
    let applied = apply_begun(
        migration,
        runtime_role,
        database_id,
        package,
        request,
        audit,
        &mut audit_request,
        activation_id,
    )
    .await;
    // A database failure happens before the commit, so nothing changed;
    // the journal says so rather than leaving the request unanswered.
    if let Err(ActivationError::Store(error)) = &applied {
        if let Err(audit_error) = audit_request
            .respond(json!({
                "event": PACKAGE_ACTIVATION_EVENT,
                "activationId": activation_id,
                "packageDigest": package_digest,
                "applied": false,
                "outcome": "failed",
            }))
            .await
        {
            tracing::error!(
                database_error = %error,
                error = %audit_error,
                "the failed activation's audit response could not be written"
            );
        }
    }
    applied
}

/// The audited part of [`apply`], after its audit request is written.
#[allow(clippy::too_many_arguments)]
async fn apply_begun(
    migration: &PostgresStore,
    runtime_role: &str,
    database_id: &str,
    package: &LoadedPackage,
    request: &ApplyRequest,
    audit: &DocumentsAudit,
    audit_request: &mut AuditRequest,
    activation_id: Uuid,
) -> Result<ActivationApplied, ActivationError> {
    let package_digest = package.digest.as_str();
    let mut client = migration.client().await?;
    let tx = client
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::ReadCommitted)
        .start()
        .await?;
    crate::store::check_activation_schema(&*tx).await?;
    // Runtime effects hold the shared counterpart. Refuse a rollout that
    // cannot acquire its locks promptly; an operator can retry after the
    // bounded transfers or worker attempts finish.
    tx.batch_execute(registry_platform_postgres::migration_lock_timeout_sql())
        .await?;
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended(current_schema(), $1))",
        &[&MIGRATION_LOCK_KEY],
    )
    .await?;
    let schema = platform::schema_state(&*tx, &layout(), &known_schema_versions())
        .await
        .map_err(platform_error)?;
    if let Some(refusal) = schema_history_refusal(&schema) {
        let refusals = vec![refusal];
        tx.rollback().await?;
        respond_refused(audit_request, activation_id, package_digest, &refusals).await?;
        return Err(ActivationError::Refused(refusals));
    }
    let migration_role: String = tx.query_one("SELECT current_user::text", &[]).await?.get(0);
    let split = migration_role != runtime_role;
    let current_active = platform::active_activation(&*tx, &layout())
        .await
        .map_err(platform_error)?;
    if platform::database_id_check(current_active.as_ref(), database_id) == DatabaseIdCheck::Differs
    {
        let refusals = vec![ActivationRefusal::new(
            RefusalCode::DatabaseIdMismatch,
            "/identity/databaseId",
            "the database belongs to another deployment",
        )];
        tx.rollback().await?;
        respond_refused(audit_request, activation_id, package_digest, &refusals).await?;
        return Err(ActivationError::Refused(refusals));
    }
    if let Some(refusal) = current_active
        .as_ref()
        .and_then(|active| posture_finding(active, migration.posture))
    {
        let refusals = vec![refusal];
        tx.rollback().await?;
        respond_refused(audit_request, activation_id, package_digest, &refusals).await?;
        return Err(ActivationError::Refused(refusals));
    }
    if split {
        let stray = platform::stray_authority(&*tx, &layout(), Some(runtime_role))
            .await
            .map_err(platform_error)?;
        if !stray.is_empty() {
            let refusals = vec![stray_authority_refusal(&stray)];
            tx.rollback().await?;
            respond_refused(audit_request, activation_id, package_digest, &refusals).await?;
            return Err(ActivationError::Refused(refusals));
        }
    }
    let schema_versions_applied = migrate_in(&tx).await?;
    // Every reservation holds the shared lock until it commits, so the ones
    // that ran before this lock are counted here, and later ones find their
    // package inactive. The package that is already active drops nothing.
    if current_active
        .as_ref()
        .is_none_or(|active| active.package_digest != package_digest)
    {
        let refusals = undeclared_policies(&*tx, package).await?;
        if !refusals.is_empty() {
            tx.rollback().await?;
            respond_refused(audit_request, activation_id, package_digest, &refusals).await?;
            return Err(ActivationError::Refused(refusals));
        }
    }
    // Observed before granting: a reapply that restores stale grants is a
    // change, recorded as a new activation like any other.
    let grants_were_current = !split
        || platform::observe_role(
            &*tx,
            &layout(),
            Some(runtime_role),
            &delivery_objects(&*tx).await?,
        )
        .await
        .map_err(platform_error)?
        .is_some_and(|role| role.grants_current);
    let (role_mode, grants_current, readable) = if split {
        platform::grant_runtime_role(
            &*tx,
            &layout(),
            runtime_role,
            &delivery_objects(&*tx).await?,
        )
        .await
        .map_err(platform_error)?;
        platform::observe_role(
            &*tx,
            &layout(),
            Some(runtime_role),
            &delivery_objects(&*tx).await?,
        )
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
            "/database/runtimeUrlRef",
            "the runtime role retains activation authority or lacks the complete runtime grants",
        )];
        tx.rollback().await?;
        respond_refused(audit_request, activation_id, package_digest, &refusals).await?;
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
                "event": PACKAGE_ACTIVATION_EVENT,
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
            posture: migration.posture,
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
            "event": PACKAGE_ACTIVATION_EVENT,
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

/// Refuse a database the ledger does not name `package_digest` active in
/// for `database_id`, whose schema is not exactly this release's, or whose
/// runtime role has lost the split-role boundary or its grants. The ledger
/// is read first, so a database nobody applied a package to is refused as
/// not activated rather than as a schema mismatch. A ledger the runtime
/// role cannot see for want of a grant is refused as that, before the
/// ledger is read, since it would otherwise look like no ledger at all.
pub async fn check_runtime(
    store: &PostgresStore,
    database_id: &str,
    package_digest: &str,
) -> Result<Activation, ActivationError> {
    let client = store.client().await?;
    if platform::unreadable_ledger(&**client, &layout())
        .await
        .map_err(platform_error)?
        .is_some()
    {
        return Err(ActivationError::LedgerUnreadable);
    }
    crate::store::check_activation_schema(&**client).await?;
    let active = platform::check_active_package(
        &**client,
        &layout(),
        database_id,
        package_digest,
        store.posture,
    )
    .await
    .map_err(|error| match error {
        platform::ActivePackageError::NotActivated => ActivationError::NotActivated,
        platform::ActivePackageError::DatabaseIdMismatch => ActivationError::DatabaseIdMismatch,
        platform::ActivePackageError::PackageNotActive { .. } => ActivationError::PackageNotActive,
        platform::ActivePackageError::PostureMismatch { recorded, declared } => {
            posture_mismatch(recorded, declared).expect("the postures differ")
        }
        platform::ActivePackageError::Activation(error) => {
            ActivationError::Store(platform_error(error))
        }
    })?;
    crate::store::schema_ready(&client).await?;
    let role = observe(&**client, None)
        .await?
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
            "event": PACKAGE_ACTIVATION_EVENT,
            "activationId": activation_id,
            "packageDigest": package_digest,
            "outcome": "refused",
            "refusals": refusals.iter().map(|refusal| refusal.code).collect::<Vec<_>>(),
        }))
        .await
        .map_err(|error| ActivationError::Audit(error.to_string()))
}

fn valid_operator_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= 256 && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::{platform, schema_history_refusal};

    fn schema(applied: &[i64]) -> platform::SchemaState {
        platform::SchemaState {
            applied: applied.to_vec(),
            pending: Vec::new(),
        }
    }

    /// Tools resolve a refusal path as a JSON pointer, so every refusal in one
    /// `diagnostics` list uses the pointer form.
    #[test]
    fn every_activation_refusal_names_its_path_as_a_json_pointer() {
        let source = include_str!("activation.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests")
            .next()
            .expect("the production source");
        let marker = concat!("ActivationRefusal", "::new(");
        let mut checked = 0;
        for call in production.split(marker).skip(1) {
            let code = call.split(',').next().expect("a code").trim();
            assert!(
                code.starts_with("RefusalCode::"),
                "{code} is no RefusalCode"
            );
            let path = call.split('"').nth(1).expect("a path literal");
            assert!(path.starts_with('/'), "{code} names {path}");
            checked += 1;
        }
        assert!(checked >= 10, "only {checked} refusals found");
    }

    #[test]
    fn schema_history_accepts_every_known_prefix() {
        for applied in [&[][..], &[100][..]] {
            assert!(schema_history_refusal(&schema(applied)).is_none());
        }
    }

    #[test]
    fn schema_history_refuses_a_history_that_is_not_a_prefix() {
        for applied in [&[1][..], &[99][..], &[100, 100][..]] {
            let refusal = schema_history_refusal(&schema(applied)).expect("a foreign history");
            assert_eq!(refusal.code, "documentsctl.activation.schema-invalid");
        }
    }

    #[test]
    fn schema_history_names_a_newer_version() {
        let newer = schema_history_refusal(&schema(&[100, 199])).expect("a newer version");
        assert_eq!(newer.code, "documentsctl.activation.schema-newer");
        assert!(newer.message.contains("version 199"));
    }
}

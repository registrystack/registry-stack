// SPDX-License-Identifier: Apache-2.0
//! Package activation: the append-only ledger that records which verified
//! Casework package a database runs, and the one transaction that applies a
//! package to it.
//!
//! `caseworkctl plan` reads what an activation would do in a read-only
//! transaction. `caseworkctl apply` runs, in one transaction under the
//! migration lock, the ledger checks, the pending schema migrations, the
//! open-work count, source binding generation registration, task template
//! activation, the ledger row, and, when the runtime connects as its own
//! role, the grants that keep that role from writing the ledger. Startup only
//! reads the ledger and refuses a database whose active package is not the
//! configured one.

use registry_platform_config::Posture;
use std::collections::{BTreeMap, BTreeSet};

use registry_casework_core::{CaseworkProject, ReviewContextProvider, TaskTemplate};
use registry_platform_activation::{
    self as platform_activation, KnownTrigger, Layout, NewActivation, RoleObservation,
};
use registry_platform_audit::{
    operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS, OperatorReference,
};
use serde::Serialize;
use serde_json::{json, Value};
use tokio_postgres::{GenericClient, Transaction};
use uuid::Uuid;

use crate::audit::AuditOutcome;
use crate::open_work::{open_work_in, CurrentConfiguration, OpenWork};
use crate::store::{
    migrate_in, pending_migration_refusals, refuse_unsupported_schema, BASELINE_SCHEMA_VERSION,
    MIGRATIONS, MIGRATION_LOCK_KEY, SUPPORTED_SCHEMA_VERSION,
};
use crate::{PostgresStore, StoreError};

/// The schema identifier every activation audit entry carries.
pub const ACTIVATION_AUDIT_SCHEMA: &str = "casework-activation-audit/v1";

/// What a single-role deployment can and cannot catch, stated wherever the
/// role mode is reported.
pub use registry_platform_activation::{
    Activation, DatabaseIdCheck, PlanKind, RoleMode, SINGLE_ROLE_STATEMENT,
};

/// The triggers the Casework migrations create, as table, trigger, and the
/// function in the Casework schema it executes. Any other trigger on a
/// Casework table is stray authority in a split-role deployment.
const MIGRATION_TRIGGERS: [KnownTrigger; 1] = [KnownTrigger {
    relation: "casework_review_tasks",
    trigger: "casework_review_assignment_generation",
    function: "casework_review_assignment_generation",
}];

fn activation_layout() -> Layout {
    Layout::new(
        "casework",
        "casework_activations",
        "casework_schema_migrations",
        &MIGRATION_TRIGGERS,
        false,
    )
    .expect("the Casework activation layout uses static PostgreSQL identifiers")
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

/// The longest `--operator-reference` accepted, in bytes.
pub const MAX_OPERATOR_REFERENCE_BYTES: usize = MAXIMUM_OPERATOR_REFERENCE_CHARS;
/// The most `--backup` references one activation records.
pub const MAX_BACKUP_REFERENCES: usize = 16;
/// The longest `--backup` reference accepted, in bytes.
pub const MAX_BACKUP_REFERENCE_BYTES: usize = 512;

/// The largest serialized task template the ledger stores.
const MAX_TASK_TEMPLATE_BYTES: usize = 65536;

/// The oldest schema version whose retained work, source generations, and
/// task templates a plan can read before migrating. A plan against an older
/// schema reports its effects as not evaluated; apply evaluates them after
/// migrating.
const EFFECTS_SCHEMA_VERSION: i64 = BASELINE_SCHEMA_VERSION;

/// The audit profile an operator's activation is recorded under.
pub(crate) const OPERATOR_PROFILE: &str = "system:operator";

/// The audit event of one package activation.
const ACTIVATION_EVENT: &str = "casework.package-activated";

/// The keyed-hash class of an operator reference, scoped by the id of the
/// activation or the review it is recorded with.
pub(crate) const OPERATOR_REFERENCE_HASH_CLASS: &str = "casework-operator-reference-v1";

const REFUSAL_PREFIX: &str = "casework.activation";

const PLAN_THEN_APPLY: &str =
    "run `caseworkctl plan --runtime-config FILE` then `caseworkctl apply --runtime-config FILE`";

/// The verified package and runtime identity an activation is planned or
/// applied for.
pub struct ActivationCandidate<'a> {
    pub posture: Posture,
    /// The configured `identity.databaseId`.
    pub database_id: &'a str,
    /// The verified package digest.
    pub package_digest: &'a str,
    pub project: &'a CaseworkProject,
    /// The read-only context providers built from the package and runtime bindings.
    pub providers: &'a [&'a dyn ReviewContextProvider],
    /// The completion destinations the runtime configuration names.
    pub completion_destinations: &'a [String],
    /// Whether the runtime file connects a Document Store.
    pub document_store: bool,
}

impl ActivationCandidate<'_> {
    pub(crate) fn configuration(&self) -> CurrentConfiguration<'_> {
        CurrentConfiguration {
            project: self.project,
            providers: self.providers.to_vec(),
        }
    }
}

/// Operator-supplied references an activation records.
#[derive(Clone, Debug, Default)]
pub struct ApplyRequest {
    /// Stored and audited only as a keyed hash scoped by the activation id.
    pub operator_reference: Option<String>,
    pub backup_references: Vec<String>,
    /// How many blocked items of open work the operator accepts, as `plan`
    /// counted them.
    pub accept_blocked: u64,
}

/// Validate one `--operator-reference` value.
pub fn validate_operator_reference(value: &str) -> Result<(), String> {
    OperatorReference::parse(value)
        .map(|_| ())
        .map_err(|error| format!("--operator-reference: {error}"))
}

/// Validate one `--backup` value.
pub fn validate_backup_reference(value: &str) -> Result<(), String> {
    validate_reference("--backup", value, MAX_BACKUP_REFERENCE_BYTES)
}

fn validate_reference(flag: &str, value: &str, max: usize) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{flag} must not be empty"));
    }
    if value.len() > max {
        return Err(format!("{flag} must be at most {max} bytes"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{flag} must not contain control characters"));
    }
    Ok(())
}

impl ApplyRequest {
    fn validate(&self) -> Result<(), StoreError> {
        if let Some(reference) = &self.operator_reference {
            validate_operator_reference(reference).map_err(|_| StoreError::Invalid)?;
        }
        if self.backup_references.len() > MAX_BACKUP_REFERENCES {
            return Err(StoreError::Invalid);
        }
        for reference in &self.backup_references {
            validate_backup_reference(reference).map_err(|_| StoreError::Invalid)?;
        }
        Ok(())
    }
}

/// What an activation does to one task template version.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum TemplateChange {
    /// The version is stored for the first time and becomes active.
    Added,
    /// A stored inactive version becomes active again.
    Activated,
    /// The version stays active.
    Retained,
    /// An active version the package no longer declares is deactivated and
    /// its live grants are invalidated.
    Deactivated,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct TaskTemplateEffect {
    pub template_id: String,
    pub template_version: String,
    pub change: TemplateChange,
}

/// The Casework-specific effects of an activation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct ActivationEffects {
    /// The open work this package lets continue, and what it blocks.
    pub open_work: OpenWork,
    pub task_templates: Vec<TaskTemplateEffect>,
}

impl ActivationEffects {
    fn changes_nothing(&self) -> bool {
        self.task_templates
            .iter()
            .all(|t| t.change == TemplateChange::Retained)
    }
}

/// One reason an activation is refused, with the location the operator
/// corrects and the next command.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct ActivationRefusal {
    pub code: String,
    pub path: String,
    pub message: String,
}

/// The refusal message and action for an opposite-posture activation.
pub fn posture_mismatch(recorded: Posture) -> (&'static str, &'static str) {
    match recorded {
        Posture::Production => (
            "this database was activated in the production posture; a development process never opens it",
            "Start it as production. To develop, use a fresh database: a fresh apply is the way.",
        ),
        Posture::Development => (
            "this database was activated in the development posture; development data and settings are never promoted in place",
            "Create a fresh database and apply the package as production: a fresh apply is the way.",
        ),
    }
}

impl ActivationRefusal {
    fn posture_mismatch(recorded: Posture) -> Self {
        let (message, action) = posture_mismatch(recorded);
        Self {
            code: "platform.activation.posture-mismatch".into(),
            path: "database".into(),
            message: format!("{message}. {action}"),
        }
    }

    fn new(code: &str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: format!("{REFUSAL_PREFIX}.{code}"),
            path: path.into(),
            message: message.into(),
        }
    }

    /// Split-role apply refuses a runtime role that owns a Casework object,
    /// can create one in the schema, or can attach a trigger to a Casework
    /// table, and refuses any trigger on a Casework table that no Casework
    /// migration creates: a trigger fires as the migration role inside
    /// apply's own transaction. `statements` are the SQL statements that
    /// take that authority away.
    fn role_mode_weakened(statements: &[String]) -> Self {
        Self::new(
            "role-mode-weakened",
            "runtime.yaml:/database/runtimeUrlRef",
            format!(
                "the runtime role can write the activation ledger through code that runs as \
                 the migration role; {}",
                stray_authority_fix(statements)
            ),
        )
    }

    fn document_store_missing(needs: String) -> Self {
        Self::new(
            "document-store-missing",
            "runtime.yaml:/documentStore",
            format!(
                "{needs}, and the runtime file has no documentStore block. Add the block, or keep \
                 it until no case needs it"
            ),
        )
    }

    fn database_id_mismatch() -> Self {
        Self::new(
            "database-id-mismatch",
            "runtime.yaml:/identity/databaseId",
            database_id_mismatch_message(),
        )
    }
}

/// The refusal sentence for a configured `identity.databaseId` that differs
/// from the one the database's activation ledger records. It names neither
/// value.
#[must_use]
pub fn database_id_mismatch_message() -> String {
    "the package deployment binding differs from the runtime configuration at \
     identity.databaseId; point database.runtimeUrlRef and database.migrationUrlRef at the \
     database this configuration belongs to, or correct identity.databaseId"
        .to_owned()
}

/// What `caseworkctl plan` reports. It is read in a read-only transaction.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct ActivationPlan {
    pub active: Option<Activation>,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::Digest"))]
    pub candidate_package_digest: String,
    pub database_id_check: DatabaseIdCheck,
    pub plan_kind: PlanKind,
    /// The newest applied schema version, or none on an empty database.
    pub schema_version: Option<i64>,
    pub supported_schema_version: i64,
    pub pending_schema_versions: Vec<i64>,
    /// Absent when the schema is too old to read before migrating, or when
    /// the runtime role lacks SELECT on a Casework table until apply
    /// reissues its grants.
    pub effects: Option<ActivationEffects>,
    pub refusals: Vec<ActivationRefusal>,
    /// The role mode the planning connection's authority gives it, absent
    /// when it cannot see the ledger yet. `caseworkctl plan` connects with
    /// the runtime credential, so this is the runtime role's mode.
    pub runtime_role_mode: Option<RoleMode>,
    /// Whether apply would record an activation.
    pub changes_pending: bool,
    /// Whether nothing here needs a person: true only when the active
    /// package, schema, database identity and runtime role mode are already
    /// current, with a split runtime role's grants, so apply has nothing to
    /// do. A single-role runtime's table grants are not checked. It is computed against this
    /// database and never taken from the caller.
    pub applies_unattended: bool,
    /// Why the plan needs a person; empty exactly when `appliesUnattended`.
    pub unattended_reasons: Vec<UnattendedReason>,
}

/// One reason a plan needs a person. The path names the plan member that
/// shows the cause.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct UnattendedReason {
    pub code: String,
    pub path: String,
    pub message: String,
}

impl UnattendedReason {
    fn new(condition: &str, path: &str, message: &str) -> Self {
        Self {
            code: format!("casework.unattended.{condition}"),
            path: path.to_owned(),
            message: message.to_owned(),
        }
    }
}

/// Casework classifies no change inside a package, so a plan applies
/// unattended only when there is nothing to apply: the one refusal is
/// `already-active`. Every other plan names why it needs a person.
fn unattended_reasons(
    analysis: &Analysis,
    candidate_package_digest: &str,
) -> Vec<UnattendedReason> {
    let already_active = format!("{REFUSAL_PREFIX}.already-active");
    let mut reasons = Vec::new();
    match &analysis.active {
        None => reasons.push(UnattendedReason::new(
            "initial-activation",
            "active",
            "the database has no active package; its first activation is a person's decision",
        )),
        Some(active) if active.package_digest != candidate_package_digest => {
            reasons.push(UnattendedReason::new(
                "package-changed",
                "candidatePackageDigest",
                "the candidate is not the active package; a changed package can change who decides what, which a person reviews",
            ));
        }
        Some(_) => {}
    }
    if !analysis.pending_schema_versions.is_empty() {
        reasons.push(UnattendedReason::new(
            "schema-migration-pending",
            "pendingSchemaVersions",
            "apply would run schema migrations, whose locks the plan does not assess",
        ));
    }
    if analysis
        .refusals
        .iter()
        .any(|refusal| refusal.code != already_active)
    {
        reasons.push(UnattendedReason::new(
            "apply-refused",
            "refusals",
            "apply would refuse this package; read refusals",
        ));
    }
    let nothing_to_apply = analysis
        .refusals
        .iter()
        .any(|refusal| refusal.code == already_active);
    if reasons.is_empty() && !nothing_to_apply {
        // The active package, a current schema, and no refusal: the effects
        // or the runtime role keep the package from being already active.
        match &analysis.effects {
            None => reasons.push(UnattendedReason::new(
                "effects-unobserved",
                "effects",
                "the plan could not read what apply would change, because the runtime role cannot read every Casework table. Apply reissues its grants and evaluates the effects",
            )),
            Some(effects) if !effects.changes_nothing() => {
                reasons.push(UnattendedReason::new(
                    "task-template-change",
                    "effects",
                    "apply would change the task templates the database holds for the active package",
                ));
            }
            // An unobserved role cannot show its mode and grants are current.
            Some(_) if !analysis.role_observed => reasons.push(UnattendedReason::new(
                "runtime-role-unobserved",
                "runtimeRoleMode",
                "the plan could not observe the runtime role, so it cannot show the role's mode and grants are current",
            )),
            // With the effects read and changing nothing, the one remaining
            // condition is the runtime role's mode or grants.
            Some(_) => reasons.push(UnattendedReason::new(
                "role-mode-change",
                "runtimeRoleMode",
                "apply would record an activation of the active package to change the runtime role's mode or reissue its grants",
            )),
        }
    }
    reasons
}

/// What one `caseworkctl apply` did.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivationApplied {
    /// The package's row in the ledger: the one this apply recorded, or the
    /// active one when `recorded` is false.
    pub activation: Activation,
    /// Whether this apply recorded an activation. False when the database is
    /// already at the target, and then this apply changed nothing.
    pub recorded: bool,
    pub schema_versions_applied: Vec<i64>,
    pub effects: ActivationEffects,
}

/// What `caseworkctl status` reports.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("additionalProperties" = false)))]
#[serde(rename_all = "camelCase")]
pub struct ActivationStatus {
    pub active: Option<Activation>,
    /// Every ledger row, oldest first.
    pub history: Vec<Activation>,
    pub schema_version: Option<i64>,
    pub supported_schema_version: i64,
    /// The role mode this connection has, absent before the first apply.
    pub role_mode: Option<RoleMode>,
}

/// A refused or failed activation.
#[derive(Debug, thiserror::Error)]
pub enum ActivationError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{}", describe_refusals(.0))]
    Refused(Vec<ActivationRefusal>),
    /// The package would block more open work than the operator accepted.
    /// Nothing was changed.
    #[error(
        "this package would block {} item(s) of open work and --accept-blocked accepts {accepted}, so nothing was changed. {}",
        .open_work.blocked(),
        describe_blocked(.open_work)
    )]
    OpenWorkBlocked {
        open_work: Box<OpenWork>,
        accepted: u64,
    },
    /// The activation stands in the ledger, but the audit destination did not
    /// accept the response entry of the apply that recorded or found it.
    #[error(
        "package {package_digest} is active as activation {activation_id}, but the audit destination did not accept this command's response entry; restore the audit destination, then confirm the activation with `caseworkctl status --runtime-config FILE`"
    )]
    AppliedUnaudited {
        activation_id: Uuid,
        package_digest: String,
    },
}

fn describe_blocked(open_work: &OpenWork) -> String {
    open_work
        .blocked_groups()
        .into_iter()
        .map(|group| group.blocked)
        .collect::<Vec<_>>()
        .join(". ")
}

fn describe_refusals(refusals: &[ActivationRefusal]) -> String {
    refusals
        .iter()
        .map(|refusal| refusal.message.as_str())
        .collect::<Vec<_>>()
        .join("; ")
}

/// The read-only state an activation starts from.
struct Analysis {
    active: Option<Activation>,
    database_id_check: DatabaseIdCheck,
    schema_version: Option<i64>,
    pending_schema_versions: Vec<i64>,
    effects: Option<ActivationEffects>,
    refusals: Vec<ActivationRefusal>,
    /// Whether the runtime role's authority over the ledger was observed.
    role_observed: bool,
}

impl Analysis {
    /// Whether the database is at the target. [`analyze`] names
    /// `already-active` only when nothing else refuses, so it stands alone.
    fn already_active(&self) -> bool {
        matches!(self.refusals.as_slice(), [refusal]
            if refusal.code == format!("{REFUSAL_PREFIX}.already-active"))
    }
}

impl PostgresStore {
    /// Read what applying `candidate` would do, in a read-only transaction.
    /// It writes nothing and works against an empty database. It reads the
    /// ledger and the effects from one snapshot, so an apply that commits
    /// while it runs cannot change them between reads.
    pub async fn plan_activation(
        &self,
        candidate: &ActivationCandidate<'_>,
    ) -> Result<ActivationPlan, StoreError> {
        let mut client = self.client().await?;
        let transaction = client
            .build_transaction()
            .read_only(true)
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .start()
            .await?;
        if let Some(schema) = unreadable_ledger(&*transaction).await? {
            return Err(StoreError::LedgerUnreadable { schema });
        }
        let observation = observe_role(&transaction, None).await?;
        // A runtime role that lost SELECT on a Casework table, as reassigning
        // the table to the migration role takes it, cannot read the effects;
        // apply, which reissues the grants, evaluates them.
        let readable = observation.is_none_or(|observation| observation.readable);
        let mut analysis = analyze(&transaction, candidate, observation, readable).await?;
        // Before the first apply the migration role is unknown, so the check
        // starts once the ledger names it as its owner.
        if observation.is_some() {
            let mut stray = stray_authority(&transaction, None).await?;
            // Apply refuses a split runtime role that a default privilege of
            // the migration role grants TRIGGER on the tables it creates,
            // whatever mode the plan observes.
            stray.extend(default_trigger_grant_to_current_user(&transaction).await?);
            if !stray.is_empty() {
                analysis
                    .refusals
                    .push(ActivationRefusal::role_mode_weakened(&stray));
            }
        }
        transaction.commit().await?;
        let unattended_reasons = unattended_reasons(&analysis, candidate.package_digest);
        Ok(ActivationPlan {
            applies_unattended: unattended_reasons.is_empty(),
            unattended_reasons,
            runtime_role_mode: observation.map(|observation| observation.mode),
            plan_kind: plan_kind(analysis.active.as_ref()),
            active: analysis.active,
            candidate_package_digest: candidate.package_digest.to_owned(),
            database_id_check: analysis.database_id_check,
            schema_version: analysis.schema_version,
            supported_schema_version: SUPPORTED_SCHEMA_VERSION,
            pending_schema_versions: analysis.pending_schema_versions,
            effects: analysis.effects,
            changes_pending: analysis.refusals.is_empty(),
            refusals: analysis.refusals,
        })
    }

    /// Apply `candidate` in one transaction under the migration lock and
    /// record it as the active package. Call it on a store connected with
    /// the migration credential and holding the operator audit destination.
    /// `runtime_user` is the PostgreSQL role the runtime credential connects
    /// as. When it is a different role from this connection's, apply grants
    /// it the service's privileges without write access to the ledgers, and
    /// records the activation split-role only if, after those grants, the
    /// role still cannot write the activation ledger.
    ///
    /// When the package is already active and nothing in the database differs
    /// from the target, it writes nothing and answers with the active
    /// activation.
    ///
    /// The audit `request` entry is accepted before the transaction opens,
    /// and the `response` entry follows the commit. Any refusal rolls the
    /// whole transaction back and is answered `refused`. A response entry
    /// the destination refuses after the commit is reported as
    /// [`ActivationError::AppliedUnaudited`], never as a failed activation.
    pub async fn apply_activation(
        &self,
        runtime_user: &str,
        candidate: &ActivationCandidate<'_>,
        request: &ApplyRequest,
    ) -> Result<ActivationApplied, ActivationError> {
        request.validate()?;
        let identifiers = self.audit_identifiers()?;
        let mut audit = self
            .begin_audit_with_schema(
                ACTIVATION_AUDIT_SCHEMA,
                json!({
                    "event": ACTIVATION_EVENT,
                    "profileId": OPERATOR_PROFILE,
                    "packageDigest": candidate.package_digest,
                }),
            )
            .await?;
        let mut client = self.client().await?;
        let transaction = client.transaction().await.map_err(StoreError::from)?;
        let applied = apply_in(
            &transaction,
            &mut audit,
            &identifiers,
            runtime_user,
            candidate,
            request,
        )
        .await;
        match applied {
            Ok(applied) => {
                let committed = match audit.commit(transaction).await {
                    Ok(committed) => committed.settle(client).await,
                    Err(error) => Err(error),
                };
                if let Err(error) = committed {
                    // The commit may have taken effect before the response
                    // entry was refused; the ledger says which.
                    return Err(
                        if self
                            .activation_recorded(applied.activation.activation_id)
                            .await?
                        {
                            ActivationError::AppliedUnaudited {
                                activation_id: applied.activation.activation_id,
                                package_digest: applied.activation.package_digest,
                            }
                        } else {
                            error.into()
                        },
                    );
                }
                Ok(applied)
            }
            Err(error) => {
                drop(transaction);
                let outcome = match &error {
                    ActivationError::Refused(_) | ActivationError::OpenWorkBlocked { .. } => {
                        AuditOutcome::Refused
                    }
                    ActivationError::Store(_) | ActivationError::AppliedUnaudited { .. } => {
                        AuditOutcome::Failed
                    }
                };
                audit.conclude_without_change(outcome).await?;
                Err(error)
            }
        }
    }

    /// The ledger, schema version, and this connection's role mode, read in
    /// a read-only transaction.
    pub async fn activation_status(&self) -> Result<ActivationStatus, StoreError> {
        let mut client = self.client().await?;
        let transaction = client.build_transaction().read_only(true).start().await?;
        // A role that cannot read the ledger would read an activated
        // database as empty, so status refuses as plan does.
        if let Some(schema) = unreadable_ledger(&*transaction).await? {
            return Err(StoreError::LedgerUnreadable { schema });
        }
        let schema_version = schema_version(&transaction).await?;
        let history = activation_history(&transaction).await?;
        let role_mode = observe_role(&transaction, None)
            .await?
            .map(|observation| observation.mode);
        transaction.commit().await?;
        Ok(ActivationStatus {
            active: history.last().cloned(),
            history,
            schema_version,
            supported_schema_version: SUPPORTED_SCHEMA_VERSION,
            role_mode,
        })
    }

    /// The active package's ledger row, if any package was applied.
    pub async fn active_activation(&self) -> Result<Option<Activation>, StoreError> {
        let mut client = self.client().await?;
        let transaction = client.build_transaction().read_only(true).start().await?;
        let active = latest_activation(&transaction).await?;
        transaction.commit().await?;
        Ok(active)
    }

    /// The role mode this connection's authority gives it: `split` when it
    /// cannot write the activation ledger by privilege, ownership, or
    /// attribute. Absent before the first apply.
    pub async fn effective_role_mode(&self) -> Result<Option<RoleMode>, StoreError> {
        Ok(self.effective_role().await?.map(|(mode, _)| mode))
    }

    /// [`Self::effective_role_mode`] and whether this connection's role holds
    /// every grant a split-role apply issues it.
    pub(crate) async fn effective_role(&self) -> Result<Option<(RoleMode, bool)>, StoreError> {
        let mut client = self.client().await?;
        let transaction = client.build_transaction().read_only(true).start().await?;
        let role = observe_role(&transaction, None)
            .await?
            .map(|observation| (observation.mode, observation.grants_current));
        transaction.commit().await?;
        Ok(role)
    }

    /// What to do about a split-role activation whose runtime role can now
    /// write the activation ledger: take away the ownership, privilege, or
    /// trigger that gives it that authority, or else rerun apply, which
    /// reissues the grants or records the single-role mode.
    pub(crate) async fn role_mode_weakened_fix(&self) -> Result<String, StoreError> {
        let mut client = self.client().await?;
        let transaction = client.build_transaction().read_only(true).start().await?;
        let stray = stray_authority(&transaction, None).await?;
        transaction.commit().await?;
        Ok(if stray.is_empty() {
            "run `caseworkctl plan --runtime-config FILE` then `caseworkctl apply \
             --runtime-config FILE` to reissue the runtime role's grants or record the \
             single-role mode"
                .to_owned()
        } else {
            stray_authority_fix(&stray)
        })
    }

    /// Whether the ledger holds the activation `activation_id`, read on a
    /// connection outside any transaction.
    async fn activation_recorded(&self, activation_id: Uuid) -> Result<bool, StoreError> {
        let client = self.client().await?;
        platform_activation::activation_recorded(&**client, &activation_layout(), activation_id)
            .await
            .map_err(platform_error)
    }

    /// The PostgreSQL role this store connects as.
    pub async fn current_user(&self) -> Result<String, StoreError> {
        let client = self.client().await?;
        Ok(client
            .query_one("SELECT current_user::text", &[])
            .await?
            .get(0))
    }
}

async fn apply_in(
    transaction: &Transaction<'_>,
    audit: &mut crate::audit::AuditOperation,
    identifiers: &registry_platform_audit::AuditKeyHasher,
    runtime_user: &str,
    candidate: &ActivationCandidate<'_>,
    request: &ApplyRequest,
) -> Result<ActivationApplied, ActivationError> {
    transaction
        .query_one("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK_KEY])
        .await
        .map_err(StoreError::from)?;
    // Lock order. A runtime transaction that reads or changes the Directory
    // takes the casework_meta singleton first, and source reconciliation
    // takes its progress rows before it reads or rebinds subjects. Apply
    // takes both, in that order, before any migration DDL, so it never holds
    // a DDL lock while it waits for a runtime transaction that would in turn
    // wait for that DDL.
    lock_runtime_order(transaction).await?;
    let current_user: String = transaction
        .query_one("SELECT current_user::text", &[])
        .await
        .map_err(StoreError::from)?
        .get(0);
    let split = current_user != runtime_user;
    if split {
        let mut stray = stray_authority(transaction, Some(runtime_user)).await?;
        stray.extend(default_trigger_grant(transaction, runtime_user).await?);
        if !stray.is_empty() {
            return Err(ActivationError::Refused(vec![
                ActivationRefusal::role_mode_weakened(&stray),
            ]));
        }
    }
    let observation = if split {
        observe_role(transaction, Some(runtime_user)).await?
    } else {
        Some(RoleObservation {
            mode: RoleMode::Single,
            grants_current: true,
            readable: true,
        })
    };
    // Every refusal known from the ledger and the schema is raised here,
    // before any statement that changes anything.
    let before = analyze(transaction, candidate, observation, true).await?;
    if before.already_active() {
        return unchanged_in(audit, candidate, before);
    }
    let early: Vec<_> = before
        .refusals
        .iter()
        .filter(|refusal| before.effects.is_none() || is_ledger_refusal(refusal))
        .cloned()
        .collect();
    if !early.is_empty() {
        return Err(ActivationError::Refused(early));
    }
    if !before.refusals.is_empty() {
        return Err(ActivationError::Refused(before.refusals));
    }
    if let Some(effects) = &before.effects {
        refuse_unaccepted_blocks(&effects.open_work, request.accept_blocked)?;
    }
    let schema_versions_applied = match migrate_in(transaction).await {
        Ok(versions) => versions,
        Err(error) if migration_refusal_code(&error).is_some() => {
            return Err(ActivationError::Refused(vec![ActivationRefusal::new(
                migration_refusal_code(&error).expect("matched a migration refusal"),
                "database",
                error.to_string(),
            )]));
        }
        Err(error) => return Err(error.into()),
    };
    let (effects, refusals) = evaluate_effects(transaction, candidate).await?;
    if !refusals.is_empty() {
        return Err(ActivationError::Refused(refusals));
    }
    refuse_unaccepted_blocks(&effects.open_work, request.accept_blocked)?;
    crate::task_grants::activate_task_templates_in(
        transaction,
        audit,
        &candidate.project.task_templates,
    )
    .await?;
    let activation_id = Uuid::new_v4();
    let operator_reference_hash = request
        .operator_reference
        .as_deref()
        .map(|reference| {
            identifiers
                .audit_reference_hash(
                    OPERATOR_REFERENCE_HASH_CLASS,
                    &activation_id.to_string(),
                    reference,
                )
                .map_err(|_| StoreError::Invalid)
        })
        .transpose()?;
    // The role mode is what the runtime role can do once the grants are
    // issued, never only whether the two credentials name different roles.
    let role_mode = if split {
        grant_runtime_role(transaction, runtime_user).await?;
        observe_role(transaction, Some(runtime_user))
            .await?
            .map_or(RoleMode::Single, |observation| observation.mode)
    } else {
        RoleMode::Single
    };
    let activation = platform_activation::append_activation(
        transaction,
        &activation_layout(),
        &NewActivation {
            activation_id,
            package_digest: candidate.package_digest,
            database_id: candidate.database_id,
            operator_reference_hash: operator_reference_hash.as_deref(),
            backup_references: &request.backup_references,
            role_mode,
            posture: candidate.posture,
            runtime_role: None,
        },
    )
    .await
    .map_err(platform_error)?;
    audit.record(
        activation_id,
        json!({
            "event": ACTIVATION_EVENT,
            "profileId": OPERATOR_PROFILE,
            "activationId": activation.activation_id,
            "packageDigest": activation.package_digest,
            "predecessorPackageDigest": activation.predecessor_package_digest,
            "planKind": activation.plan_kind.as_str(),
            "roleMode": activation.role_mode.as_str(),
            "operatorReferenceHash": activation.operator_reference_hash,
            "schemaVersionsApplied": schema_versions_applied,
            "outcome": "applied",
        }),
    )?;
    Ok(ActivationApplied {
        activation,
        recorded: true,
        schema_versions_applied,
        effects,
    })
}

/// Answer an apply that found the database at the target. It records no
/// activation, and its audit entry names the active one beside an id of its
/// own. The open work blocked today is reported and needs no acceptance,
/// because this apply blocks nothing.
fn unchanged_in(
    audit: &mut crate::audit::AuditOperation,
    candidate: &ActivationCandidate<'_>,
    before: Analysis,
) -> Result<ActivationApplied, ActivationError> {
    let (Some(activation), Some(effects)) = (before.active, before.effects) else {
        return Err(StoreError::Corrupt.into());
    };
    audit.record(
        Uuid::new_v4(),
        json!({
            "event": ACTIVATION_EVENT,
            "profileId": OPERATOR_PROFILE,
            "activeActivationId": activation.activation_id,
            "packageDigest": candidate.package_digest,
            "planKind": activation.plan_kind.as_str(),
            "roleMode": activation.role_mode.as_str(),
            "outcome": "unchanged",
        }),
    )?;
    Ok(ActivationApplied {
        activation,
        recorded: false,
        schema_versions_applied: Vec::new(),
        effects,
    })
}

/// Refuse an apply that would block more open work than the operator read in
/// the plan. Fewer is fine: the work moved on meanwhile.
fn refuse_unaccepted_blocks(open_work: &OpenWork, accepted: u64) -> Result<(), ActivationError> {
    if open_work.blocked() <= accepted {
        return Ok(());
    }
    Err(ActivationError::OpenWorkBlocked {
        open_work: Box::new(open_work.clone()),
        accepted,
    })
}

fn is_ledger_refusal(refusal: &ActivationRefusal) -> bool {
    ["database-id-mismatch", "schema-newer"]
        .iter()
        .any(|code| refusal.code == format!("{REFUSAL_PREFIX}.{code}"))
}

fn plan_kind(active: Option<&Activation>) -> PlanKind {
    if active.is_some() {
        PlanKind::Successor
    } else {
        PlanKind::Initial
    }
}

/// The refusal code for a schema migration this release declines to run,
/// or none for a failure that is not the operator's to correct.
fn migration_refusal_code(error: &StoreError) -> Option<&'static str> {
    match error {
        StoreError::RetiredSchema => Some("retired-schema"),
        StoreError::Pre1_0Schema { .. } => Some("beta-schema"),
        StoreError::SchemaNewer { .. } => Some("schema-newer"),
        _ => None,
    }
}

/// Read, without writing, every refusal and effect applying `candidate`
/// would meet. `role` is the runtime role's observed authority; an active
/// package is already active only when the ledger row records that role's
/// mode and, split-role, the role holds every grant apply issues. It is
/// named so only when nothing else refuses. Effects are evaluated only when
/// `readable`, and without them the active package is never already active.
async fn analyze(
    transaction: &Transaction<'_>,
    candidate: &ActivationCandidate<'_>,
    role: Option<RoleObservation>,
    readable: bool,
) -> Result<Analysis, StoreError> {
    let applied = applied_versions(transaction).await?;
    let schema_version = applied.last().copied();
    let mut refusals = Vec::new();
    if let Err(refusal) = refuse_unsupported_schema(&applied) {
        refusals.push(ActivationRefusal::new(
            migration_refusal_code(&refusal).expect("an unsupported-schema refusal"),
            "database",
            refusal.to_string(),
        ));
        return Ok(Analysis {
            active: latest_activation(transaction).await?,
            database_id_check: DatabaseIdCheck::NotRecorded,
            schema_version,
            pending_schema_versions: Vec::new(),
            effects: None,
            refusals,
            role_observed: role.is_some(),
        });
    }
    let applied: BTreeSet<i64> = applied.into_iter().collect();
    let pending_schema_versions: Vec<i64> = MIGRATIONS
        .iter()
        .map(|(version, _)| *version)
        .filter(|version| !applied.contains(version))
        .collect();
    let active = latest_activation(transaction).await?;
    let database_id_check =
        platform_activation::database_id_check(active.as_ref(), candidate.database_id);
    if database_id_check == DatabaseIdCheck::Differs {
        refusals.push(ActivationRefusal::database_id_mismatch());
    }
    if let Some(active) = &active {
        if active.posture != candidate.posture {
            refusals.push(ActivationRefusal::posture_mismatch(active.posture));
        }
    }
    if !candidate.document_store {
        if let Some(policy) = candidate
            .project
            .review_policies
            .iter()
            .find(|policy| policy.uses_files())
        {
            refusals.push(ActivationRefusal::document_store_missing(format!(
                "review policy {} returns or shows a file",
                policy.id
            )));
        }
    }
    for refusal in pending_migration_refusals(transaction, &pending_schema_versions).await? {
        refusals.push(ActivationRefusal::new(
            migration_refusal_code(&refusal).expect("a destructive-migration refusal"),
            "database",
            refusal.to_string(),
        ));
    }
    let effects = match schema_version {
        None => Some(empty_database_effects(candidate, &mut refusals)),
        Some(version) if version >= EFFECTS_SCHEMA_VERSION && readable => {
            let (effects, effect_refusals) = evaluate_effects(transaction, candidate).await?;
            refusals.extend(effect_refusals);
            Some(effects)
        }
        Some(_) => None,
    };
    if let (Some(active), Some(effects)) = (&active, &effects) {
        if refusals.is_empty()
            && active.package_digest == candidate.package_digest
            && pending_schema_versions.is_empty()
            && effects.changes_nothing()
            && database_id_check == DatabaseIdCheck::Matches
            && role.as_ref().is_some_and(|role| {
                role.mode == active.role_mode
                    && (role.mode == RoleMode::Single || role.grants_current)
            })
        {
            refusals.push(ActivationRefusal::new(
                "already-active",
                "runtime.yaml:/package",
                format!(
                    "package {} is already the active package in this database; nothing needs applying",
                    active.package_digest
                ),
            ));
        }
    }
    Ok(Analysis {
        active,
        database_id_check,
        schema_version,
        pending_schema_versions,
        effects,
        refusals,
        role_observed: role.is_some(),
    })
}

/// The effects of the first activation of an empty database: no work is
/// open, every source generation is recorded, and every template is added.
fn empty_database_effects(
    candidate: &ActivationCandidate<'_>,
    refusals: &mut Vec<ActivationRefusal>,
) -> ActivationEffects {
    let mut task_templates = Vec::new();
    for template in &candidate.project.task_templates {
        match template_document(template) {
            Ok(_) => task_templates.push(TaskTemplateEffect {
                template_id: template.id.clone(),
                template_version: template.version.clone(),
                change: TemplateChange::Added,
            }),
            Err(refusal) => refusals.push(refusal),
        }
    }
    ActivationEffects {
        open_work: OpenWork::default(),
        task_templates,
    }
}

/// Read what happens to open work, source generation changes, and task
/// template changes against a schema at least [`EFFECTS_SCHEMA_VERSION`].
async fn evaluate_effects(
    transaction: &Transaction<'_>,
    candidate: &ActivationCandidate<'_>,
) -> Result<(ActivationEffects, Vec<ActivationRefusal>), StoreError> {
    let mut refusals = Vec::new();
    let open_work = open_work_in(
        transaction,
        &candidate.configuration(),
        candidate.completion_destinations,
    )
    .await?;
    if !candidate.document_store {
        let needed = crate::review::files::files_in_use(transaction).await?;
        if needed.open + needed.settled + needed.erasures > 0 {
            refusals.push(ActivationRefusal::document_store_missing(format!(
                "{} open case(s) return or show a file, {} settled case(s) name one and {} \
                 file deletion(s) are waiting",
                needed.open, needed.settled, needed.erasures
            )));
        }
    }
    let mut task_templates = Vec::new();
    let mut configured = BTreeSet::new();
    let stored: BTreeMap<(String, String), (Value, bool)> = transaction
        .query(
            "SELECT template_id,template_version,document,active FROM casework_task_templates",
            &[],
        )
        .await?
        .into_iter()
        .map(|row| ((row.get(0), row.get(1)), (row.get(2), row.get(3))))
        .collect();
    for template in &candidate.project.task_templates {
        configured.insert((template.id.clone(), template.version.clone()));
        let document = match template_document(template) {
            Ok(document) => document,
            Err(refusal) => {
                refusals.push(refusal);
                continue;
            }
        };
        let change = match stored.get(&(template.id.clone(), template.version.clone())) {
            None => TemplateChange::Added,
            Some((stored, _))
                if crate::task_grants::template_behavior(stored.clone())
                    != crate::task_grants::template_behavior(document.clone()) =>
            {
                refusals.push(ActivationRefusal::new(
                    "template-changed",
                    "casework.yaml:/taskTemplates",
                    format!(
                        "task template {} version {} is already stored with a different definition, and a stored version never changes; give the changed template a new version, package the project again, then {PLAN_THEN_APPLY}",
                        template.id, template.version
                    ),
                ));
                continue;
            }
            Some((_, true)) => TemplateChange::Retained,
            Some((_, false)) => TemplateChange::Activated,
        };
        task_templates.push(TaskTemplateEffect {
            template_id: template.id.clone(),
            template_version: template.version.clone(),
            change,
        });
    }
    for ((template_id, template_version), (_, active)) in &stored {
        if *active && !configured.contains(&(template_id.clone(), template_version.clone())) {
            task_templates.push(TaskTemplateEffect {
                template_id: template_id.clone(),
                template_version: template_version.clone(),
                change: TemplateChange::Deactivated,
            });
        }
    }
    Ok((
        ActivationEffects {
            open_work,
            task_templates,
        },
        refusals,
    ))
}

fn template_document(template: &TaskTemplate) -> Result<Value, ActivationRefusal> {
    let too_large = || {
        ActivationRefusal::new(
            "template-too-large",
            "casework.yaml:/taskTemplates",
            format!(
                "task template {} version {} is larger than {MAX_TASK_TEMPLATE_BYTES} bytes once serialized; shorten it, package the project again, then {PLAN_THEN_APPLY}",
                template.id, template.version
            ),
        )
    };
    let document = serde_json::to_value(template).map_err(|_| too_large())?;
    let bytes = serde_json::to_vec(&document).map_err(|_| too_large())?;
    if bytes.len() > MAX_TASK_TEMPLATE_BYTES {
        return Err(too_large());
    }
    Ok(document)
}

async fn applied_versions(transaction: &Transaction<'_>) -> Result<Vec<i64>, StoreError> {
    let versions: Vec<i64> = MIGRATIONS.iter().map(|(version, _)| *version).collect();
    platform_activation::schema_state(transaction, &activation_layout(), &versions)
        .await
        .map(|state| state.applied)
        .map_err(platform_error)
}

async fn schema_version(transaction: &Transaction<'_>) -> Result<Option<i64>, StoreError> {
    Ok(applied_versions(transaction).await?.last().copied())
}

async fn relation_exists(transaction: &Transaction<'_>, name: &str) -> Result<bool, StoreError> {
    platform_activation::relation_exists(transaction, name)
        .await
        .map_err(platform_error)
}

pub(crate) async fn latest_activation(
    transaction: &Transaction<'_>,
) -> Result<Option<Activation>, StoreError> {
    platform_activation::active_activation(transaction, &activation_layout())
        .await
        .map_err(platform_error)
}

async fn activation_history(transaction: &Transaction<'_>) -> Result<Vec<Activation>, StoreError> {
    platform_activation::activation_history(transaction, &activation_layout())
        .await
        .map_err(platform_error)
}

/// Take the row locks runtime transactions take first, in their order: the
/// casework_meta singleton, then every source reconciliation progress row.
/// A database with neither relation has no runtime to wait for.
async fn lock_runtime_order(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    if relation_exists(transaction, "casework_meta").await? {
        transaction
            .query(
                "SELECT 1 FROM casework_meta WHERE singleton=true FOR UPDATE",
                &[],
            )
            .await?;
    }
    Ok(())
}

/// The schema holding the activation ledger this connection's search path
/// reaches first, when this connection's role cannot read that ledger: it
/// lacks USAGE on the schema, which hides the ledger so the database would
/// read as empty, or SELECT on `casework_activations` or
/// `casework_schema_migrations`, as a rotated runtime role does before apply
/// grants it. `pg_class` names the ledger whatever the role may use.
pub(crate) async fn unreadable_ledger(
    client: &impl GenericClient,
) -> Result<Option<String>, StoreError> {
    platform_activation::unreadable_ledger(client, &activation_layout())
        .await
        .map_err(platform_error)
}

/// The authority of `role`, or of this connection's role when none is
/// given, over the activation ledger. The role is single-role when it can
/// write the ledger in any way: a superuser or row-security bypass attribute,
/// a delete or truncate privilege on either ledger, an insert or update
/// privilege on either ledger or on any of its columns, membership in
/// the ledger's or the schema's owner, or, when `role` is named, membership
/// in this connection's role. It is single-role too when it can reach the
/// ledger through code that runs as the migration role: it owns, or is a
/// member of the owner of, a Casework relation or function, holds TRIGGER on
/// a Casework table or view, or holds CREATE on the schema, or when a
/// trigger no Casework migration creates is attached to a Casework table.
/// Absent when the role cannot see the ledger.
async fn observe_role(
    transaction: &Transaction<'_>,
    role: Option<&str>,
) -> Result<Option<RoleObservation>, StoreError> {
    platform_activation::observe_role(transaction, &activation_layout(), role, &[])
        .await
        .map_err(platform_error)
}

/// The SQL statements that take away `role`'s authority to reach the
/// activation ledger through code that runs as the migration role, or this
/// connection's role's when none is given: move each Casework schema object a
/// role it belongs to owns back to the migration role, revoke every CREATE
/// grant on the schema and every TRIGGER grant on a Casework table or view
/// that reaches it, `PUBLIC`'s included, and drop every trigger on a Casework
/// table that no Casework migration creates. `role` is measured against this
/// connection's role, the migration role; without one it is measured
/// against the ledger's owner. Empty when there is none of these, and for a
/// superuser or a member of the migration role, whose authority no owner
/// correction, revoke, or drop takes away.
async fn stray_authority(
    transaction: &Transaction<'_>,
    role: Option<&str>,
) -> Result<Vec<String>, StoreError> {
    platform_activation::stray_authority(transaction, &activation_layout(), role)
        .await
        .map_err(platform_error)
}

/// The `ALTER DEFAULT PRIVILEGES` statement that takes away a default
/// privilege of this connection's role, the migration role, granting
/// `role` TRIGGER on the tables it creates in the Casework schema, directly,
/// through `PUBLIC`, or through a role `role` belongs to. Apply refuses it
/// before any migration: a refusal after the migrations would name tables
/// its rollback removes, and apply never revokes TRIGGER itself.
async fn default_trigger_grant(
    transaction: &Transaction<'_>,
    role: &str,
) -> Result<Option<String>, StoreError> {
    platform_activation::default_trigger_grant(transaction, role)
        .await
        .map(|grant| grant.map(|grant| grant.statement()))
        .map_err(platform_error)
}

/// The `ALTER DEFAULT PRIVILEGES` statement that takes away a default
/// privilege of the activation ledger's owner, the migration role, granting
/// this connection's role TRIGGER on the tables it creates in the ledger's
/// schema, directly, through `PUBLIC`, or through a role this one belongs
/// to. It is the grant [`default_trigger_grant`] reads from the migration
/// role's side, read from the runtime role's side for a plan. A connection
/// that is the ledger's owner has none.
async fn default_trigger_grant_to_current_user(
    transaction: &Transaction<'_>,
) -> Result<Option<String>, StoreError> {
    platform_activation::default_trigger_grant_to_current_user(transaction, &activation_layout())
        .await
        .map(|grant| grant.map(|grant| grant.statement()))
        .map_err(platform_error)
}

/// The next action for stray authority `statements` from
/// [`stray_authority`]. Moving an object's ownership to the migration role
/// takes the runtime role's grants on it too, so apply must reissue them; a
/// revoke or a drop takes nothing apply issued.
fn stray_authority_fix(statements: &[String]) -> String {
    let owner_changes = statements
        .iter()
        .any(|statement| statement.contains(" OWNER TO "));
    let statements = statements
        .iter()
        .map(|statement| format!("`{statement}`"))
        .collect::<Vec<_>>()
        .join(" and ");
    if owner_changes {
        format!(
            "run {statements} as a database administrator, then `caseworkctl apply --runtime-config \
             FILE` to reissue the runtime role's grants"
        )
    } else {
        format!(
            "run {statements} as the migration role, then rerun the command that refused, or \
             `caseworkctl plan --runtime-config FILE` to confirm"
        )
    }
}

/// Give `runtime_user` what the service needs in the Casework schema, and
/// take away its write access to both ledgers. A TRIGGER privilege it holds
/// was already refused by [`stray_authority`]. Every statement is
/// idempotent, and every split-role apply reissues them.
async fn grant_runtime_role(
    transaction: &Transaction<'_>,
    runtime_user: &str,
) -> Result<(), StoreError> {
    platform_activation::grant_runtime_role(transaction, &activation_layout(), runtime_user, &[])
        .await
        .map_err(platform_error)
}

#[cfg(test)]
mod tests {
    use registry_platform_audit::{
        operator_reason::MAXIMUM_OPERATOR_REFERENCE_CHARS, AuditProfile, InvalidOperatorReference,
        OperatorReference,
    };
    use zeroize::Zeroizing;

    use super::{
        validate_backup_reference, validate_operator_reference, ApplyRequest, DatabaseIdCheck,
        StoreError, Uuid, MAX_BACKUP_REFERENCES, MAX_BACKUP_REFERENCE_BYTES,
        MAX_OPERATOR_REFERENCE_BYTES, MIGRATIONS, MIGRATION_TRIGGERS,
        OPERATOR_REFERENCE_HASH_CLASS,
    };

    /// An active package whose runtime role the plan could not observe is
    /// not shown to need nothing. The plan names the unobserved role.
    #[test]
    fn an_unobserved_runtime_role_needs_a_person() {
        use super::{unattended_reasons, ActivationEffects, Analysis};
        use registry_platform_activation::{Activation, PlanKind, RoleMode};
        let analysis = |role_observed| Analysis {
            active: Some(Activation {
                activation_id: uuid::Uuid::nil(),
                apply_order: 1,
                package_digest: "sha256:a".to_owned(),
                predecessor_package_digest: None,
                database_id: "db".to_owned(),
                plan_kind: PlanKind::Initial,
                applied_at: chrono::Utc::now(),
                operator_reference_hash: None,
                backup_references: Vec::new(),
                role_mode: RoleMode::Split,
                posture: registry_platform_config::Posture::Production,
                runtime_role: None,
            }),
            database_id_check: DatabaseIdCheck::Matches,
            schema_version: Some(1),
            pending_schema_versions: Vec::new(),
            effects: Some(ActivationEffects {
                open_work: crate::OpenWork::default(),
                task_templates: Vec::new(),
            }),
            refusals: Vec::new(),
            role_observed,
        };
        let codes = |role_observed| {
            unattended_reasons(&analysis(role_observed), "sha256:a")
                .into_iter()
                .map(|reason| reason.code)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            codes(false),
            ["casework.unattended.runtime-role-unobserved"]
        );
        assert_eq!(codes(true), ["casework.unattended.role-mode-change"]);
    }

    /// CFG-NAME-2: the comparison a plan report states is a kebab-case value.
    #[test]
    fn cfg_name_2_the_database_id_check_is_written_in_kebab_case() {
        for (check, written) in [
            (DatabaseIdCheck::NotRecorded, "\"not-recorded\""),
            (DatabaseIdCheck::Matches, "\"matches\""),
            (DatabaseIdCheck::Differs, "\"differs\""),
        ] {
            assert_eq!(serde_json::to_string(&check).unwrap(), written);
        }
    }

    /// Every `CREATE TRIGGER` in the migrations, as table, trigger, and
    /// function.
    fn created_triggers() -> Vec<(String, String, String)> {
        let mut found = Vec::new();
        for (_, sql) in MIGRATIONS {
            let words: Vec<String> = sql
                .split(|c: char| c.is_whitespace() || c == '(' || c == ';')
                .filter(|word| !word.is_empty())
                .map(str::to_owned)
                .collect();
            for (at, word) in words.iter().enumerate() {
                // CREATE TRIGGER, CREATE OR REPLACE TRIGGER, and CREATE
                // CONSTRAINT TRIGGER.
                if !word.eq_ignore_ascii_case("TRIGGER")
                    || at == 0
                    || !["CREATE", "REPLACE", "CONSTRAINT"]
                        .iter()
                        .any(|before| words[at - 1].eq_ignore_ascii_case(before))
                {
                    continue;
                }
                let rest = &words[at + 1..];
                let table = rest
                    .iter()
                    .position(|word| word.eq_ignore_ascii_case("ON"))
                    .map(|on| rest[on + 1].clone())
                    .expect("a trigger names its table");
                let function = rest
                    .iter()
                    .position(|word| word.eq_ignore_ascii_case("FUNCTION"))
                    .map(|function| rest[function + 1].clone())
                    .expect("a trigger names its function");
                found.push((table, rest[0].clone(), function));
            }
        }
        found.sort();
        found
    }

    #[test]
    fn the_known_triggers_are_exactly_the_ones_the_migrations_create() {
        let mut known: Vec<_> = MIGRATION_TRIGGERS
            .iter()
            .map(|known| {
                (
                    known.relation.to_owned(),
                    known.trigger.to_owned(),
                    known.function.to_owned(),
                )
            })
            .collect();
        known.sort();
        assert_eq!(created_triggers(), known);
    }

    fn spaced_backup() -> String {
        format!("snapshot {}", "x".repeat(MAX_BACKUP_REFERENCE_BYTES - 9))
    }

    fn apply_req(operator: Option<&str>, backups: &[&str]) -> ApplyRequest {
        ApplyRequest {
            operator_reference: operator.map(str::to_owned),
            backup_references: backups.iter().copied().map(str::to_owned).collect(),
            accept_blocked: 0,
        }
    }

    #[test]
    fn validate_operator_reference_and_apply_request_use_shared_grammar() {
        assert_eq!(
            MAX_OPERATOR_REFERENCE_BYTES,
            MAXIMUM_OPERATOR_REFERENCE_CHARS
        );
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
            if let Some(text) = value {
                assert!(validate_operator_reference(text).is_ok(), "{case}");
            }
            let req = apply_req(value, &[]);
            assert!(
                req.validate().is_ok() && req.operator_reference.as_deref() == value,
                "{case}"
            );
        }

        let canary = "op-canary-9f2a1d";
        let (backup, guidance) = (spaced_backup(), InvalidOperatorReference.to_string());
        let too_long = format!(
            "A{canary}{}",
            "9".repeat(MAXIMUM_OPERATOR_REFERENCE_CHARS - canary.len())
        );
        assert_eq!(too_long.len(), MAXIMUM_OPERATOR_REFERENCE_CHARS + 1);
        for (case, value) in [
            ("lead-dot", ".op-canary-9f2a1d"),
            ("lead-underscore", "_op-canary-9f2a1d"),
            ("lead-colon", ":op-canary-9f2a1d"),
            ("lead-slash", "/op-canary-9f2a1d"),
            ("lead-hash", "#op-canary-9f2a1d"),
            ("lead-hyphen", "-op-canary-9f2a1d"),
            ("blank", ""),
            ("65-char", too_long.as_str()),
            ("internal-space", "change op-canary-9f2a1d"),
            ("lead-space", " op-canary-9f2a1d"),
            ("trail-space", "op-canary-9f2a1d "),
            ("lead-tab", "\top-canary-9f2a1d"),
            ("trail-tab", "op-canary-9f2a1d\t"),
            ("newline", "op-canary-9f2a1d\n42"),
            ("cr", "op-canary-9f2a1d\r"),
            ("nul", "op-canary-9f2a1d\u{0}42"),
            ("non-ascii-trail", "op-canary-9f2a1d-é"),
            ("non-ascii-lead", "Öop-canary-9f2a1d"),
            ("non-ascii-zwsp", "op-canary-9f2a1d\u{200b}"),
            ("disallowed-punct", "op-canary-9f2a1d@42"),
        ] {
            let Err(message) = validate_operator_reference(value) else {
                panic!("expected operator reference refusal: {case}");
            };
            assert!(
                message.contains("--operator-reference")
                    && message.contains(&guidance)
                    && !message.contains(canary),
                "{case}"
            );
            let req = apply_req(Some(value), &[backup.as_str()]);
            assert!(matches!(req.validate(), Err(StoreError::Invalid)), "{case}");
        }
    }

    #[test]
    fn backup_reference_validation_stays_independent_of_operator_reference() {
        assert_eq!(
            (MAX_BACKUP_REFERENCE_BYTES, MAX_BACKUP_REFERENCES),
            (512, 16)
        );
        let (backup, op) = (spaced_backup(), Some("OPS-1042"));
        assert_eq!(backup.len(), MAX_BACKUP_REFERENCE_BYTES);
        for (case, operator, count, text) in [
            ("spaced-512-no-op", None, 1, backup.as_str()),
            ("spaced-512-with-op", op, 1, backup.as_str()),
            ("surrounding-whitespace", op, 1, " snapshot 1 "),
            ("lead-punct-non-ascii", op, 1, "-snapshot @ backup-é 1"),
            ("max-16", op, MAX_BACKUP_REFERENCES, backup.as_str()),
        ] {
            assert!(validate_backup_reference(text).is_ok(), "{case}");
            let req = apply_req(operator, &vec![text; count]);
            assert!(
                req.validate().is_ok()
                    && req
                        .backup_references
                        .iter()
                        .all(|item| item.as_str() == text),
                "{case}"
            );
        }

        let canary = "backup-canary-4b1c";
        let guidance = InvalidOperatorReference.to_string();
        let too_long = format!(
            "{canary} {}",
            "x".repeat(MAX_BACKUP_REFERENCE_BYTES - canary.len())
        );
        assert_eq!(too_long.len(), MAX_BACKUP_REFERENCE_BYTES + 1);
        for (case, value) in [
            ("blank-backup", ""),
            ("513-byte-backup", too_long.as_str()),
            ("control-newline-backup", "backup-canary-4b1c\nline"),
            ("control-nul-backup", "backup-canary-4b1c\u{0}1"),
        ] {
            let Err(message) = validate_backup_reference(value) else {
                panic!("expected backup refusal: {case}");
            };
            assert!(
                !message.contains(&guidance) && !message.contains(canary),
                "{case}"
            );
            let req = apply_req(op, &[value]);
            assert!(matches!(req.validate(), Err(StoreError::Invalid)), "{case}");
        }
        let too_many = apply_req(op, &["snapshot 1"; MAX_BACKUP_REFERENCES + 1]);
        assert!(
            matches!(too_many.validate(), Err(StoreError::Invalid)),
            "17-backups"
        );
    }

    #[test]
    fn activation_operator_reference_preserves_keyed_activation_scoped_hash() {
        assert_eq!(
            OPERATOR_REFERENCE_HASH_CLASS,
            "casework-operator-reference-v1"
        );
        let profile =
            AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![7u8; 32])).unwrap();
        let keys = profile.key_hasher();
        let hash = |id: Uuid, text: &str| {
            keys.audit_reference_hash(OPERATOR_REFERENCE_HASH_CLASS, &id.to_string(), text)
                .unwrap()
        };
        let (first, second) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let value = "Ops.2026_12:inc/1#42-A";
        let parsed = OperatorReference::parse(value).unwrap();
        let hashed = hash(first, parsed.as_str());
        assert_eq!(hashed, hash(first, value));
        assert!(
            hashed.starts_with("hmac-sha256:")
                && hashed.len() == "hmac-sha256:".len() + 64
                && !hashed.contains(value)
        );
        assert_ne!(hashed, hash(second, value));
        assert_ne!(hashed, hash(first, &value.to_ascii_lowercase()));
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Immutable package loading and explicit PostgreSQL activation.
use crate::{
    access::{AccessConfig, ActsAs, Authenticator, ProfileGrants},
    definition::{Definition, MAX_SNAPSHOT_BYTES},
    protected_state::StateKeys,
    reason::OperatorReference,
    runtime::RuntimeConfig,
    store::{
        session_name, settings_not_applied, HeldRun, SessionMode, Store, StoreSecurity,
        AUDIT_SCHEMA,
    },
    CoordinatorError, Result,
};
use registry_platform_activation::{self as activation, Layout, NewActivation, RoleMode};
use registry_platform_audit::{
    AuditDestination, AuditDestinationError, AuditProfile, AuditWriter, FileDestination,
};
use registry_platform_config::{
    package::{write_package, PackageLimits},
    DatabaseConfig, DatabasePoolConfig, DatabaseTransport, ListenerNetworkExposure,
    MetricsListenerConfig, PackageConfig, Posture, PrivateListenerConfig, RuntimeFileCheck,
    SecretProvidersConfig, SecretReference,
};
use registry_platform_yaml::{Diagnostic, Document, LocalId, Related, Severity, Source};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;
use zeroize::Zeroizing;
/// One served workflow's package pin and the access profiles allowed on it.
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WorkflowDeploymentConfig {
    /// The pinned package serving this workflow. Its workflow id must match the map key.
    pub package: PackageConfig,
    /// Access profiles with `actsAs: requester` allowed to start runs of this workflow,
    /// discover its contract, and read or list their own runs. Write `[]` to grant nobody.
    #[serde(deserialize_with = "unique_profile_ids")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::UniqueList<LocalId>", length(max = 64))
    )]
    pub starting_profiles: Vec<LocalId>,
    /// Access profiles with `actsAs: operator` allowed to read, list, inspect, and
    /// check runs of this workflow. Write `[]` to grant nobody.
    #[serde(deserialize_with = "unique_profile_ids")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::UniqueList<LocalId>", length(max = 64))
    )]
    pub operator_profiles: Vec<LocalId>,
    /// Access profiles with `actsAs: operator` allowed to retry, cancel, and reconcile
    /// runs of this workflow. Must be a subset of this workflow's `operatorProfiles`.
    /// Write `[]` to grant nobody.
    #[serde(deserialize_with = "unique_profile_ids")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::UniqueList<LocalId>", length(max = 64))
    )]
    pub recovery_profiles: Vec<LocalId>,
    /// Policy to office profile. Each profile must inspect this workflow and
    /// must be independent of its technical recovery profiles.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend(
            "maxProperties" = 64,
            "propertyNames" = {"$ref": "#/$defs/LocalId"}
        ))
    )]
    pub late_decision_policies: BTreeMap<LocalId, LateDecisionPolicy>,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LateDecisionPolicy {
    /// The office profile authorised to continue a review or record an exception.
    pub profile: LocalId,
    /// The reviewed execution revision, including the disclosure and both Action paths.
    pub workflow_revision: registry_platform_yaml::Digest,
    /// The office retains separate evidence of notice to the applicant.
    pub notice: NoticeEvidence,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum NoticeEvidence {
    OfficeReceipt,
}

fn unique_profile_ids<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<LocalId>, D::Error> {
    registry_platform_yaml::UniqueList::<LocalId>::deserialize(d)
        .map(registry_platform_yaml::UniqueList::into_vec)
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeploymentConfig {
    #[serde(deserialize_with = "crate::runtime::external")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::ExternalId", extend("maxLength" = 128)))]
    pub database_id: String,
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = "^[a-z_][a-z0-9_]{0,62}$", "maxLength" = 63)))]
    pub runtime_role: String,
    /// Access profiles with `actsAs: operator` allowed to call `doctor`. Write `[]` to grant nobody.
    #[serde(deserialize_with = "unique_profile_ids")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::UniqueList<LocalId>", length(max = 64))
    )]
    pub operator_profiles: Vec<LocalId>,
    /// Access profiles with `actsAs: operator` allowed to run deployment recovery
    /// actions (`restore-hold`, `release-restore-hold`, `release-admission-hold`,
    /// `complete-execution-recovery`, `retain`). Must be a subset of
    /// `deployment.operatorProfiles`. Write `[]` to grant nobody.
    #[serde(deserialize_with = "unique_profile_ids")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::UniqueList<LocalId>", length(max = 64))
    )]
    pub recovery_profiles: Vec<LocalId>,
    /// Served workflows keyed by workflow id. Each entry pins one package and
    /// names the access profiles allowed on that workflow.
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BTreeMap<LocalId, WorkflowDeploymentConfig>",
            extend("minProperties" = 1, "maxProperties" = 16)
        )
    )]
    pub workflows: BTreeMap<LocalId, WorkflowDeploymentConfig>,
    pub listener: PrivateListenerConfig,
    /// The operator-private socket `/metrics` is served on. When it is
    /// omitted, no metrics are served.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_listener: Option<MetricsListenerConfig>,
    pub authentication: AccessConfig,
    #[serde(rename = "auditFile")]
    #[cfg_attr(feature = "schema", schemars(extend("pattern" = registry_platform_audit::ABSOLUTE_AUDIT_PATH_PATTERN)))]
    pub audit_path: PathBuf,
    pub audit_key_ref: SecretReference,
    #[serde(deserialize_with = "crate::runtime::key_version")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::BoundedU32<1, {u32::MAX}>")
    )]
    pub active_state_key: u32,
    #[cfg_attr(
        feature = "schema",
        schemars(extend(
            "minProperties" = 1,
            "maxProperties" = 16,
            "propertyNames" = {"$ref": "#/$defs/ExternalId", "pattern": "^[1-9][0-9]*$", "maxLength": 10}
        ))
    )]
    #[serde(with = "state_key_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BTreeMap<registry_platform_yaml::ExternalId, StateKeyConfig>")
    )]
    pub state_keys: BTreeMap<String, SecretReference>,
    pub admission_key_ref: SecretReference,
}
#[derive(Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StateKeyConfig {
    key_ref: SecretReference,
}
mod state_key_map {
    use super::*;
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<BTreeMap<String, SecretReference>, D::Error> {
        BTreeMap::<registry_platform_yaml::ExternalId, StateKeyConfig>::deserialize(deserializer)
            .map(|keys| {
                keys.into_iter()
                    .map(|(version, key)| (version.into_string(), key.key_ref))
                    .collect()
            })
    }
    pub fn serialize<S: serde::Serializer>(
        keys: &BTreeMap<String, SecretReference>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let wire: BTreeMap<_, _> = keys
            .iter()
            .map(|(version, key_ref)| {
                (
                    version,
                    StateKeyConfig {
                        key_ref: key_ref.clone(),
                    },
                )
            })
            .collect();
        wire.serialize(serializer)
    }
}
impl DeploymentConfig {
    pub fn validate(&self, secrets: &SecretProvidersConfig) -> Result<()> {
        self.authentication.validate(secrets)?;
        let access_errors: Vec<_> = self
            .access_diagnostics(None)
            .into_iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .collect();
        if !access_errors.is_empty() {
            return Err(CoordinatorError::from_diagnostics(&access_errors));
        }
        self.findings(secrets)
            .into_iter()
            .next()
            .map_or(Ok(()), Err)
    }

    /// Build the per-profile grant view from the validated deployment and
    /// workflow profile lists.
    pub fn grants(&self) -> BTreeMap<LocalId, ProfileGrants> {
        let mut grants: BTreeMap<LocalId, ProfileGrants> = self
            .authentication
            .access_profiles
            .keys()
            .map(|id| (id.clone(), ProfileGrants::default()))
            .collect();
        for id in &self.operator_profiles {
            if let Some(entry) = grants.get_mut(id) {
                entry.deployment_operator = true;
            }
        }
        for id in &self.recovery_profiles {
            if let Some(entry) = grants.get_mut(id) {
                entry.deployment_recovery = true;
            }
        }
        for (workflow_id, workflow) in &self.workflows {
            for id in &workflow.starting_profiles {
                if let Some(entry) = grants.get_mut(id) {
                    entry
                        .starting_workflows
                        .push(workflow_id.as_str().to_owned());
                }
            }
            for id in &workflow.operator_profiles {
                if let Some(entry) = grants.get_mut(id) {
                    entry
                        .operator_workflows
                        .push(workflow_id.as_str().to_owned());
                }
            }
            for id in &workflow.recovery_profiles {
                if let Some(entry) = grants.get_mut(id) {
                    entry
                        .recovery_workflows
                        .push(workflow_id.as_str().to_owned());
                }
            }
        }
        grants
    }

    /// Build the verified caller authenticator with this deployment's resolved
    /// per-workflow and deployment-wide profile grants.
    pub async fn authenticator(
        &self,
        secrets: &SecretProvidersConfig,
        development: Option<&registry_platform_config::DevelopmentWitness>,
    ) -> Result<Authenticator> {
        self.validate(secrets)?;
        self.authentication
            .authenticator_with_grants(secrets, development, self.grants())
            .await
    }

    /// Accumulate every deployment-level and workflow-level access profile
    /// diagnostic (unknown profile, role mismatch, recovery-not-operator,
    /// workflow separator collision, and unused-profile warning) in one run.
    pub(crate) fn access_diagnostics(
        &self,
        file: Option<&RuntimeFileCheck<RuntimeConfig>>,
    ) -> Vec<Diagnostic> {
        let mut raw: Vec<(Diagnostic, bool)> = Vec::new();
        let mut referenced: BTreeSet<LocalId> = BTreeSet::new();
        let mut any_list_deferred = false;

        let workflow_ids: Vec<&LocalId> = self.workflows.keys().collect();
        for (first, second) in registry_platform_yaml::lookalike_local_id_pairs(
            workflow_ids.iter().map(|id| id.as_str()),
        ) {
            let first = workflow_ids[first];
            let second = workflow_ids[second];
            let mut diagnostic = Diagnostic::error(
                "coordinator.deployment.workflow-id-collision",
                format!("/deployment/workflows/{second}"),
                format!(
                    "local identifiers `{first}` and `{second}` differ only by `-` versus `_`"
                ),
                "Rename one workflow key so its identifier remains distinct after separator normalization.",
            );
            diagnostic.related.push(Related {
                file: String::new(),
                line: None,
                column: None,
                path: format!("/deployment/workflows/{first}"),
                message: format!("the other workflow is `{first}`"),
            });
            raw.push((diagnostic, true));
        }

        let profiles = &self.authentication.access_profiles;
        let check_list = |list: &[LocalId],
                          pointer: &str,
                          expected_role: ActsAs,
                          operator_scope: Option<(&BTreeSet<&LocalId>, String)>,
                          referenced: &mut BTreeSet<LocalId>,
                          any_deferred: &mut bool,
                          out: &mut Vec<(Diagnostic, bool)>| {
            let role_word = match expected_role {
                ActsAs::Requester => "requester",
                ActsAs::Operator => "operator",
            };
            let operator_list_deferred = operator_scope
                .as_ref()
                .is_some_and(|(_, op_ptr)| file.is_some_and(|f| f.defers_within(op_ptr)));
            for (index, id) in list.iter().enumerate() {
                let item_path = format!("{pointer}/{index}");
                let role_path = format!("/deployment/authentication/accessProfiles/{id}/actsAs");
                if file.is_some_and(|f| f.defers(&item_path)) {
                    *any_deferred = true;
                    continue;
                }
                referenced.insert(id.clone());
                let Some(profile) = profiles.get(id) else {
                    out.push((
                        Diagnostic::error(
                            "coordinator.access.unknown-profile",
                            item_path,
                            format!(
                                "access profile `{id}` is not declared under deployment.authentication.accessProfiles"
                            ),
                            "Name an access profile declared under deployment.authentication.accessProfiles, or declare this profile there.",
                        ),
                        false,
                    ));
                    continue;
                };
                let role_deferred = file.is_some_and(|f| f.defers(&role_path));
                if profile.acts_as != expected_role && !role_deferred {
                    let mut diagnostic = Diagnostic::error(
                        "coordinator.access.profile-role-mismatch",
                        item_path,
                        format!(
                            "access profile `{id}` does not have actsAs: {role_word}"
                        ),
                        format!(
                            "List only profiles with actsAs: {role_word} here, or set actsAs: {role_word} on `{id}`."
                        ),
                    );
                    diagnostic.related.push(Related {
                        file: String::new(),
                        line: None,
                        column: None,
                        path: role_path,
                        message: format!("profile `{id}` declares its role here"),
                    });
                    out.push((diagnostic, false));
                    continue;
                }
                if let Some((operators, op_ptr)) = &operator_scope {
                    if !operator_list_deferred && !operators.contains(id) {
                        let mut diagnostic = Diagnostic::error(
                            "coordinator.access.recovery-profile-not-operator",
                            item_path,
                            format!(
                                "recovery profile `{id}` is not listed in the matching operatorProfiles"
                            ),
                            format!(
                                "Add `{id}` to `{op_ptr}`, or remove it from recoveryProfiles."
                            ),
                        );
                        diagnostic.related.push(Related {
                            file: String::new(),
                            line: None,
                            column: None,
                            path: op_ptr.clone(),
                            message: "the matching operatorProfiles list".into(),
                        });
                        out.push((diagnostic, false));
                    }
                }
            }
        };

        let dep_operators: BTreeSet<&LocalId> = self.operator_profiles.iter().collect();
        check_list(
            &self.operator_profiles,
            "/deployment/operatorProfiles",
            ActsAs::Operator,
            None,
            &mut referenced,
            &mut any_list_deferred,
            &mut raw,
        );
        check_list(
            &self.recovery_profiles,
            "/deployment/recoveryProfiles",
            ActsAs::Operator,
            Some((&dep_operators, "/deployment/operatorProfiles".to_owned())),
            &mut referenced,
            &mut any_list_deferred,
            &mut raw,
        );
        for (workflow_id, workflow) in &self.workflows {
            let wf_base = format!("/deployment/workflows/{workflow_id}");
            let wf_operators: BTreeSet<&LocalId> = workflow.operator_profiles.iter().collect();
            check_list(
                &workflow.starting_profiles,
                &format!("{wf_base}/startingProfiles"),
                ActsAs::Requester,
                None,
                &mut referenced,
                &mut any_list_deferred,
                &mut raw,
            );
            check_list(
                &workflow.operator_profiles,
                &format!("{wf_base}/operatorProfiles"),
                ActsAs::Operator,
                None,
                &mut referenced,
                &mut any_list_deferred,
                &mut raw,
            );
            check_list(
                &workflow.recovery_profiles,
                &format!("{wf_base}/recoveryProfiles"),
                ActsAs::Operator,
                Some((&wf_operators, format!("{wf_base}/operatorProfiles"))),
                &mut referenced,
                &mut any_list_deferred,
                &mut raw,
            );
        }

        if !any_list_deferred {
            for id in profiles.keys() {
                if !referenced.contains(id) {
                    raw.push((
                        Diagnostic::warning(
                            "coordinator.access.unused-profile",
                            format!("/deployment/authentication/accessProfiles/{id}"),
                            format!("access profile `{id}` is not named by any deployment or workflow profile list"),
                            "Name this profile in deployment.operatorProfiles, deployment.recoveryProfiles, or a workflow's startingProfiles, operatorProfiles or recoveryProfiles, or remove it.",
                        ),
                        true,
                    ));
                }
            }
        }

        raw.into_iter()
            .map(|(diagnostic, at_key)| {
                let Some(file) = file else {
                    return diagnostic;
                };
                let severity = diagnostic.severity;
                let mut positioned = if at_key {
                    file.error_at_key(
                        crate::runtime::KIND,
                        &diagnostic.code,
                        &diagnostic.path,
                        diagnostic.message,
                        diagnostic.suggested_action,
                    )
                } else {
                    file.error_at(
                        crate::runtime::KIND,
                        &diagnostic.code,
                        &diagnostic.path,
                        diagnostic.message,
                        diagnostic.suggested_action,
                    )
                };
                positioned.severity = severity;
                for related in diagnostic.related {
                    if at_key {
                        file.add_related_key(&mut positioned, &related.path, related.message);
                    } else {
                        file.add_related_at(&mut positioned, &related.path, related.message);
                    }
                }
                positioned
            })
            .collect()
    }

    pub(crate) fn findings(&self, secrets: &SecretProvidersConfig) -> Vec<CoordinatorError> {
        let mut errors = Vec::new();
        if self.workflows.is_empty() || self.workflows.len() > MAX_WORKFLOWS {
            errors.push(config_fail(
                "deployment.workflows",
                "declare one to sixteen served workflows under deployment.workflows",
            ));
        }
        if self.operator_profiles.len() > 64 {
            errors.push(config_fail(
                "deployment.operatorProfiles",
                "list at most sixty-four operator access profiles",
            ));
        }
        if self.recovery_profiles.len() > 64 {
            errors.push(config_fail(
                "deployment.recoveryProfiles",
                "list at most sixty-four recovery access profiles",
            ));
        }
        let mut roots = BTreeSet::new();
        let mut digests = BTreeSet::new();
        for (workflow_id, entry) in &self.workflows {
            let field = format!("deployment.workflows.{workflow_id}");
            let package = &entry.package;
            let pkg_field = format!("{field}.package");
            if let Err(error) = package.check() {
                let leaf = error.field().strip_prefix("package.").unwrap_or("root");
                errors.push(config_fail(
                    &format!("{pkg_field}.{leaf}"),
                    "configure an absolute package root and pinned sha256 digest",
                ));
            }
            match &package.expected_digest {
                None => errors.push(config_fail(
                    &format!("{pkg_field}.expectedDigest"),
                    "pin the immutable package digest",
                )),
                Some(digest) if !digests.insert(digest) => errors.push(config_fail(
                    &format!("{pkg_field}.expectedDigest"),
                    "list each package once; one package serves one workflow",
                )),
                Some(_) => {}
            }
            if !roots.insert(&package.root) {
                errors.push(config_fail(
                    &format!("{pkg_field}.root"),
                    "list each package directory once; one package serves one workflow",
                ));
            }
            if entry.late_decision_policies.len() > 64
                || entry.late_decision_policies.values().any(|p| {
                    !entry.operator_profiles.contains(&p.profile)
                        || entry.recovery_profiles.contains(&p.profile)
                })
            {
                errors.push(config_fail(&format!("{field}.lateDecisionPolicies"), "Bind up to sixty-four policies to workflow operators who do not have workflow recovery rights."));
            }
            for (list_name, list) in [
                ("startingProfiles", &entry.starting_profiles),
                ("operatorProfiles", &entry.operator_profiles),
                ("recoveryProfiles", &entry.recovery_profiles),
            ] {
                if list.len() > 64 {
                    errors.push(config_fail(
                        &format!("{field}.{list_name}"),
                        "list at most sixty-four access profiles",
                    ));
                }
            }
        }
        if !self.listener.is_valid() {
            errors.push(config_fail(
                "deployment.listener",
                "configure a private listener with explicit TLS termination",
            ));
        }
        if let Some(metrics) = &self.metrics_listener {
            if let Err(cause) = check_metrics_listener(
                metrics.bind.socket_addr(),
                metrics.network_exposure,
                self.listener.bind.socket_addr(),
            ) {
                errors.push(config_fail(
                    "deployment.metricsListener.bind",
                    format!(
                        "metricsListener.bind is refused because {cause}. {}",
                        cause.remedy("deployment.metricsListener.networkExposure")
                    ),
                ));
            }
        }
        if self.database_id.is_empty()
            || self.database_id.len() > 128
            || self.database_id.chars().any(char::is_control)
        {
            errors.push(config_fail(
                "deployment.databaseId",
                "supply the deployment's stable database identity within 128 bytes",
            ));
        }
        if !valid_identifier(&self.runtime_role) {
            errors.push(config_fail(
                "deployment.runtimeRole",
                "name the lowercase runtime PostgreSQL role within 63 bytes",
            ));
        }
        if let Err(error) = FileDestination::new(&self.audit_path) {
            let finding = if matches!(
                error,
                AuditDestinationError::RelativePath | AuditDestinationError::InvalidPathComponent
            ) {
                config_fail(
                    "deployment.auditFile",
                    "Use an absolute audit file path without . or .. components.",
                )
            } else {
                let mut finding = config_fail("deployment.auditFile", error.suggested_action());
                finding.message = error.to_string();
                finding
            };
            errors.push(finding);
        }
        if self.active_state_key == 0
            || self.state_keys.is_empty()
            || self.state_keys.len() > 16
            || !self
                .state_keys
                .contains_key(&self.active_state_key.to_string())
            || self
                .state_keys
                .keys()
                .any(|key| match key.parse::<std::num::NonZeroU32>() {
                    Ok(id) => id.to_string() != *key,
                    Err(_) => true,
                })
        {
            errors.push(config_fail("deployment.stateKeys", "configure 1..=16 deployment.stateKeys with canonical nonzero u32 versions and select an existing version in deployment.activeStateKey"));
        }
        errors.extend(self.authentication.findings());
        for (field, r) in [
            ("deployment.auditKeyRef", &self.audit_key_ref),
            ("deployment.admissionKeyRef", &self.admission_key_ref),
        ] {
            if secrets.check_reference(field, r.as_str()).is_err() {
                errors.push(config_fail(field, "enable each referenced secret provider"));
            }
        }
        for (version, r) in &self.state_keys {
            let field = format!("deployment.stateKeys.{version}.keyRef");
            if secrets.check_reference(&field, r.as_str()).is_err() {
                errors.push(config_fail(&field, "enable each state-key secret provider"));
            }
        }
        errors
    }
}
/// The most workflows one deployment serves, so the worker's definition cache
/// and every per-workflow plan stay bounded.
pub const MAX_WORKFLOWS: usize = 16;
fn valid_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_lowercase() || i > 0 && b.is_ascii_digit())
}
fn fail(advice: &str) -> CoordinatorError {
    CoordinatorError::new("deployment.refused", "the deployment contract was refused")
        .suggest(advice)
}
// Keep audit-open diagnostics value-free, including custom I/O error messages.
fn audit_open_refusal(error: registry_platform_audit::AuditError) -> CoordinatorError {
    use registry_platform_audit::AuditError;
    use std::io::ErrorKind;
    let category = match error {
        AuditError::SinkLocked { .. } => "sink-locked",
        AuditError::Io(error) => match error.kind() {
            ErrorKind::PermissionDenied => "io-permission-denied",
            ErrorKind::NotFound => "io-not-found",
            ErrorKind::InvalidData => "io-invalid-data",
            _ => "io-other",
        },
        AuditError::Json(_) => "invalid-format",
        _ => "other",
    };
    fail(&format!(
        "restore writable durable audit custody ({category})"
    ))
}
/// The metrics listener serves operator data, so it binds only a loopback or
/// private address on its own nonzero port, a wildcard only under
/// `container-private`, and never the socket the public listener already
/// covers. The rule is the platform's.
fn check_metrics_listener(
    metrics: SocketAddr,
    exposure: ListenerNetworkExposure,
    listener: SocketAddr,
) -> std::result::Result<(), registry_platform_config::MetricsBindError> {
    registry_platform_config::check_metrics_bind(metrics, exposure, &[("listener", listener)])
}

fn config_fail(field: &str, advice: impl Into<String>) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.deployment.configuration",
        "the deployment configuration was refused",
    )
    .at("runtime.yaml", crate::runtime::pointer(field))
    .suggest(advice)
}
fn limits() -> PackageLimits {
    PackageLimits {
        max_files: 3,
        max_file_bytes: MAX_SNAPSHOT_BYTES as u64,
        max_total_bytes: MAX_SNAPSHOT_BYTES as u64,
        max_depth: 1,
        max_path_bytes: 64,
    }
}
pub struct LoadedPackage {
    pub definition: Arc<Definition>,
    pub digest: String,
}
/// The verified packages one deployment serves, keyed by workflow (the package's
/// workflow id), and the digest that identifies the whole set.
pub struct Workflows {
    packages: BTreeMap<String, Arc<LoadedPackage>>,
    digest: String,
}
impl Workflows {
    pub fn get(&self, workflow: &str) -> Option<&Arc<LoadedPackage>> {
        self.packages.get(workflow)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Arc<LoadedPackage>)> {
        self.packages.iter()
    }
    pub fn len(&self) -> usize {
        self.packages.len()
    }
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
    /// The set digest the activation ledger and control row record.
    pub fn digest(&self) -> &str {
        &self.digest
    }
    pub fn package_digests(&self) -> BTreeMap<String, String> {
        self.packages
            .iter()
            .map(|(workflow, package)| (workflow.clone(), package.digest.clone()))
            .collect()
    }
    /// Every workflow's workflow must bind to configured connections.
    pub fn validate(&self, runtime: &RuntimeConfig) -> Result<()> {
        runtime.validate_evidence_targets()?;
        for package in self.packages.values() {
            runtime.validate_workflow(&package.definition.workflow)?;
        }
        for source in runtime.event_sources.values() {
            for workflow in source.triggers.keys() {
                let package = self.get(workflow.as_str());
                check_trigger_keys(runtime, workflow, package.map(|p| p.definition.as_ref()))?;
            }
        }
        Ok(())
    }
}
/// Every event source key of one workflow must belong to a trigger that the
/// workflow binds to that source. A workflow without a definition is not
/// deployed, so it has no triggers.
pub(crate) fn check_trigger_keys(
    runtime: &RuntimeConfig,
    workflow: &LocalId,
    definition: Option<&Definition>,
) -> Result<()> {
    for (alias, source) in &runtime.event_sources {
        let Some(triggers) = source.triggers.get(workflow) else {
            continue;
        };
        for trigger in triggers.0.keys() {
            let deployed = definition
                .and_then(|definition| definition.workflow.event_triggers.get(trigger.as_str()));
            if deployed.is_none_or(|trigger| trigger.source != *alias) {
                let field =
                    format!("eventSources.{alias}.triggers.{workflow}.{trigger}.hmacSha256KeyRef");
                return Err(CoordinatorError::new(
                    "coordinator.event.configuration",
                    "the event trigger configuration was refused",
                )
                .at("runtime.yaml", format!("/{}", field.replace('.', "/")))
                .suggest(format!(
                    "Remove {field} or deploy the corresponding trigger bound to {alias}."
                )));
            }
        }
    }
    Ok(())
}
/// The order-independent identity of a set of package digests. A package
/// digest fixes its workflow id, so this also identifies the workflows served.
fn set_digest<'a>(digests: impl IntoIterator<Item = &'a str>) -> String {
    let sorted: BTreeSet<&str> = digests.into_iter().collect();
    let bytes = serde_json::to_vec(&sorted).expect("a list of strings encodes as JSON");
    registry_platform_config::sha256_uri(&bytes)
}
/// The set digest of the configured pins, without reading the packages.
pub fn workflows_digest(config: &DeploymentConfig) -> Result<String> {
    let digests = config
        .workflows
        .values()
        .map(|workflow| workflow.package.expected_digest.as_deref())
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| fail("pin every package digest under deployment.workflows"))?;
    Ok(set_digest(digests))
}
/// A replacement may drop the messages of its waits for new runs. The registered operator
/// lists must still be usable for the earlier procedure's outstanding work.
pub(crate) fn check_work_access(
    definition: &crate::definition::Definition,
    entry: &WorkflowDeploymentConfig,
) -> Result<()> {
    let flow = &definition.workflow;
    for policy in flow
        .follow_up
        .values()
        .filter_map(|work| work.late_decision.as_ref())
    {
        if !entry.late_decision_policies.iter().any(|(id, grant)| {
            id.as_str() == policy.policy
                && grant.workflow_revision.as_str() == definition.digest
                && entry.operator_profiles.contains(&grant.profile)
                && !entry.recovery_profiles.contains(&grant.profile)
        }) {
            return Err(config_fail(
                &format!("/deployment/workflows/{}/lateDecisionPolicies", flow.id),
                "Bind the late decision policy to a dedicated office operator, the reviewed workflow revision and an office notice receipt.",
            ));
        }
    }
    if (!flow.follow_up.is_empty()
        || flow.deadline_follow_up.is_some()
        || flow.messages().next().is_some())
        && (entry.operator_profiles.is_empty() || entry.recovery_profiles.is_empty())
    {
        return Err(config_fail(&format!("/deployment/workflows/{}/recoveryProfiles",flow.id),
            "Configure workflow operatorProfiles to monitor outstanding work and recoveryProfiles to check receipts and record office resolutions."));
    }
    Ok(())
}

/// Verify every pinned package and confirm its workflow id matches its
/// `deployment.workflows` map key. Snapshot restore already requires `LocalId`.
pub fn load_workflows(config: &DeploymentConfig) -> Result<Workflows> {
    if config.workflows.is_empty() {
        return Err(config_fail(
            "deployment.workflows",
            "declare one to sixteen served workflows under deployment.workflows",
        ));
    }
    let mut packages = BTreeMap::new();
    for (key, entry) in &config.workflows {
        let field = format!("/deployment/workflows/{key}/package");
        let package = load_package(&entry.package)
            .map_err(|error| error.at("runtime.yaml", field.clone()))?;
        let workflow = package.definition.workflow.id.clone();
        if workflow != key.as_str() {
            return Err(CoordinatorError::new(
                "coordinator.workflow.package-mismatch",
                format!(
                    "package serves workflow `{workflow}`, which does not match deployment.workflows.{key}"
                ),
            )
            .at("runtime.yaml", field)
            .suggest(format!(
                "Key this entry under deployment.workflows.{workflow}, or point deployment.workflows.{key}.package at the package for `{key}`."
            )));
        }
        check_work_access(&package.definition, entry)?;
        packages.insert(workflow, Arc::new(package));
    }
    let digest = set_digest(packages.values().map(|package| package.digest.as_str()));
    Ok(Workflows { packages, digest })
}
/// Write a checked project as a package into a new directory. A project
/// with a fixtures directory is packaged only when every fixture passes.
pub fn package(project: &Path, output: &Path) -> Result<String> {
    let read = crate::project_read::ProjectRead::start(project, false)?;
    let (definition, workflow) = Definition::load_project(project)?;
    let root = project.canonicalize().map_err(|_| {
        CoordinatorError::from_diagnostics(&[crate::project_check::unreadable(project)])
    })?;
    for name in ["scenarios.yaml", "scenarios.yml"] {
        let path = root.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                crate::project_check::inspect_root_yaml(&path, metadata.is_file())
                    .map_err(CoordinatorError::from_report)?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(CoordinatorError::from_diagnostics(&[
                    crate::project_check::unreadable(&path),
                ]));
            }
        }
    }
    let fixtures = project.join(crate::scenarios::FIXTURES_DIR);
    match std::fs::symlink_metadata(&fixtures) {
        Ok(_) => passing_scenarios(&definition, &workflow, &fixtures)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {
            return Err(CoordinatorError::from_diagnostics(&[
                crate::project_check::unreadable(&fixtures),
            ]));
        }
    }
    if workflow.root().pointer("/authoring").is_some() {
        crate::authoring::planner::installation_check::verify_companions(project)?;
        read.finish()?;
    }
    let files = BTreeMap::from([(
        "definition.json".into(),
        definition.snapshot()?.into_bytes(),
    )]);
    write_package(output, &files, None, &limits(), "coordinatorctl package")
        .map(|p| p.digest().to_owned())
        .map_err(|error| {
            CoordinatorError::new("package.refused", error.to_string()).suggest(
                "Name a directory that does not exist yet with --output; a package is written once and never changed in place.",
            )
        })
}
fn passing_scenarios(definition: &Definition, workflow: &Document, path: &Path) -> Result<()> {
    let fixtures = crate::scenarios::load_fixtures_directory(path)?;
    let (cases, mut diagnostics) = crate::scenarios::run_fixtures(definition, workflow, &fixtures);
    let failed = cases
        .iter()
        .filter(|case| case["status"] == "failed")
        .count();
    if failed == 0 && diagnostics.is_empty() {
        return Ok(());
    }
    let mut refusal = Diagnostic::error(
        "coordinator.package.scenarios-failed",
        "",
        format!(
            "{failed} of {} fixture cases failed, so nothing was packaged",
            cases.len()
        ),
        "Correct the findings that follow, run `coordinatorctl test DIR` until every fixture passes, then package again.",
    );
    refusal.source = Some(Source {
        file: path.display().to_string(),
        line: None,
        column: None,
    });
    diagnostics.insert(0, refusal);
    Err(CoordinatorError::from_diagnostics(&diagnostics))
}
pub fn load_package(package: &PackageConfig) -> Result<LoadedPackage> {
    let verified = package
        .verify_package(&limits(), "coordinatorctl package")
        .map_err(|_| fail("restore the exact pinned package; do not modify installed files"))?;
    if verified.files().collect::<Vec<_>>() != vec!["definition.json"] {
        return Err(fail("the package must contain exactly definition.json"));
    }
    let bytes = std::fs::read(package.root.join("definition.json"))
        .map_err(|_| fail("restore the pinned package"))?;
    if registry_platform_config::sha256_uri(&bytes)
        != verified.file_digest("definition.json").unwrap_or_default()
    {
        return Err(fail("restore the pinned package"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| fail("rebuild the package"))?;
    let definition = Definition::from_snapshot(text)
        .map_err(|finding| Definition::package_refused(finding, verified.digest(), text))?;
    Ok(LoadedPackage {
        definition: Arc::new(definition),
        digest: verified.digest().into(),
    })
}
pub fn config(runtime: &RuntimeConfig) -> Result<&DeploymentConfig> {
    runtime.deployment.as_ref().ok_or_else(|| {
        fail("add the deployment block; local authoring needs no deployment credentials")
    })
}
/// Open a store that compares no connection settings, for a test. A process
/// that serves uses [`open_serving`], and a command uses [`open_ctl`].
pub async fn open(runtime: &RuntimeConfig, migration: bool) -> Result<Arc<Store>> {
    open_named(
        runtime,
        migration,
        None,
        runtime.database.pool.as_ref(),
        None,
    )
    .await
}
/// Open the store of a process that serves `workflows`. Every transaction of
/// it is refused once other connection settings than its own are applied. A
/// recovery-only process claims and admits nothing, so its store compares none
/// and refuses every claim: the process has to restart before it serves.
/// Its database sessions say which process they belong to.
pub async fn open_serving(
    runtime: &RuntimeConfig,
    workflows: &Workflows,
    recovery_only: bool,
) -> Result<Arc<Store>> {
    open_named(
        runtime,
        false,
        None,
        runtime.database.pool.as_ref(),
        Some((workflows, recovery_only)),
    )
    .await
}
pub async fn open_ctl(runtime: &RuntimeConfig, migration: bool) -> Result<Arc<Store>> {
    open_named(
        runtime,
        migration,
        Some(if migration { "apply" } else { "ctl" }),
        None,
        None,
    )
    .await
}
/// Sessions a migration-credential store keeps: activation runs one
/// transaction at a time.
const MIGRATION_POOL_MAX_SIZE: usize = 2;

/// Open the store. Only the serving runtime's request pool (no companion,
/// runtime credential) carries bounded PostgreSQL session timeouts and is
/// sized by `pool`; `apply` and operator commands keep socket bounds only.
/// With `serving`, the store compares the settings of those workflows, unless
/// the process is recovery-only.
async fn open_named(
    runtime: &RuntimeConfig,
    migration: bool,
    companion: Option<&str>,
    pool: Option<&DatabasePoolConfig>,
    serving: Option<(&Workflows, bool)>,
) -> Result<Arc<Store>> {
    let d = config(runtime)?;
    d.validate(&runtime.secret_providers)?;
    let secrets = runtime
        .secret_providers
        .resolver(runtime.development.as_ref())
        .map_err(|_| fail("configure secret providers"))?;
    let mut keys = BTreeMap::new();
    for (version, r) in &d.state_keys {
        let value = secrets
            .resolve_binary_reference(r)
            .map_err(|_| fail("restore deployment.stateKeys raw binary key custody"))?;
        let key: [u8; 32] = value
            .expose_secret()
            .try_into()
            .map_err(|_| fail("state keys contain exactly 32 raw bytes"))?;
        keys.insert(
            version
                .parse::<u32>()
                .map_err(|_| fail("state-key versions must be canonical unsigned integers"))?,
            key,
        );
    }
    let admission = secrets
        .resolve_binary_reference(&d.admission_key_ref)
        .map_err(|_| fail("restore the stable deployment.admissionKeyRef binary key"))?;
    let admission: [u8; 32] = admission
        .expose_secret()
        .try_into()
        .map_err(|_| fail("admission key contains exactly 32 raw bytes"))?;
    let hash = secrets
        .resolve_binary_reference(&d.audit_key_ref)
        .map_err(|_| fail("restore deployment.auditKeyRef binary audit key custody"))?;
    let audit_profile =
        AuditProfile::production_from_secret_bytes(Zeroizing::new(hash.expose_secret().to_vec()))
            .map_err(|_| fail("supply a valid audit key"))?;
    let destination = AuditDestination::File(
        FileDestination::new(&d.audit_path)
            .map_err(|_| fail("configure an absolute durable audit file"))?,
    );
    let destination = if let Some(companion) = companion {
        destination
            .for_process(companion)
            .map_err(|_| fail("configure the apply audit file"))?
    } else {
        destination
    };
    let audit = AuditWriter::open(destination, runtime.posture())
        .await
        .map_err(audit_open_refusal)?;
    let security = StoreSecurity {
        database_id: d.database_id.clone(),
        keys: StateKeys::new(d.active_state_key, keys, admission)?,
        audit,
        audit_profile,
    };
    let raw = if migration {
        secrets
            .resolve(&runtime.database.migration_url_ref)
            .map_err(|_| fail("restore the migration database secret"))?
    } else {
        secrets
            .resolve(&runtime.database.runtime_url_ref)
            .map_err(|_| fail("restore the runtime database secret"))?
    };
    let url = std::str::from_utf8(raw.expose_secret())
        .map_err(|_| fail("database reference must resolve to UTF-8"))?;
    let database_config = runtime.database.as_database_config();
    let (mut postgres, verified_tls) = driver_config(
        &database_config,
        url,
        runtime.development.as_ref(),
        &|error| {
            let member = if migration {
                registry_platform_config::DatabaseMember::MigrationUrl
            } else {
                registry_platform_config::DatabaseMember::RuntimeUrl
            };
            runtime.database_transport_error(error.at_url(member))
        },
        &registry_platform_config::resolve_database_host,
    )?;
    let tls = if verified_tls {
        Some(tls(&database_config, &secrets)?)
    } else {
        None
    };
    let pool_size = store_pool_size(&mut postgres, migration, companion, pool);
    let settings = serving
        .map(|(workflows, _)| settings_mark(&security, runtime, workflows))
        .transpose()?;
    let mode = match serving {
        Some((_, true)) => Some(SessionMode::RecoveryOnly),
        Some((_, false)) => Some(SessionMode::Serve),
        None if companion.is_some() && !migration => Some(SessionMode::Command),
        None => None,
    };
    let session = mode.map(|mode| {
        let name = session_name(&security, &runtime.namespace, mode, settings.as_deref());
        (mode, name)
    });
    if let Some((_, name)) = &session {
        postgres.application_name(name);
    }
    let store = Store::open_config(postgres, &runtime.namespace, security, tls, pool_size).await?;
    let store = if migration {
        store
    } else {
        store
            .with_workflows_digest(workflows_digest(d)?)
            .with_connections(&runtime.connections)
    };
    let store = match session {
        Some(session) => store.with_session(session),
        None => store,
    };
    let store = match settings {
        Some(mark) if mode == Some(SessionMode::Serve) => store.with_settings(mark),
        _ => store,
    };
    Ok(Arc::new(store))
}
/// One keyed value over the connection settings that the listed workflows use:
/// what each new run is bound to. A connection that no workflow uses does not
/// count, and no secret does. The runtime role can read the value, so the
/// admission key keeps anybody from testing guesses of an address against it.
fn settings_mark(
    security: &StoreSecurity,
    runtime: &RuntimeConfig,
    workflows: &Workflows,
) -> Result<String> {
    let bindings = workflows
        .iter()
        .map(|(workflow, package)| {
            let binding = runtime.binding_digest_for(&package.definition.workflow)?;
            Ok((workflow, binding))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let bindings = serde_json::to_vec(&bindings).expect("a map of strings encodes as JSON");
    Ok(security.keys.commitment(
        "connection-settings",
        &[security.database_id.as_bytes(), &bindings],
    ))
}
/// Whether the last apply recorded the connection settings of this runtime
/// file, for a process or a command that is not refused over them.
async fn settings_are_applied(
    store: &Store,
    runtime: &RuntimeConfig,
    workflows: &Workflows,
) -> Result<bool> {
    let mark = settings_mark(store.security(), runtime, workflows)?;
    let client = store.client().await.map_err(|_| store_unavailable())?;
    let applied: Option<String> = client
        .query_one(
            &format!(
                "SELECT active_settings FROM {}.control WHERE id",
                runtime.namespace
            ),
            &[],
        )
        .await
        .map_err(|error| pg_or_fail(error, "restore the protected control row"))?
        .get(0);
    Ok(applied == Some(mark))
}
const SETTINGS_WARNING: &str = "The connections are not the ones that were last applied. Coordinator will not start without the hold until `apply` ran.";
/// A recovery-only process serves whatever its settings are, so it says at
/// once when an ordinary start would refuse them.
pub(crate) async fn warn_of_unapplied_settings(
    store: &Store,
    runtime: &RuntimeConfig,
    workflows: &Workflows,
) -> Result<()> {
    if !settings_are_applied(store, runtime, workflows).await? {
        tracing::warn!("{SETTINGS_WARNING}");
    }
    Ok(())
}
/// The pool size for one store, applying bounded session timeouts to the
/// serving runtime's request pool only.
fn store_pool_size(
    postgres: &mut tokio_postgres::Config,
    migration: bool,
    companion: Option<&str>,
    pool: Option<&DatabasePoolConfig>,
) -> usize {
    if migration {
        return MIGRATION_POOL_MAX_SIZE;
    }
    if companion.is_none() {
        registry_platform_postgres::set_runtime_session_defaults(postgres);
    }
    DatabasePoolConfig::effective_maximum_connections(pool)
}
/// The driver configuration the store is opened with, and whether it requires
/// verified TLS. Under a plaintext transport every TCP host is replaced by
/// the numeric addresses its check accepted, so the driver never resolves a
/// name again.
fn driver_config(
    database: &DatabaseConfig,
    url: &str,
    development: Option<&registry_platform_config::DevelopmentWitness>,
    transport_error: &dyn Fn(registry_platform_config::DatabaseTransportError) -> CoordinatorError,
    resolve: &registry_platform_config::HostResolver,
) -> Result<(tokio_postgres::Config, bool)> {
    let postgres = registry_platform_postgres::parse_runtime_url(url, database, development)
        .map_err(transport_error)?;
    let (transport, mut postgres) =
        registry_platform_postgres::postgres_connection(database, postgres, development, resolve)
            .map_err(transport_error)?;
    if transport != DatabaseTransport::VerifiedTls {
        postgres.ssl_mode(tokio_postgres::config::SslMode::Disable);
        return Ok((postgres, false));
    }
    if postgres.get_ssl_mode() != tokio_postgres::config::SslMode::Require {
        return Err(CoordinatorError::new(
            "database-tls-required",
            "verified TLS requires sslmode=require or sslmode=verify-full in the database URL",
        )
        .at("runtime.yaml", "database.runtimeUrlRef")
        .suggest("Add sslmode=verify-full for a TLS database, or set database.transport: loopback-plaintext for PostgreSQL on this host."));
    }
    Ok((postgres, true))
}
fn tls(
    database: &DatabaseConfig,
    secrets: &registry_platform_config::SecretResolver,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect> {
    registry_platform_crypto::tls::install_default_provider()
        .map_err(|_| fail("report a defect: the database TLS provider could not be selected"))?;
    if let Some(r) = &database.ca_bundle_ref {
        let value = secrets
            .resolve_public_document(r)
            .map_err(|_| fail("make the database TLS root available"))?;
        let roots =
            registry_platform_postgres::pem_root_store(value.expose_secret()).map_err(|error| {
                match error {
                    registry_platform_postgres::PemRootsError::NoCertificate => {
                        fail("supply at least one trusted database root")
                    }
                    registry_platform_postgres::PemRootsError::TooLarge
                    | registry_platform_postgres::PemRootsError::InvalidPem
                    | registry_platform_postgres::PemRootsError::UnusableCertificate => {
                        fail("supply valid PEM certificates")
                    }
                }
            })?;
        Ok(tokio_postgres_rustls::MakeRustlsConnect::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ))
    } else {
        tokio_postgres_rustls::MakeRustlsConnect::with_native_certs()
            .map(|v| v.0)
            .map_err(|_| fail("install database TLS roots"))
    }
}
const SCHEMA_VERSION: i64 = crate::store::SCHEMA_VERSION as i64;
const KNOWN_VERSIONS: &[i64] = &[SCHEMA_VERSION];

/// Only a fresh namespace receives a ledger. Reapplying a package must never
/// reconstruct missing activation history or fill gaps in a damaged ledger.
pub(crate) fn activation_ledger_statements(namespace: &str) -> String {
    format!(
        "CREATE TABLE {namespace}.coordinator_migrations(version bigint PRIMARY KEY);
         INSERT INTO {namespace}.coordinator_migrations VALUES({SCHEMA_VERSION});
         CREATE TABLE {namespace}.coordinator_activations(
            activation_id uuid PRIMARY KEY, apply_order bigint UNIQUE NOT NULL,
            package_digest text NOT NULL, predecessor_package_digest text,
            database_id text NOT NULL, plan_kind text NOT NULL, applied_at timestamptz NOT NULL,
            operator_reference_hash text, backup_references text[] NOT NULL, role_mode text NOT NULL,
            runtime_role text NOT NULL, posture text NOT NULL CHECK(posture IN ('development','production')))"
    )
}

fn layout() -> Result<Layout> {
    Layout::new(
        "coordinator",
        "coordinator_activations",
        "coordinator_migrations",
        &[],
        true,
    )
    .map_err(|_| fail("restore the activation layout"))
}
fn extras(namespace: &str) -> Vec<String> {
    [
        "runs",
        "jobs",
        "admission_lock",
        "calendar_cursors",
        "completion_waits",
        "run_work",
        crate::store::HISTORY_TABLE,
    ]
    .into_iter()
    .map(|s| format!("{namespace}.{s}"))
    .collect()
}
fn store_unavailable() -> CoordinatorError {
    CoordinatorError::new("store-unavailable", "durable state is unavailable")
        .suggest("restore database connectivity")
}

fn is_connection_unavailable(error: &tokio_postgres::Error) -> bool {
    if error.is_closed() {
        return true;
    }
    if let Some(code) = error.code() {
        let class = code.code();
        return class.starts_with("08") || class.starts_with("57") || class == "53300";
    }
    // Only treat uncoded driver errors carrying a transport I/O cause as
    // connection unavailability; `query_one` row-count errors carry no code
    // and must remain deployment/query refusals.
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if cause.is::<std::io::Error>() {
            return true;
        }
        source = cause.source();
    }
    false
}

fn pg_or_fail(error: tokio_postgres::Error, action: &str) -> CoordinatorError {
    if is_connection_unavailable(&error) {
        store_unavailable()
    } else {
        fail(action)
    }
}

fn activation_or_fail(error: activation::Error, action: &str) -> CoordinatorError {
    match error {
        activation::Error::Database(pg) => pg_or_fail(pg, action),
        _ => fail(action),
    }
}

async fn check_control_role(client: &impl tokio_postgres::GenericClient, role: &str) -> Result<()> {
    let row = client
        .query_one(
            "SELECT has_table_privilege($1,'control','SELECT'),
                    has_table_privilege($1,'control','INSERT,DELETE,TRUNCATE')
                    OR EXISTS (
                        SELECT 1 FROM pg_attribute
                        WHERE attrelid='control'::regclass AND attnum>0 AND NOT attisdropped
                          AND attname NOT IN ('restore_hold','admissions_hold')
                          AND has_column_privilege($1,'control',attname,'UPDATE')
                    ),
                    has_column_privilege($1,'control','restore_hold','UPDATE')
                    AND has_column_privilege($1,'control','admissions_hold','UPDATE')",
            &[&role],
        )
        .await
        .map_err(|error| pg_or_fail(error, "restore the narrow runtime control grants"))?;
    if !row.get::<_, bool>(0) || row.get::<_, bool>(1) || !row.get::<_, bool>(2) {
        return Err(fail("runtime may update recovery hold columns only; remove immutable control write authority"));
    }
    Ok(())
}
/// What Coordinator asks PostgreSQL before it marks a command as sent.
const DATABASE_FUNCTIONS: [&str; 3] = [
    "pg_catalog.pg_control_system()",
    "pg_catalog.pg_current_wal_lsn()",
    "pg_catalog.pg_walfile_name(pg_lsn)",
];

/// Without these functions no command can be sent, so name what is missing
/// before anything is served. A server can also have one and refuse to answer.
async fn check_database_functions(
    store: &Store,
    tx: &tokio_postgres::Transaction<'_>,
    role: &str,
) -> Result<()> {
    let missing: Vec<String> = tx
        .query(
            "SELECT name FROM unnest($2::text[]) AS name
             WHERE NOT COALESCE(has_function_privilege($1,to_regprocedure(name)::oid,'EXECUTE'),false)",
            &[&role, &DATABASE_FUNCTIONS.as_slice()],
        )
        .await
        .map_err(|error| pg_or_fail(error, "inspect the function grants of the runtime role"))?
        .iter()
        .map(|row| row.get(0))
        .collect();
    if !missing.is_empty() {
        return Err(fail(&format!(
            "use a PostgreSQL server that has {0}, and let the runtime role execute it",
            missing.join(" and ")
        )));
    }
    store.read_database(tx).await.map_err(|error| {
        pg_or_fail(
            error,
            "use a PostgreSQL server that answers pg_control_system(), pg_current_wal_lsn() and pg_walfile_name()",
        )
    })?;
    Ok(())
}

fn posture_mismatch(recorded: Posture, declared: Posture) -> Option<CoordinatorError> {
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
    Some(CoordinatorError::new("platform.activation.posture-mismatch", message).suggest(action))
}

pub async fn check(
    store: &Store,
    runtime: &RuntimeConfig,
    digest: &str,
) -> Result<activation::Activation> {
    check_deployment(store, runtime, digest, Check::Runtime).await
}

#[derive(PartialEq)]
enum Check {
    Runtime,
    Startup,
    Status,
}

pub(crate) async fn check_startup(
    store: &Store,
    runtime: &RuntimeConfig,
    digest: &str,
) -> Result<()> {
    check_deployment(store, runtime, digest, Check::Startup).await?;
    Ok(())
}

// An unchanged reapply still advances the activation ID. Read the ledger
// and its control record from one committed view without blocking apply.
async fn activation_snapshot(
    client: &mut tokio_postgres::Client,
) -> Result<tokio_postgres::Transaction<'_>> {
    client
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await
        .map_err(|error| pg_or_fail(error, "restore access to the deployment database"))
}

async fn check_deployment(
    store: &Store,
    runtime: &RuntimeConfig,
    digest: &str,
    check: Check,
) -> Result<activation::Activation> {
    let d = config(runtime)?;
    // Unreachable is not refused: the service waits this out and checks again.
    let mut connection = store.client().await.map_err(|_| store_unavailable())?;
    let client = activation_snapshot(&mut connection).await?;
    let l = layout()?;
    if !store.namespace_exists(&client).await? {
        return Err(fail(
            "apply the deployment to the configured namespace before serving",
        ));
    }
    current_ledger(&client, &l).await?;
    let checked =
        activation::check_active_package(&client, &l, &d.database_id, digest, runtime.posture())
            .await;
    let active = match checked {
        Ok(active) => active,
        Err(activation::ActivePackageError::PostureMismatch { recorded, declared }) => {
            if check != Check::Status {
                return Err(posture_mismatch(recorded, declared).expect("the postures differ"));
            }
            activation::check_active_package(&client, &l, &d.database_id, digest, recorded)
                .await
                .map_err(|error| match error {
                    activation::ActivePackageError::Activation(err) => {
                        activation_or_fail(err, "restore the activation ledger")
                    }
                    _ => fail("restore the activation ledger"),
                })?
        }
        Err(activation::ActivePackageError::Activation(err)) => {
            return Err(activation_or_fail(err, RESTORE_HISTORY));
        }
        Err(activation::ActivePackageError::NotActivated) => return Err(fail(RESTORE_HISTORY)),
        Err(
            activation::ActivePackageError::PackageNotActive { .. }
            | activation::ActivePackageError::DatabaseIdMismatch,
        ) => {
            // A lost replacement can look like an unapplied package. Do not
            // recommend apply until the installation itself is consistent.
            let recorded = verified_activation(&client, &l).await?;
            active_workflows(&client, &runtime.namespace, &recorded).await?;
            return Err(fail(
                "run coordinatorctl plan/apply with the correct database identity and packages, then restart every service",
            ));
        }
    };
    if check != Check::Runtime && verified_activation(&client, &l).await? != active {
        return Err(fail(RESTORE_HISTORY));
    }
    active_workflows(&client, &runtime.namespace, &active).await?;
    let role = activation::observe_role(&client, &l, None, &extras(&runtime.namespace))
        .await
        .map_err(|error| activation_or_fail(error, "restore runtime grants"))?
        .ok_or_else(|| fail("restore runtime role"))?;
    if role.mode != RoleMode::Split || !role.grants_current {
        return Err(fail(
            "apply least-privileged split-role grants before serving",
        ));
    }
    let current: String = client
        .query_one("SELECT current_user::text", &[])
        .await
        .map_err(|error| pg_or_fail(error, "observe the runtime role"))?
        .get(0);
    if current != d.runtime_role || active.runtime_role.as_deref() != Some(current.as_str()) {
        return Err(fail(
            "use database.runtimeUrlRef for the configured runtimeRole and apply that same role to the activation ledger",
        ));
    }
    check_control_role(&client, &current).await?;
    if check != Check::Runtime {
        check_database_functions(store, &client, &current).await?;
    }
    // Worker transactions verify the same custody but can only report that
    // durable state is unavailable, so the check names a custody mismatch.
    let custody = client
        .query_one(
            &format!(
                "SELECT database_id,admission_key_commitment,state_key_commitments,active_settings FROM {}.control WHERE id",
                runtime.namespace
            ),
            &[],
        )
        .await
        .map_err(|error| pg_or_fail(error, "restore the protected control row"))?;
    store.verify_registered_custody(
        &custody.get::<_, String>(0),
        &custody.get::<_, String>(1),
        &custody.get::<_, serde_json::Value>(2),
        false,
    )?;
    client.commit().await.map_err(|_| store_unavailable())?;
    drop(connection);
    if !store.settings_applied(custody.get(3)) {
        if check == Check::Startup {
            // With a run open on the applied connections, apply refuses the
            // other ones too. That refusal names the way out, so it goes first.
            store
                .without_settings()
                .observe_runtime_bindings(runtime)
                .await?;
        }
        return Err(settings_not_applied());
    }
    Ok(active)
}
/// Check retained runnable/recoverable bindings before normal serving, and
/// hold each live run whose retained definition this version refuses.
/// Readiness bounds the frequency of its live-binding scan; worker
/// transactions retain their fresh protected gates.
pub async fn check_serving(
    store: &Store,
    runtime: &RuntimeConfig,
    digest: &str,
) -> Result<activation::Activation> {
    let active = check(store, runtime, digest).await?;
    store.check_runtime_bindings(runtime).await?;
    Ok(active)
}
/// What `deployment-status` reports beside the runtime file.
pub struct Status {
    pub active: activation::Activation,
    pub held_runs: Vec<HeldRun>,
    pub settings_changed: bool,
    pub findings: Vec<Diagnostic>,
}
/// The serving check for an explicit operator status observation. It changes
/// nothing: it reports the live runs this version holds or would hold. Settings
/// that were not applied are a finding, also beside the refusal of a live run
/// that is bound to other connections.
pub async fn check_status(
    store: &Store,
    runtime: &RuntimeConfig,
    workflows: &Workflows,
) -> Result<Status> {
    let active = check_deployment(store, runtime, workflows.digest(), Check::Status).await?;
    let settings_changed = !settings_are_applied(store, runtime, workflows).await?;
    let unapplied = settings_changed.then(|| {
        Diagnostic::warning(
            "coordinator.deployment.settings-not-applied",
            "/connections",
            SETTINGS_WARNING,
            "Run `coordinatorctl plan` and then `coordinatorctl apply` with this runtime file, or restore the runtime file that was applied.",
        )
    });
    let held_runs =
        store
            .observe_runtime_bindings(runtime)
            .await
            .map_err(|error| match &unapplied {
                Some(finding) => error.with_finding(finding.clone()),
                None => error,
            })?;
    let findings = posture_mismatch(active.posture, runtime.posture())
        .map(|error| {
            Diagnostic::warning(
                &error.code,
                "/database/runtimeUrlRef",
                error.message,
                error.suggested_action.unwrap_or_default(),
            )
        })
        .into_iter()
        .chain(unapplied)
        .collect();
    Ok(Status {
        active,
        held_runs,
        settings_changed,
        findings,
    })
}
/// What one plan or apply does to one workflow's active package.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Change {
    Install,
    Replace,
    Unchanged,
    Remove,
}
impl Change {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Replace => "replace",
            Self::Unchanged => "unchanged",
            Self::Remove => "remove",
        }
    }
}
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkflowChange {
    pub workflow: String,
    pub change: Change,
    /// The package this workflow serves after the change; absent for a removal.
    pub package_digest: Option<String>,
    /// The package this workflow served before the change; absent for an install.
    pub active_package_digest: Option<String>,
}
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Applied {
    pub activation: activation::Activation,
    pub workflows_digest: String,
    pub workflows: Vec<WorkflowChange>,
}
/// Compare the listed workflows with the active ones. An active workflow missing from
/// the list is removed only when named, so editing the list never silently
/// retires a workflow.
fn workflow_changes(
    workflows: &Workflows,
    active: &BTreeMap<String, String>,
    remove: &[String],
) -> Result<Vec<WorkflowChange>> {
    let remove: BTreeSet<&str> = remove.iter().map(String::as_str).collect();
    for workflow in &remove {
        if workflows.get(workflow).is_some() {
            return Err(fail(&format!(
                "workflow {workflow} is still listed in deployment.workflows; drop its entry to remove it"
            )));
        }
        if !active.contains_key(*workflow) {
            return Err(fail(&format!(
                "workflow {workflow} is not active; name only active workflows with --remove-workflow"
            )));
        }
    }
    let mut changes = Vec::new();
    for (workflow, package) in workflows.iter() {
        let active = active.get(workflow);
        changes.push(WorkflowChange {
            workflow: workflow.clone(),
            change: match active {
                None => Change::Install,
                Some(digest) if *digest == package.digest => Change::Unchanged,
                Some(_) => Change::Replace,
            },
            package_digest: Some(package.digest.clone()),
            active_package_digest: active.cloned(),
        });
    }
    for (workflow, digest) in active {
        if workflows.get(workflow).is_some() {
            continue;
        }
        if !remove.contains(workflow.as_str()) {
            return Err(CoordinatorError::new(
                "deployment.workflow-unlisted",
                "an active workflow is missing from deployment.workflows",
            )
            .suggest(format!(
                "list workflow {workflow} under deployment.workflows again, or pass --remove-workflow {workflow} to retire it once its runs are terminal"
            )));
        }
        changes.push(WorkflowChange {
            workflow: workflow.clone(),
            change: Change::Remove,
            package_digest: None,
            active_package_digest: Some(digest.clone()),
        });
    }
    changes.sort_by(|a, b| a.workflow.cmp(&b.workflow));
    Ok(changes)
}
pub(crate) const UNSUPPORTED_LAYOUT: &str =
    "Another version created this namespace, and there is no upgrade in place. Finish its open cases with that version first, then choose an unused namespace. If the installation is damaged instead, restore the complete backup.";

async fn current_ledger(
    client: &impl tokio_postgres::GenericClient,
    layout: &Layout,
) -> Result<activation::SchemaState> {
    let schema = activation::schema_state(client, layout, KNOWN_VERSIONS)
        .await
        .map_err(|error| activation_or_fail(error, "restore the migration ledger"))?;
    if schema.applied != KNOWN_VERSIONS {
        return Err(fail(UNSUPPORTED_LAYOUT));
    }
    Ok(schema)
}

const RESTORE_HISTORY: &str =
    "Check the database and namespace. Restore the complete installation if the activation history is missing or inconsistent.";

/// Check the full chain at activation, startup and operator inspection.
/// Routine worker and request checks need only the protected current record.
async fn verified_activation(
    client: &impl tokio_postgres::GenericClient,
    layout: &Layout,
) -> Result<activation::Activation> {
    let mut history = activation::activation_history(client, layout)
        .await
        .map_err(|error| activation_or_fail(error, RESTORE_HISTORY))?;
    let mut previous = None;
    for (index, entry) in history.iter().enumerate() {
        let kind = if index == 0 {
            activation::PlanKind::Initial
        } else {
            activation::PlanKind::Successor
        };
        if entry.apply_order != index as i64 + 1
            || entry.plan_kind != kind
            || entry.predecessor_package_digest.as_ref() != previous
            || entry.database_id != history[0].database_id
        {
            return Err(fail(RESTORE_HISTORY));
        }
        previous = Some(&entry.package_digest);
    }
    history.pop().ok_or_else(|| fail(RESTORE_HISTORY))
}

/// The public package-set digest intentionally omits workflow names and
/// does not change on reapply. Bind both to the recorded activation here.
fn activation_digest(active: &activation::Activation, flows: &BTreeMap<String, String>) -> String {
    let bytes = serde_json::to_vec(&(active.activation_id, active.apply_order, flows))
        .expect("an activation ID, order and workflow pins encode as JSON");
    registry_platform_config::sha256_uri(&bytes)
}

/// Compare the ledger with the work already active. The proposed package
/// may intentionally be a replacement or a rollback.
async fn active_workflows(
    client: &impl tokio_postgres::GenericClient,
    namespace: &str,
    active: &activation::Activation,
) -> Result<BTreeMap<String, String>> {
    // Read posture directly. The shared ledger reader can also read layouts
    // without this column, but Coordinator requires the recorded posture.
    let row = client
        .query_one(
            &format!(
                "SELECT c.schema_version, c.database_id, c.active_flows_digest, c.active_flows,
                        c.activation_digest
                 FROM {namespace}.control c JOIN {namespace}.coordinator_activations a
                   ON a.activation_id=$1 WHERE c.id AND a.posture IS NOT NULL"
            ),
            &[&active.activation_id],
        )
        .await
        .map_err(|error| pg_or_fail(error, "restore the control row and activation history"))?;
    if row.try_get::<_, i32>(0).ok() != Some(crate::store::SCHEMA_VERSION) {
        return Err(fail(UNSUPPORTED_LAYOUT));
    }
    let flows: BTreeMap<String, String> = row
        .try_get::<_, serde_json::Value>(3)
        .ok()
        .and_then(|value| serde_json::from_value(value).ok())
        .ok_or_else(|| fail("restore the active workflow record"))?;
    if row.try_get::<_, &str>(1).ok() != Some(active.database_id.as_str())
        || row.try_get::<_, &str>(2).ok() != Some(active.package_digest.as_str())
        || set_digest(flows.values().map(String::as_str)) != active.package_digest
    {
        return Err(fail(
            "restore the activation ledger and the correct database identity and packages",
        ));
    }
    if row.try_get::<_, &str>(4).ok() != Some(activation_digest(active, &flows).as_str()) {
        return Err(fail(RESTORE_HISTORY));
    }
    Ok(flows)
}

struct Installation {
    active: Option<activation::Activation>,
    workflows: BTreeMap<String, String>,
    schema: activation::SchemaState,
}

/// An empty or missing ledger in an existing namespace means lost history.
/// Only an absent namespace can be the target of an initial activation.
async fn installation(
    store: &Store,
    client: &impl tokio_postgres::GenericClient,
    runtime: &RuntimeConfig,
    layout: &Layout,
) -> Result<Installation> {
    if !store.namespace_exists(client).await? {
        return Ok(Installation {
            active: None,
            workflows: BTreeMap::new(),
            schema: activation::SchemaState {
                applied: Vec::new(),
                pending: KNOWN_VERSIONS.to_vec(),
            },
        });
    }
    let schema = current_ledger(client, layout).await?;
    let active = verified_activation(client, layout).await?;
    if let Some(error) = posture_mismatch(active.posture, runtime.posture()) {
        return Err(error);
    }
    let workflows = active_workflows(client, &runtime.namespace, &active).await?;
    Ok(Installation {
        active: Some(active),
        workflows,
        schema,
    })
}
/// The package digest of each active workflow. It is empty before the first
/// activation. The database keeps only these digests, never the packages.
pub(crate) async fn active_packages(
    store: &Store,
    runtime: &RuntimeConfig,
) -> Result<BTreeMap<String, String>> {
    let mut client = store.client().await.map_err(|_| store_unavailable())?;
    let snapshot = activation_snapshot(&mut client).await?;
    let installed = installation(store, &snapshot, runtime, &layout()?).await?;
    snapshot.commit().await.map_err(|_| store_unavailable())?;
    Ok(installed.workflows)
}
/// Refuse to retire a workflow while any of its runs could still act or needs review.
async fn check_removals(
    store: &Store,
    client: &impl tokio_postgres::GenericClient,
    changes: &[WorkflowChange],
) -> Result<()> {
    for change in changes.iter().filter(|c| c.change == Change::Remove) {
        let live = store.live_runs(client, &change.workflow).await?;
        if live > 0 {
            return Err(CoordinatorError::new(
                "deployment.workflow-live-runs",
                "a workflow with unsettled runs or outstanding work cannot be removed",
            )
            .suggest(format!(
                "workflow {} has {live} dependent runs. Check outstanding handovers and receipts, or keep its package listed.",
                change.workflow
            )));
        }
    }
    Ok(())
}
pub async fn plan(
    store: &Store,
    runtime: &RuntimeConfig,
    workflows: &Workflows,
    remove: &[String],
) -> Result<serde_json::Value> {
    let d = config(runtime)?;
    workflows.validate(runtime)?;
    let mut client = store
        .client()
        .await
        .map_err(|_| fail("restore database connectivity"))?;
    let l = layout()?;
    let snapshot = activation_snapshot(&mut client).await?;
    let Installation {
        active,
        workflows: installed,
        schema,
    } = installation(store, &snapshot, runtime, &l).await?;
    let changes = workflow_changes(workflows, &installed, remove)?;
    check_removals(store, &snapshot, &changes).await?;
    snapshot.commit().await.map_err(|_| store_unavailable())?;
    let mut conflicting_runs = None;
    // Runs this version would hold are observed as `deployment-status`
    // observes them, which needs the current schema and the listed workflows
    // to be the active ones. Any other plan already needs a person. It only
    // names the live runs that would refuse its apply, or says that it could
    // not look for them. It reads them without the admission lock, so that new
    // runs do not wait for it.
    let observable = active.as_ref().filter(|_| schema.pending.is_empty());
    let held_runs = if let Some(active) = observable {
        if changes
            .iter()
            .all(|change| change.change == Change::Unchanged)
        {
            // The plan runs the deployment check `deployment-status` and serving
            // run, which refuses states the plan still reports, such as another
            // database identity, a connection as another role, or an activation
            // ledger that disagrees with the control row. The plan then names
            // that refusal as a reason instead of failing.
            match check(store, runtime, workflows.digest()).await {
                Ok(_) => match store.observe_runtime_bindings_for_plan(runtime).await {
                    Ok(held) => HeldRuns::Observed(held.len()),
                    Err(error) => {
                        conflicting_runs = error.conflicting_runs().cloned();
                        if conflicting_runs.is_some() {
                            HeldRuns::NotObserved
                        } else {
                            HeldRuns::Unverified
                        }
                    }
                },
                Err(_) => HeldRuns::Unverified,
            }
        } else {
            // The store expects the planned workflows. Until the apply, the
            // database holds the active ones, so this reading expects those.
            let installed = store
                .clone()
                .with_workflows_digest(active.package_digest.clone());
            match installed.observe_runtime_bindings(runtime).await {
                Ok(_) => HeldRuns::NotObserved,
                Err(error) => {
                    conflicting_runs = error.conflicting_runs().cloned();
                    if conflicting_runs.is_some() {
                        HeldRuns::NotObserved
                    } else {
                        HeldRuns::LiveRunsUnread
                    }
                }
            }
        }
    } else {
        HeldRuns::NotObserved
    };
    // Apply grants the configured runtime role, restores its narrow control
    // grants and records it, so a role the activation does not record, or
    // one missing grants or holding more control authority, is a change.
    let roles_current = match &active {
        None => true,
        Some(active) => {
            active.runtime_role.as_deref() == Some(d.runtime_role.as_str())
                && matches!(
                    activation::observe_role(&*client, &l, None, &extras(&runtime.namespace)).await,
                    Ok(Some(role)) if role.mode == RoleMode::Split && role.grants_current
                )
                && check_control_role(&*client, &d.runtime_role).await.is_ok()
        }
    };
    // Apply refuses a default privilege of the migration role that grants the
    // runtime role TRIGGER on the tables it creates. The plan connects as the
    // runtime role, so it reads that grant from the runtime role's side.
    let default_trigger_grant = activation::default_trigger_grant(&*client, &l, None)
        .await
        .map_err(|_| fail("inspect migration default grants"))?;
    // Apply registers every configured state key version in the control row
    // permanently, so the plan compares the configured versions with the ones
    // registered there. A read that fails or holds no commitment map leaves
    // the registration unverified, never registered. The same row holds the
    // connection settings of the last apply.
    let settings = settings_mark(store.security(), runtime, workflows)?;
    let mut settings_changed = None;
    let state_keys = if active.is_some() {
        match client
            .query_one(
                &format!(
                    "SELECT state_key_commitments,active_settings FROM {}.control WHERE id",
                    runtime.namespace
                ),
                &[],
            )
            .await
        {
            Ok(row) => {
                settings_changed = Some(row.get::<_, Option<&str>>(1) != Some(settings.as_str()));
                match row
                    .try_get::<_, serde_json::Value>(0)
                    .ok()
                    .and_then(|registered| store.unregistered_state_key_versions(&registered))
                {
                    Some(versions) if versions.is_empty() => StateKeyRegistration::Registered,
                    Some(versions) => StateKeyRegistration::Unregistered(versions),
                    None => StateKeyRegistration::Unverified,
                }
            }
            Err(_) => StateKeyRegistration::Unverified,
        }
    } else {
        StateKeyRegistration::NotObserved
    };
    let mut reasons = unattended_reasons(
        active.is_some(),
        &changes,
        &schema.pending,
        roles_current,
        default_trigger_grant.as_ref(),
        held_runs,
        &state_keys,
    );
    if let Some(conflicting) = &conflicting_runs {
        reasons.push(UnattendedReason {
            code: "coordinator.unattended.live-binding-conflict",
            path: "conflictingRuns",
            message: format!(
                "apply and the next start refuse this configuration, because live runs are bound to other connections: {}; restore those connections, or finish the runs with them first",
                conflicting["total"]
            ),
        });
    }
    if settings_changed == Some(true) {
        reasons.push(UnattendedReason {
            code: "coordinator.unattended.settings-changed",
            path: "settingsChanged",
            message: "apply would record other settings (address, client, scopes or limits) for the connections that the workflows use; a running process that has the old ones then stops".into(),
        });
    }
    let mut plan = serde_json::json!({"databaseId":d.database_id,"settingsChanged":settings_changed,"workflowsDigest":workflows.digest(),"workflows":changes,"active":active,"minimumObservationIntervalSeconds":runtime.minimum_observation_interval_seconds,"schema":{"applied":schema.applied,"pending":schema.pending},"runtimeRole":d.runtime_role,"appliesUnattended":reasons.is_empty(),"unattendedReasons":reasons});
    if let Some(conflicting) = conflicting_runs {
        plan["conflictingRuns"] = conflicting;
    }
    Ok(plan)
}
/// What the plan learned about live runs this version would hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeldRuns {
    /// Not observed: the plan already needs a person for another reason.
    NotObserved,
    Observed(usize),
    /// The observation `deployment-status` makes was refused.
    Unverified,
    /// The live runs of a plan that changes a workflow could not be read.
    LiveRunsUnread,
}
/// What the plan learned about the state key versions apply would register.
#[derive(Clone, Debug, PartialEq, Eq)]
enum StateKeyRegistration {
    /// Not observed: the database has no activation, which needs a person.
    NotObserved,
    Registered,
    /// Configured versions the control row does not hold.
    Unregistered(crate::protected_state::UnregisteredVersions),
    /// The registered versions could not be read.
    Unverified,
}
/// One reason a plan needs a person. The path names the plan member that
/// shows the cause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnattendedReason {
    pub code: &'static str,
    pub path: &'static str,
    pub message: String,
}
/// Coordinator classifies no change inside a workflow: a workflow is a
/// procedure its owner signs, so installing, replacing or removing one needs
/// a person whatever its size. A plan applies unattended only when nothing
/// is pending and no live run keeps a definition this version refuses.
fn unattended_reasons(
    active: bool,
    changes: &[WorkflowChange],
    pending_schema_versions: &[i64],
    roles_current: bool,
    default_trigger_grant: Option<&activation::DefaultTriggerGrant>,
    held_runs: HeldRuns,
    state_keys: &StateKeyRegistration,
) -> Vec<UnattendedReason> {
    let mut reasons = Vec::new();
    if !active {
        reasons.push(UnattendedReason {
            code: "coordinator.unattended.initial-activation",
            path: "active",
            message: "the database has no activation; its first activation is a person's decision"
                .to_owned(),
        });
    }
    for change in changes {
        let (code, verb) = match change.change {
            Change::Unchanged => continue,
            Change::Install => ("coordinator.unattended.workflow-installed", "install"),
            Change::Replace => ("coordinator.unattended.workflow-replaced", "replace"),
            Change::Remove => ("coordinator.unattended.workflow-removed", "remove"),
        };
        reasons.push(UnattendedReason {
            code,
            path: "workflows",
            message: format!(
                "apply would {verb} workflow {}; a workflow is a procedure its owner signs",
                change.workflow
            ),
        });
    }
    if !pending_schema_versions.is_empty() {
        reasons.push(UnattendedReason {
            code: "coordinator.unattended.schema-migration-pending",
            path: "schema.pending",
            message: "the database is at another schema version, which is a state boundary"
                .to_owned(),
        });
    }
    if !roles_current {
        reasons.push(UnattendedReason {
            code: "coordinator.unattended.runtime-role-change",
            path: "runtimeRole",
            message: "apply would grant the configured runtime role, which the active activation does not record or which lacks its grants"
                .to_owned(),
        });
    }
    if let Some(grant) = default_trigger_grant {
        reasons.push(UnattendedReason {
            code: "coordinator.unattended.default-trigger-grant",
            path: "runtimeRole",
            message: format!(
                "apply refuses a default privilege of the migration role that grants the runtime role TRIGGER on the tables it creates; a person removes it with `{}`",
                grant.statement()
            ),
        });
    }
    match held_runs {
        HeldRuns::NotObserved | HeldRuns::Observed(0) => {}
        HeldRuns::Observed(held_runs) => reasons.push(UnattendedReason {
            code: "coordinator.unattended.runs-held",
            path: "active",
            message: format!(
                "live runs that keep a definition this version refuses, held or to be held while it serves: {held_runs}; `coordinatorctl deployment-status` lists them"
            ),
        }),
        HeldRuns::Unverified => reasons.push(UnattendedReason {
            code: "coordinator.unattended.deployment-unverified",
            path: "active",
            message: "the plan could not complete the deployment check `deployment-status` runs, because it refused this deployment or the database did not answer, so it could not look for runs this version holds; run `coordinatorctl deployment-status` to see why"
                .to_owned(),
        }),
        HeldRuns::LiveRunsUnread => reasons.push(UnattendedReason {
            code: "coordinator.unattended.live-runs-unread",
            path: "active",
            message: "the plan could not read every live run, so it does not know whether apply would refuse because of their connections; check the database connection, the state keys and the workflow access profiles, then plan again"
                .to_owned(),
        }),
    }
    // Only a plan without an activation leaves the registration unobserved,
    // and that plan already needs a person.
    match state_keys {
        StateKeyRegistration::Registered => {}
        StateKeyRegistration::NotObserved if !active => {}
        StateKeyRegistration::Unregistered(versions) => {
            let listed = |versions: &[u32]| {
                let noun = if versions.len() == 1 {
                    "version"
                } else {
                    "versions"
                };
                let listed = versions
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{noun} {listed}")
            };
            if !versions.absent.is_empty() {
                reasons.push(UnattendedReason {
                    code: "coordinator.unattended.state-key-registration",
                    path: "deployment.stateKeys",
                    message: format!(
                        "apply would register state key {} in the database permanently, so every later runtime file must carry {}; a person reviews a key custody change",
                        listed(&versions.absent),
                        if versions.absent.len() == 1 { "it" } else { "them" }
                    ),
                });
            }
            if !versions.conflicting.is_empty() {
                reasons.push(UnattendedReason {
                    code: "coordinator.unattended.state-key-registration",
                    path: "deployment.stateKeys",
                    message: format!(
                        "apply would refuse: the database registers state key {} with other key bytes or under another database identity; restore the original deployment.databaseId and key from deployment custody",
                        listed(&versions.conflicting)
                    ),
                });
            }
        }
        StateKeyRegistration::NotObserved | StateKeyRegistration::Unverified => {
            reasons.push(UnattendedReason {
                code: "coordinator.unattended.state-key-registration",
                path: "deployment.stateKeys",
                message: "the plan could not read the state key versions the database registers, so it cannot tell whether apply would register one; run `coordinatorctl deployment-status` to see why"
                    .to_owned(),
            })
        }
    }
    reasons
}
/// Activate the listed workflows in one transaction. Each workflow's package is
/// installed, replaced or kept on its own; a workflow is removed only when named
/// in `remove` and has no run that is not terminal.
pub async fn apply(
    store: &Store,
    runtime: &RuntimeConfig,
    workflows: &Workflows,
    remove: &[String],
    operator_reference: Option<&OperatorReference>,
) -> Result<Applied> {
    apply_with_initial_guard(store, runtime, workflows, remove, false, operator_reference).await
}

/// Activate a fresh deployment without replacing any committed activation.
pub async fn apply_initial(
    store: &Store,
    runtime: &RuntimeConfig,
    workflows: &Workflows,
    operator_reference: Option<&OperatorReference>,
) -> Result<Applied> {
    apply_with_initial_guard(store, runtime, workflows, &[], true, operator_reference).await
}

async fn apply_with_initial_guard(
    store: &Store,
    runtime: &RuntimeConfig,
    workflows: &Workflows,
    remove: &[String],
    initial_only: bool,
    operator_reference: Option<&OperatorReference>,
) -> Result<Applied> {
    let d = config(runtime)?;
    workflows.validate(runtime)?;
    // The ledger and audit keep the operator's reference only as a keyed hash
    // scoped to this activation, so the text never reaches either.
    let activation_id = Uuid::new_v4();
    let operator_reference_hash = operator_reference
        .map(|reference| store.activation_operator_reference_hash(activation_id, reference));
    let audit = store
        .audit_writer()
        .begin(
            AUDIT_SCHEMA,
            Uuid::new_v4().to_string(),
            serde_json::json!({"action":"activation.apply","workflowsDigest":workflows.digest(),"workflows":workflows.package_digests(),"removeWorkflows":remove,"operatorReference":operator_reference_hash}),
            serde_json::json!({"outcome":"unknown"}),
        )
        .await
        .map_err(|_| fail("restore durable apply audit before changing deployment state"))?;
    let mut client = store
        .client()
        .await
        .map_err(|_| fail("restore migration database connectivity"))?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| fail("restore migration database connectivity"))?;

    tx.execute(
        "SELECT pg_advisory_xact_lock(hashtext($1))",
        &[&runtime.namespace],
    )
    .await
    .map_err(|_| fail("restore activation locking"))?;
    let l = layout()?;
    let installed = installation(store, &tx, runtime, &l).await?;
    if initial_only && installed.active.is_some() {
        return Err(fail(
            "Inspect coordinatorctl deployment-status. Initial-only apply requires a database without an activation.",
        ));
    }
    if installed
        .active
        .as_ref()
        .is_some_and(|a| a.database_id != d.database_id)
    {
        return Err(fail("use the deployment's recorded database identity"));
    }
    store.initialize_in(&tx).await?;
    tx.batch_execute(&format!(
        "SET LOCAL search_path TO {},pg_catalog",
        runtime.namespace
    ))
    .await
    .map_err(|_| fail("restore schema search path"))?;
    if activation::default_trigger_grant(&tx, &l, Some(&d.runtime_role))
        .await
        .map_err(|_| fail("inspect migration default grants"))?
        .is_some()
    {
        return Err(fail("remove default TRIGGER grants to the runtime role"));
    }
    let changes = workflow_changes(workflows, &installed.workflows, remove)?;
    let settings = settings_mark(store.security(), runtime, workflows)?;
    // The first activation has nothing to compare with, as in the plan.
    let settings_changed = if installed.active.is_some() {
        let applied: Option<String> = tx
            .query_one("SELECT active_settings FROM control WHERE id", &[])
            .await
            .map_err(|_| fail("restore the protected control row"))?
            .get(0);
        Some(applied.as_deref() != Some(settings.as_str()))
    } else {
        None
    };
    store.check_live_bindings(&tx, runtime).await?;
    check_removals(store, &tx, &changes).await?;
    activation::grant_runtime_role(&tx, &l, &d.runtime_role, &extras(&runtime.namespace))
        .await
        .map_err(|_| fail("grant the configured runtime role"))?;
    tx.batch_execute(&format!("REVOKE ALL ON control FROM PUBLIC; REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON control FROM {}; GRANT SELECT, UPDATE(restore_hold,admissions_hold) ON control TO {}",d.runtime_role,d.runtime_role)).await.map_err(|_|fail("grant only mutable recovery columns to the runtime role"))?;
    check_control_role(&tx, &d.runtime_role).await?;
    check_database_functions(store, &tx, &d.runtime_role).await?;
    let role =
        activation::observe_role(&tx, &l, Some(&d.runtime_role), &extras(&runtime.namespace))
            .await
            .map_err(|_| fail("inspect runtime role authority"))?
            .ok_or_else(|| fail("create the runtime role before apply"))?;
    if role.mode != RoleMode::Split || !role.grants_current {
        return Err(fail(
            "runtime role must not own the schema, migrate or write activation ledgers",
        ));
    }
    let request = NewActivation {
        activation_id,
        package_digest: workflows.digest(),
        database_id: &d.database_id,
        operator_reference_hash: operator_reference_hash.as_deref(),
        backup_references: &[],
        role_mode: RoleMode::Split,
        posture: runtime.posture(),
        runtime_role: Some(&d.runtime_role),
    };
    let active = activation::append_activation(&tx, &l, &request)
        .await
        .map_err(|_| fail("restore activation ledger"))?;
    let pins = workflows.package_digests();
    let recorded = activation_digest(&active, &pins);
    let active_workflows =
        serde_json::to_value(pins).map_err(|_| fail("encode the active workflow record"))?;
    tx.execute(
        "UPDATE control SET active_flows_digest=$1, active_flows=$2, activation_digest=$3, active_settings=$4 WHERE id",
        &[
            &workflows.digest(),
            &active_workflows,
            &recorded,
            &settings,
        ],
    )
    .await
    .map_err(|_| fail("restore active workflow control identity"))?;
    tx.commit().await.map_err(|_| {
        fail("activation commit is unknown; inspect deployment status before repeating apply")
    })?;
    audit.finish(serde_json::json!({"outcome":"applied","activationId":active.activation_id,"workflowsDigest":active.package_digest,"workflows":changes,"settingsChanged":settings_changed})).await.map_err(|_|fail("activation committed but audit outcome is unavailable; inspect deployment status before continuing"))?;
    Ok(Applied {
        activation: active,
        workflows_digest: workflows.digest().to_owned(),
        workflows: changes,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        check_metrics_listener, limits, load_package, write_package, ListenerNetworkExposure,
        PackageConfig,
    };
    use crate::definition::Definition;
    use std::collections::BTreeMap;

    #[test]
    fn unattended_reasons_need_a_person_for_an_unregistered_or_unread_state_key() {
        use super::{unattended_reasons, HeldRuns, StateKeyRegistration};
        use crate::protected_state::UnregisteredVersions;
        let reasons = |active, state_keys| {
            unattended_reasons(
                active,
                &[],
                &[],
                true,
                None,
                HeldRuns::Observed(0),
                &state_keys,
            )
        };
        assert!(reasons(true, StateKeyRegistration::Registered).is_empty());
        let unregistered = reasons(
            true,
            StateKeyRegistration::Unregistered(UnregisteredVersions {
                absent: vec![2],
                conflicting: vec![],
            }),
        );
        assert_eq!(unregistered.len(), 1);
        assert_eq!(
            unregistered[0].code,
            "coordinator.unattended.state-key-registration"
        );
        assert_eq!(unregistered[0].path, "deployment.stateKeys");
        assert!(unregistered[0]
            .message
            .starts_with("apply would register state key version 2 "));
        let several = reasons(
            true,
            StateKeyRegistration::Unregistered(UnregisteredVersions {
                absent: vec![2, 3],
                conflicting: vec![],
            }),
        );
        assert!(several[0]
            .message
            .starts_with("apply would register state key versions 2, 3 "));
        // A version registered with other key bytes, or under another
        // database identity, is one apply refuses, named apart from a new one.
        let mixed = reasons(
            true,
            StateKeyRegistration::Unregistered(UnregisteredVersions {
                absent: vec![3],
                conflicting: vec![1],
            }),
        );
        assert_eq!(mixed.len(), 2);
        assert!(mixed
            .iter()
            .all(|reason| reason.code == "coordinator.unattended.state-key-registration"));
        assert!(mixed[0]
            .message
            .starts_with("apply would register state key version 3 "));
        assert!(
            mixed[1].message.starts_with(
                "apply would refuse: the database registers state key version 1 with other key bytes or under another database identity"
            ),
            "{}",
            mixed[1].message
        );
        assert!(!mixed[1].message.contains("would register"));
        // An unread registration, or an unobserved one beside an activation, is
        // never read as registered.
        for state_keys in [
            StateKeyRegistration::Unverified,
            StateKeyRegistration::NotObserved,
        ] {
            let unread = reasons(true, state_keys);
            assert_eq!(unread.len(), 1);
            assert_eq!(
                unread[0].code,
                "coordinator.unattended.state-key-registration"
            );
        }
        // Without an activation the initial activation is the reason.
        let initial = reasons(false, StateKeyRegistration::NotObserved);
        assert_eq!(initial.len(), 1);
        assert_eq!(initial[0].code, "coordinator.unattended.initial-activation");
    }

    #[test]
    fn only_the_serving_runtime_pool_is_sized_by_configuration_and_carries_session_timeouts() {
        use super::store_pool_size;
        use registry_platform_config::DatabasePoolConfig;

        let timeouts = |postgres: &tokio_postgres::Config| {
            postgres
                .get_options()
                .is_some_and(|options| options.contains("-c statement_timeout="))
        };
        let configured = DatabasePoolConfig {
            maximum_connections: 24,
        };

        let mut serving = tokio_postgres::Config::new();
        assert_eq!(store_pool_size(&mut serving, false, None, None), 10);
        assert!(timeouts(&serving));
        let options = serving.get_options().unwrap_or_default();
        assert!(
            options.contains("-c idle_in_transaction_session_timeout="),
            "{options}"
        );

        let mut sized = tokio_postgres::Config::new();
        assert_eq!(
            store_pool_size(&mut sized, false, None, Some(&configured)),
            24
        );

        let mut ctl = tokio_postgres::Config::new();
        assert_eq!(store_pool_size(&mut ctl, false, Some("ctl"), None), 10);
        assert!(!timeouts(&ctl));

        for companion in [None, Some("apply")] {
            let mut migration = tokio_postgres::Config::new();
            assert_eq!(
                store_pool_size(&mut migration, true, companion, Some(&configured)),
                2
            );
            assert_eq!(migration.get_options(), None);
        }
    }

    #[test]
    fn verify_full_reaches_the_verified_tls_pool() {
        let config = registry_platform_config::DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: None,
        };
        let (postgres, tls) = super::driver_config(
            &config,
            "postgresql://app@db.example/registry?sslmode=verify-full",
            None,
            &|error| panic!("the TLS URL is refused: {error}"),
            &|_| panic!("TLS retains the name for certificate verification"),
        )
        .unwrap();
        assert!(tls);
        assert_eq!(
            postgres.get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
        );
    }

    #[test]
    fn a_loopback_name_reaches_the_store_as_numeric_loopback_addresses() {
        // A fixed answer, so the test needs no particular `localhost` mapping
        // on the machine that runs it.
        let fixed = |name: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ])
        };
        use registry_platform_config::{DatabaseConfig, DatabaseTransport, Gated};
        let database = DatabaseConfig {
            runtime_url_ref: "secret:env/DB_RUNTIME".to_owned(),
            migration_url_ref: "secret:env/DB_MIGRATION".to_owned(),
            ca_bundle_ref: None,
            transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
        };
        let (postgres, verified_tls) = super::driver_config(
            &database,
            "postgresql://app@localhost:5433/coordinator",
            None,
            &|error| panic!("the loopback name is refused: {error}"),
            &fixed,
        )
        .unwrap();
        assert!(!verified_tls);
        assert!(postgres.get_hosts().is_empty());
        assert_eq!(
            postgres.get_hostaddrs(),
            &[
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ]
        );
        assert!(postgres.get_ports().iter().all(|port| *port == 5433));
    }

    /// The wording is shared with the Document Store, Scheduling and Messaging.
    #[test]
    fn a_development_database_opened_as_production_uses_the_shared_wording() {
        use registry_platform_config::Posture;
        let error = super::posture_mismatch(Posture::Development, Posture::Production).unwrap();
        assert_eq!(error.code, "platform.activation.posture-mismatch");
        assert_eq!(
            error.message,
            "this database was activated in the development posture; development data and settings are never promoted in place"
        );
        assert!(super::posture_mismatch(Posture::Production, Posture::Production).is_none());
    }

    #[test]
    fn audit_open_refusals_are_fixed_and_value_free() {
        use registry_platform_audit::AuditError;
        use std::io::{Error, ErrorKind};
        const CANARY: &str = "private-path-role-key-canary";
        let mut cases = vec![
            (
                AuditError::SinkLocked {
                    path: CANARY.into(),
                    role: Some(CANARY.into()),
                },
                "sink-locked",
            ),
            (
                AuditError::SinkLocked {
                    path: CANARY.into(),
                    role: None,
                },
                "sink-locked",
            ),
            (
                AuditError::Json(serde_json::from_str::<serde_json::Value>("{").unwrap_err()),
                "invalid-format",
            ),
            (AuditError::EmptyEnvVarName, "other"),
            (
                AuditError::EnvVarUnavailable {
                    name: CANARY.into(),
                },
                "other",
            ),
            (
                AuditError::EnvVarNotUnicode {
                    name: CANARY.into(),
                },
                "other",
            ),
            (
                AuditError::EmptySecret {
                    name: CANARY.into(),
                },
                "other",
            ),
            (
                AuditError::WeakSecret {
                    name: CANARY.into(),
                    min_bytes: 32,
                },
                "other",
            ),
        ];
        for (kind, category) in [
            (ErrorKind::PermissionDenied, "io-permission-denied"),
            (ErrorKind::NotFound, "io-not-found"),
            (ErrorKind::InvalidData, "io-invalid-data"),
            (ErrorKind::Other, "io-other"),
            (ErrorKind::Interrupted, "io-other"),
        ] {
            cases.push((AuditError::Io(Error::new(kind, CANARY)), category));
        }
        for (error, category) in cases {
            let refusal = super::audit_open_refusal(error);
            assert_eq!(refusal.code, "deployment.refused");
            assert_eq!(refusal.message, "the deployment contract was refused");
            assert_eq!(refusal.exit_code, 1);
            assert_eq!(
                refusal.suggested_action.as_deref(),
                Some(format!("restore writable durable audit custody ({category})").as_str())
            );
            assert!(refusal.file.is_none());
            assert!(refusal.field.is_none());
            assert!(refusal.diagnostics.is_empty());
            assert!(!format!("{refusal:?} {refusal}").contains(CANARY));
        }
    }

    #[tokio::test]
    async fn audit_open_refusal_preserves_exclusive_companion_custody() {
        use registry_platform_audit::{AuditDestination, AuditWriter, FileDestination};
        let root = tempfile::tempdir().unwrap();
        let destination =
            AuditDestination::File(FileDestination::new(root.path().join("audit.jsonl")).unwrap())
                .for_process("apply")
                .unwrap();
        let first = AuditWriter::open(
            destination.clone(),
            registry_platform_config::Posture::Production,
        )
        .await
        .unwrap();
        let error = match AuditWriter::open(
            destination.clone(),
            registry_platform_config::Posture::Production,
        )
        .await
        {
            Ok(_) => panic!("a second writer must not acquire the same companion"),
            Err(error) => error,
        };
        let refusal = super::audit_open_refusal(error);
        assert_eq!(refusal.code, "deployment.refused");
        assert_eq!(
            refusal.suggested_action.as_deref(),
            Some("restore writable durable audit custody (sink-locked)")
        );
        drop(first);
        let reopened =
            AuditWriter::open(destination, registry_platform_config::Posture::Production)
                .await
                .unwrap();
        drop(reopened);
        root.close().unwrap();
    }

    /// The review-wait fixture snapshot with its review cancel retargeted at a
    /// literal request, which an earlier version packaged and this one refuses.
    fn not_run_owned_snapshot() -> String {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("workflow.yaml"),
            include_str!("../tests/fixtures/review-wait/workflow.yaml"),
        )
        .unwrap();
        std::fs::write(
            root.path().join("functions.rhai"),
            include_str!("../tests/fixtures/review-wait/functions.rhai"),
        )
        .unwrap();
        let snapshot = Definition::load(root.path()).unwrap().snapshot().unwrap();
        let owned = r#""request":{"step":"submit-review","type":"step"}"#;
        assert_eq!(snapshot.matches(owned).count(), 1, "{snapshot}");
        snapshot.replacen(
            owned,
            r#""request":{"type":"literal","value":{"policy":{"digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","id":"application-review","version":"1"},"requestId":"00000000-0000-4000-8000-000000000010","subject":{"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","id":"00000000-0000-4000-8000-000000000001","source":"applications","type":"application","version":"3"},"submissionDigest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}"#,
            1,
        )
    }

    #[test]
    fn a_pinned_package_that_does_not_restore_gives_operator_context() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("package");
        let files = BTreeMap::from([(
            "definition.json".to_owned(),
            not_run_owned_snapshot().into_bytes(),
        )]);
        let digest = write_package(&package, &files, None, &limits(), "coordinatorctl package")
            .unwrap()
            .digest()
            .to_owned();
        let pin = PackageConfig {
            root: package,
            expected_digest: Some(digest.clone()),
        };
        let Err(refusal) = load_package(&pin) else {
            panic!("a package whose review cancel is not run-owned restored");
        };
        // The finding keeps its own code, so tooling that keys on it still can.
        assert_eq!(refusal.code, "definition.review-request-not-run-owned");
        for part in [digest.as_str(), "reviewed-notice"] {
            assert!(refusal.message.contains(part), "{refusal:?}");
        }
        let advice = refusal.suggested_action.as_deref().unwrap();
        assert!(
            advice.contains("https://docs.registrystack.org/operate/coordinator/#apply-and-start"),
            "{advice}"
        );
        assert!(!advice.contains("Map request"), "{advice}");
        // The advice names the fix in the project, not an upgrade procedure.
        assert!(advice.contains("Correct the workflow project"), "{advice}");
        assert!(!advice.contains("version that accepted it"), "{advice}");
    }

    #[test]
    fn the_metrics_listener_may_not_share_a_wildcard_listener_port() {
        assert!(check_metrics_listener(
            "10.0.0.5:8108".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "0.0.0.0:8108".parse().unwrap()
        )
        .is_err());
        assert!(check_metrics_listener(
            "10.0.0.5:8108".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "[::]:8108".parse().unwrap()
        )
        .is_err());
        assert!(check_metrics_listener(
            "[fd00::5]:8108".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "0.0.0.0:8108".parse().unwrap()
        )
        .is_ok());
        assert!(check_metrics_listener(
            "10.0.0.5:9108".parse().unwrap(),
            ListenerNetworkExposure::PrivateAddress,
            "0.0.0.0:8108".parse().unwrap()
        )
        .is_ok());
    }
}

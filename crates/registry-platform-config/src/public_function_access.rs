// SPDX-License-Identifier: Apache-2.0
//! Offline checks of the authority a public function may reach. Products
//! still enforce their own request, row, field and response bounds.

use crate::identity_facts::{valid_scope, ActorKind, IdentityFacts};
use registry_platform_yaml::{Diagnostic, Document, LocalId, Severity};
use serde::{de::IgnoredAny, Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

const BREG_ACCESS_EXPLANATION: &str = "id.registrystack.org/formats/breg/access-explanation/v2";
pub const SCHEDULING_AVAILABILITY_PROFILE: &str = "availability";
const MAX_REQUIRED_FILTER_ALTERNATIVES: usize = 8;
const MAX_REQUIRED_FILTER_FIELDS: usize = 32;
const MAX_REQUIRED_FILTER_MINIMUM_LENGTH: u32 = 1024;

/// Checked public BReg authority: the exact scope union and every reached
/// Record `list` grant (search or browse).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedBregPublicAccess {
    pub scopes: BTreeSet<String>,
    pub lists: Vec<BregPublicList>,
}

impl CheckedBregPublicAccess {
    pub fn browse_lists(&self) -> impl Iterator<Item = &BregPublicList> {
        self.lists
            .iter()
            .filter(|list| list.mode == BregPublicListMode::Browse)
    }

    pub fn has_browse_list(&self) -> bool {
        self.browse_lists().next().is_some()
    }
}

/// One BReg `list` grant reached by a selected public profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BregPublicList {
    pub profile: LocalId,
    pub record_type: LocalId,
    pub mode: BregPublicListMode,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required_filters: Vec<BregPublicRequiredFilter>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BregPublicListMode {
    Search,
    Browse,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BregPublicRequiredFilter {
    pub fields: Vec<LocalId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_length: Option<u32>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PublicAuthorityError {
    #[error("BReg did not report complete access authority in its current access explanation")]
    BregReport,
    #[error("BReg profile {0} has no checked Record grant")]
    UnknownBregProfile(String),
    #[error("BReg profile {0} does not admit the dedicated public service client")]
    BregClient(LocalId),
    #[error("BReg profile {0} reaches outside Record list, get and lookup")]
    BregRecordCeiling(LocalId),
    #[error("{}", format_breg_scope_error(profiles))]
    BregScope {
        profiles: Vec<LocalId>,
        lists: Vec<BregPublicList>,
    },
    #[error("the public service client could also reach undeclared BReg profile {0}")]
    BregAlternateProfile(LocalId),
    #[error("BReg profile {0} permits Action access")]
    BregAction(LocalId),
    #[error("BReg profile {0} permits Proposal access")]
    BregProposal(LocalId),
    #[error("BReg profile {0} permits statistical dataset access")]
    BregStatistics(LocalId),
    #[error("BReg profile {0} permits external View access")]
    BregExternalView(LocalId),
    #[error("BReg profile {0} permits external projection refresh")]
    BregExternalRefresh(LocalId),
    #[error("BReg profile {0} permits mandate checks")]
    BregMandateChecks(LocalId),
    #[error("BReg profile {0} accepts a stated actor")]
    BregStatedActor(LocalId),
    #[error("the public service role must name exactly Scheduling's availability profile")]
    SchedulingProfile,
    #[error("Scheduling identity facts do not declare a distinct availability-only scope")]
    SchedulingScope,
    #[error("Scheduling identity facts do not admit the dedicated public service client")]
    SchedulingClient,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BregAccessExplanation {
    api_version: String,
    kind: String,
    record_types: Vec<RecordType>,
    routes: RecordRoutes,
    actions: Actions,
    statistical_datasets: Vec<StatisticalDataset>,
    external_views: Vec<ExternalAccess>,
    refresh_external_projections: Vec<ExternalAccess>,
    mandate_checks: Vec<MandateCheck>,
    claim_contract: Value,
    claim_contract_error: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExternalAccess {
    profile_id: LocalId,
    #[serde(deserialize_with = "crate::identity_facts::set")]
    resources: Vec<LocalId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MandateCheck {
    profile_id: LocalId,
    #[serde(deserialize_with = "crate::identity_facts::set")]
    resources: Vec<LocalId>,
    #[serde(flatten)]
    authorization: GrantAuthorization,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StatedActorGrant {
    #[serde(rename = "sourceLabel")]
    _source_label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordType {
    record_type: LocalId,
    profiles: Vec<RecordProfile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordProfile {
    id: LocalId,
    #[serde(flatten)]
    authorization: GrantAuthorization,
    #[serde(default)]
    acting_for: Option<StatedActorGrant>,
    operations: Vec<String>,
    allow_count: bool,
    allow_data_export: bool,
    revision_access: bool,
    #[serde(default)]
    readable_attachments: Vec<String>,
    #[serde(default)]
    read_paths: Vec<IgnoredAny>,
    #[serde(default)]
    required_filters: Vec<BregPublicRequiredFilter>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrantAuthorization {
    actor_kind: Option<ActorKind>,
    #[serde(default)]
    requester_clients: Vec<String>,
    #[serde(deserialize_with = "crate::identity_facts::set")]
    required_scopes: Vec<String>,
}

impl GrantAuthorization {
    fn admits_service_client(&self, client_id: &str) -> bool {
        self.actor_kind
            .is_none_or(|kind| kind == ActorKind::Service)
            && (self.requester_clients.is_empty()
                || self.requester_clients.iter().any(|id| id == client_id))
    }

    fn token_could_reach(&self, client_id: &str, scopes: &BTreeSet<String>) -> bool {
        // Do not assume a runtime row, purpose or other claim will rescue the
        // binding. The dedicated client's identity and scopes bound its reach.
        self.admits_service_client(client_id)
            && self
                .required_scopes
                .iter()
                .all(|scope| scopes.contains(scope))
    }
}

#[derive(Deserialize)]
struct RecordRoutes {
    entries: Vec<RecordRoute>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordRoute {
    operation: String,
    profile_ids: Vec<LocalId>,
}

#[derive(Deserialize)]
struct Actions {
    access: Vec<ActionAccess>,
    routes: Vec<ActionRoute>,
    actions: Vec<Action>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActionAccess {
    profile_ids: Vec<LocalId>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActionRoute {
    access_profiles: Vec<LocalId>,
}

#[derive(Deserialize)]
struct Action {
    permissions: Vec<ActionPermission>,
    execution: ActionExecution,
}

#[derive(Deserialize)]
struct ActionExecution {
    mode: ActionMode,
    proposal: Option<Proposal>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ActionMode {
    Immediate,
    Proposal,
}

#[derive(Deserialize)]
struct Proposal {
    permissions: Vec<ActionPermission>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ActionPermission {
    profile_id: LocalId,
    #[serde(flatten)]
    authorization: GrantAuthorization,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatisticalDataset {
    access_profiles: Vec<StatisticalProfile>,
    read_live: Vec<LocalId>,
    read_exact: Vec<LocalId>,
    publish: Vec<LocalId>,
    read_releases: Vec<LocalId>,
}

#[derive(Deserialize)]
struct StatisticalProfile {
    id: LocalId,
    #[serde(flatten)]
    authorization: GrantAuthorization,
}

fn record_read(operation: &str) -> bool {
    matches!(operation, "list" | "get" | "lookup")
}

/// Verify declared BReg profiles against a current `bregctl explain access`
/// explanation. Return the scope union the issuer may grant to the dedicated
/// client together with every reached Record `list` grant (search or browse).
/// The caller checks any deployment receipt against that union.
pub fn check_breg_profiles(
    explanation: &Value,
    profiles: &[String],
    client_id: &str,
) -> Result<CheckedBregPublicAccess, PublicAuthorityError> {
    use PublicAuthorityError as Error;
    let report = BregAccessExplanation::deserialize(explanation).map_err(|_| Error::BregReport)?;
    if report.api_version != BREG_ACCESS_EXPLANATION
        || report.kind != "BRegAccessExplanation"
        || !report.claim_contract.is_object()
        || !report.claim_contract_error.is_null()
        || profiles.is_empty()
    {
        return Err(Error::BregReport);
    }
    let selected = |id: &LocalId| profiles.iter().any(|profile| profile == id.as_str());
    let records = report
        .record_types
        .iter()
        .flat_map(|record| &record.profiles);
    let mut resolved = BTreeSet::new();
    let mut scopes = BTreeSet::new();
    let mut lists = Vec::new();
    for record in &report.record_types {
        for profile in record
            .profiles
            .iter()
            .filter(|profile| selected(&profile.id))
        {
            if !profile.authorization.admits_service_client(client_id) {
                return Err(Error::BregClient(profile.id.clone()));
            }
            if profile.acting_for.is_some() {
                return Err(Error::BregStatedActor(profile.id.clone()));
            }
            if profile.operations.is_empty()
                || profile
                    .operations
                    .iter()
                    .any(|operation| !record_read(operation))
                || profile.allow_count
                || profile.allow_data_export
                || profile.revision_access
                || !profile.readable_attachments.is_empty()
                || !profile.read_paths.is_empty()
            {
                return Err(Error::BregRecordCeiling(profile.id.clone()));
            }
            validate_public_required_filters(&profile.required_filters)?;
            resolved.insert(profile.id.as_str());
            scopes.extend(profile.authorization.required_scopes.iter().cloned());
            if profile
                .operations
                .iter()
                .any(|operation| operation == "list")
            {
                let mode = if profile.required_filters.is_empty() {
                    BregPublicListMode::Browse
                } else {
                    BregPublicListMode::Search
                };
                lists.push(BregPublicList {
                    profile: profile.id.clone(),
                    record_type: record.record_type.clone(),
                    mode,
                    required_filters: profile.required_filters.clone(),
                });
            }
        }
    }
    let reaches = |id: &LocalId, authorization: &GrantAuthorization| {
        selected(id) || authorization.token_could_reach(client_id, &scopes)
    };
    for grant in &report.mandate_checks {
        if grant.resources.is_empty() {
            return Err(Error::BregReport);
        }
        if reaches(&grant.profile_id, &grant.authorization) {
            return Err(Error::BregMandateChecks(grant.profile_id.clone()));
        }
    }
    for profile in profiles {
        if !resolved.contains(profile.as_str()) {
            return Err(Error::UnknownBregProfile(profile.clone()));
        }
    }
    if scopes.iter().any(|scope| !valid_scope(scope)) {
        return Err(Error::BregReport);
    }
    // Both external grants require a Record permission on a root type in the
    // same compiled profile. Use that grant's caller requirements.
    for (grants, refusal) in [
        (
            &report.external_views,
            Error::BregExternalView as fn(LocalId) -> Error,
        ),
        (
            &report.refresh_external_projections,
            Error::BregExternalRefresh,
        ),
    ] {
        for grant in grants {
            let mut profiles = records
                .clone()
                .filter(|profile| profile.id == grant.profile_id)
                .peekable();
            if grant.resources.is_empty() || profiles.peek().is_none() {
                return Err(Error::BregReport);
            }
            if selected(&grant.profile_id)
                || profiles
                    .any(|profile| profile.authorization.token_could_reach(client_id, &scopes))
            {
                return Err(refusal(grant.profile_id.clone()));
            }
        }
    }
    for profile in records.clone().filter(|profile| !selected(&profile.id)) {
        if profile.authorization.token_could_reach(client_id, &scopes) {
            return Err(Error::BregAlternateProfile(profile.id.clone()));
        }
    }
    for route in &report.routes.entries {
        if let Some(id) = route.profile_ids.iter().find(|id| selected(id)) {
            if !record_read(&route.operation) {
                return Err(Error::BregRecordCeiling(id.clone()));
            }
        }
    }

    let action_profile = report
        .actions
        .access
        .iter()
        .flat_map(|entry| &entry.profile_ids)
        .chain(
            report
                .actions
                .routes
                .iter()
                .flat_map(|route| &route.access_profiles),
        )
        .find(|id| selected(id));
    if let Some(id) = action_profile {
        return Err(Error::BregAction(id.clone()));
    }
    for action in &report.actions.actions {
        if let Some(permission) = action
            .permissions
            .iter()
            .find(|entry| reaches(&entry.profile_id, &entry.authorization))
        {
            return Err(Error::BregAction(permission.profile_id.clone()));
        }
        match (&action.execution.mode, &action.execution.proposal) {
            (ActionMode::Immediate, None) => {}
            (ActionMode::Proposal, Some(proposal)) => {
                if let Some(permission) = proposal
                    .permissions
                    .iter()
                    .find(|entry| reaches(&entry.profile_id, &entry.authorization))
                {
                    return Err(Error::BregProposal(permission.profile_id.clone()));
                }
            }
            _ => return Err(Error::BregReport),
        }
    }
    for dataset in &report.statistical_datasets {
        if let Some(id) = dataset
            .read_live
            .iter()
            .chain(&dataset.read_exact)
            .chain(&dataset.publish)
            .chain(&dataset.read_releases)
            .find(|id| selected(id))
        {
            return Err(Error::BregStatistics(id.clone()));
        }
        if let Some(profile) = dataset
            .access_profiles
            .iter()
            .find(|profile| reaches(&profile.id, &profile.authorization))
        {
            return Err(Error::BregStatistics(profile.id.clone()));
        }
    }
    // Every selected public BReg profile must require at least one scope that
    // no non-selected profile in the project requires.
    let non_selected_scopes: BTreeSet<&str> = records
        .clone()
        .filter(|profile| !selected(&profile.id))
        .flat_map(|profile| &profile.authorization.required_scopes)
        .chain(report.actions.actions.iter().flat_map(|action| {
            action
                .permissions
                .iter()
                .chain(
                    action
                        .execution
                        .proposal
                        .iter()
                        .flat_map(|proposal| &proposal.permissions),
                )
                .filter(|entry| !selected(&entry.profile_id))
                .flat_map(|entry| &entry.authorization.required_scopes)
        }))
        .chain(report.statistical_datasets.iter().flat_map(|dataset| {
            dataset
                .access_profiles
                .iter()
                .filter(|profile| !selected(&profile.id))
                .flat_map(|profile| &profile.authorization.required_scopes)
        }))
        .chain(
            report
                .mandate_checks
                .iter()
                .filter(|grant| !selected(&grant.profile_id))
                .flat_map(|grant| &grant.authorization.required_scopes),
        )
        .map(String::as_str)
        .collect();
    let mut scope_failures = BTreeSet::new();
    for profile in records.filter(|profile| selected(&profile.id)) {
        if !profile
            .authorization
            .required_scopes
            .iter()
            .any(|scope| !non_selected_scopes.contains(scope.as_str()))
        {
            scope_failures.insert(profile.id.clone());
        }
    }
    lists.sort_by(|left, right| {
        left.profile
            .cmp(&right.profile)
            .then_with(|| left.record_type.cmp(&right.record_type))
    });
    if !scope_failures.is_empty() {
        return Err(Error::BregScope {
            profiles: scope_failures.into_iter().collect(),
            lists,
        });
    }
    Ok(CheckedBregPublicAccess { scopes, lists })
}

fn format_breg_scope_error(profiles: &[LocalId]) -> String {
    match profiles {
        [profile] => format!(
            "BReg profile {profile} requires no scope that no other profile in the project requires"
        ),
        _ => {
            let names = profiles
                .iter()
                .map(LocalId::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "BReg profiles {names} require no scope that no other profile in the project requires"
            )
        }
    }
}

fn validate_public_required_filters(
    filters: &[BregPublicRequiredFilter],
) -> Result<(), PublicAuthorityError> {
    if filters.len() > MAX_REQUIRED_FILTER_ALTERNATIVES {
        return Err(PublicAuthorityError::BregReport);
    }
    for alternative in filters {
        if alternative.fields.is_empty() || alternative.fields.len() > MAX_REQUIRED_FILTER_FIELDS {
            return Err(PublicAuthorityError::BregReport);
        }
        let unique: BTreeSet<&str> = alternative.fields.iter().map(LocalId::as_str).collect();
        if unique.len() != alternative.fields.len() {
            return Err(PublicAuthorityError::BregReport);
        }
        if let Some(minimum) = alternative.minimum_length {
            if !(1..=MAX_REQUIRED_FILTER_MINIMUM_LENGTH).contains(&minimum) {
                return Err(PublicAuthorityError::BregReport);
            }
        }
    }
    Ok(())
}

/// Check whether a public function's `callers.public.browse` approval matches
/// the BReg `list` grants it reaches, appending every finding to `diagnostics`.
pub fn check_public_browse(
    document: &Document,
    function_id: &LocalId,
    browse_approved: bool,
    breg_lists: &[&BregPublicList],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut has_browse = false;
    for list in breg_lists
        .iter()
        .copied()
        .filter(|list| list.mode == BregPublicListMode::Browse)
    {
        has_browse = true;
        if !browse_approved {
            diagnostics.push(document.diagnostic_at_value(
                Severity::Error,
                "rstack.service.function-public-browse",
                &format!("/functions/{function_id}/callers/public"),
                &format!(
                    "BReg profile {} lets anyone page through every {} row its boundaries admit: its list grant has no requiredFilters.",
                    list.profile, list.record_type
                ),
                "Add requiredFilters to that grant, or write browse: owner-approved under callers.public once the registry owner approves copying this projection in full.",
            ));
        }
    }
    if browse_approved && !has_browse {
        diagnostics.push(document.diagnostic_at_value(
            Severity::Error,
            "rstack.service.function-public-browse-unused",
            &format!("/functions/{function_id}/callers/public/browse"),
            "browse: owner-approved is written, but this function reaches no BReg browse list.",
            "Remove browse so the approval cannot carry over to a later browse list.",
        ));
    }
}

/// Return the only scope allowed for the selected Scheduling profile. Both
/// service composition and local development use the product's identity facts.
pub fn scheduling_availability_scope<'a>(
    facts: &'a IdentityFacts,
    profiles: &[String],
    client_id: &str,
) -> Result<&'a str, PublicAuthorityError> {
    use PublicAuthorityError as Error;
    if facts.product != "scheduling" || profiles != [SCHEDULING_AVAILABILITY_PROFILE] {
        return Err(Error::SchedulingProfile);
    }
    let mut profiles = facts
        .access_profiles
        .iter()
        .filter(|profile| profile.id == SCHEDULING_AVAILABILITY_PROFILE);
    let profile = profiles.next().ok_or(Error::SchedulingScope)?;
    let [scope] = profile.scopes.as_slice() else {
        return Err(Error::SchedulingScope);
    };
    if profiles.next().is_some()
        || !valid_scope(scope)
        || profile.exchange.is_some()
        || facts
            .access_profiles
            .iter()
            .any(|other| other.id != profile.id && other.scopes.contains(scope))
    {
        return Err(Error::SchedulingScope);
    }
    if !facts.allowed_clients.admits(client_id)
        || profile
            .requester_clients
            .as_ref()
            .is_some_and(|clients| !clients.iter().any(|id| id == client_id))
        || profile
            .actor_kind
            .is_some_and(|kind| kind != ActorKind::Service)
        || (!profile.admitted_actor_kinds.is_empty()
            && !profile.admitted_actor_kinds.contains(&ActorKind::Service))
    {
        return Err(Error::SchedulingClient);
    }
    Ok(scope)
}

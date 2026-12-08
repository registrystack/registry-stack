// SPDX-License-Identifier: Apache-2.0
//! Offline checks of the authority a public function may reach. Products
//! still enforce their own request, row, field and response bounds.

use crate::identity_facts::{valid_scope, ActorKind, IdentityFacts};
use registry_platform_yaml::LocalId;
use serde::{de::IgnoredAny, Deserialize};
use serde_json::Value;
use std::collections::BTreeSet;

const BREG_ACCESS_EXPLANATION: &str = "id.registrystack.org/formats/breg/access-explanation/v2";
pub const SCHEDULING_AVAILABILITY_PROFILE: &str = "availability";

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
struct RecordType {
    profiles: Vec<RecordProfile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordProfile {
    id: LocalId,
    #[serde(flatten)]
    authorization: GrantAuthorization,
    operations: Vec<String>,
    allow_count: bool,
    allow_data_export: bool,
    revision_access: bool,
    #[serde(default)]
    readable_attachments: Vec<String>,
    #[serde(default)]
    read_paths: Vec<IgnoredAny>,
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
/// client. The caller checks any deployment receipt against that union.
pub fn check_breg_profiles(
    explanation: &Value,
    profiles: &[String],
    client_id: &str,
) -> Result<BTreeSet<String>, PublicAuthorityError> {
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
    for profile in records.clone().filter(|profile| selected(&profile.id)) {
        if !profile.authorization.admits_service_client(client_id) {
            return Err(Error::BregClient(profile.id.clone()));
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
        resolved.insert(profile.id.as_str());
        scopes.extend(profile.authorization.required_scopes.iter().cloned());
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
    for profile in records.filter(|profile| !selected(&profile.id)) {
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

    let reaches = |id: &LocalId, authorization: &GrantAuthorization| {
        selected(id) || authorization.token_could_reach(client_id, &scopes)
    };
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
    Ok(scopes)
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

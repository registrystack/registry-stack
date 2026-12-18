// SPDX-License-Identifier: Apache-2.0
//! Verified access-token ownership and exact deployment policy matching.
use crate::{store::Actor, CoordinatorError, Result};
use registry_platform_audit::{AuditProfile, CallContextAudit};
use registry_platform_authcommon::{DeclaredScope, FailedCheck};
use registry_platform_config::{
    AccessProfileClients, AccessTokenType, AdmittedClients, CallContextVerifierConfig,
    CallerIssuerCore, CallerIssuerEntry, CallerIssuers, JwksSource, OidcClientsConfig,
    RuntimeFileCheck, SecretProvidersConfig,
};
use registry_platform_oidc::{
    call_context::{
        refuse_unsupported_acting_for, ActingForUnsupported, CallContextVerificationError,
        CallContextVerifier, CallContextVerifierConfigError, VerifiedCallContext,
    },
    fetch_discovery_for_issuer, parse_static_jwks, AccessTokenAlgorithm, CallerKind, ClaimNames,
    DeclaredKinds, IssuerEntry, IssuerNetworkPolicy, IssuerSet, JwksFetcher, JwksFetcherConfig,
    OidcDiscoveryConfig, OidcError, PeerPolicy, TokenVerifier, TokenVerifierConfig,
    ASSERTION_ISSUER_CLAIM,
};
use registry_platform_yaml::{escape_pointer_segment, Diagnostic, ExternalId, LocalId, Related};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    cell::Cell,
    collections::{btree_map::Entry, BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

/// What a caller resolved to an access profile is to the Coordinator service.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ActsAs {
    /// A trusted backend that starts runs and reads its own runs.
    Requester,
    /// An operator that reads, inspects, or recovers runs and deployment state.
    Operator,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Action {
    Start,
    Status,
    Inspect,
    RetrySame,
    Cancel,
    Reconcile,
    Doctor,
    RestoreHold,
    ReleaseRestoreHold,
    ReleaseAdmissionHold,
    CompleteExecutionRecovery,
    Retain,
}
impl Action {
    /// A deployment-wide action reaches every workflow the deployment serves at
    /// once. Only an operator takes it, and no workflow list scopes it.
    pub fn is_deployment_wide(self) -> bool {
        matches!(
            self,
            Action::Doctor
                | Action::RestoreHold
                | Action::ReleaseRestoreHold
                | Action::ReleaseAdmissionHold
                | Action::CompleteExecutionRecovery
                | Action::Retain
        )
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessProfile {
    /// Whether callers resolved to this profile act as a requester or an operator.
    pub acts_as: ActsAs,
    /// Exact OAuth client identifiers admitted under this profile. All clients
    /// in the profile must be admitted by one issuer entry and each receives
    /// the same subjects, scopes and role rules.
    #[serde(deserialize_with = "requester_clients")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueList<ExternalId>",
            length(min = 1, max = 64)
        )
    )]
    pub requester_clients: Vec<String>,
    /// The exact token `sub` values this policy admits, compared byte for
    /// byte as the issuer writes them: the client's own service-account
    /// subject, or the named operators an operator profile serves. Each is at
    /// most 512 bytes. A verified token from this client whose subject is not
    /// listed is refused, and the list has no unrestricted form.
    #[serde(deserialize_with = "crate::runtime::unique_strings")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueList<registry_platform_yaml::ExternalId>",
            length(min = 1, max = 64)
        )
    )]
    pub subjects: Vec<String>,
    #[serde(deserialize_with = "crate::runtime::unique_strings")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "registry_platform_yaml::UniqueList<registry_platform_yaml::ExternalId>",
            length(min = 1, max = 64)
        )
    )]
    pub required_scopes: Vec<String>,
}

/// The deployment-resolved grants held by one access profile.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProfileGrants {
    /// Workflows whose `startingProfiles` list names this requester profile.
    pub starting_workflows: Vec<String>,
    /// Workflows whose `operatorProfiles` list names this operator profile.
    pub operator_workflows: Vec<String>,
    /// Workflows whose `recoveryProfiles` list names this operator profile.
    pub recovery_workflows: Vec<String>,
    /// Whether `deployment.operatorProfiles` names this operator profile.
    pub deployment_operator: bool,
    /// Whether `deployment.recoveryProfiles` names this operator profile.
    pub deployment_recovery: bool,
}
#[derive(Clone, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AccessConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuers"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub issuers: CallerIssuers<IssuerConfig>,
    /// Local access profile identifiers. Every requester client belongs to exactly one profile.
    #[cfg_attr(feature = "schema", schemars(
        with = "BTreeMap<String, AccessProfile>",
        extend("minProperties" = 1, "maxProperties" = 64)
    ))]
    pub access_profiles: BTreeMap<LocalId, AccessProfile>,
    /// Session's signed call context settings. If omitted, no call context is trusted.
    #[serde(default)]
    pub call_context: Option<CallContextVerifierConfig>,
}

fn requester_clients<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Vec<String>, D::Error> {
    // Check duplicates against the authored positions, including across profiles.
    Vec::<ExternalId>::deserialize(d)
        .map(|ids| ids.into_iter().map(ExternalId::into_string).collect())
}

const ACCESS_PROFILES: &str = "/deployment/authentication/accessProfiles";
const MAX_REQUESTER_CLIENTS: usize = 64;
const PROFILE_ID_COLLISION: &str = "coordinator.access.profile-id-collision";

struct RequesterIndex<'a> {
    clients: BTreeMap<&'a str, (&'a LocalId, String)>,
    items: Vec<(&'a str, &'a LocalId, String)>,
    deferred: bool,
}

impl<'a> RequesterIndex<'a> {
    fn build(
        profiles: &'a BTreeMap<LocalId, AccessProfile>,
        file: Option<&RuntimeFileCheck<crate::runtime::RuntimeConfig>>,
    ) -> (Self, Vec<Diagnostic>) {
        let ids: Vec<_> = match file {
            Some(file) => file
                .authored_keys(ACCESS_PROFILES)
                .into_iter()
                .filter_map(|key| LocalId::new(key).ok())
                .filter_map(|id| profiles.get_key_value(&id))
                .collect(),
            None => profiles.iter().collect(),
        };
        let mut index = Self {
            clients: BTreeMap::new(),
            items: Vec::new(),
            deferred: false,
        };
        let mut diagnostics = registry_platform_yaml::lookalike_local_id_pairs(
            ids.iter().map(|(id, _)| id.as_str()),
        )
        .into_iter()
        .map(|(first, second)| {
            let first = ids[first].0;
            let second = ids[second].0;
            let mut diagnostic = Diagnostic::error(
                PROFILE_ID_COLLISION,
                format!("{ACCESS_PROFILES}/{second}"),
                format!("local identifiers `{first}` and `{second}` differ only by `-` versus `_`"),
                "Rename one access profile so its identifier remains distinct after separator normalization.",
            );
            diagnostic.related.push(related(
                format!("{ACCESS_PROFILES}/{first}"),
                "the other access profile".into(),
            ));
            diagnostic
        })
        .collect::<Vec<_>>();
        for (id, profile) in ids {
            for (item, client) in profile.requester_clients.iter().enumerate() {
                let path = format!("{ACCESS_PROFILES}/{id}/requesterClients/{item}");
                if file.is_some_and(|file| file.defers(&path)) {
                    index.deferred = true;
                    continue;
                }
                match index.clients.entry(client.as_str()) {
                    Entry::Occupied(first) => {
                        let mut diagnostic = Diagnostic::error(
                            "config.duplicate-item",
                            path,
                            "the requester client is already listed",
                            "List each requester client once across all access profiles.",
                        );
                        diagnostic.related.push(related(
                            first.get().1.clone(),
                            "the first occurrence of this requester client".into(),
                        ));
                        diagnostics.push(diagnostic);
                    }
                    Entry::Vacant(first) => {
                        first.insert((id, path.clone()));
                        index.items.push((client, id, path));
                    }
                }
            }
        }
        if profiles
            .values()
            .map(|profile| profile.requester_clients.len())
            .sum::<usize>()
            > MAX_REQUESTER_CLIENTS
        {
            diagnostics.push(Diagnostic::error(
                "coordinator.access.configuration",
                ACCESS_PROFILES,
                "access profiles contain more than sixty-four requester clients",
                "List at most sixty-four requester clients across all access profiles.",
            ));
        }
        (index, diagnostics)
    }

    fn into_owned(self) -> BTreeMap<String, LocalId> {
        self.clients
            .into_iter()
            .map(|(client, (profile, _))| (client.to_owned(), profile.clone()))
            .collect()
    }

    fn clients_for(&self, issuer: &IssuerConfig) -> Vec<String> {
        match &issuer.core.allowed_clients {
            AccessProfileClients::FromAccessProfiles => self
                .clients
                .keys()
                .map(|client| (*client).to_owned())
                .collect(),
            AccessProfileClients::Listed(clients) => clients.clone(),
        }
    }
}

pub(crate) struct IdentityAdmission<'a> {
    pub clients: Vec<String>,
    pub profiles: BTreeMap<&'a LocalId, Vec<String>>,
}

const ISSUERS: &str = "/deployment/authentication/issuers";
const CLIENT_CONFLICT: &str = "platform.oidc.client-in-two-issuers";
const CLIENT_CONFLICT_ACTION: &str =
    "Admit each client through one issuer entry, so a client rule binds to one issuer.";

#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerConfig {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/oidc-issuer-core"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub core: CallerIssuerCore<AccessProfileClients>,
    #[serde(
        default,
        deserialize_with = "registry_platform_config::non_empty_assertion_issuers"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_config::assertion_issuers_schema")
    )]
    pub assertion_issuers: BTreeMap<String, Vec<String>>,
}

impl CallerIssuerEntry for IssuerConfig {
    type Clients = AccessProfileClients;

    fn core(&self) -> &CallerIssuerCore<Self::Clients> {
        &self.core
    }
}

impl AccessConfig {
    pub fn validate(&self, secrets: &SecretProvidersConfig) -> Result<()> {
        self.validate_requesters(secrets).map(|_| ())
    }

    fn validate_requesters(&self, secrets: &SecretProvidersConfig) -> Result<RequesterIndex<'_>> {
        let (requesters, diagnostics) = self.check_admission(secrets, None);
        if !diagnostics.is_empty() {
            return Err(CoordinatorError::from_diagnostics(&diagnostics));
        }
        self.findings()
            .into_iter()
            .next()
            .map_or(Ok(requesters), Err)
    }

    pub(crate) fn findings(&self) -> Vec<CoordinatorError> {
        let mut errors = Vec::new();
        if self.access_profiles.is_empty() || self.access_profiles.len() > MAX_REQUESTER_CLIENTS {
            errors.push(access_error(
                ACCESS_PROFILES,
                "declare one to sixty-four access profiles",
            ));
        }
        for (id, p) in &self.access_profiles {
            let field = format!("{ACCESS_PROFILES}/{id}");
            if p.requester_clients.is_empty() || p.requester_clients.len() > MAX_REQUESTER_CLIENTS {
                errors.push(access_error(
                    &format!("{field}/requesterClients"),
                    "list one to sixty-four exact OAuth client identifiers",
                ));
            }
            for (item, client) in p.requester_clients.iter().enumerate() {
                if client.len() > 128 || ExternalId::new(client.as_str()).is_err() {
                    errors.push(access_error(
                        &format!("{field}/requesterClients/{item}"),
                        "use an exact client identity of at most 128 bytes without control characters",
                    ));
                }
            }
            if p.subjects.is_empty() || p.subjects.len() > 64 {
                errors.push(access_error(
                    &format!("{field}/subjects"),
                    "list one to sixty-four exact token subjects the profile admits; the list has no unrestricted form",
                ));
            }
            if let Some(index) = p.subjects.iter().position(|s| !admitted_subject(s)) {
                errors.push(access_error(
                    &format!("{field}/subjects/{index}"),
                    "write each subject exactly as the issuer puts it in the token's sub claim, at most 512 bytes and without control characters",
                ));
            }
            if p.required_scopes.is_empty()
                || p.required_scopes.len() > 64
                || p.required_scopes.join(" ").len() > 1024
                || p.required_scopes
                    .iter()
                    .any(|s| !registry_platform_httputil::valid_scope_token(s))
                || p.required_scopes.iter().collect::<BTreeSet<_>>().len()
                    != p.required_scopes.len()
            {
                errors.push(access_error(&format!("{field}/requiredScopes"), "list one to sixty-four distinct OAuth scope tokens within the 1024-byte wire bound"));
            }
        }
        errors
    }
    pub(crate) fn issuer_diagnostics(
        &self,
        secrets: &SecretProvidersConfig,
        file: Option<&RuntimeFileCheck<crate::runtime::RuntimeConfig>>,
    ) -> Vec<Diagnostic> {
        self.check_admission(secrets, file).1
    }

    fn check_admission(
        &self,
        secrets: &SecretProvidersConfig,
        file: Option<&RuntimeFileCheck<crate::runtime::RuntimeConfig>>,
    ) -> (RequesterIndex<'_>, Vec<Diagnostic>) {
        let mut diagnostics = file.map_or_else(
            || self.issuers.check(ISSUERS),
            |file| self.issuers.check_file(ISSUERS, file, crate::runtime::KIND),
        );
        let deferred = |path: &str| file.is_some_and(|file| file.defers_within(path));
        let entries: Vec<_> = self.issuers.iter().collect();
        let any_issuer_clients_deferred = entries
            .iter()
            .any(|(id, _)| deferred(&format!("{ISSUERS}/{id}/allowedClients")));
        let reading = entries.iter().find(|(_, entry)| {
            matches!(
                entry.core.allowed_clients,
                AccessProfileClients::FromAccessProfiles
            )
        });
        let (requesters, mut product) = RequesterIndex::build(&self.access_profiles, file);
        if let Some(context) = &self.call_context {
            let field = "/deployment/authentication/callContext/jwksSource/documentRef";
            if secrets
                .check_reference(field, context.document_ref().as_str())
                .is_err()
            {
                product.push(Diagnostic::error(
                    "coordinator.access.configuration",
                    field,
                    "the call context public key set requires the file provider",
                    "Set secretProviders.file.root to the absolute directory containing Session's public JWKS document.",
                ));
            }
        }
        let mut listed_by = BTreeMap::new();
        for (id, entry) in &entries {
            let base = format!("{ISSUERS}/{id}");
            let clients_field = format!("{base}/allowedClients");
            let assertion_field = format!("{base}/assertionIssuers");
            let from_access_profiles = matches!(
                entry.core.allowed_clients,
                AccessProfileClients::FromAccessProfiles
            );
            let clients = requesters.clients_for(entry);
            let clients_deferred =
                deferred(&clients_field) || (from_access_profiles && requesters.deferred);
            if !from_access_profiles {
                for (item, client) in clients.iter().enumerate() {
                    if !deferred(&format!("{clients_field}/{item}")) {
                        listed_by.entry(client.clone()).or_insert(*id);
                    }
                }
            }
            let provider = &entry.core.provider;
            if let Err(error) = provider.check("issuerEntry") {
                let suffix = error
                    .field()
                    .strip_prefix("issuerEntry.")
                    .unwrap_or("issuer");
                let path = format!("{base}/{}", suffix.replace('.', "/"));
                if !deferred(&path) {
                    product.push(Diagnostic::error(
                        "coordinator.access.configuration",
                        path,
                        "the issuer configuration was refused",
                        error.to_string(),
                    ));
                }
            }
            let key_field = format!("{base}/jwksSource/documentRef");
            if let Some(reference) = provider.jwks_source.document_ref() {
                if !deferred(&key_field) && secrets.check_reference(&key_field, reference).is_err()
                {
                    product.push(Diagnostic::error(
                        "coordinator.access.configuration",
                        key_field,
                        "the static JWKS reference has no enabled provider",
                        "Enable the provider named by the static JWKS document reference.",
                    ));
                }
            }
            if !clients_deferred && !deferred(&assertion_field) {
                let config = OidcClientsConfig {
                    allowed_clients: clients.clone(),
                    assertion_issuers: entry.assertion_issuers.clone(),
                };
                if let Err(error) = config.check("issuerEntry") {
                    product.push(Diagnostic::error(
                        "coordinator.access.configuration",
                        assertion_field,
                        "the assertion issuer configuration was refused",
                        error.to_string(),
                    ));
                } else if config
                    .assertion_issuers
                    .keys()
                    .any(|client| !clients.contains(client))
                {
                    product.push(Diagnostic::error(
                        "coordinator.access.configuration",
                        assertion_field,
                        "assertionIssuers names a client this entry does not admit",
                        "Name only clients this entry admits through allowedClients.",
                    ));
                }
            }
            if from_access_profiles {
                let audience = format!("{base}/audience");
                if !deferred(&clients_field)
                    && !deferred(&audience)
                    && !deferred(&format!("{base}/accessTokenType"))
                    && entry.core.access_token_type.get() == &AccessTokenType::Jwt
                    && clients.contains(&provider.audience)
                {
                    product.push(Diagnostic::error(
                        "platform.oidc.audience-is-a-client", audience,
                        "with accessTokenType JWT the audience is also one of the entry's clients",
                        "Use an audience that names this service and no client, so an ID token issued to a client is not read as an access token.",
                    ));
                }
                if let Some(kinds) = &entry.core.client_actor_kinds {
                    for client in kinds
                        .get()
                        .0
                        .keys()
                        .filter(|client| !requesters.clients.contains_key(client.as_str()))
                    {
                        let path = format!(
                            "{base}/clientActorKinds/{}",
                            escape_pointer_segment(client.as_str())
                        );
                        if !clients_deferred && !deferred(&path) {
                            product.push(Diagnostic::error(
                                "platform.oidc.actor-kind-for-unadmitted-client", path,
                                "clientActorKinds names a client this entry does not admit",
                                "Name only clients listed in allowedClients, or add the client to allowedClients.",
                            ));
                        }
                    }
                }
            } else if let Some((reading, _)) = reading.filter(|(reading, _)| {
                !deferred(&clients_field)
                    && !deferred(&format!("{ISSUERS}/{reading}/allowedClients"))
            }) {
                let mut diagnostic = Diagnostic::error(
                    "coordinator.access.mixed-issuer-client-rules",
                    &clients_field,
                    format!("the entry {reading} already admits every requester client"),
                    "Use from-access-profiles on its own, or list clients explicitly in every issuer entry.",
                );
                diagnostic.related.push(related(
                    format!("{ISSUERS}/{reading}/allowedClients"),
                    format!("the entry {reading} reads its clients from the access profiles"),
                ));
                product.push(diagnostic);
                for (index, _) in clients
                    .iter()
                    .enumerate()
                    .filter(|(_, client)| requesters.clients.contains_key(client.as_str()))
                {
                    let mut diagnostic = Diagnostic::error(
                        CLIENT_CONFLICT,
                        format!("{clients_field}/{index}"),
                        format!("the client is already admitted by the entry {reading}"),
                        CLIENT_CONFLICT_ACTION,
                    );
                    diagnostic.related.push(related(
                        format!("{ISSUERS}/{reading}/allowedClients"),
                        format!("the entry {reading} reads its clients from the access profiles"),
                    ));
                    product.push(diagnostic);
                }
            }
        }
        if reading.is_none() {
            let mut profile_issuer = BTreeMap::new();
            for (client, profile, path) in &requesters.items {
                match listed_by.get(*client) {
                    Some(issuer) => {
                        let (first_issuer, first_path) =
                            profile_issuer.entry(*profile).or_insert((*issuer, path));
                        if first_issuer != issuer {
                            let mut diagnostic = Diagnostic::error(
                                "coordinator.access.profile-spans-issuers",
                                path,
                                "the access profile contains clients admitted by different issuer entries",
                                "Use a separate access profile for each issuer's clients.",
                            );
                            diagnostic.related.push(related(
                                (*first_path).clone(),
                                format!(
                                    "this requester client is admitted by the entry {first_issuer}"
                                ),
                            ));
                            product.push(diagnostic);
                        }
                    }
                    None if !any_issuer_clients_deferred => {
                        let mut diagnostic = Diagnostic::error(
                            "coordinator.access.requester-client-not-allowed",
                            path,
                            "the requester client is not admitted by any issuer entry",
                            "List the requester client in one issuer entry's allowedClients.",
                        );
                        diagnostic.related.extend(entries.iter().map(|(id, _)| {
                            related(
                                format!("{ISSUERS}/{id}/allowedClients"),
                                format!("the entry {id} lists the clients it admits"),
                            )
                        }));
                        product.push(diagnostic);
                    }
                    None => {}
                }
            }
        }
        for diagnostic in product {
            if let Some(file) = file {
                let at_key = diagnostic.code == PROFILE_ID_COLLISION;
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
                for related in diagnostic.related {
                    if at_key {
                        file.add_related_key(&mut positioned, &related.path, related.message);
                    } else {
                        file.add_related_at(&mut positioned, &related.path, related.message);
                    }
                }
                diagnostics.push(positioned);
            } else {
                diagnostics.push(diagnostic);
            }
        }
        (requesters, diagnostics)
    }

    pub(crate) fn identity_admission(
        &self,
        issuer: &IssuerConfig,
    ) -> Result<IdentityAdmission<'_>> {
        let (requesters, diagnostics) = RequesterIndex::build(&self.access_profiles, None);
        if !diagnostics.is_empty() {
            return Err(CoordinatorError::from_diagnostics(&diagnostics));
        }
        let clients = requesters.clients_for(issuer);
        let mut profiles = BTreeMap::<_, Vec<_>>::new();
        for client in &clients {
            if let Some((id, _)) = requesters.clients.get(client.as_str()) {
                profiles.entry(*id).or_default().push(client.clone());
            }
        }
        Ok(IdentityAdmission { clients, profiles })
    }

    pub async fn authenticator_with_grants(
        &self,
        secrets: &SecretProvidersConfig,
        development: Option<&registry_platform_config::DevelopmentWitness>,
        grants: BTreeMap<LocalId, ProfileGrants>,
    ) -> Result<Authenticator> {
        let requesters = self.validate_requesters(secrets)?;
        let call_context = self
            .call_context
            .as_ref()
            .map(|config| {
                let resolver = secrets
                    .resolver(development)
                    .map_err(|_| CallContextVerifierConfigError::DocumentUnavailable)?;
                CallContextVerifier::from_config(config, &resolver).map(Arc::new)
            })
            .transpose()
            .map_err(|error| {
                CoordinatorError::new("access.configuration", error.to_string()).suggest(
                    "Mount Session's public ES256 JWKS under secretProviders.file.root using the filename in deployment.authentication.callContext.jwksSource.documentRef.",
                )
            })?;
        let mut entries = Vec::new();
        for (id, entry) in self.issuers.iter() {
            let resolved = if matches!(
                entry.core.allowed_clients,
                AccessProfileClients::FromAccessProfiles
            ) {
                Some(AdmittedClients::new(requesters.clients_for(entry)).ok_or_else(refused)?)
            } else {
                None
            };
            let profile = TokenVerifierConfig::for_caller_issuer(
                &entry.core,
                vec![
                    AccessTokenAlgorithm::RS256.to_jsonwebtoken(),
                    AccessTokenAlgorithm::ES256.to_jsonwebtoken(),
                ],
                resolved.as_ref(),
            )
            .map_err(|error| CoordinatorError::new("access.configuration", error.to_string()))?
            .with_assertion_issuers(entry.assertion_issuers.clone())
            .with_max_token_lifetime(Some(Duration::from_secs(3600)));
            let scope_claim = profile.scope_claim.clone();
            let keys = entry.keys(secrets, development).await?;
            keys.ensure_key_set().await.map_err(|_| refused())?;
            let declared = DeclaredKinds::from_core(&entry.core).map_err(|error| {
                CoordinatorError::new("access.configuration", error.to_string())
            })?;
            entries.push((
                IssuerEntry::new(id.as_str(), TokenVerifier::new(profile, keys), declared),
                IssuerSettings {
                    scope_claim,
                    assertion_issuers: !entry.assertion_issuers.is_empty(),
                    call_context: call_context.as_ref().map(|verifier| {
                        (Arc::clone(verifier), entry.core.provider.audience.clone())
                    }),
                },
            ));
        }
        Authenticator::from_resolved(
            entries,
            self.access_profiles.clone(),
            grants,
            requesters.into_owned(),
        )
    }
}

fn related(path: String, message: String) -> Related {
    Related {
        file: String::new(),
        line: None,
        column: None,
        path,
        message,
    }
}

impl IssuerConfig {
    async fn keys(
        &self,
        secrets: &SecretProvidersConfig,
        development: Option<&registry_platform_config::DevelopmentWitness>,
    ) -> Result<Arc<JwksFetcher>> {
        let issuer = &self.core.provider;
        IssuerNetworkPolicy::new(issuer.issuer.as_str(), issuer.allow_insecure_http)
            .map_err(oidc_refusal)?;
        let keys = match &issuer.jwks_source {
            JwksSource::Static { document_ref } | JwksSource::TestIssuer { document_ref } => {
                let value = secrets
                    .resolver(development)
                    .map_err(|_| refused())?
                    .resolve_public_document(document_ref)
                    .map_err(|_| refused())?;
                Arc::new(JwksFetcher::new_static(
                    parse_static_jwks(value.expose_secret()).map_err(|error| match error {
                        // The text names the rule broken, and the key's position for a rule about
                        // one key, never key material.
                        OidcError::StaticKeySet(_) => CoordinatorError::new(
                            "access.configuration",
                            error.to_string(),
                        )
                        .suggest(
                            "Correct the document that deployment.authentication.issuers.ISSUER_ID.jwksSource.documentRef names.",
                        ),
                        _ => refused(),
                    })?,
                    JwksFetcherConfig::defaults(),
                ))
            }
            source @ (JwksSource::Uri { .. } | JwksSource::Discovery {}) => {
                // A declared key endpoint is checked against the issuer
                // network policy now, as a discovered one is.
                let (document, policy) = fetch_discovery_for_issuer(
                    &OidcDiscoveryConfig {
                        issuer: issuer.issuer.to_string(),
                        jwks_uri_override: source.uri().map(ToOwned::to_owned),
                        discovery_timeout: Duration::from_secs(5),
                        max_doc_bytes: 1_048_576,
                    },
                    issuer.allow_insecure_http,
                )
                .await
                .map_err(oidc_refusal)?;
                Arc::new(JwksFetcher::new_with_fetch_url_policy(
                    document.jwks_uri,
                    JwksFetcherConfig::defaults(),
                    policy,
                ))
            }
        };
        Ok(keys)
    }
}

pub struct Authenticator {
    issuers: IssuerSet,
    access_profiles: BTreeMap<LocalId, AccessProfile>,
    grants: BTreeMap<LocalId, ProfileGrants>,
    requester_profiles: BTreeMap<String, LocalId>,
    settings: BTreeMap<Arc<str>, IssuerSettings>,
}

struct IssuerSettings {
    scope_claim: String,
    assertion_issuers: bool,
    // Bind Session's verifier to the audience of the entry that verifies the bearer.
    call_context: Option<(Arc<CallContextVerifier>, String)>,
}

tokio::task_local! {
    // One HTTP request can open several audit pairs. Only the first takes
    // the verified facts. Workers and operator commands have no such scope.
    pub(crate) static REQUEST_CALL_CONTEXT: Cell<Option<VerifiedCallContext>>;
}

pub(crate) fn take_pending_call_context() -> Option<VerifiedCallContext> {
    REQUEST_CALL_CONTEXT.try_with(Cell::take).ok().flatten()
}

pub(crate) fn take_call_context_audit(profile: &AuditProfile) -> Result<Option<CallContextAudit>> {
    let Some(context) = take_pending_call_context() else {
        return Ok(None);
    };
    context
        .to_audit(Some(&profile.key_hasher()))
        .map(Some)
        .map_err(|_| {
            CoordinatorError::new("audit-unavailable", "cannot audit verified call context")
        })
}

pub struct Caller {
    pub actor: Actor,
    pub kind: CallerKind,
    /// Session facts for this request only. All grants come from bearer admission.
    pub(crate) call_context: Option<VerifiedCallContext>,
    acts_as: ActsAs,
    grants: ProfileGrants,
}
impl Caller {
    pub(crate) fn prepare_request_audit(&self) {
        REQUEST_CALL_CONTEXT.with(|pending| pending.set(self.call_context.clone()));
    }

    pub fn acts_as(&self) -> ActsAs {
        self.acts_as
    }

    /// Workflows this caller may reach under `action`.
    ///
    /// For `Status`, both requesters (`startingProfiles`, own runs only) and
    /// operators (`operatorProfiles`, any owner's runs) receive their visible
    /// workflow list (possibly empty, so runs outside their lists read as
    /// `run.not-visible` and `list` omits them). `Inspect` is operator-only
    /// (`operatorProfiles`). `Start` is requester-only and refuses when no
    /// workflow lists this profile in `startingProfiles`.
    pub fn authorized_workflows(&self, action: Action) -> Result<&[String]> {
        match action {
            Action::Start => {
                if self.acts_as != ActsAs::Requester || self.grants.starting_workflows.is_empty() {
                    return Err(denied(FailedCheck::Operation));
                }
                Ok(&self.grants.starting_workflows)
            }
            Action::Status => match self.acts_as {
                ActsAs::Requester => Ok(&self.grants.starting_workflows),
                ActsAs::Operator => Ok(&self.grants.operator_workflows),
            },
            Action::Inspect => match self.acts_as {
                ActsAs::Operator => Ok(&self.grants.operator_workflows),
                ActsAs::Requester => Err(denied(FailedCheck::Operation)),
            },
            Action::RetrySame | Action::Cancel | Action::Reconcile => match self.acts_as {
                ActsAs::Operator => Ok(&self.grants.recovery_workflows),
                ActsAs::Requester => Err(denied(FailedCheck::Operation)),
            },
            Action::Doctor
            | Action::RestoreHold
            | Action::ReleaseRestoreHold
            | Action::ReleaseAdmissionHold
            | Action::CompleteExecutionRecovery
            | Action::Retain => Err(denied(FailedCheck::Operation)),
        }
    }

    pub fn authorize(&self, action: Action, workflow: Option<&str>) -> Result<()> {
        let workflows = self.authorized_workflows(action)?;
        match workflow {
            Some(workflow) => {
                if !workflows.iter().any(|f| f == workflow) {
                    return Err(denied(FailedCheck::Operation));
                }
            }
            None => {
                if workflows.is_empty() {
                    return Err(denied(FailedCheck::Operation));
                }
            }
        }
        Ok(())
    }

    /// A deployment-wide action reaches every workflow this deployment serves.
    /// `Doctor` requires `deployment.operatorProfiles`; the hold, recovery
    /// attestation, and retention actions require `deployment.recoveryProfiles`.
    pub fn authorize_deployment(&self, action: Action) -> Result<()> {
        if self.acts_as != ActsAs::Operator {
            return Err(denied(FailedCheck::Operation));
        }
        let allowed = match action {
            Action::Doctor => self.grants.deployment_operator,
            Action::RestoreHold
            | Action::ReleaseRestoreHold
            | Action::ReleaseAdmissionHold
            | Action::CompleteExecutionRecovery
            | Action::Retain => self.grants.deployment_recovery,
            _ => false,
        };
        if !allowed {
            return Err(denied(FailedCheck::Operation));
        }
        Ok(())
    }
}
/// A resolved caller for unit tests that need no token.
#[cfg(test)]
pub(crate) fn synthetic_caller(acts_as: ActsAs, grants: ProfileGrants) -> Caller {
    Caller {
        kind: CallerKind::Unspecified,
        call_context: None,
        actor: Actor {
            issuer: "https://issuer.example".into(),
            subject: "subject".into(),
            client_id: "client".into(),
            operator: acts_as == ActsAs::Operator,
        },
        acts_as,
        grants,
    }
}
fn denied(check: FailedCheck) -> CoordinatorError {
    CoordinatorError::new(
        "access.denied",
        "the caller policy does not authorize this operation",
    )
    .failing(check)
}
/// The bound admission puts on a token subject, and so on every subject a
/// policy may list: non-empty, at most 512 bytes, no control characters.
fn admitted_subject(subject: &str) -> bool {
    !subject.is_empty() && subject.len() <= 512 && !subject.chars().any(char::is_control)
}
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
fn verification_error(refusal: registry_platform_oidc::CallerRefusal) -> CoordinatorError {
    use registry_platform_authcommon::RefusalClass;
    if matches!(refusal.error, OidcError::DevelopmentAssertion) {
        return unauthenticated(FailedCheck::TaskGrantClaims)
            .for_development_assertion()
            .with_remedy(refusal.remedy);
    }
    let check = refusal.failed_check();
    match check.class() {
        RefusalClass::Unavailable => CoordinatorError::new(
            "access.unavailable",
            "the configured verifier cannot answer",
        )
        .failing(check)
        .with_remedy(refusal.remedy),
        RefusalClass::Admission => denied(check).with_remedy(refusal.remedy),
        RefusalClass::Credential => unauthenticated(check).with_remedy(refusal.remedy),
    }
}

pub(crate) fn invalid_context(error: CallContextVerificationError) -> CoordinatorError {
    CoordinatorError::new(
        "call-context.invalid",
        "the call context could not be verified",
    )
    .failing(error.failed_check())
    .with_remedy(Some(error.reason()))
}

fn unsupported_party(error: ActingForUnsupported) -> CoordinatorError {
    CoordinatorError::new(error.code(), error.to_string()).failing(error.failed_check())
}

impl Authenticator {
    pub fn new(
        entries: Vec<(IssuerEntry, String, bool)>,
        access_profiles: BTreeMap<LocalId, AccessProfile>,
        grants: BTreeMap<LocalId, ProfileGrants>,
    ) -> Result<Self> {
        let (requesters, diagnostics) = RequesterIndex::build(&access_profiles, None);
        if !diagnostics.is_empty() {
            return Err(CoordinatorError::from_diagnostics(&diagnostics));
        }
        let requester_profiles = requesters.into_owned();
        let entries = entries
            .into_iter()
            .map(|(entry, scope_claim, assertion_issuers)| {
                let settings = IssuerSettings {
                    scope_claim,
                    assertion_issuers,
                    call_context: None,
                };
                (entry, settings)
            })
            .collect();
        Self::from_resolved(entries, access_profiles, grants, requester_profiles)
    }

    fn from_resolved(
        entries: Vec<(IssuerEntry, IssuerSettings)>,
        access_profiles: BTreeMap<LocalId, AccessProfile>,
        grants: BTreeMap<LocalId, ProfileGrants>,
        requester_profiles: BTreeMap<String, LocalId>,
    ) -> Result<Self> {
        let mut settings = BTreeMap::new();
        let mut verifiers = Vec::with_capacity(entries.len());
        for (entry, issuer_settings) in entries {
            if settings
                .insert(Arc::clone(&entry.id), issuer_settings)
                .is_some()
            {
                return Err(CoordinatorError::new(
                    "access.configuration",
                    format!("two issuer entries share the id {}", entry.id),
                ));
            }
            verifiers.push(entry);
        }
        let issuers = IssuerSet::new(verifiers, ClaimNames::default())
            .map_err(|error| CoordinatorError::new("access.configuration", error.to_string()))?
            .with_peer_policy(PeerPolicy::RefuseDevelopmentPeer);
        Ok(Self {
            issuers,
            access_profiles,
            grants,
            requester_profiles,
            settings,
        })
    }

    /// Enforce `peer_policy` on development-marked tokens across every issuer
    /// entry.
    #[must_use]
    pub fn with_peer_policy(mut self, peer_policy: PeerPolicy) -> Self {
        self.issuers = self.issuers.with_peer_policy(peer_policy);
        self
    }
    pub async fn authenticate(&self, token: &str) -> Result<Caller> {
        self.authenticate_with_settings(token)
            .await
            .map(|(caller, _)| caller)
    }

    /// Every bearer operation, including run start and workflow discovery.
    pub(crate) async fn authenticate_request(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<Caller> {
        let token = crate::http::bearer_token(headers).map_err(unauthenticated)?;
        let (mut caller, settings) = self.authenticate_with_settings(token).await?;
        if let Some((verifier, audience)) = &settings.call_context {
            caller.call_context = verifier
                .verify_optional_header(headers, audience, token)
                .map_err(invalid_context)?;
        }
        // Only a context start takes its party from the verified context.
        // No workflow accepts party headers.
        refuse_unsupported_acting_for(headers).map_err(unsupported_party)?;
        Ok(caller)
    }

    async fn authenticate_with_settings(&self, token: &str) -> Result<(Caller, &IssuerSettings)> {
        registry_platform_authcommon::validate_compact_access_token(token)
            .map_err(|_| unauthenticated(FailedCheck::CredentialMalformed))?;
        let caller = self
            .issuers
            .verify(token)
            .await
            .map_err(verification_error)?;
        let settings = self.settings.get(&caller.issuer_id).ok_or_else(refused)?;
        let verified = caller.token;
        if !settings.assertion_issuers && verified.claims.extra.contains_key(ASSERTION_ISSUER_CLAIM)
        {
            return Err(unauthenticated(FailedCheck::TokenAssertionIssuer));
        }
        let client = verified
            .matched_client_id()
            .map_err(|_| denied(FailedCheck::TokenClient))?
            .ok_or_else(|| denied(FailedCheck::TokenClient))?;
        let issuer = verified
            .claims
            .iss
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| unauthenticated(FailedCheck::TokenClaims))?;
        let subject = verified
            .claims
            .sub
            .as_deref()
            .filter(|s| admitted_subject(s))
            .ok_or_else(|| unauthenticated(FailedCheck::TokenClaims))?;
        // A token carrying `act` was issued for someone other than the client
        // that presents it, typically a person delegated to that client. The
        // Coordinator admits only a client's own identities.
        if verified.claims.extra.contains_key("act") {
            return Err(unauthenticated(FailedCheck::Delegation));
        }
        let (profile_id, p) = self
            .requester_profiles
            .get(client)
            .and_then(|id| self.access_profiles.get(id).map(|p| (id, p)))
            .filter(|(_, p)| p.subjects.iter().any(|s| s == subject))
            .ok_or_else(|| denied(FailedCheck::AccessProfile))?;
        if let Some(missing) = p
            .required_scopes
            .iter()
            .find(|s| !verified.scopes.contains(s))
        {
            return Err(denied(FailedCheck::Scope).declaring(
                DeclaredScope::new(&settings.scope_claim).with_required_scope(missing),
            ));
        }
        let grants = self.grants.get(profile_id).cloned().unwrap_or_default();
        let caller = Caller {
            kind: caller.kind,
            call_context: None,
            actor: Actor {
                issuer: issuer.into(),
                subject: subject.into(),
                client_id: client.into(),
                operator: p.acts_as == ActsAs::Operator,
            },
            acts_as: p.acts_as,
            grants,
        };
        Ok((caller, settings))
    }
}
fn refused() -> CoordinatorError {
    CoordinatorError::new(
        "access.configuration",
        "configure an exact OIDC issuer, admitted clients and bounded access profiles for the requester clients",
    )
}
/// An issuer that could not be initialized, naming the endpoint and the
/// remedy when the issuer network policy refused it.
fn oidc_refusal(error: OidcError) -> CoordinatorError {
    match error.policy_refusal() {
        Some(refusal) => CoordinatorError::new("access.configuration", refusal).suggest(
            "Correct the issuer or jwksSource.uri of the deployment.authentication.issuers entry as the refusal says, then retry.",
        ),
        None => refused(),
    }
}
fn access_error(field: &str, advice: &str) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.access.configuration",
        "the access configuration was refused",
    )
    .at("runtime.yaml", crate::runtime::pointer(field))
    .suggest(advice)
}
pub(crate) fn unauthenticated(check: FailedCheck) -> CoordinatorError {
    CoordinatorError::new(
        "access.unauthenticated",
        "a verified access token is required",
    )
    .failing(check)
}

impl Serialize for AccessConfig {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        let issuers: BTreeMap<_, _> = self
            .issuers
            .iter()
            .map(|(id, entry)| (id.as_str(), entry))
            .collect();
        map.serialize_entry("issuers", &issuers)?;
        map.serialize_entry("accessProfiles", &self.access_profiles)?;
        if let Some(context) = &self.call_context {
            map.serialize_entry("callContext", context)?;
        }
        map.end()
    }
}

impl Serialize for IssuerConfig {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let core = &self.core;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("issuer", &core.provider.issuer)?;
        map.serialize_entry("audience", &core.provider.audience)?;
        map.serialize_entry("jwksSource", &core.provider.jwks_source)?;
        if core.provider.allow_insecure_http {
            map.serialize_entry("allowInsecureHttp", &true)?;
        }
        if core.access_token_type.get() != &AccessTokenType::AtJwt {
            map.serialize_entry("accessTokenType", &core.access_token_type)?;
        }
        if core.scope_claim.get().as_str() != "scope" {
            map.serialize_entry("scopeClaim", &core.scope_claim)?;
        }
        map.serialize_entry("allowedClients", &core.allowed_clients)?;
        if let Some(kind) = &core.actor_kind {
            map.serialize_entry("actorKind", kind)?;
        }
        if let Some(kinds) = &core.client_actor_kinds {
            map.serialize_entry("clientActorKinds", kinds)?;
        }
        if !self.assertion_issuers.is_empty() {
            map.serialize_entry("assertionIssuers", &self.assertion_issuers)?;
        }
        map.end()
    }
}

#[cfg(test)]
mod token_characterisation;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use axum::http::{header::AUTHORIZATION, HeaderMap, HeaderValue};
    use registry_platform_crypto::PrivateJwk;
    use registry_platform_oidc::call_context::{
        ActingForContext, CallContextCall, CallContextFunction, CallContextPerson,
        CallContextSigner, CallContextSigningInput, ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER,
        TXN_TOKEN_HEADER,
    };
    use registry_platform_testing::{
        access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
    };
    use serde_json::json;

    async fn context_fixture(configured: bool) -> (Authenticator, PrivateJwk, CallContextSigner) {
        use crate::runtime::RuntimeConfig;
        use std::fs;

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("runtime.yaml");
        let mut document = registry_platform_yaml::Reader::new("runtime.yaml")
            .scan(include_bytes!(
                "../../../products/coordinator/examples/single-flow-runtime.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value();
        document["secretProviders"]["file"]["root"] = json!(root.path());
        let auth = &mut document["deployment"]["authentication"];
        let issuer = |name: &str, client: &str| {
            json!({
                "issuer": format!("https://{name}.example.test"),
                "audience": format!("urn:{name}"),
                "jwksSource": {"type": "static", "documentRef": "secret:file/issuer.json"},
                "allowedClients": [client]
            })
        };
        auth["issuers"] = json!({
            "main": issuer("main", "institution-operator"),
            "partner": issuer("partner", "institution-producer")
        });
        auth["issuers"]["partner"]["scopeClaim"] = json!("permissions");
        auth["accessProfiles"]["institution-producer"]["requiredScopes"] = json!(["start-run"]);
        let domain = "https://session.example.test";
        if configured {
            auth["callContext"] = json!({
                "trustDomain": domain,
                "jwksSource": {"type": "static", "documentRef": "secret:file/session.json"}
            });
        }
        fs::write(&path, document.to_string()).unwrap();
        let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let mut session = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        session.kid = Some("session".into());
        fs::write(
            root.path().join("issuer.json"),
            jwks_from_private_jwk(&key).to_string(),
        )
        .unwrap();
        fs::write(
            root.path().join("session.json"),
            jwks_from_private_jwk(&session).to_string(),
        )
        .unwrap();
        let signer = CallContextSigner::from_private_jwk(domain, session).unwrap();
        let cfg = RuntimeConfig::load(&path).unwrap();
        let auth = cfg
            .deployment
            .unwrap()
            .authenticator(&cfg.secret_providers, cfg.development.as_ref())
            .await
            .unwrap();
        fs::write(root.path().join("session.json"), "{}").unwrap();
        (auth, key, signer)
    }

    #[tokio::test]
    async fn call_context_shares_one_pinned_es256_set_with_each_issuers_own_audience() {
        let (auth, _, _) = context_fixture(true).await;
        let (main, audience) = auth.settings["main"].call_context.as_ref().unwrap();
        let (partner, other) = auth.settings["partner"].call_context.as_ref().unwrap();
        assert!(Arc::ptr_eq(main, partner));
        assert_eq!(main.trust_domain(), "https://session.example.test");
        assert!(main.key_set().key_ids().eq(["session"]));
        assert_eq!(audience, "urn:main");
        assert_eq!(other, "urn:partner");
    }

    #[tokio::test]
    async fn startup_names_the_remedy_when_the_policy_refuses_the_issuer_or_declared_keys() {
        use crate::runtime::RuntimeConfig;

        for (issuer, jwks_source, endpoint) in [
            (
                "https://169.254.169.254",
                json!({"type": "discovery"}),
                "issuer endpoint",
            ),
            (
                "https://issuer.example.org",
                json!({"type": "uri", "uri": "https://169.254.169.254/keys"}),
                "configured JWKS endpoint",
            ),
        ] {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("runtime.yaml");
            let mut document = registry_platform_yaml::Reader::new("runtime.yaml")
                .scan(include_bytes!(
                    "../../../products/coordinator/examples/single-flow-runtime.yaml"
                ))
                .unwrap()
                .unwrap()
                .to_json_value();
            document["secretProviders"]["file"]["root"] = json!(root.path());
            let main = &mut document["deployment"]["authentication"]["issuers"]["main"];
            main["issuer"] = json!(issuer);
            main["jwksSource"] = jwks_source;
            std::fs::write(&path, document.to_string()).unwrap();
            let cfg = RuntimeConfig::load(&path).unwrap();
            let Err(error) = cfg
                .deployment
                .unwrap()
                .authenticator(&cfg.secret_providers, cfg.development.as_ref())
                .await
            else {
                panic!("the issuer network policy refuses the endpoint");
            };
            assert_eq!(error.code, "access.configuration");
            let rendered = error.to_string();
            assert!(
                rendered.contains(&format!(
                    "{endpoint} refused by the issuer network policy: cloud metadata addresses \
                     are never fetched"
                )),
                "{rendered}"
            );
            assert!(!rendered.contains("169.254.169.254"), "{rendered}");
        }
    }

    fn partner_bearer(key: &PrivateJwk, permissions: &str, id: &str) -> String {
        let now = chrono::Utc::now().timestamp();
        sign_compact_jwt_with_key(
            key,
            "at+jwt",
            key.kid.as_deref().unwrap(),
            json!({
                "iss": "https://partner.example.test",
                "aud": ["urn:main", "urn:partner"],
                "client_id": "institution-producer",
                "sub": "institution-producer-service-account",
                "permissions": permissions,
                "jti": id,
                "iat": now,
                "exp": now + 300
            }),
        )
    }

    async fn service_swap(signer: &CallContextSigner, bearer: &str, audience: &str) -> HeaderValue {
        service_swap_for(signer, bearer, audience, "page-user", None).await
    }

    async fn service_swap_for(
        signer: &CallContextSigner,
        bearer: &str,
        audience: &str,
        subject: &str,
        acting_for: Option<ActingForContext>,
    ) -> HeaderValue {
        let input = CallContextSigningInput {
            call_id: "0123456789abcdef0123456789abcdef".into(),
            audience: audience.into(),
            call: CallContextCall::PersonFunction {
                person: CallContextPerson {
                    sign_in_issuer: "https://login.example.test".into(),
                    subject: subject.into(),
                    sign_in: "staff".into(),
                },
                function: CallContextFunction {
                    function: "start-run".into(),
                    service: "portal".into(),
                    declaration_digest: format!("sha256:{}", "a".repeat(64)),
                },
                service_role: Some("institution-operator".into()),
                acting_for,
            },
        };
        signer
            .sign(&input, bearer, 60)
            .await
            .unwrap()
            .as_str()
            .parse()
            .unwrap()
    }

    // Exercise the HTTP request path without the database-backed HttpState.
    fn request_headers(bearer: &str, contexts: &[HeaderValue]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {bearer}").parse().unwrap());
        for context in contexts {
            headers.append(TXN_TOKEN_HEADER, context.clone());
        }
        headers
    }

    async fn request(
        auth: &Authenticator,
        bearer: &str,
        contexts: &[HeaderValue],
    ) -> Result<Caller> {
        auth.authenticate_request(&request_headers(bearer, contexts))
            .await
    }

    #[tokio::test]
    async fn unsupported_product_refuses_party_header_with_and_without_context_key() {
        for configured in [false, true] {
            let (auth, key, signer) = context_fixture(configured).await;
            let bearer = partner_bearer(&key, "start-run", "first");
            let context = service_swap(&signer, &bearer, "urn:partner").await;
            for contexts in [&[][..], std::slice::from_ref(&context)] {
                let headers = request_headers(&bearer, contexts);
                // Discovery requires the Start grant but does not start a run.
                auth.authenticate_request(&headers)
                    .await
                    .unwrap()
                    .authorize(Action::Start, Some("delayed-follow-up"))
                    .unwrap();
                for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
                    for values in [&[""][..], &["party-canary"], &["party-canary", ""]] {
                        let mut headers = headers.clone();
                        for value in values {
                            headers.append(name, HeaderValue::from_static(value));
                        }
                        assert_unsupported(&auth, &headers).await;
                    }
                }
            }
        }
    }

    // At the bearer boundary a start names a workflow. Its source is known
    // only after the workflow grant and package lookup have succeeded.
    const START_WORKFLOWS: [&str; 3] = ["delayed-follow-up", "starter", "context"];

    async fn signed_party_request() -> (Authenticator, HeaderMap, ActingForContext) {
        let (mut auth, key, signer) = context_fixture(true).await;
        auth.grants
            .get_mut(&LocalId::new("institution-producer").unwrap())
            .unwrap()
            .starting_workflows = START_WORKFLOWS.map(String::from).into();
        let bearer = partner_bearer(&key, "start-run", "first");
        let party = ActingForContext {
            register: "urn:register".into(),
            party: "cb09f155-43be-4c39-9367-2d38b74587c9".into(),
        };
        let context = service_swap_for(
            &signer,
            &bearer,
            "urn:partner",
            "page-user",
            Some(party.clone()),
        )
        .await;
        (auth, request_headers(&bearer, &[context]), party)
    }

    async fn start_request(
        auth: &Authenticator,
        headers: &HeaderMap,
        workflow: &str,
    ) -> Result<Caller> {
        let caller = auth.authenticate_request(headers).await?;
        caller.authorize(Action::Start, Some(workflow))?;
        Ok(caller)
    }

    #[tokio::test]
    async fn start_refuses_party_headers_before_an_unavailable_workflow() {
        let (auth, signed, party) = signed_party_request().await;
        let refuse = async |headers: &HeaderMap, status: u16, code: &str| {
            let Err(error) = start_request(&auth, headers, "unavailable").await else {
                panic!("unavailable workflow admitted");
            };
            let (actual, body, _, _) = crate::http::refusal_recording_tests::refused_in(
                error,
                registry_platform_config::Posture::Production,
            )
            .await;
            assert_eq!(actual, status);
            assert_eq!(body["code"], code);
        };
        refuse(&signed, 403, "operation.not-authorized").await;
        for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
            let mut headers = signed.clone();
            headers.insert(name, party.party.parse().unwrap());
            let mut invalid = headers.clone();
            invalid.insert(TXN_TOKEN_HEADER, HeaderValue::from_static("malformed"));
            refuse(&invalid, 400, "call-context.invalid").await;
            refuse(&headers, 403, "acting-for.unsupported").await;
        }
    }

    #[tokio::test]
    async fn start_guard_refuses_actor_headers_for_every_source() {
        let (auth, signed, _) = signed_party_request().await;
        for workflow in START_WORKFLOWS {
            start_request(&auth, &signed, workflow).await.unwrap();
            for values in [&["actor"][..], &[""], &["actor", "actor"]] {
                let mut headers = signed.clone();
                for value in values {
                    headers.append(ACTING_FOR_ACTOR_HEADER, HeaderValue::from_static(value));
                }
                let Err(error) = start_request(&auth, &headers, workflow).await else {
                    panic!("start admitted an actor header for {workflow}");
                };
                assert_eq!(error.check, Some(FailedCheck::Operation));
                assert_eq!(error.code, "acting-for.unsupported");
                assert_eq!(crate::http::problem(error).status(), 403);
            }
        }
    }

    #[tokio::test]
    async fn start_refuses_a_party_header_for_every_source_even_when_it_equals_the_signed_party() {
        let (auth, signed, party) = signed_party_request().await;
        let mut plain = signed.clone();
        plain.remove(TXN_TOKEN_HEADER);
        for headers in [signed, plain] {
            for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
                let mut headers = headers.clone();
                headers.insert(name, party.party.parse().unwrap());
                for workflow in START_WORKFLOWS {
                    let Err(error) = start_request(&auth, &headers, workflow).await else {
                        panic!("start admitted {name} for {workflow}");
                    };
                    assert_eq!(error.check, Some(FailedCheck::Operation));
                    assert_eq!(error.code, "acting-for.unsupported");
                    assert_eq!(crate::http::problem(error).status(), 403);
                }
            }
        }
    }

    #[tokio::test]
    async fn context_start_takes_the_party_from_the_signed_context_alone() {
        let (auth, headers, party) = signed_party_request().await;
        // Run start still receives the signed party for workflow-specific admission.
        let caller = start_request(&auth, &headers, "context").await.unwrap();
        assert_eq!(caller.call_context.unwrap().acting_for, Some(party));
    }

    #[tokio::test]
    async fn starter_start_admits_a_signed_party_without_changing_the_bearer_subject() {
        let (auth, headers, _) = signed_party_request().await;
        let caller = start_request(&auth, &headers, "starter").await.unwrap();
        assert_eq!(caller.actor.subject, "institution-producer-service-account");
    }

    #[tokio::test]
    async fn start_of_a_workflow_without_acting_for_ignores_a_signed_party() {
        let (auth, headers, _) = signed_party_request().await;
        let caller = start_request(&auth, &headers, "delayed-follow-up")
            .await
            .unwrap();
        assert_eq!(caller.actor.subject, "institution-producer-service-account");
    }

    async fn assert_unsupported(auth: &Authenticator, headers: &HeaderMap) {
        let Err(error) = auth.authenticate_request(headers).await else {
            panic!("acting-for header admitted on a non-start request");
        };
        assert_eq!(error.check, Some(FailedCheck::Operation));
        let (status, body, counters, log) = crate::http::refusal_recording_tests::refused_in(
            error,
            registry_platform_config::Posture::Production,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(body["code"], "acting-for.unsupported");
        assert!(body.get("failedCheck").is_none());
        assert!(counters.contains("coordinator_request_refusals_total{check=\"operation\"} 1"));
        for output in [body.to_string(), counters, log] {
            assert!(!output.contains(crate::http::bearer_token(headers).unwrap()));
            for value in headers.values().filter(|v| !v.is_empty()) {
                assert!(!output.contains(value.to_str().unwrap()));
            }
        }
    }

    pub(crate) async fn verified_page_caller(
        subject: &str,
        party: Option<ActingForContext>,
    ) -> Caller {
        let (auth, key, signer) = context_fixture(true).await;
        let bearer = partner_bearer(&key, "start-run", "first");
        let context = service_swap_for(&signer, &bearer, "urn:partner", subject, party).await;
        auth.authenticate_request(&request_headers(&bearer, &[context]))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn call_context_audit_keys_the_signed_party_and_principal_once() {
        use registry_platform_audit::{derive_acting_for_reference, derive_principal_pseudonym};

        let party = ActingForContext {
            register: "urn:register".into(),
            party: "cb09f155-43be-4c39-9367-2d38b74587c9".into(),
        };
        let caller = verified_page_caller("page-user", Some(party.clone())).await;
        let profile = audit_profile();
        let keys = profile.key_hasher();
        REQUEST_CALL_CONTEXT.sync_scope(Default::default(), || {
            caller.prepare_request_audit();
            let record = json!(take_call_context_audit(&profile).unwrap().unwrap());
            assert!(record == json!({
                "callerKind": "person", "via": "page", "callId": "0123456789abcdef0123456789abcdef",
                "function": "start-run", "declarationDigest": format!("sha256:{}", "a".repeat(64)),
                "signIn": "staff", "serviceRole": "institution-operator",
                "principalPseudonym": derive_principal_pseudonym(&keys, "https://login.example.test", "page-user").unwrap(),
                "actingForRegister": party.register,
                "actingForReference": derive_acting_for_reference(&keys, &party.register, &party.party).unwrap()
            }));
            assert!(take_call_context_audit(&profile).unwrap().is_none());
        });
        assert!(take_call_context_audit(&profile).unwrap().is_none());
    }

    fn audit_profile() -> registry_platform_audit::AuditProfile {
        registry_platform_audit::AuditProfile::production_from_secret_bytes(
            zeroize::Zeroizing::new(vec![0x33; 32]),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn call_context_audit_reports_conversion_failure_as_audit_unavailable() {
        let mut caller = verified_page_caller("page-user", None).await;
        caller.call_context.as_mut().unwrap().call_id.clear();
        let profile = audit_profile();
        REQUEST_CALL_CONTEXT.sync_scope(Default::default(), || {
            caller.prepare_request_audit();
            let error = take_call_context_audit(&profile).unwrap_err();
            assert_eq!(error.code, "audit-unavailable");
            assert_eq!(error.message, "cannot audit verified call context");
            assert!(take_call_context_audit(&profile).unwrap().is_none());
        });
    }

    #[tokio::test]
    async fn call_context_audit_keeps_webhook_run_and_caller_role_without_service_role() {
        use registry_platform_audit::derive_client_pseudonym;
        use registry_platform_oidc::call_context::{CallContextService, RunCorrelation};

        let (auth, key, signer) = context_fixture(true).await;
        let bearer = partner_bearer(&key, "start-run", "first");
        let input = CallContextSigningInput {
            call_id: "fedcba9876543210fedcba9876543210".into(),
            audience: "urn:partner".into(),
            call: CallContextCall::ServiceFunction {
                service: CallContextService::QueuedWebhook {
                    client: "runner".into(),
                    caller_role: Some("reader".into()),
                    run: RunCorrelation {
                        id: "run-1".into(),
                        step: "dispatch".into(),
                        attempt: 2,
                    },
                    event_id: "event-1".into(),
                },
                function: CallContextFunction {
                    function: "lookup".into(),
                    service: "portal".into(),
                    declaration_digest: format!("sha256:{}", "b".repeat(64)),
                },
                service_role: None,
            },
        };
        let signed = signer.sign(&input, &bearer, 60).await.unwrap();
        let caller = request(&auth, &bearer, &[signed.as_str().parse().unwrap()])
            .await
            .unwrap();
        let profile = audit_profile();
        REQUEST_CALL_CONTEXT.sync_scope(Default::default(), || {
            caller.prepare_request_audit();
            REQUEST_CALL_CONTEXT.sync_scope(Default::default(), || {
                assert!(take_call_context_audit(&profile).unwrap().is_none());
            });
            let record = json!(take_call_context_audit(&profile).unwrap().unwrap());
            assert!(record == json!({
                "callerKind": "service", "via": "webhook", "callId": input.call_id,
                "function": "lookup", "declarationDigest": format!("sha256:{}", "b".repeat(64)),
                "callerRole": "reader", "webhookEventId": "event-1",
                "runId": "run-1", "runStep": "dispatch", "runAttempt": 2,
                "clientPseudonym": derive_client_pseudonym(&profile.key_hasher(), "runner").unwrap()
            }));
        });
    }

    #[tokio::test]
    async fn status_read_with_a_signed_party_is_served() {
        let (auth, mut headers, _) = signed_party_request().await;
        let caller = auth.authenticate_request(&headers).await.unwrap();
        caller
            .authorize(Action::Status, Some("delayed-follow-up"))
            .unwrap();
        headers.remove(TXN_TOKEN_HEADER);
        let ordinary = auth.authenticate_request(&headers).await.unwrap();
        assert_eq!(caller.actor.issuer, ordinary.actor.issuer);
        assert_eq!(caller.actor.subject, ordinary.actor.subject);
        assert_eq!(caller.actor.client_id, ordinary.actor.client_id);
        assert_eq!(caller.actor.operator, ordinary.actor.operator);
        assert_eq!(caller.acts_as(), ordinary.acts_as());
        assert_eq!(caller.grants, ordinary.grants);
    }

    #[tokio::test]
    async fn non_start_refuses_either_header_even_with_a_signed_party() {
        let (auth, headers, party) = signed_party_request().await;
        for name in [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER] {
            let mut headers = headers.clone();
            headers.insert(name, party.party.parse().unwrap());
            assert_unsupported(&auth, &headers).await;
        }
    }

    #[tokio::test]
    async fn an_invalid_context_is_refused_on_every_operation_whether_or_not_it_is_read() {
        fn assert_invalid(result: Result<Caller>) {
            let Err(error) = result else {
                panic!("invalid call context admitted");
            };
            assert_eq!(error.code, "call-context.invalid");
            assert_eq!(crate::http::problem(error).status(), 400);
        }

        let (auth, key, _) = context_fixture(true).await;
        let bearer = partner_bearer(&key, "start-run", "first");
        for name in [None, Some(ACTING_FOR_HEADER), Some(ACTING_FOR_ACTOR_HEADER)] {
            let mut headers = request_headers(&bearer, &[HeaderValue::from_static("malformed")]);
            if let Some(name) = name {
                headers.insert(name, HeaderValue::from_static("party-canary"));
            }
            assert_invalid(auth.authenticate_request(&headers).await);
            for workflow in START_WORKFLOWS {
                assert_invalid(start_request(&auth, &headers, workflow).await);
            }
        }
    }

    #[tokio::test]
    async fn non_start_checks_the_bearer_then_context_before_refusing_a_party() {
        for (configured, expected) in [
            (false, "acting-for.unsupported"),
            (true, "call-context.invalid"),
        ] {
            let (auth, key, _) = context_fixture(configured).await;
            let mut headers = HeaderMap::new();
            headers.insert(ACTING_FOR_ACTOR_HEADER, HeaderValue::from_static("actor"));
            headers.insert(TXN_TOKEN_HEADER, HeaderValue::from_static("malformed"));
            let error = auth.authenticate_request(&headers).await.err().unwrap();
            assert_eq!(error.check, Some(FailedCheck::CredentialMissing));
            let unscoped = partner_bearer(&key, "read-only", "unscoped");
            headers.insert(AUTHORIZATION, format!("Bearer {unscoped}").parse().unwrap());
            let error = auth.authenticate_request(&headers).await.err().unwrap();
            assert_eq!(error.check, Some(FailedCheck::Scope));
            let bearer = partner_bearer(&key, "start-run", "first");
            headers.insert(AUTHORIZATION, format!("Bearer {bearer}").parse().unwrap());
            let error = auth.authenticate_request(&headers).await.err().unwrap();
            assert_eq!(error.code, expected);
        }
    }

    async fn assert_invalid_context(
        auth: &Authenticator,
        bearer: &str,
        contexts: &[HeaderValue],
        reason: &str,
    ) {
        let Err(error) = request(auth, bearer, contexts).await else {
            panic!("invalid call context admitted");
        };
        let (status, body, counters, log) = crate::http::refusal_recording_tests::refused_in(
            error,
            registry_platform_config::Posture::Production,
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
        assert_eq!(body["code"], "call-context.invalid");
        assert!(body.get("failedCheck").is_none());
        assert!(!body.to_string().contains(reason));
        assert!(log.contains(reason));
        assert!(!counters.contains(reason));
        for value in [
            bearer,
            contexts[0].to_str().unwrap(),
            "page-user",
            "institution-producer",
        ] {
            assert!(!body.to_string().contains(value));
            assert!(!log.contains(value));
            assert!(!counters.contains(value));
        }
    }

    #[tokio::test]
    async fn call_context_service_swap_keeps_bearer_identity_and_grants() {
        let (auth, key, signer) = context_fixture(true).await;
        let bearer = partner_bearer(&key, "start-run", "first");
        let context = service_swap(&signer, &bearer, "urn:partner").await;
        let caller = request(&auth, &bearer, &[context]).await.unwrap();
        // The handler receives the signed person separately from the service's authority.
        let verified = caller.call_context.as_ref().unwrap();
        assert_eq!(verified.person().unwrap().subject, "page-user");
        assert_eq!(
            verified.service_role.as_deref(),
            Some("institution-operator")
        );
        assert!(verified.acting_for.is_none());
        assert_eq!(caller.actor.issuer, "https://partner.example.test");
        assert_eq!(caller.actor.subject, "institution-producer-service-account");
        assert_eq!(caller.actor.client_id, "institution-producer");
        caller
            .authorize(Action::Start, Some("delayed-follow-up"))
            .unwrap();
        assert!(caller.authorize_deployment(Action::Doctor).is_err());
    }

    #[tokio::test]
    async fn context_binds_to_the_audience_of_the_verifying_issuer_entry() {
        let (auth, key, signer) = context_fixture(true).await;
        let bearer = partner_bearer(&key, "start-run", "first");
        // The first configured issuer and the first bearer audience both name main.
        let wrong = service_swap(&signer, &bearer, "urn:main").await;
        assert_invalid_context(&auth, &bearer, &[wrong], "target-audience-mismatch").await;
    }

    #[tokio::test]
    async fn call_context_binds_the_exact_bearer_even_for_the_same_service() {
        let (auth, key, signer) = context_fixture(true).await;
        let original = partner_bearer(&key, "start-run", "first");
        let other = partner_bearer(&key, "start-run", "second");
        let context = service_swap(&signer, &original, "urn:partner").await;
        request(&auth, &original, std::slice::from_ref(&context))
            .await
            .unwrap();
        assert!(request(&auth, &other, &[])
            .await
            .unwrap()
            .call_context
            .is_none());
        assert_invalid_context(&auth, &other, &[context], "ath-mismatch").await;
    }

    #[tokio::test]
    async fn call_context_refuses_duplicate_valid_headers() {
        let (auth, key, signer) = context_fixture(true).await;
        let bearer = partner_bearer(&key, "start-run", "first");
        let context = service_swap(&signer, &bearer, "urn:partner").await;
        assert_invalid_context(
            &auth,
            &bearer,
            &[context.clone(), context],
            "duplicate-header",
        )
        .await;
    }

    #[tokio::test]
    async fn call_context_refuses_a_malformed_header_when_configured() {
        let (auth, key, _) = context_fixture(true).await;
        let bearer = partner_bearer(&key, "start-run", "first");
        assert_invalid_context(
            &auth,
            &bearer,
            &[HeaderValue::from_static("invalid-context-canary")],
            "malformed-token",
        )
        .await;
    }

    #[tokio::test]
    async fn call_context_without_a_verifier_ignores_malformed_and_duplicate_headers() {
        let (auth, key, _) = context_fixture(false).await;
        let bearer = partner_bearer(&key, "start-run", "first");
        let malformed = HeaderValue::from_static("malformed");
        for headers in [vec![malformed.clone()], vec![malformed.clone(), malformed]] {
            let caller = request(&auth, &bearer, &headers).await.unwrap();
            assert!(caller.call_context.is_none());
            assert_eq!(caller.actor.client_id, "institution-producer");
        }
    }

    #[tokio::test]
    async fn bearer_failures_precede_call_context_and_function_scope_cannot_authorize() {
        let (auth, key, signer) = context_fixture(true).await;
        let malformed = HeaderValue::from_static("malformed");
        let other = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let forged = partner_bearer(&other, "start-run", "forged");
        let error = request(&auth, &forged, std::slice::from_ref(&malformed))
            .await
            .err()
            .unwrap();
        assert_eq!(error.check, Some(FailedCheck::TokenSignature));
        let bearer = partner_bearer(&key, "read-only", "unscoped");
        let valid = service_swap(&signer, &bearer, "urn:partner").await;
        for context in [malformed, valid] {
            let error = request(&auth, &bearer, &[context]).await.err().unwrap();
            assert_eq!(error.check, Some(FailedCheck::Scope));
        }
    }

    #[test]
    fn deployment_wide_actions_need_an_operator_profile_named_in_deployment_lists() {
        let operator = synthetic_caller(
            ActsAs::Operator,
            ProfileGrants {
                deployment_operator: true,
                deployment_recovery: false,
                ..ProfileGrants::default()
            },
        );
        operator.authorize_deployment(Action::Doctor).unwrap();
        for refused in [
            Action::RestoreHold,
            Action::ReleaseRestoreHold,
            Action::ReleaseAdmissionHold,
            Action::CompleteExecutionRecovery,
            Action::Retain,
            Action::Status,
        ] {
            assert_eq!(
                operator.authorize_deployment(refused).unwrap_err().code,
                "access.denied"
            );
        }

        let recovery_operator = synthetic_caller(
            ActsAs::Operator,
            ProfileGrants {
                deployment_operator: true,
                deployment_recovery: true,
                ..ProfileGrants::default()
            },
        );
        for allowed in [
            Action::Doctor,
            Action::RestoreHold,
            Action::ReleaseRestoreHold,
            Action::ReleaseAdmissionHold,
            Action::CompleteExecutionRecovery,
            Action::Retain,
        ] {
            recovery_operator.authorize_deployment(allowed).unwrap();
        }

        // Configuration refuses listing a requester under deployment lists; runtime refuses it too.
        let requester = synthetic_caller(
            ActsAs::Requester,
            ProfileGrants {
                starting_workflows: vec!["workflow-a".into()],
                deployment_operator: true,
                deployment_recovery: true,
                ..ProfileGrants::default()
            },
        );
        for refused in [Action::Doctor, Action::RestoreHold, Action::Retain] {
            assert_eq!(
                requester.authorize_deployment(refused).unwrap_err().code,
                "access.denied"
            );
        }

        // Run actions keep their exact per-workflow check.
        let scoped = synthetic_caller(
            ActsAs::Operator,
            ProfileGrants {
                operator_workflows: vec!["workflow-a".into()],
                recovery_workflows: vec!["workflow-a".into()],
                deployment_operator: true,
                ..ProfileGrants::default()
            },
        );
        scoped.authorize_deployment(Action::Doctor).unwrap();
        scoped
            .authorize(Action::Status, Some("workflow-a"))
            .unwrap();
        scoped
            .authorize(Action::Inspect, Some("workflow-a"))
            .unwrap();
        scoped
            .authorize(Action::RetrySame, Some("workflow-a"))
            .unwrap();
        assert_eq!(
            scoped
                .authorize(Action::Status, Some("workflow-b"))
                .unwrap_err()
                .code,
            "access.denied"
        );
        assert_eq!(
            scoped.authorized_workflows(Action::Status).unwrap(),
            ["workflow-a"]
        );

        // A requester starts and reads its own workflow, and never inspects or recovers.
        requester
            .authorize(Action::Start, Some("workflow-a"))
            .unwrap();
        assert_eq!(
            requester.authorized_workflows(Action::Status).unwrap(),
            ["workflow-a"]
        );
        for refused in [
            Action::Inspect,
            Action::RetrySame,
            Action::Cancel,
            Action::Reconcile,
        ] {
            assert_eq!(
                requester
                    .authorize(refused, Some("workflow-a"))
                    .unwrap_err()
                    .code,
                "access.denied"
            );
        }
    }

    #[test]
    fn a_policy_denial_after_authentication_names_the_operation_check() {
        let scoped = synthetic_caller(
            ActsAs::Operator,
            ProfileGrants {
                operator_workflows: vec!["workflow-a".into()],
                deployment_operator: true,
                ..ProfileGrants::default()
            },
        );
        let requester = synthetic_caller(
            ActsAs::Requester,
            ProfileGrants {
                starting_workflows: vec!["workflow-a".into()],
                ..ProfileGrants::default()
            },
        );
        for denial in [
            scoped.authorize(Action::Start, Some("workflow-a")),
            scoped.authorize(Action::Status, Some("workflow-b")),
            scoped.authorize(Action::RetrySame, Some("workflow-a")),
            scoped.authorize(Action::Cancel, Some("workflow-a")),
            scoped.authorize(Action::Reconcile, Some("workflow-a")),
            scoped.authorized_workflows(Action::Start).map(|_| ()),
            scoped.authorize_deployment(Action::Status),
            scoped.authorize_deployment(Action::RestoreHold),
            requester.authorize(Action::Start, Some("workflow-b")),
            requester.authorize(Action::Inspect, Some("workflow-a")),
            requester.authorize_deployment(Action::Doctor),
        ] {
            let denial = denial.unwrap_err();
            assert_eq!(denial.code, "access.denied");
            assert_eq!(denial.check, Some(FailedCheck::Operation));
        }
    }

    #[tokio::test]
    async fn production_refuses_development_marked_tokens() {
        use registry_platform_testing::{access_token_test_key, sign_compact_jwt_with_key};
        use serde_json::json;

        let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let jwks = serde_json::from_value(json!({"keys": [key.public()]})).unwrap();
        let keys = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
        let issuer = "https://issuer.example.test";
        let audience = "urn:example:coordinator";
        let authority = "https://authority.example.test";
        let profile = TokenVerifierConfig::access_token_profile(
            issuer.to_owned(),
            vec![audience.to_owned()],
            vec![jsonwebtoken::Algorithm::ES256],
            vec!["at+jwt".to_owned()],
        )
        .with_allowed_clients(vec!["producer".to_owned()])
        .with_assertion_issuers(BTreeMap::from([(
            "producer".to_owned(),
            vec![authority.to_owned()],
        )]));
        let policies = BTreeMap::from([(
            LocalId::new("producer").unwrap(),
            AccessProfile {
                acts_as: ActsAs::Requester,
                requester_clients: vec!["producer".into()],
                subjects: vec!["producer-sub".to_owned()],
                required_scopes: vec!["coordinator:start".to_owned()],
            },
        )]);
        let grants = BTreeMap::from([(
            LocalId::new("producer").unwrap(),
            ProfileGrants {
                starting_workflows: vec!["reviewed-notice".to_owned()],
                ..ProfileGrants::default()
            },
        )]);
        let auth = Authenticator::new(
            vec![(
                IssuerEntry::new(
                    "main",
                    TokenVerifier::new(profile, keys),
                    DeclaredKinds::None,
                ),
                "scope".to_owned(),
                true,
            )],
            policies,
            grants,
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let sign = |extra: serde_json::Value| {
            let mut claims = json!({
                "iss": issuer,
                "aud": audience,
                "sub": "producer-sub",
                "client_id": "producer",
                "scope": "coordinator:start",
                "iat": now,
                "exp": now + 300,
            });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let kid = key.kid.as_deref().unwrap();
            sign_compact_jwt_with_key(&key, "at+jwt", kid, claims)
        };
        let plain = sign(json!({}));
        auth.authenticate(&plain).await.unwrap();

        let marked = sign(json!({"registry_posture": "development"}));
        let error = auth
            .authenticate(&marked)
            .await
            .err()
            .expect("production refuses marked token");
        assert_eq!(error.code, "access.unauthenticated");
        assert_eq!(error.check, Some(FailedCheck::TaskGrantClaims));

        let exchanged = sign(json!({
            "registry_assertion_issuer": authority,
            "registry_posture": "development"
        }));
        let error = auth
            .authenticate(&exchanged)
            .await
            .err()
            .expect("production refuses marked exchanged token");
        assert_eq!(error.code, "access.unauthenticated");
        assert_eq!(error.check, Some(FailedCheck::TaskGrantClaims));

        let dev = auth.with_peer_policy(PeerPolicy::AcceptDevelopmentPeer);
        dev.authenticate(&marked).await.unwrap();
        dev.authenticate(&exchanged).await.unwrap();
    }

    #[tokio::test]
    async fn a_delegated_token_is_refused() {
        use registry_platform_testing::{access_token_test_key, sign_compact_jwt_with_key};
        use serde_json::json;

        let key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let jwks = serde_json::from_value(json!({"keys": [key.public()]})).unwrap();
        let keys = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
        let issuer = "https://issuer.example.test";
        let audience = "urn:example:coordinator";
        let profile = TokenVerifierConfig::access_token_profile(
            issuer.to_owned(),
            vec![audience.to_owned()],
            vec![jsonwebtoken::Algorithm::ES256],
            vec!["at+jwt".to_owned()],
        )
        .with_allowed_clients(vec!["producer".to_owned()]);
        let policies = BTreeMap::from([(
            LocalId::new("producer").unwrap(),
            AccessProfile {
                acts_as: ActsAs::Requester,
                requester_clients: vec!["producer".into()],
                subjects: vec!["producer-sub".to_owned()],
                required_scopes: vec!["coordinator:start".to_owned()],
            },
        )]);
        let grants = BTreeMap::from([(
            LocalId::new("producer").unwrap(),
            ProfileGrants {
                starting_workflows: vec!["reviewed-notice".to_owned()],
                ..ProfileGrants::default()
            },
        )]);
        let auth = Authenticator::new(
            vec![(
                IssuerEntry::new(
                    "main",
                    TokenVerifier::new(profile, keys),
                    DeclaredKinds::None,
                ),
                "scope".to_owned(),
                false,
            )],
            policies,
            grants,
        )
        .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let sign = |extra: serde_json::Value| {
            let mut claims = json!({
                "iss": issuer,
                "aud": audience,
                "sub": "producer-sub",
                "client_id": "producer",
                "scope": "coordinator:start",
                "iat": now,
                "exp": now + 300,
            });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let kid = key.kid.as_deref().unwrap();
            sign_compact_jwt_with_key(&key, "at+jwt", kid, claims)
        };

        auth.authenticate(&sign(json!({})))
            .await
            .expect("a direct token is admitted");

        for (claim, value, expected) in [
            (
                "act",
                json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "may_act",
                json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "cnf",
                json!({"jkt": "thumbprint"}),
                FailedCheck::SenderConstraint,
            ),
        ] {
            let error = auth
                .authenticate(&sign(json!({ claim: value })))
                .await
                .err()
                .expect("a delegated or sender-constrained token is refused");
            assert_eq!(error.code, "access.unauthenticated", "{claim}");
            assert_eq!(error.check, Some(expected), "{claim}");
        }
    }

    #[tokio::test]
    async fn production_refuses_a_development_marked_token_and_development_admits_it() {
        use base64::Engine as _;
        use jsonwebtoken::{Algorithm, EncodingKey, Header};
        use registry_platform_oidc::{PeerPolicy, POSTURE_CLAIM};
        use serde_json::json;

        const ISSUER: &str = "https://issuer.example.test";
        const AUDIENCE: &str = "urn:coordinator:test";
        const CLIENT: &str = "coordinator-client";
        const SUBJECT: &str = "coordinator-subject";
        const SECRET: &[u8] = b"01234567890123456789012345678901";

        let keys = Arc::new(JwksFetcher::new_static(
            serde_json::from_value(json!({"keys": [{
                "kty": "oct",
                "kid": "test",
                "alg": "HS256",
                "use": "sig",
                "k": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(SECRET),
            }]}))
            .unwrap(),
            JwksFetcherConfig::defaults(),
        ));
        let build = |peer_policy| {
            let verifier = TokenVerifierConfig::access_token_profile(
                ISSUER,
                vec![AUDIENCE.to_owned()],
                vec![Algorithm::HS256],
                registry_platform_oidc::access_token_typ_set("at+jwt"),
            )
            .with_allowed_clients(vec![CLIENT.to_owned()]);
            let entry = IssuerEntry::new(
                "main",
                TokenVerifier::new(verifier, Arc::clone(&keys)),
                DeclaredKinds::None,
            );
            let policy = AccessProfile {
                acts_as: ActsAs::Requester,
                requester_clients: vec![CLIENT.to_owned()],
                subjects: vec![SUBJECT.to_owned()],
                required_scopes: vec!["coordinator:operate".to_owned()],
            };
            let grants = BTreeMap::from([(
                LocalId::new("caller").unwrap(),
                ProfileGrants {
                    starting_workflows: vec!["follow-up".to_owned()],
                    ..ProfileGrants::default()
                },
            )]);
            Authenticator::new(
                vec![(entry, "scope".to_owned(), false)],
                BTreeMap::from([(LocalId::new("caller").unwrap(), policy)]),
                grants,
            )
            .expect("authenticator")
            .with_peer_policy(peer_policy)
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some("test".to_owned());
        header.typ = Some("at+jwt".to_owned());
        let marked = jsonwebtoken::encode(
            &header,
            &json!({
                "iss": ISSUER,
                "aud": AUDIENCE,
                "sub": SUBJECT,
                "client_id": CLIENT,
                "scope": "coordinator:operate",
                "iat": now,
                "exp": now + 300,
                POSTURE_CLAIM: "development",
            }),
            &EncodingKey::from_secret(SECRET),
        )
        .unwrap();

        let prod_err = build(PeerPolicy::RefuseDevelopmentPeer)
            .authenticate(&marked)
            .await
            .err()
            .expect("production refuses a development-marked token");
        assert_eq!(prod_err.code, "access.unauthenticated");
        assert_eq!(prod_err.check, Some(FailedCheck::TaskGrantClaims));
        assert_eq!(
            crate::problem::for_error(&prod_err.code),
            Some(crate::problem::ProblemCode::AuthenticationRefused)
        );

        let dev_caller = build(PeerPolicy::AcceptDevelopmentPeer)
            .authenticate(&marked)
            .await
            .expect("development admits a development-marked token");
        assert_eq!(dev_caller.actor.client_id, CLIENT);
    }
}

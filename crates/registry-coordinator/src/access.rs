// SPDX-License-Identifier: Apache-2.0
//! Verified access-token ownership and exact deployment policy matching.
use crate::{store::Actor, CoordinatorError, Result};
use registry_platform_authcommon::{DeclaredScope, FailedCheck};
use registry_platform_config::{
    AccessProfileClients, AccessTokenType, AdmittedClients, CallerIssuerCore, CallerIssuerEntry,
    CallerIssuers, JwksSource, OidcClientsConfig, RuntimeFileCheck, SecretProvidersConfig,
};
use registry_platform_oidc::{
    fetch_discovery_for_issuer, parse_static_jwks, AccessTokenAlgorithm, CallerKind, ClaimNames,
    DeclaredKinds, IssuerEntry, IssuerNetworkPolicy, IssuerSet, JwksFetcher, JwksFetcherConfig,
    OidcDiscoveryConfig, OidcError, PeerPolicy, TokenVerifier, TokenVerifierConfig,
    ASSERTION_ISSUER_CLAIM,
};
use registry_platform_yaml::{escape_pointer_segment, Diagnostic, ExternalId, LocalId, Related};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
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
                scope_claim,
                !entry.assertion_issuers.is_empty(),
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
        let network = IssuerNetworkPolicy::new(issuer.issuer.as_str(), issuer.allow_insecure_http)
            .map_err(|_| refused())?;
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
            source => {
                let uri = match source {
                    JwksSource::Uri { uri } => uri.to_string(),
                    _ => {
                        let (document, policy) = fetch_discovery_for_issuer(
                            &OidcDiscoveryConfig {
                                issuer: issuer.issuer.to_string(),
                                jwks_uri_override: None,
                                discovery_timeout: Duration::from_secs(5),
                                max_doc_bytes: 1_048_576,
                            },
                            issuer.allow_insecure_http,
                        )
                        .await
                        .map_err(|_| refused())?;
                        return Ok(Arc::new(JwksFetcher::new_with_fetch_url_policy(
                            document.jwks_uri,
                            JwksFetcherConfig::defaults(),
                            policy,
                        )));
                    }
                };
                let policy = network.declared_jwks_fetch_policy();
                Arc::new(JwksFetcher::new_with_fetch_url_policy(
                    uri,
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
}
pub struct Caller {
    pub actor: Actor,
    pub kind: CallerKind,
    acts_as: ActsAs,
    grants: ProfileGrants,
}
impl Caller {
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
        Self::from_resolved(entries, access_profiles, grants, requester_profiles)
    }

    fn from_resolved(
        entries: Vec<(IssuerEntry, String, bool)>,
        access_profiles: BTreeMap<LocalId, AccessProfile>,
        grants: BTreeMap<LocalId, ProfileGrants>,
        requester_profiles: BTreeMap<String, LocalId>,
    ) -> Result<Self> {
        let mut settings = BTreeMap::new();
        let mut verifiers = Vec::with_capacity(entries.len());
        for (entry, scope_claim, assertion_issuers) in entries {
            if settings
                .insert(
                    Arc::clone(&entry.id),
                    IssuerSettings {
                        scope_claim,
                        assertion_issuers,
                    },
                )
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
        Ok(Caller {
            kind: caller.kind,
            actor: Actor {
                issuer: issuer.into(),
                subject: subject.into(),
                client_id: client.into(),
                operator: p.acts_as == ActsAs::Operator,
            },
            acts_as: p.acts_as,
            grants,
        })
    }
}
fn refused() -> CoordinatorError {
    CoordinatorError::new(
        "access.configuration",
        "configure an exact OIDC issuer, admitted clients and bounded access profiles for the requester clients",
    )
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
mod tests {
    use super::*;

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

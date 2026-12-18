//! Strict OIDC access-token authentication and configured claim extraction.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_platform_authcommon::{validate_compact_access_token, DeclaredScope, FailedCheck};
use registry_platform_config::{Admitted, ClientRule};
use registry_platform_httputil::{FetchUrlPolicy, PeerPolicy};
use registry_platform_oidc::{
    actor_kind, grant_claims, refuses_development_assertion, ActorKind, Audience, ClaimNames,
    DeclaredKinds, GrantClaims, GrantContextFailureClass, IssuerEntry, IssuerNetworkPolicy,
    IssuerSet, JwksFetcher, JwksFetcherConfig, OidcError, TokenVerifier, TokenVerifierConfig,
    VerifiedToken,
};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::config::{AuthenticationConfig, EvidenceCallerIssuer};

const MAX_PRINCIPAL_BYTES: usize = 512;
const MAX_TAGS: usize = 32;

/// How long an unreachable issuer key set stays quiet after it has been named
/// once.
///
/// A deployment that cannot reach the key set rejects every request, so the
/// unthrottled report is one log line per request: the fault would bury the
/// traffic that revealed it, and a caller could provoke the writing. One line a
/// minute names it and keeps naming it while it lasts.
const KEY_SOURCE_REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// How long a failed readiness probe is trusted before another is attempted.
///
/// Readiness is polled on a schedule the service does not choose. Without this,
/// a probe every second against an issuer that is down is an outbound request
/// every second, from every replica. A successful probe needs no equivalent:
/// the verifier's own cache answers it without a request.
const KEY_SOURCE_PROBE_INTERVAL: Duration = Duration::from_secs(15);

/// Stands in for the key-set location in the log when there is none to name.
///
/// Only an in-memory key set reaches this, which no deployment configures.
const STATIC_KEY_SOURCE: &str = "<static key set>";

/// How many causes below the reported error are rendered.
///
/// `reqwest` reports a transport failure as "error sending request" and keeps
/// the reason underneath it: the connection that was refused, the certificate
/// that did not verify. That reason is the whole diagnosis, and it is two or
/// three levels down.
const REPORTED_CAUSES: usize = 3;

/// The bound on the rendered cause, which is remote text in part.
const MAX_CAUSE_BYTES: usize = 512;

#[derive(Debug, Clone)]
pub struct AuthenticationClaimsConfig {
    pub principal_claim: String,
    pub requester_tags_claim: String,
    pub evidence_audience_claim: String,
    pub contextual_claims: ClaimNames,
    pub actor_claim: Option<String>,
}

#[derive(Clone)]
pub struct Authenticator {
    peer_policy: PeerPolicy,
    verification: Verification,
    claims: AuthenticationClaimsConfig,
    /// Scopes every token must carry, checked after verification and before
    /// any authority claim is read. Empty keeps the no-scope-gate behavior.
    /// Client admission is not held here: it is configured on the platform
    /// verifier, in its documented `client_id`/`azp` semantics.
    required_scopes: Vec<String>,
    /// Resource identifiers accepted by the verifier. A task grant must name
    /// the one member that actually matched the token audience.
    resources: Vec<String>,
    /// The claim the verifier reads scopes from, as the configuration names it.
    scope_claim: String,
    key_source: Arc<Mutex<BTreeMap<String, KeySourceState>>>,
}

#[derive(Clone)]
enum Verification {
    Configured(Arc<ConfiguredIssuers>),
    Fixture(Arc<TokenVerifier>),
}

#[derive(Clone)]
struct ConfiguredIssuers {
    issuers: IssuerSet,
    settings: BTreeMap<String, IssuerSettings>,
    client_owners: BTreeMap<String, String>,
}

#[derive(Clone)]
struct IssuerSettings {
    scope_claim: String,
    audience: String,
    listed_clients: bool,
    checks_assertion_issuers: bool,
}

#[derive(Debug, Error)]
#[error("evidence.bundle.invalid-authentication: {0}")]
pub struct AuthenticationConfigurationError(String);

/// What is known about the issuer key set, and when it was last said aloud.
///
/// Shared rather than copied when the authenticator is cloned, so the two
/// intervals bound the process and not each handle.
#[derive(Debug, Default)]
struct KeySourceState {
    /// When the failure was last written to the log.
    last_reported: Option<Instant>,
    /// When a readiness probe last failed, and so has not been retried since.
    last_failed_probe: Option<Instant>,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authenticator")
            .field("claims", &self.claims)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct AuthenticatedContext {
    issuer_namespace: Option<String>,
    accepted_resource: Option<String>,
    principal: String,
    source_attribution_permitted: bool,
    grant_principal: Option<String>,
    actor: Option<String>,
    actor_kind: Option<ActorKind>,
    client: Option<String>,
    requester_tags: Vec<String>,
    evidence_audience: String,
    task_grant: Result<Option<GrantClaims>, TaskGrantError>,
    audit_grant_id: Option<String>,
    verified_claims: Value,
}

/// A redacted reason a present task-grant context cannot be trusted.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum TaskGrantError {
    #[error("task-grant claims are invalid")]
    Claims,
    #[error("task grant has expired")]
    Expired,
    #[error("task-grant principal does not match the authenticated principal")]
    PrincipalMismatch,
    #[error("task-grant client context is invalid")]
    Client,
    #[error("task-grant resource context is invalid")]
    Resource,
}

impl AuthenticatedContext {
    #[cfg(test)]
    pub(crate) fn with_test_actor_kind(mut self, actor_kind: Option<ActorKind>) -> Self {
        self.actor_kind = actor_kind;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_test_issuer_namespace(mut self, issuer: Option<&str>) -> Self {
        self.issuer_namespace = issuer.map(ToOwned::to_owned);
        self
    }

    pub fn principal(&self) -> &str {
        &self.principal
    }

    /// The exact issuer that verified the bearer, named only when more than
    /// one issuer is configured.
    pub(crate) fn issuer_namespace(&self) -> Option<&str> {
        self.issuer_namespace.as_deref()
    }

    /// The resource the issuer accepted the bearer for, independent of the
    /// relying party audience that Evidence signs into an assertion.
    pub(crate) fn accepted_resource(&self) -> Option<&str> {
        self.accepted_resource.as_deref()
    }

    pub(crate) fn source_requester(&self) -> &str {
        if self.source_attribution_permitted {
            self.principal()
        } else {
            ""
        }
    }

    pub(crate) fn matches_grant_principal(&self) -> bool {
        self.grant_principal.as_deref() == Some(self.principal())
    }

    pub fn actor(&self) -> Option<&str> {
        self.actor.as_deref()
    }

    pub const fn actor_kind(&self) -> Option<ActorKind> {
        self.actor_kind
    }

    pub fn client(&self) -> Option<&str> {
        self.client.as_deref()
    }

    pub fn requester_tags(&self) -> &[String] {
        &self.requester_tags
    }

    pub fn evidence_audience(&self) -> &str {
        &self.evidence_audience
    }

    pub fn grant_id(&self) -> Option<&str> {
        self.audit_grant_id
            .as_deref()
            .or_else(|| self.grant().ok().flatten().map(GrantClaims::id))
    }

    pub(crate) fn audit_actor(&self) -> Option<String> {
        self.actor
            .as_deref()
            .map(|actor| caller_key(self.issuer_namespace.as_deref(), actor))
    }

    pub(crate) fn audit_client(&self) -> Option<String> {
        self.client
            .as_deref()
            .map(|client| caller_key(self.issuer_namespace.as_deref(), client))
    }

    pub(crate) fn audit_grant_id(&self) -> Option<String> {
        self.grant_id()
            .map(|grant| caller_key(self.issuer_namespace.as_deref(), grant))
    }

    pub fn grant(&self) -> Result<Option<&GrantClaims>, TaskGrantError> {
        self.task_grant
            .as_ref()
            .map(Option::as_ref)
            .map_err(|error| *error)
    }

    pub fn claim_path(&self, path: &str) -> Option<&Value> {
        resolve_claim_path(&self.verified_claims, path)
    }

    /// Construct a context for the bundle-owned, offline fixture command.
    ///
    /// This is crate-private so no production caller can bypass token
    /// verification. The public fixture harness still runs the normal
    /// authorization and selector-resolution functions over this context.
    pub(crate) fn offline_fixture_context(
        requester_tags: Vec<String>,
        evidence_audience: &str,
        actor_kind: ActorKind,
        client: Option<&str>,
        task_grant: Result<Option<GrantClaims>, TaskGrantError>,
        verified_claims: Value,
    ) -> Self {
        Self {
            issuer_namespace: None,
            accepted_resource: None,
            principal: "offline-fixture-principal".to_owned(),
            source_attribution_permitted: true,
            grant_principal: task_grant
                .as_ref()
                .ok()
                .and_then(Option::as_ref)
                .map(|grant| grant.principal().to_owned()),
            actor: None,
            actor_kind: Some(actor_kind),
            client: client.map(ToOwned::to_owned),
            requester_tags,
            evidence_audience: evidence_audience.to_owned(),
            task_grant,
            audit_grant_id: None,
            verified_claims,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_context(
        principal: &str,
        requester_tags: Vec<String>,
        evidence_audience: &str,
        task_grant: Result<Option<GrantClaims>, TaskGrantError>,
        verified_claims: Value,
    ) -> Self {
        let mut context = Self::offline_fixture_context(
            requester_tags,
            evidence_audience,
            ActorKind::Service,
            None,
            task_grant,
            verified_claims,
        );
        context.principal = principal.to_owned();
        context.source_attribution_permitted = source_principal_is_text(principal);
        context
    }
}

impl std::fmt::Debug for AuthenticatedContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthenticatedContext")
            .field("principal", &"<redacted>")
            .field("actor", &self.actor.as_ref().map(|_| "<redacted>"))
            .field("actor_kind", &self.actor_kind)
            .field("client", &self.client.as_ref().map(|_| "<redacted>"))
            .field("requester_tags", &"<redacted>")
            .field("evidence_audience", &self.evidence_audience)
            .field(
                "task_grant",
                &self.task_grant.as_ref().map(|_| "<redacted>"),
            )
            .field("verified_claims", &"<redacted>")
            .finish()
    }
}

/// Why a bearer token was refused. Every variant names the check that failed,
/// so the operator-side count and log line can say which of the checks it was.
/// The caller sees a closed `401` problem for each refusal class.
#[derive(Debug, Error)]
pub enum AuthenticationError {
    #[error("access token is malformed")]
    Malformed,
    #[error("access token verification failed")]
    Verification(FailedCheck),
    #[error("access token verification failed")]
    CallerRefusal(registry_platform_authcommon::RefusalNote),
    #[error("the access token lacks a required scope")]
    Scope(DeclaredScope),
    #[error("required authenticated context is missing or invalid")]
    Context(FailedCheck),
    #[error("access token is bound to a sender proof this profile cannot validate")]
    SenderConstrained,
    #[error("task grant was issued in the development posture")]
    DevelopmentAssertion,
}

impl AuthenticationError {
    /// The check this refusal failed. Written to no response.
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    pub fn failed_check(&self) -> FailedCheck {
        match self {
            Self::Malformed => FailedCheck::CredentialMalformed,
            Self::Verification(check) | Self::Context(check) => *check,
            Self::CallerRefusal(note) => note.check,
            Self::Scope(_) => FailedCheck::Scope,
            Self::SenderConstrained => FailedCheck::SenderConstraint,
            Self::DevelopmentAssertion => FailedCheck::TaskGrantClaims,
        }
    }

    /// A required claim is absent or not in its configured shape.
    fn claims() -> Self {
        Self::Context(FailedCheck::TokenClaims)
    }
}

/// RFC 7800 confirmation claim. Its presence means the authorization server
/// issued a token that is only valid when presented with a matching proof of
/// possession, such as DPoP or mutual TLS.
const CONFIRMATION_CLAIM: &str = "cnf";

impl Authenticator {
    /// Build the resource-server profiles from the governed issuer entries.
    pub fn from_config(
        config: &AuthenticationConfig,
        mut issuer_roots: BTreeMap<String, Vec<reqwest::Certificate>>,
    ) -> Result<Self, AuthenticationConfigurationError> {
        let config = &config.oidc;
        let mut entries = Vec::new();
        let mut settings = BTreeMap::new();
        let client_owners: BTreeMap<_, _> = config
            .issuers
            .iter()
            .flat_map(|(id, entry)| {
                let clients = match entry.core.allowed_clients.admitted() {
                    Admitted::Listed(clients) => clients,
                    _ => &[],
                };
                clients
                    .iter()
                    .map(move |client| (client.clone(), id.as_str().to_owned()))
            })
            .collect();
        for (id, issuer) in config.issuers.iter() {
            let id = id.as_str();
            let core = &issuer.core;
            let declared = DeclaredKinds::from_core(core)
                .map_err(|error| AuthenticationConfigurationError(error.to_string()))?;
            if let DeclaredKinds::Clients(kinds) = &declared {
                if let Some(client) = kinds
                    .keys()
                    .find(|client| client_owners.get(*client).is_some_and(|owner| owner != id))
                {
                    let client = registry_platform_yaml::escape_pointer_segment(client);
                    return Err(AuthenticationConfigurationError(format!(
                        "platform.oidc.actor-kind-for-unadmitted-client at /authentication/oidc/issuers/{id}/clientActorKinds/{client}"
                    )));
                }
            }
            let algorithms = issuer
                .algorithms
                .iter()
                .map(|algorithm| algorithm.to_jsonwebtoken())
                .collect();
            let verifier_config = TokenVerifierConfig::for_caller_issuer(core, algorithms, None)
                .map_err(|error| AuthenticationConfigurationError(error.to_string()))?
                .with_denied_kids(issuer.revoked_key_ids.iter().cloned().collect())
                .with_max_token_lifetime(Some(Duration::from_secs(
                    issuer.maximum_token_lifetime_seconds.get(),
                )))
                .with_assertion_issuers(issuer.assertion_issuers.clone());
            let fetcher = Arc::new(JwksFetcher::new_trusting_additional_roots(
                issuer.jwks_uri().to_owned(),
                JwksFetcherConfig::defaults(),
                jwks_fetch_policy(issuer),
                issuer_roots.remove(id).unwrap_or_default(),
            ));
            entries.push(IssuerEntry::new(
                id,
                TokenVerifier::new(verifier_config, fetcher),
                declared,
            ));
            let clients = core.allowed_clients.admitted();
            let entry_settings = IssuerSettings {
                scope_claim: core.scope_claim.get().as_str().to_owned(),
                audience: issuer.audience().to_owned(),
                listed_clients: matches!(clients, Admitted::Listed(_)),
                checks_assertion_issuers: !issuer.assertion_issuers.is_empty(),
            };
            if settings.insert(id.to_owned(), entry_settings).is_some() {
                return Err(AuthenticationConfigurationError(format!(
                    "two issuer entries share the id {id}"
                )));
            }
        }
        let issuers = IssuerSet::new(entries, config.claims.clone())
            .map_err(|error| AuthenticationConfigurationError(error.to_string()))?
            .with_peer_policy(PeerPolicy::RefuseDevelopmentPeer);
        let claims = AuthenticationClaimsConfig {
            principal_claim: config.principal_claim.clone(),
            requester_tags_claim: config.requester_tags_claim.clone(),
            evidence_audience_claim: config.evidence_audience_claim.clone(),
            contextual_claims: config.claims.clone(),
            actor_claim: config.actor_claim.clone(),
        };
        Ok(Self::with_verification(
            Verification::Configured(Arc::new(ConfiguredIssuers {
                issuers,
                settings,
                client_owners,
            })),
            claims,
        )
        .with_required_scopes(config.required_scopes.admitted()))
    }

    #[doc(hidden)]
    pub fn new(verifier: Arc<TokenVerifier>, claims: AuthenticationClaimsConfig) -> Self {
        Self::with_verification(Verification::Fixture(verifier), claims)
    }

    fn with_verification(verification: Verification, claims: AuthenticationClaimsConfig) -> Self {
        Self {
            peer_policy: PeerPolicy::RefuseDevelopmentPeer,
            verification,
            claims,
            required_scopes: Vec::new(),
            resources: Vec::new(),
            scope_claim: "scope".to_owned(),
            key_source: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn verifiers(&self) -> Box<dyn Iterator<Item = &TokenVerifier> + Send + '_> {
        match &self.verification {
            Verification::Configured(config) => {
                Box::new(config.issuers.entries().map(IssuerEntry::verifier))
            }
            Verification::Fixture(verifier) => Box::new(std::iter::once(verifier.as_ref())),
        }
    }

    pub(crate) fn with_peer_policy(mut self, peer_policy: PeerPolicy) -> Self {
        self.peer_policy = peer_policy;
        if let Verification::Configured(config) = &mut self.verification {
            let mut updated = (**config).clone();
            updated.issuers = updated.issuers.with_peer_policy(peer_policy);
            *config = Arc::new(updated);
        }
        self
    }

    /// State the scopes every token must carry. An empty list keeps the
    /// permissive default, which is the behavior a configuration that states
    /// no `requiredScopes` means.
    #[must_use]
    pub fn with_required_scopes(mut self, required_scopes: Vec<String>) -> Self {
        self.required_scopes = required_scopes;
        self
    }

    /// Name the claim the verifier reads scopes from. The platform verifier
    /// reads `scope` unless told otherwise.
    #[must_use]
    pub fn with_scope_claim(mut self, scope_claim: String) -> Self {
        self.scope_claim = scope_claim;
        self
    }

    /// What a scope refusal may say about the deployment: the claim name and
    /// the scopes the configuration requires. Both are configured values, so
    /// the line they appear in carries nothing the caller's token held.
    pub fn declared_scope(&self) -> Option<DeclaredScope> {
        (!self.required_scopes.is_empty()).then(|| {
            DeclaredScope::new(&self.scope_claim)
                .with_required_scope(self.required_scopes.join(" "))
        })
    }

    #[must_use]
    pub fn with_resources(mut self, resources: Vec<String>) -> Self {
        self.resources = resources;
        self
    }

    pub async fn authenticate(
        &self,
        access_token: &str,
    ) -> Result<AuthenticatedContext, AuthenticationError> {
        strict_jwt_preflight(access_token)?;
        let (verified, issuer, kind) = match &self.verification {
            Verification::Configured(config) => {
                let caller = config
                    .issuers
                    .verify(access_token)
                    .await
                    .map_err(|refusal| {
                        if matches!(refusal.error, OidcError::DevelopmentAssertion) {
                            return AuthenticationError::DevelopmentAssertion;
                        }
                        if is_key_source_failure(&refusal.error) {
                            let issuer = access_token
                                .split('.')
                                .nth(1)
                                .and_then(|payload| URL_SAFE_NO_PAD.decode(payload).ok())
                                .and_then(|payload| serde_json::from_slice::<Value>(&payload).ok())
                                .and_then(|claims| {
                                    claims.get("iss").and_then(Value::as_str).map(str::to_owned)
                                });
                            if let Some(verifier) = issuer.as_deref().and_then(|issuer| {
                                config
                                    .issuers
                                    .entries()
                                    .map(IssuerEntry::verifier)
                                    .find(|verifier| verifier.issuer() == issuer)
                            }) {
                                self.report_key_source_failure(verifier, &refusal.error);
                            }
                        }
                        let mut note =
                            registry_platform_authcommon::RefusalNote::new(refusal.failed_check());
                        if let Some(remedy) = refusal.remedy {
                            note = note.with_remedy(remedy);
                        }
                        AuthenticationError::CallerRefusal(note)
                    })?;
                let settings = config
                    .settings
                    .get(caller.issuer_id.as_ref())
                    .ok_or(AuthenticationError::Verification(FailedCheck::TokenIssuer))?;
                (
                    caller.token,
                    Some((config.as_ref(), caller.issuer_id, settings)),
                    caller.kind.kind(),
                )
            }
            Verification::Fixture(verifier) => {
                let token = verifier
                    .verify_with_peer_policy(access_token, self.peer_policy)
                    .await
                    .map_err(|error| {
                        if matches!(error, OidcError::DevelopmentAssertion) {
                            return AuthenticationError::DevelopmentAssertion;
                        }
                        if is_key_source_failure(&error) {
                            self.report_key_source_failure(verifier, &error);
                        }
                        AuthenticationError::Verification(error.failed_check())
                    })?;
                let kind = actor_kind(&token.claims, &self.claims.contextual_claims)
                    .map_err(|error| AuthenticationError::Context(error.failed_check()))?;
                (token, None, Some(kind))
            }
        };
        if refuses_development_assertion(&verified, self.peer_policy) {
            return Err(AuthenticationError::DevelopmentAssertion);
        }
        // The scope gate reads only the verified token's scope set. It runs
        // after signature verification and before any authority claim is
        // read, so a token that lacks a required scope reaches no protected
        // source operation and no authority interpretation. A missing scope
        // is never inferred from tags, principal, roles, `sub`, or request
        // fields, and the refusal is the same closed authentication failure a
        // refused client admission gets.
        if !self.required_scopes.is_empty() {
            let present: std::collections::HashSet<&str> =
                verified.scopes.iter().map(String::as_str).collect();
            if !self
                .required_scopes
                .iter()
                .all(|scope| present.contains(scope.as_str()))
            {
                let claim = issuer
                    .as_ref()
                    .map_or(self.scope_claim.as_str(), |(_, _, settings)| {
                        settings.scope_claim.as_str()
                    });
                return Err(AuthenticationError::Scope(
                    DeclaredScope::new(claim).with_required_scope(self.required_scopes.join(" ")),
                ));
            }
        }
        let foreign_client = issuer.as_ref().is_some_and(|(config, id, _)| {
            verified
                .claims
                .azp
                .as_deref()
                .filter(|client| !client.is_empty())
                .or_else(|| {
                    verified
                        .claims
                        .client_id
                        .as_deref()
                        .filter(|client| !client.is_empty())
                })
                .and_then(|client| config.client_owners.get(client))
                .is_some_and(|owner| owner != id.as_ref())
        });
        if foreign_client
            && issuer
                .as_ref()
                .is_some_and(|(_, _, settings)| settings.checks_assertion_issuers)
            && verified
                .claims
                .extra
                .contains_key(registry_platform_oidc::ASSERTION_ISSUER_CLAIM)
        {
            return Err(AuthenticationError::Verification(
                FailedCheck::TokenAssertionIssuer,
            ));
        }
        let issuer_namespace = issuer
            .as_ref()
            .filter(|(config, _, _)| config.settings.len() > 1)
            .and(verified.claims.iss.clone());
        let mut context = self.extract_context_for_resource(
            verified,
            issuer_namespace,
            issuer
                .as_ref()
                .map(|(_, _, settings)| settings.audience.as_str()),
            kind,
            issuer
                .as_ref()
                .is_some_and(|(_, _, settings)| settings.listed_clients),
        )?;
        if foreign_client {
            context.client = None;
        }
        Ok(context)
    }

    /// Ask the issuer for its key set on a readiness check, and name what comes
    /// back, without letting the answer decide readiness.
    ///
    /// Readiness answers whether this deployment should be sent traffic, and
    /// the honest answer during an issuer outage is yes: the verifier keeps
    /// serving a key set it cannot recheck for a bounded while, so requests
    /// carrying tokens signed by keys already held still succeed. Withholding
    /// readiness would take every replica out of rotation at once for a
    /// dependency none of them owns, which is the shape of a cascading failure
    /// rather than a diagnosis. So the probe reports and the report is the
    /// point: an operator watching this deployment is told the issuer has gone
    /// quiet while requests still work, and told again when the allowance is
    /// what stands between them and rejecting everything.
    ///
    /// A failed probe is remembered for a short interval, so an orchestrator's
    /// polling schedule cannot become this deployment's retry schedule against
    /// an issuer that is down.
    pub async fn probe_key_source(&self) {
        for verifier in self.verifiers() {
            let issuer = verifier.issuer();
            if self.probe_is_suppressed(issuer, Instant::now()) {
                continue;
            }
            match verifier.key_source().ensure_key_set().await {
                Ok(()) => {
                    self.with_key_source_state(issuer, |state| state.last_failed_probe = None);
                    self.report_key_source_outage(verifier).await;
                }
                Err(error) => {
                    self.with_key_source_state(issuer, |state| {
                        state.last_failed_probe = Some(Instant::now())
                    });
                    self.report_key_source_failure(verifier, &error);
                }
            }
        }
    }

    /// Require every configured issuer to supply a usable key set.
    pub async fn key_source_ready(&self) -> bool {
        for verifier in self.verifiers() {
            if verifier.key_source().ensure_key_set().await.is_err() {
                return false;
            }
        }
        true
    }

    /// Attempt the issuer's key set once at startup, and name it if it cannot
    /// be had.
    ///
    /// A misspelled or unreachable `jwksSource.uri` is otherwise discovered one
    /// rejected request at a time, and the rejection an operator sees on the
    /// wire is a closed `503 service.unavailable` with no URI detail. Startup
    /// is where an operator is looking, so startup is where it should be said.
    ///
    /// It reports rather than refuses, for the same reason readiness does:
    /// refusing would tie this deployment's start to the issuer's, so a restart
    /// during an issuer outage could not come back, and an issuer that starts
    /// alongside this service would race it.
    pub async fn announce_key_source(&self) {
        for verifier in self.verifiers() {
            if let Err(error) = verifier.key_source().ensure_key_set().await {
                self.report_key_source_failure(verifier, &error);
            }
        }
    }

    /// Whether the last probe failed recently enough to stand for this one.
    fn probe_is_suppressed(&self, issuer: &str, now: Instant) -> bool {
        self.with_key_source_state(issuer, |state| {
            state.last_failed_probe.is_some_and(|failed| {
                now.saturating_duration_since(failed) < KEY_SOURCE_PROBE_INTERVAL
            })
        })
    }

    /// Name an unreachable issuer key set, at most once per interval.
    ///
    /// The caller learns nothing of the key source URI or cause from this.
    /// Both live key-source outages and configuration-refused key sources
    /// answer the same closed `503 service.unavailable` via
    /// `FailedCheck::KeySourceUnavailable`; the operator log carries the cause.
    fn report_key_source_failure(&self, verifier: &TokenVerifier, error: &OidcError) {
        if !self.claim_report_interval(verifier.issuer(), Instant::now()) {
            return;
        }
        tracing::warn!(
            target: "registry_evidence::authentication",
            jwks_uri = verifier
                .key_source()
                .jwks_uri()
                .unwrap_or(STATIC_KEY_SOURCE),
            cause = describe_causes(error),
            "the access-token issuer key set could not be retrieved or used"
        );
    }

    /// Name a key set that is being served without being confirmed, at most
    /// once per interval.
    ///
    /// Nothing else would say so. The verifier keeps serving a key set it
    /// cannot recheck, so requests succeed, readiness holds, and the only
    /// thing that has changed is that the issuer has stopped answering. That
    /// is worth an operator's attention before the allowance runs out and the
    /// deployment starts rejecting everything.
    async fn report_key_source_outage(&self, verifier: &TokenVerifier) {
        let Some(outage) = verifier.key_source().outage_duration().await else {
            return;
        };
        if !self.claim_report_interval(verifier.issuer(), Instant::now()) {
            return;
        }
        tracing::warn!(
            target: "registry_evidence::authentication",
            jwks_uri = verifier
                .key_source()
                .jwks_uri()
                .unwrap_or(STATIC_KEY_SOURCE),
            outage_seconds = outage.as_secs(),
            "the access-token issuer key set has not been retrievable; the key set already held is still being accepted, and requests will be rejected once its allowance runs out"
        );
    }

    /// Take the reporting interval if it is free, so exactly one caller logs.
    fn claim_report_interval(&self, issuer: &str, now: Instant) -> bool {
        self.with_key_source_state(issuer, |state| {
            if state.last_reported.is_some_and(|reported| {
                now.saturating_duration_since(reported) < KEY_SOURCE_REPORT_INTERVAL
            }) {
                return false;
            }
            state.last_reported = Some(now);
            true
        })
    }

    fn with_key_source_state<T>(
        &self,
        issuer: &str,
        apply: impl FnOnce(&mut KeySourceState) -> T,
    ) -> T {
        let mut sources = self
            .key_source
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        apply(sources.entry(issuer.to_owned()).or_default())
    }

    #[cfg(test)]
    fn extract_context(
        &self,
        verified: VerifiedToken,
    ) -> Result<AuthenticatedContext, AuthenticationError> {
        let kind = actor_kind(&verified.claims, &self.claims.contextual_claims).ok();
        self.extract_context_for_resource(verified, None, None, kind, false)
    }

    fn extract_context_for_resource(
        &self,
        verified: VerifiedToken,
        issuer_namespace: Option<String>,
        issuer_resource: Option<&str>,
        actor_kind: Option<ActorKind>,
        listed_clients: bool,
    ) -> Result<AuthenticatedContext, AuthenticationError> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthenticationError::Context(FailedCheck::TokenTime))?
            .as_secs();
        let mut task_grant =
            grant_claims(&verified.claims, &self.claims.contextual_claims, now_unix).map_err(
                |error| {
                    if error.failed_check() == FailedCheck::TaskGrantExpired {
                        TaskGrantError::Expired
                    } else {
                        TaskGrantError::Claims
                    }
                },
            );
        let claims =
            serde_json::to_value(&verified.claims).map_err(|_| AuthenticationError::claims())?;
        let claims_object = claims.as_object().ok_or_else(AuthenticationError::claims)?;
        // Retain a bounded identifier from the verified token for denial audit
        // even when expiry or another grant member fails validation. This is
        // never an authorization input and is emitted only as a keyed pseudonym.
        let audit_grant_id = optional_direct_string(
            claims_object,
            &self.claims.contextual_claims.grant_id,
            MAX_PRINCIPAL_BYTES,
        )
        .ok()
        .flatten()
        .filter(|id| !id.chars().any(char::is_control));

        // Version one validates no proof of possession. Treating a
        // sender-constrained token as an ordinary bearer would silently discard
        // the constraint the authorization server issued it under and make a
        // stolen token replayable for its whole lifetime, so the profile denies
        // rather than downgrades.
        if claims_object.contains_key(CONFIRMATION_CLAIM) {
            return Err(AuthenticationError::SenderConstrained);
        }

        let principal = required_direct_string(
            claims_object,
            &self.claims.principal_claim,
            MAX_PRINCIPAL_BYTES,
        )?;
        // Preserve the source protocol's validation of the original principal
        // even when its issuer-qualified key is encoded as ASCII.
        let source_attribution_permitted = source_principal_is_text(&principal);
        let principal = caller_key(issuer_namespace.as_deref(), &principal);
        let evidence_audience = required_direct_string(
            claims_object,
            &self.claims.evidence_audience_claim,
            MAX_PRINCIPAL_BYTES,
        )?;
        url::Url::parse(&evidence_audience).map_err(|_| AuthenticationError::claims())?;
        let requester_tags =
            required_string_array(claims_object, &self.claims.requester_tags_claim, MAX_TAGS)?;
        let actor = self
            .claims
            .actor_claim
            .as_deref()
            .map(|claim| optional_direct_string(claims_object, claim, MAX_PRINCIPAL_BYTES))
            .transpose()?
            .flatten();
        let grant_principal = task_grant
            .as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map(|grant| caller_key(issuer_namespace.as_deref(), grant.principal()));
        let accepted_resource = issuer_resource
            .or_else(|| exactly_matched_resource(verified.claims.aud.as_ref(), &self.resources));
        if let Ok(Some(grant)) = &task_grant {
            if grant_principal.as_deref() != Some(principal.as_str()) {
                task_grant = Err(TaskGrantError::PrincipalMismatch);
            } else {
                match accepted_resource {
                    Some(resource) => {
                        if let Err(error) =
                            grant.verify_context(&verified, resource, self.peer_policy)
                        {
                            #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
                            let mapped = match error.failure_class() {
                                GrantContextFailureClass::Client => TaskGrantError::Client,
                                GrantContextFailureClass::Resource => TaskGrantError::Resource,
                                GrantContextFailureClass::DevelopmentAssertion => {
                                    TaskGrantError::Claims
                                }
                            };
                            task_grant = Err(mapped);
                        }
                    }
                    None => task_grant = Err(TaskGrantError::Resource),
                }
            }
        }
        if verified.claims.azp.as_deref().is_some_and(str::is_empty)
            || verified
                .claims
                .client_id
                .as_deref()
                .is_some_and(str::is_empty)
        {
            return Err(AuthenticationError::Verification(FailedCheck::TokenClient));
        }
        let matched_client = verified.matched_client_id().ok().flatten();
        let client = if listed_clients {
            matched_client
        } else {
            matched_client
                .or_else(|| {
                    verified
                        .claims
                        .azp
                        .as_deref()
                        .filter(|client| !client.is_empty())
                })
                .or_else(|| {
                    verified
                        .claims
                        .client_id
                        .as_deref()
                        .filter(|client| !client.is_empty())
                })
        }
        .map(ToOwned::to_owned);

        Ok(AuthenticatedContext {
            issuer_namespace,
            accepted_resource: accepted_resource.map(str::to_owned),
            principal,
            source_attribution_permitted,
            grant_principal,
            actor,
            actor_kind,
            client,
            requester_tags,
            evidence_audience,
            task_grant,
            audit_grant_id,
            verified_claims: claims,
        })
    }
}

fn caller_key(issuer: Option<&str>, principal: &str) -> String {
    issuer.map_or_else(
        || principal.to_owned(),
        // The issuer length frames the pair. The digest fits the source
        // attribution limit even when the principal already fills it.
        |issuer| {
            let framed = format!("{}:{issuer}{principal}", issuer.len());
            format!("sha256:{}", URL_SAFE_NO_PAD.encode(Sha256::digest(framed)))
        },
    )
}

fn source_principal_is_text(principal: &str) -> bool {
    !principal.trim().is_empty() && !principal.chars().any(char::is_control)
}

fn exactly_matched_resource<'a>(
    audience: Option<&'a Audience>,
    resources: &[String],
) -> Option<&'a str> {
    let matched = match audience? {
        Audience::One(value) => resources
            .contains(value)
            .then_some(value.as_str())
            .into_iter()
            .collect(),
        Audience::Many(values) => values
            .iter()
            .filter(|value| resources.contains(*value))
            .map(String::as_str)
            .collect::<Vec<_>>(),
    };
    match matched.as_slice() {
        [only] => Some(*only),
        _ => None,
    }
}

/// The key endpoint is operator-declared configuration, so it inherits the
/// declared issuer's network allowance whatever its origin.
fn jwks_fetch_policy(config: &EvidenceCallerIssuer) -> FetchUrlPolicy {
    IssuerNetworkPolicy::new(config.issuer(), config.core.provider.allow_insecure_http)
        .map(|network| network.declared_jwks_fetch_policy())
        .unwrap_or_else(|_| FetchUrlPolicy::strict())
}

/// Whether a verification failure was this deployment's key source rather than
/// the caller's token. The shared verifier owns the classification, so the
/// operator log line and the `key-source-unavailable` count agree.
fn is_key_source_failure(error: &OidcError) -> bool {
    error.is_key_source_unavailable()
}

/// Render an error together with the causes beneath it, bounded.
///
/// Separated from the logging call so what reaches the log can be asserted
/// directly. Every part of it is either this crate's own text or the transport
/// library's account of a connection to an address the bundle configured;
/// nothing the caller supplied passes through here.
fn describe_causes(error: &dyn std::error::Error) -> String {
    let mut rendered = error.to_string();
    let mut cause = error.source();
    let mut remaining = REPORTED_CAUSES;
    while let (Some(current), 1..) = (cause, remaining) {
        rendered.push_str(": ");
        rendered.push_str(&current.to_string());
        cause = current.source();
        remaining -= 1;
    }
    if rendered.len() > MAX_CAUSE_BYTES {
        let mut end = MAX_CAUSE_BYTES;
        while !rendered.is_char_boundary(end) {
            end -= 1;
        }
        rendered.truncate(end);
        rendered.push_str("...");
    }
    rendered
}

pub fn strict_jwt_preflight(token: &str) -> Result<(), AuthenticationError> {
    validate_compact_access_token(token).map_err(|_| AuthenticationError::Malformed)
}

fn required_direct_string(
    claims: &Map<String, Value>,
    name: &str,
    maximum_bytes: usize,
) -> Result<String, AuthenticationError> {
    optional_direct_string(claims, name, maximum_bytes)?.ok_or_else(AuthenticationError::claims)
}

fn optional_direct_string(
    claims: &Map<String, Value>,
    name: &str,
    maximum_bytes: usize,
) -> Result<Option<String>, AuthenticationError> {
    let Some(value) = claims.get(name) else {
        return Ok(None);
    };
    let value = value.as_str().ok_or_else(AuthenticationError::claims)?;
    if value.is_empty() || value.len() > maximum_bytes {
        return Err(AuthenticationError::claims());
    }
    Ok(Some(value.to_owned()))
}

fn required_string_array(
    claims: &Map<String, Value>,
    name: &str,
    maximum_items: usize,
) -> Result<Vec<String>, AuthenticationError> {
    let values = claims
        .get(name)
        .and_then(Value::as_array)
        .ok_or_else(AuthenticationError::claims)?;
    if values.is_empty() || values.len() > maximum_items {
        return Err(AuthenticationError::claims());
    }
    let mut output = Vec::with_capacity(values.len());
    for value in values {
        let value = value.as_str().ok_or_else(AuthenticationError::claims)?;
        if value.is_empty() || value.len() > MAX_PRINCIPAL_BYTES {
            return Err(AuthenticationError::claims());
        }
        output.push(value.to_owned());
    }
    output.sort();
    output.dedup();
    Ok(output)
}

fn resolve_claim_path<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() || path.len() > 512 {
        return None;
    }
    let mut current = claims;
    for segment in path.split('.') {
        if !valid_claim_path_segment(segment) {
            return None;
        }
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn valid_claim_path_segment(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|byte| {
            byte.is_ascii_uppercase()
                || byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'_' | b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authentication_config() -> EvidenceCallerIssuer {
        crate::config::EvidenceConfig::parse_yaml(include_bytes!(
            "../../../products/evidence/fixtures/acceptance/adult-status/evidence.yaml"
        ))
        .expect("acceptance configuration parses")
        .authentication
        .oidc
        .issuers
        .iter()
        .next()
        .unwrap()
        .1
        .clone()
    }

    fn set_issuer(config: &mut EvidenceCallerIssuer, issuer: &str, jwks_uri: &str) {
        config.core.provider.issuer =
            registry_platform_yaml::Url::new(issuer).expect("valid issuer URL");
        config.core.provider.jwks_source = registry_platform_config::JwksSource::Uri {
            uri: registry_platform_yaml::Url::new(jwks_uri).expect("valid JWKS URL"),
        };
    }

    #[tokio::test]
    async fn a_successful_issuer_probe_does_not_clear_another_issuers_failure() {
        let server = wiremock::MockServer::start().await;
        let key =
            registry_platform_crypto::PrivateJwk::parse(ASSERTION_AUTHORITY_PRIVATE_JWK).unwrap();
        wiremock::Mock::given(wiremock::matchers::path("/healthy"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"keys": [key.public()]})),
            )
            .mount(&server)
            .await;
        let mut failing = authentication_config();
        let mut healthy = failing.clone();
        healthy.core.allowed_clients =
            registry_platform_config::AllowedClients::Listed(vec!["healthy-client".to_owned()]);
        set_issuer(
            &mut failing,
            "https://failing.invalid",
            &format!("{}/failing", server.uri()),
        );
        set_issuer(
            &mut healthy,
            "https://healthy.invalid",
            &format!("{}/healthy", server.uri()),
        );
        let authenticator = configured_authenticator(serde_json::json!({
            "failing": failing,
            "healthy": healthy,
        }));
        authenticator.probe_key_source().await;
        let now = Instant::now();
        assert!(authenticator.probe_is_suppressed("https://failing.invalid", now));
        assert!(!authenticator.probe_is_suppressed("https://healthy.invalid", now));
        assert!(!authenticator.claim_report_interval("https://failing.invalid", now));
        assert!(authenticator.claim_report_interval("https://healthy.invalid", now));
    }

    fn configured_authenticator(issuers: Value) -> Authenticator {
        let config = crate::config::EvidenceConfig::parse_yaml(include_bytes!(
            "../../../products/evidence/fixtures/acceptance/adult-status/evidence.yaml"
        ))
        .unwrap();
        let mut projection = serde_json::to_value(config).unwrap();
        projection["authentication"]["oidc"]["issuers"] = issuers;
        let config = crate::config::EvidenceConfig::parse_projection(&projection).unwrap();
        Authenticator::from_config(&config.authentication, Default::default()).unwrap()
    }

    #[test]
    fn a_configured_issuer_key_source_failure_during_a_request_is_logged() {
        let logs = crate::runtime_tests::capture_evidence_logs(|| async {
            let server = wiremock::MockServer::start().await;
            let mut failing = authentication_config();
            let healthy = failing.clone();
            failing.core.allowed_clients =
                registry_platform_config::AllowedClients::Listed(
                    vec!["portal-exchange".to_owned()],
                );
            set_issuer(
                &mut failing,
                "https://issuer.invalid",
                &format!("{}/failing", server.uri()),
            );
            let authenticator = configured_authenticator(serde_json::json!({
                "failing": failing, "other": healthy,
            }));
            let token = assertion_issuer_token("portal-exchange", None);
            for _ in 0..2 {
                let error = authenticator.authenticate(&token).await.unwrap_err();
                assert_eq!(error.failed_check(), FailedCheck::KeySourceUnavailable);
            }
        });
        let count = logs
            .iter()
            .filter(|event| {
                event["fields"]["message"]
                    == "the access-token issuer key set could not be retrieved or used"
            })
            .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn jwks_fetch_policy_uses_the_shared_declared_endpoint_rule() {
        let validate = |config: &EvidenceCallerIssuer| {
            jwks_fetch_policy(config).validate_dns_pinned_for_immediate_fetch(
                &reqwest::Url::parse(config.jwks_uri()).expect("JWKS URL"),
            )
        };

        // The declared key endpoint inherits the declared issuer's allowance,
        // whatever its origin: the same loopback origin, another loopback
        // port, a private address the operator wrote down, or plain http on
        // loopback under an https issuer.
        for (issuer, jwks_uri) in [
            (
                "http://127.0.0.1:8081",
                "http://127.0.0.1:8081/.well-known/jwks.json",
            ),
            ("http://127.0.0.1:8081", "http://127.0.0.1:8081/oauth2/jwks"),
            (
                "http://127.0.0.1:8081",
                "http://127.0.0.1:8082/.well-known/jwks.json",
            ),
            ("https://10.20.30.40:8443", "https://10.20.30.41:8443/jwks"),
            ("https://10.20.30.40:8443", "http://127.0.0.1:8082/jwks"),
        ] {
            let mut candidate = authentication_config();
            set_issuer(&mut candidate, issuer, jwks_uri);
            validate(&candidate).unwrap_or_else(|error| panic!("{jwks_uri} was refused: {error}"));
        }

        // Plain http beyond loopback needs the opt-in; without it the issuer
        // itself is refused and the strict policy applies.
        let mut without_opt_in = authentication_config();
        set_issuer(
            &mut without_opt_in,
            "http://issuer.example.test:8081",
            "http://issuer.example.test:8081/.well-known/jwks.json",
        );
        assert_eq!(jwks_fetch_policy(&without_opt_in), FetchUrlPolicy::strict());
        let mut http_keys = authentication_config();
        set_issuer(
            &mut http_keys,
            "https://10.20.30.40:8443",
            "http://10.20.30.41:8080/jwks",
        );
        assert!(matches!(
            validate(&http_keys),
            Err(registry_platform_httputil::FetchUrlError::HttpRequiresLoopback)
        ));

        let mut metadata = authentication_config();
        set_issuer(
            &mut metadata,
            "https://10.20.30.40:8443",
            "https://169.254.169.254/jwks",
        );
        assert!(matches!(
            validate(&metadata),
            Err(registry_platform_httputil::FetchUrlError::CloudMetadataDenied { .. })
        ));

        let mut opted_in = authentication_config();
        set_issuer(
            &mut opted_in,
            "http://issuer.example.test:8081",
            "http://issuer.example.test:8081/.well-known/jwks.json",
        );
        opted_in.core.provider.allow_insecure_http = true;
        assert!(jwks_fetch_policy(&opted_in).allow_http_non_loopback);
    }

    fn segment(input: &str) -> String {
        URL_SAFE_NO_PAD.encode(input)
    }

    #[test]
    fn strict_preflight_accepts_three_strict_json_segments() {
        let token = format!(
            "{}.{}.{}",
            segment(r#"{"alg":"EdDSA","kid":"key","typ":"at+jwt"}"#),
            segment(r#"{"iss":"https://issuer.invalid","aud":"evidence","exp":2000000000}"#),
            URL_SAFE_NO_PAD.encode([1_u8; 64])
        );
        strict_jwt_preflight(&token).expect("token structure is valid");
    }

    #[test]
    fn strict_preflight_rejects_duplicate_members_and_bad_compact_shape() {
        let duplicate_header = format!(
            "{}.{}.{}",
            segment(r#"{"alg":"EdDSA","alg":"RS256"}"#),
            segment(r#"{"iss":"https://issuer.invalid"}"#),
            URL_SAFE_NO_PAD.encode([1_u8; 64])
        );
        assert!(strict_jwt_preflight(&duplicate_header).is_err());
        for token in ["", "a.b", "a.b.c.d", "a..c", " a.b.c"] {
            assert!(strict_jwt_preflight(token).is_err());
        }
    }

    #[test]
    fn claim_paths_are_exact_and_do_not_fallback() {
        let claims = serde_json::json!({"grant": {"subject-id": "value"}, "sub": "principal"});
        assert_eq!(
            resolve_claim_path(&claims, "grant.subject-id"),
            Some(&Value::String("value".to_string()))
        );
        assert!(resolve_claim_path(&claims, "grant.missing").is_none());
        assert!(resolve_claim_path(&claims, "grant..subject-id").is_none());
    }

    #[test]
    fn key_source_failures_are_separated_from_token_failures() {
        // The operator's half: nothing here is anything the caller did, and
        // each one leaves the deployment unable to verify any token at all.
        for error in [
            OidcError::HttpStatus(503),
            OidcError::InvalidUrl,
            OidcError::Parse,
            OidcError::InvalidJwk,
            OidcError::EmptyKeySet,
            OidcError::MissingIssuer,
        ] {
            assert!(
                is_key_source_failure(&error),
                "{error} is a fault in this deployment's key source"
            );
        }

        // The caller's half: reporting these would let a caller write to the
        // operator log by presenting bad tokens, and none of them says
        // anything about the deployment.
        for error in [
            OidcError::MalformedToken,
            OidcError::AlgorithmNotAllowed,
            OidcError::TokenTypeNotAllowed,
            OidcError::MissingKid,
            OidcError::KidTooLong,
            OidcError::UnknownKid,
            OidcError::TokenExpired,
            OidcError::TokenNotYetValid,
            OidcError::AudienceMismatch,
            OidcError::SignatureInvalid,
            OidcError::InvalidToken,
            OidcError::ClientNotAllowed,
            OidcError::AssertionIssuerNotAllowed,
            OidcError::IssuerMismatch {
                expected: "https://issuer.invalid".to_owned(),
                actual: "https://other.invalid".to_owned(),
            },
        ] {
            assert!(
                !is_key_source_failure(&error),
                "{error} is a fault in the presented token"
            );
        }
    }

    #[derive(Debug)]
    struct Layered {
        message: &'static str,
        below: Option<Box<Layered>>,
    }

    impl std::fmt::Display for Layered {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(self.message)
        }
    }

    impl std::error::Error for Layered {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.below
                .as_deref()
                .map(|below| below as &(dyn std::error::Error + 'static))
        }
    }

    fn layered(messages: &[&'static str]) -> Layered {
        let mut layers = messages.iter().rev();
        let mut error = Layered {
            message: layers.next().expect("at least one layer"),
            below: None,
        };
        for message in layers {
            error = Layered {
                message,
                below: Some(Box::new(error)),
            };
        }
        error
    }

    #[test]
    fn the_reported_cause_reaches_past_the_summary_to_the_reason() {
        // The shape a refused TLS handshake arrives in: the top layer says
        // only that a request failed, and the layer an operator needs is
        // underneath it.
        let described = describe_causes(&layered(&[
            "error sending request",
            "connection error",
            "invalid peer certificate: UnknownIssuer",
        ]));
        assert_eq!(
            described,
            "error sending request: connection error: invalid peer certificate: UnknownIssuer"
        );
    }

    #[test]
    fn the_reported_cause_is_bounded_in_depth_and_length() {
        let deep = describe_causes(&layered(&["first", "second", "third", "fourth", "fifth"]));
        assert_eq!(deep, "first: second: third: fourth");

        let long = describe_causes(&layered(&["x".repeat(4096).leak()]));
        assert!(
            long.len() <= MAX_CAUSE_BYTES + 3,
            "an unbounded remote message reached the log: {} bytes",
            long.len()
        );
        assert!(long.ends_with("..."), "truncation is not marked: {long}");
    }

    #[test]
    fn a_failing_key_source_is_named_once_per_interval() {
        let authenticator = Authenticator::new(
            Arc::new(TokenVerifier::new(
                TokenVerifierConfig::access_token_profile(
                    "https://issuer.invalid".to_owned(),
                    vec!["urn:example:audience".to_owned()],
                    vec![jsonwebtoken::Algorithm::EdDSA],
                    vec!["at+jwt".to_owned()],
                ),
                Arc::new(JwksFetcher::new(
                    "https://issuer.invalid/jwks".to_owned(),
                    JwksFetcherConfig::defaults(),
                )),
            )),
            AuthenticationClaimsConfig {
                principal_claim: "sub".to_owned(),
                requester_tags_claim: "evidence_tags".to_owned(),
                evidence_audience_claim: "evidence_audience".to_owned(),
                contextual_claims: ClaimNames::default(),
                actor_claim: None,
            },
        );

        let now = Instant::now();
        assert!(
            authenticator.claim_report_interval("https://issuer.invalid", now),
            "the first failure is always named"
        );
        assert!(
            !authenticator.claim_report_interval(
                "https://issuer.invalid",
                now + KEY_SOURCE_REPORT_INTERVAL / 2
            ),
            "a deployment rejecting every request must not log every request"
        );
        assert!(
            authenticator
                .claim_report_interval("https://issuer.invalid", now + KEY_SOURCE_REPORT_INTERVAL),
            "a fault that lasts keeps being named"
        );
    }

    #[test]
    fn a_failed_readiness_probe_stands_in_for_the_next_one() {
        let authenticator = Authenticator::new(
            Arc::new(TokenVerifier::new(
                TokenVerifierConfig::access_token_profile(
                    "https://issuer.invalid".to_owned(),
                    vec!["urn:example:audience".to_owned()],
                    vec![jsonwebtoken::Algorithm::EdDSA],
                    vec!["at+jwt".to_owned()],
                ),
                Arc::new(JwksFetcher::new(
                    "https://issuer.invalid/jwks".to_owned(),
                    JwksFetcherConfig::defaults(),
                )),
            )),
            AuthenticationClaimsConfig {
                principal_claim: "sub".to_owned(),
                requester_tags_claim: "evidence_tags".to_owned(),
                evidence_audience_claim: "evidence_audience".to_owned(),
                contextual_claims: ClaimNames::default(),
                actor_claim: None,
            },
        );

        let now = Instant::now();
        assert!(
            !authenticator.probe_is_suppressed("https://issuer.invalid", now),
            "nothing is known yet, so the first probe must run"
        );
        authenticator.with_key_source_state("https://issuer.invalid", |state| {
            state.last_failed_probe = Some(now)
        });
        assert!(
            authenticator.probe_is_suppressed(
                "https://issuer.invalid",
                now + KEY_SOURCE_PROBE_INTERVAL / 2
            ),
            "an orchestrator's polling rate must not become the retry rate"
        );
        assert!(
            !authenticator
                .probe_is_suppressed("https://issuer.invalid", now + KEY_SOURCE_PROBE_INTERVAL),
            "an issuer that comes back must be found"
        );
    }

    #[test]
    fn authenticated_context_debug_redacts_claim_material() {
        let mut context = AuthenticatedContext::test_context(
            "principal-canary",
            vec!["tag-canary".to_string()],
            "urn:example:audience",
            Err(TaskGrantError::Claims),
            serde_json::json!({"protected": "claim-canary"}),
        );
        context.actor = Some("actor-canary".to_string());
        let debug = format!("{context:?}");
        for canary in [
            "principal-canary",
            "actor-canary",
            "tag-canary",
            "claim-canary",
        ] {
            assert!(!debug.contains(canary));
        }
    }

    fn context_extraction_authenticator(principal_claim: &str) -> Authenticator {
        Authenticator::new(
            Arc::new(TokenVerifier::new(
                TokenVerifierConfig::access_token_profile(
                    "https://issuer.invalid".to_owned(),
                    vec!["evidence-resource".to_owned()],
                    vec![jsonwebtoken::Algorithm::EdDSA],
                    vec!["at+jwt".to_owned()],
                )
                .with_allowed_clients(vec!["evidence-agent".to_owned()]),
                Arc::new(JwksFetcher::new(
                    "https://issuer.invalid/jwks".to_owned(),
                    JwksFetcherConfig::defaults(),
                )),
            )),
            AuthenticationClaimsConfig {
                principal_claim: principal_claim.to_owned(),
                requester_tags_claim: "evidence_tags".to_owned(),
                evidence_audience_claim: "evidence_audience".to_owned(),
                contextual_claims: ClaimNames::default(),
                actor_claim: None,
            },
        )
        .with_resources(vec!["evidence-resource".to_owned()])
    }

    #[test]
    fn evidence_principal_must_equal_the_grant_subject() {
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::from_value(serde_json::json!({
            "iss": "https://issuer.invalid",
            "aud": "evidence-resource",
            "sub": "institutional-agent",
            "evidence_principal": "different-principal",
            "exp": now + 300,
            "registry_actor_kind": "agent",
            "registry_purpose": "eligibility-check",
            "registry_grant_id": "grant-1",
            "registry_grant_source_issuer": "https://casework.invalid",
            "registry_grant_client": "evidence-agent",
            "registry_grant_resource": "evidence-resource",
            "registry_grant_exp": now + 300,
            "registry_grant_bounds": {"type":"evidence", "requirement":"urn:example:requirement"},
            "registry_approver": "h:synthetic-approver",
            "evidence_tags": ["caseworker"],
            "evidence_audience": "https://relying-party.invalid"
        }))
        .expect("claims parse");
        let context = context_extraction_authenticator("evidence_principal")
            .extract_context(VerifiedToken {
                claims,
                matched_client: Some("client_id:evidence-agent".to_owned()),
                scopes: Vec::new(),
            })
            .expect("verified product context extracts");
        assert_eq!(context.grant(), Err(TaskGrantError::PrincipalMismatch));
    }

    #[test]
    fn a_grant_bound_to_one_issuer_does_not_match_the_same_subject_at_another() {
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "aud": "evidence-resource",
            "sub": "requester",
            "exp": now + 300,
            "registry_actor_kind": "agent",
            "registry_purpose": "eligibility-check",
            "registry_grant_id": "grant-a",
            "registry_grant_source_issuer": "https://review.invalid",
            "registry_grant_client": "evidence-agent",
            "registry_grant_resource": "evidence-resource",
            "registry_grant_exp": now + 300,
            "registry_grant_bounds": {"type":"evidence", "requirement":"urn:example:requirement"},
            "registry_approver": "h:synthetic-approver",
            "evidence_tags": ["caseworker"],
            "evidence_audience": "https://relying-party.invalid"
        });
        let auth = context_extraction_authenticator("sub");
        let context = |issuer: &str| {
            let mut claims = claims.clone();
            claims["iss"] = Value::String(issuer.to_owned());
            auth.extract_context_for_resource(
                VerifiedToken {
                    claims: serde_json::from_value(claims).unwrap(),
                    matched_client: Some("client_id:evidence-agent".to_owned()),
                    scopes: Vec::new(),
                },
                Some(issuer.to_owned()),
                Some("evidence-resource"),
                Some(ActorKind::Agent),
                true,
            )
            .unwrap()
        };
        let first = context("https://issuer-a.invalid");
        let mut second = context("https://issuer-b.invalid");
        assert!(first.grant().unwrap().is_some());
        assert!(first.matches_grant_principal());
        assert_ne!(first.principal(), second.principal());
        assert_ne!(first.grant_principal, second.grant_principal);
        second.task_grant = first.task_grant;
        second.grant_principal = first.grant_principal;
        assert!(!second.matches_grant_principal());
    }

    #[test]
    fn an_expired_task_grant_is_kept_apart_from_a_malformed_one() {
        let now = chrono::Utc::now().timestamp();
        let claims = |grant_exp: i64, development: bool| {
            let mut claims = serde_json::json!({
                "iss": "https://issuer.invalid",
                "aud": "evidence-resource",
                "sub": "institutional-agent",
                "exp": now + 300,
                "registry_actor_kind": "agent",
                "registry_purpose": "eligibility-check",
                "registry_grant_id": "grant-1",
                "registry_grant_source_issuer": "https://casework.invalid",
                "registry_grant_client": "evidence-agent",
                "registry_grant_resource": "evidence-resource",
                "registry_grant_exp": grant_exp,
                "registry_grant_bounds": {"type":"evidence", "requirement":"urn:example:requirement"},
                "registry_approver": "h:synthetic-approver",
                "evidence_tags": ["caseworker"],
                "evidence_audience": "https://relying-party.invalid"
            });
            if development {
                claims["registry_posture"] = serde_json::json!("development");
            }
            serde_json::from_value(claims).expect("claims parse")
        };
        let grant_of = |claims, policy| {
            context_extraction_authenticator("sub")
                .with_peer_policy(policy)
                .extract_context(VerifiedToken {
                    claims,
                    matched_client: Some("client_id:evidence-agent".to_owned()),
                    scopes: Vec::new(),
                })
                .expect("verified product context extracts")
                .grant()
                .map(|grant| grant.is_some())
        };
        let production = PeerPolicy::RefuseDevelopmentPeer;
        assert_eq!(
            grant_of(claims(now - 1, false), production),
            Err(TaskGrantError::Expired)
        );
        assert_eq!(grant_of(claims(now + 300, false), production), Ok(true));
        assert_eq!(
            grant_of(claims(now + 300, true), production),
            Err(TaskGrantError::Claims)
        );
        assert_eq!(
            grant_of(claims(now + 300, true), PeerPolicy::AcceptDevelopmentPeer),
            Ok(true)
        );
    }

    #[test]
    fn token_without_actor_kind_is_unspecified_during_context_extraction() {
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::from_value(serde_json::json!({
            "iss": "https://issuer.invalid",
            "aud": "evidence-resource",
            "sub": "service-principal",
            "exp": now + 300,
            "registry_purpose": "standing-service",
            "evidence_tags": ["service"],
            "evidence_audience": "https://relying-party.invalid"
        }))
        .expect("claims parse");

        let context = context_extraction_authenticator("sub")
            .extract_context(VerifiedToken {
                claims,
                matched_client: Some("client_id:evidence-agent".to_owned()),
                scopes: Vec::new(),
            })
            .expect("the token has an unspecified caller kind");
        assert_eq!(context.actor_kind(), None);
    }

    #[test]
    fn purpose_only_service_token_is_not_a_task_grant() {
        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::from_value(serde_json::json!({
            "iss": "https://issuer.invalid",
            "aud": "evidence-resource",
            "sub": "service-principal",
            "exp": now + 300,
            "registry_actor_kind": "service",
            "registry_purpose": "standing-service",
            "evidence_tags": ["service"],
            "evidence_audience": "https://relying-party.invalid"
        }))
        .expect("claims parse");
        let context = context_extraction_authenticator("sub")
            .extract_context(VerifiedToken {
                claims,
                matched_client: Some("client_id:evidence-agent".to_owned()),
                scopes: Vec::new(),
            })
            .expect("standing token extracts");
        assert_eq!(context.actor_kind(), Some(ActorKind::Service));
        assert!(matches!(context.grant(), Ok(None)));
    }

    /// The test-only signing key backing the assertion-issuer verifier below,
    /// held in memory so verification needs no network JWKS fetch.
    const ASSERTION_AUTHORITY_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","alg":"ES256","kid":"assertion-authority-test-key"}"#;

    /// Builds a verifier the same way `Authenticator::from_config` builds
    /// one, chaining `with_allowed_clients` then `with_assertion_issuers`,
    /// but backed by a static in-memory key set instead of a network fetch.
    fn assertion_issuer_verifier(
        assertion_issuers: std::collections::BTreeMap<String, Vec<String>>,
    ) -> TokenVerifier {
        let private = registry_platform_crypto::PrivateJwk::parse(ASSERTION_AUTHORITY_PRIVATE_JWK)
            .expect("assertion-issuer test key parses");
        let jwks: jsonwebtoken::jwk::JwkSet =
            serde_json::from_value(serde_json::json!({"keys": [private.public()]}))
                .expect("static assertion-issuer JWKS parses");
        let fetcher = Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults()));
        let verifier_config = TokenVerifierConfig::access_token_profile(
            "https://issuer.invalid".to_owned(),
            vec!["evidence-resource".to_owned()],
            vec![jsonwebtoken::Algorithm::ES256],
            vec!["at+jwt".to_owned()],
        )
        .with_allowed_clients(vec!["portal-exchange".to_owned(), "task-agent".to_owned()])
        .with_assertion_issuers(assertion_issuers);
        TokenVerifier::new(verifier_config, fetcher)
    }

    fn seed_assertion_issuers() -> std::collections::BTreeMap<String, Vec<String>> {
        std::collections::BTreeMap::from([
            (
                "portal-exchange".to_owned(),
                vec!["https://portal-authority.invalid".to_owned()],
            ),
            (
                "task-agent".to_owned(),
                vec!["https://casework-authority.invalid".to_owned()],
            ),
        ])
    }

    /// Signs an access token for `client`, presenting `assertion_issuer` as
    /// the platform verifier's `registry_assertion_issuer` claim when given,
    /// and carrying no such claim otherwise.
    fn assertion_issuer_token(client: &str, assertion_issuer: Option<&str>) -> String {
        let now = chrono::Utc::now().timestamp();
        let mut claims = serde_json::json!({
            "iss": "https://issuer.invalid",
            "aud": "evidence-resource",
            "sub": "agent-one",
            "azp": client,
            "iat": now - 1,
            "exp": now + 298,
        });
        if let Some(issuer) = assertion_issuer {
            claims
                .as_object_mut()
                .expect("claims are an object")
                .insert(
                    registry_platform_oidc::ASSERTION_ISSUER_CLAIM.to_owned(),
                    serde_json::json!(issuer),
                );
        }
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "alg": "ES256",
                "kid": "assertion-authority-test-key",
                "typ": "at+jwt"
            }))
            .expect("JWT header serializes"),
        );
        let payload =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims serialize"));
        let signing_input = format!("{header}.{payload}");
        let key = registry_platform_crypto::PrivateJwk::parse(ASSERTION_AUTHORITY_PRIVATE_JWK)
            .expect("assertion-issuer test key parses");
        let signature = URL_SAFE_NO_PAD.encode(
            registry_platform_crypto::sign(signing_input.as_bytes(), &key).expect("JWT signs"),
        );
        format!("{signing_input}.{signature}")
    }

    #[tokio::test]
    async fn absent_assertion_issuers_admits_a_token_carrying_the_claim() {
        let verifier = assertion_issuer_verifier(std::collections::BTreeMap::new());
        let token = assertion_issuer_token("portal-exchange", Some("https://anything.invalid"));
        assert!(verifier.verify(&token).await.is_ok());
    }

    #[tokio::test]
    async fn a_token_presenting_the_wrong_assertion_authority_is_refused() {
        let verifier = assertion_issuer_verifier(seed_assertion_issuers());
        let token = assertion_issuer_token(
            "portal-exchange",
            Some("https://casework-authority.invalid"),
        );
        let result = verifier.verify(&token).await;
        assert!(matches!(result, Err(OidcError::AssertionIssuerNotAllowed)));
    }

    #[tokio::test]
    async fn a_token_presenting_its_own_assertion_authority_is_accepted() {
        let verifier = assertion_issuer_verifier(seed_assertion_issuers());
        let token =
            assertion_issuer_token("portal-exchange", Some("https://portal-authority.invalid"));
        assert!(verifier.verify(&token).await.is_ok());
    }

    #[tokio::test]
    async fn a_token_without_the_assertion_issuer_claim_is_unaffected() {
        let verifier = assertion_issuer_verifier(seed_assertion_issuers());
        let token = assertion_issuer_token("portal-exchange", None);
        assert!(verifier.verify(&token).await.is_ok());
    }

    #[tokio::test]
    async fn development_assertion_precedes_actor_kind_refusal() {
        let server = wiremock::MockServer::start().await;
        let private = registry_platform_crypto::PrivateJwk::parse(ASSERTION_AUTHORITY_PRIVATE_JWK)
            .expect("test key parses");
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/jwks.json"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"keys": [private.public()]})),
            )
            .mount(&server)
            .await;

        let issuer = server.uri();
        let jwks_uri = format!("{issuer}/jwks.json");
        let mut primary = authentication_config();
        primary.core.allowed_clients =
            registry_platform_config::AllowedClients::Listed(vec!["task-agent".to_owned()]);
        set_issuer(&mut primary, &issuer, &jwks_uri);
        let authenticator = configured_authenticator(serde_json::json!({
            "primary": primary,
        }));

        let now = chrono::Utc::now().timestamp();
        let claims = serde_json::json!({
            "iss": issuer,
            "aud": primary.core.provider.audience,
            "sub": "agent-one",
            "azp": "task-agent",
            "iat": now - 1,
            "exp": now + 298,
            "registry_actor_kind": "not-a-kind",
            registry_platform_oidc::POSTURE_CLAIM: "development",
            "evidence_audience": "https://relying.example.test",
            "evidence_tags": ["fixture-agency"]
        });
        let header = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "alg": "ES256",
                "kid": "assertion-authority-test-key",
                "typ": "at+jwt"
            }))
            .expect("header serializes"),
        );
        let payload =
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims serialize"));
        let signing_input = format!("{header}.{payload}");
        let signature = URL_SAFE_NO_PAD.encode(
            registry_platform_crypto::sign(signing_input.as_bytes(), &private).expect("signs"),
        );
        let token = format!("{signing_input}.{signature}");

        // In production posture, a development-marked token that also carries a
        // malformed actor kind must be refused as `DevelopmentAssertion` (401),
        // never `CallerRefusal(ActorKind)` (403).
        let error = authenticator
            .authenticate(&token)
            .await
            .expect_err("development-marked token is refused in production");
        assert!(
            matches!(error, AuthenticationError::DevelopmentAssertion),
            "expected DevelopmentAssertion, got {error:?}"
        );
    }

    #[tokio::test]
    async fn a_delegated_token_is_refused() {
        let server = wiremock::MockServer::start().await;
        let private = registry_platform_crypto::PrivateJwk::parse(ASSERTION_AUTHORITY_PRIVATE_JWK)
            .expect("test key parses");
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/jwks.json"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"keys": [private.public()]})),
            )
            .mount(&server)
            .await;

        let issuer = server.uri();
        let jwks_uri = format!("{issuer}/jwks.json");
        let mut primary = authentication_config();
        primary.core.allowed_clients =
            registry_platform_config::AllowedClients::Listed(vec!["task-agent".to_owned()]);
        set_issuer(&mut primary, &issuer, &jwks_uri);
        let authenticator = configured_authenticator(serde_json::json!({
            "primary": primary,
        }));

        let sign = |extra: serde_json::Value| {
            let now = chrono::Utc::now().timestamp();
            let mut claims = serde_json::json!({
                "iss": issuer,
                "aud": primary.core.provider.audience,
                "sub": "agent-one",
                "azp": "task-agent",
                "iat": now - 1,
                "exp": now + 298,
                "scope": "evidence:request",
                "registry_actor_kind": "human",
                "evidence_audience": "https://relying.example.test",
                "evidence_tags": ["fixture-agency"]
            });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let header = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&serde_json::json!({
                    "alg": "ES256",
                    "kid": "assertion-authority-test-key",
                    "typ": "at+jwt"
                }))
                .expect("header serializes"),
            );
            let payload =
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims serialize"));
            let signing_input = format!("{header}.{payload}");
            let signature = URL_SAFE_NO_PAD.encode(
                registry_platform_crypto::sign(signing_input.as_bytes(), &private).expect("signs"),
            );
            format!("{signing_input}.{signature}")
        };

        authenticator
            .authenticate(&sign(serde_json::json!({})))
            .await
            .expect("a direct token is admitted");

        for (claim, value, expected) in [
            (
                "act",
                serde_json::json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "may_act",
                serde_json::json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "cnf",
                serde_json::json!({"jkt": "thumbprint"}),
                FailedCheck::SenderConstraint,
            ),
        ] {
            let error = authenticator
                .authenticate(&sign(serde_json::json!({ claim: value })))
                .await
                .expect_err("a delegated or sender-constrained token is refused");
            assert_eq!(error.failed_check(), expected, "{claim}");
        }
    }

    #[tokio::test]
    async fn direct_authenticator_new_refuses_delegated_tokens() {
        let server = wiremock::MockServer::start().await;
        let private = registry_platform_crypto::PrivateJwk::parse(ASSERTION_AUTHORITY_PRIVATE_JWK)
            .expect("test key parses");
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/jwks.json"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"keys": [private.public()]})),
            )
            .mount(&server)
            .await;

        let issuer = server.uri();
        let jwks_uri = format!("{issuer}/jwks.json");
        let verifier = Arc::new(TokenVerifier::new(
            TokenVerifierConfig::access_token_profile(
                &issuer,
                vec!["evidence-api".to_owned()],
                vec![jsonwebtoken::Algorithm::ES256],
                vec!["at+jwt".to_owned()],
            )
            .with_allowed_clients(vec!["task-agent".to_owned()]),
            Arc::new(JwksFetcher::new_with_fetch_url_policy(
                jwks_uri,
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            )),
        ));
        let authenticator = Authenticator::new(
            verifier,
            AuthenticationClaimsConfig {
                principal_claim: "sub".to_owned(),
                requester_tags_claim: "evidence_tags".to_owned(),
                evidence_audience_claim: "evidence_audience".to_owned(),
                contextual_claims: ClaimNames::default(),
                actor_claim: None,
            },
        );

        let sign = |extra: serde_json::Value| {
            let now = chrono::Utc::now().timestamp();
            let mut claims = serde_json::json!({
                "iss": issuer,
                "aud": "evidence-api",
                "sub": "agent-one",
                "azp": "task-agent",
                "iat": now - 1,
                "exp": now + 298,
                "scope": "evidence:request",
                "registry_actor_kind": "human",
                "evidence_audience": "https://relying.example.test",
                "evidence_tags": ["fixture-agency"]
            });
            claims
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let header = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&serde_json::json!({
                    "alg": "ES256",
                    "kid": "assertion-authority-test-key",
                    "typ": "at+jwt"
                }))
                .expect("header serializes"),
            );
            let payload =
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).expect("claims serialize"));
            let signing_input = format!("{header}.{payload}");
            let signature = URL_SAFE_NO_PAD.encode(
                registry_platform_crypto::sign(signing_input.as_bytes(), &private).expect("signs"),
            );
            format!("{signing_input}.{signature}")
        };

        authenticator
            .authenticate(&sign(serde_json::json!({})))
            .await
            .expect("a direct token is admitted");

        for (claim, value, expected) in [
            (
                "act",
                serde_json::json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "may_act",
                serde_json::json!({"sub": "assistant-actor"}),
                FailedCheck::Delegation,
            ),
            (
                "cnf",
                serde_json::json!({"jkt": "thumbprint"}),
                FailedCheck::SenderConstraint,
            ),
        ] {
            let error = authenticator
                .authenticate(&sign(serde_json::json!({ claim: value })))
                .await
                .expect_err(
                    "Authenticator::new must refuse delegated and sender-constrained tokens",
                );
            assert_eq!(error.failed_check(), expected, "{claim}");
        }
    }
}

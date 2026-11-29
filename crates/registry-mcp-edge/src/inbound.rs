// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::Next,
    response::Response,
};
use registry_platform_audit::AuditKeyHasher;
use registry_platform_authcommon::{
    parse_bearer_token, record_refusal, BearerChallengeClass, BearerParseError, DeclaredScope,
    FailedCheck, RefusalClass, RefusalNote, RefusalRecorder,
};
use registry_platform_config::{AccessTokenType, RESERVED_SCOPE_CLAIMS};
use registry_platform_httputil::{loopback::loopback_host, PeerPolicy};
pub use registry_platform_oidc::AccessTokenAlgorithm;
use registry_platform_oidc::{
    access_token_types, refuses_development_assertion, ClaimNames, DeclaredKinds, IssuerEntry,
    IssuerSet, IssuerSetError, JwksFetcher, TokenVerifier, TokenVerifierConfig,
    DEVELOPMENT_ASSERTION_CODE,
};
use registry_platform_ratelimit::token_bucket::{
    TokenBucketConfig, TokenBucketError, TokenBucketLimiter,
};
use serde_json::{json, Value};
use url::Url;
use zeroize::Zeroizing;

use crate::server::{problem, METADATA_PREFIX};

const MAXIMUM_TOKEN_LIFETIME: Duration = Duration::from_secs(86_400);

/// The least time between two log lines for a request the gateway could not
/// admit because of its own fault.
const ADMIT_FAULT_LOG_WINDOW: Duration = Duration::from_secs(60);

/// One configured issuer of an MCP resource server.
#[derive(Clone, Debug)]
pub struct ResourceServerIssuerOptions {
    /// Local identifier for the issuer entry.
    pub id: String,
    /// Exact authorization-server issuer identifier used for JWT validation
    /// and protected-resource metadata. URL parsing validates this value but
    /// must not normalize it, because JWT issuer matching is exact.
    pub issuer: String,
    /// Exact JWT audience this entry requires in `aud`.
    pub audience: String,
    /// Permit a non-loopback HTTP issuer when the process declares development.
    pub allow_insecure_http: bool,
    pub access_token_type: AccessTokenType,
    pub algorithms: Vec<AccessTokenAlgorithm>,
    pub allowed_clients: Vec<String>,
    pub scope_claim: String,
    pub maximum_token_lifetime: Duration,
    pub declared_kinds: DeclaredKinds,
}

/// Complete product-neutral inbound resource-server settings.
#[derive(Clone, Debug)]
pub struct ResourceServerOptions {
    /// Exact protected-resource identifier used for protected-resource
    /// metadata and host binding.
    pub resource: String,
    pub issuers: Vec<ResourceServerIssuerOptions>,
    pub required_scopes: Vec<String>,
    pub resource_name: String,
    /// Keyed audit-reference namespace for the authenticated principal.
    pub principal_audit_namespace: String,
    /// Keyed audit-reference namespace for the calling client.
    pub client_audit_namespace: String,
}

impl ResourceServerOptions {
    /// Validates resource admission settings for production without
    /// constructing a verifier, acquiring credentials, or opening a socket.
    pub fn validate(&self) -> Result<(), ResourceServerError> {
        self.validate_with_posture(registry_platform_config::Posture::Production)
    }

    /// Validates resource admission settings under the declared posture.
    pub fn validate_with_posture(
        &self,
        posture: registry_platform_config::Posture,
    ) -> Result<(), ResourceServerError> {
        validate_options(self, posture)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TokenBucketOptions {
    pub requests_per_minute: u32,
    pub burst: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RateLimitOptions {
    pub per_principal: TokenBucketOptions,
    pub per_client: TokenBucketOptions,
}

/// Authenticated caller attached by the edge middleware.
///
/// Its fields are private. Providers can inspect the verified identity and
/// pseudonymous context, while the delegation implementation inside this crate
/// alone can read the inbound token.
pub struct VerifiedCaller {
    issuer: String,
    subject: String,
    token: Zeroizing<String>,
    expires_at: i64,
    principal_pseudonym: String,
    client_pseudonym: String,
}

impl VerifiedCaller {
    #[must_use]
    pub const fn context(&self) -> CallerContext<'_> {
        CallerContext { caller: self }
    }

    /// Returns the verified issuer and subject without exposing the bearer.
    ///
    /// Product providers use this identity to preserve existing owner and
    /// idempotency bindings. It must not be serialized into logs or responses.
    #[must_use]
    pub const fn identity(&self) -> VerifiedIdentity<'_> {
        VerifiedIdentity { caller: self }
    }

    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    pub(crate) fn subject(&self) -> &str {
        &self.subject
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    pub(crate) const fn expires_at(&self) -> i64 {
        self.expires_at
    }

    pub(crate) fn principal_pseudonym(&self) -> &str {
        &self.principal_pseudonym
    }

    pub(crate) fn client_pseudonym(&self) -> &str {
        &self.client_pseudonym
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn for_test(
        issuer: &str,
        subject: &str,
        _client: &str,
        token: &str,
        expires_at: i64,
        principal_pseudonym: &str,
        client_pseudonym: &str,
    ) -> Self {
        Self {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            token: Zeroizing::new(token.to_owned()),
            expires_at,
            principal_pseudonym: principal_pseudonym.to_owned(),
            client_pseudonym: client_pseudonym.to_owned(),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_internal(
        issuer: &str,
        subject: &str,
        client: &str,
        token: &str,
        expires_at: i64,
        principal_pseudonym: &str,
        client_pseudonym: &str,
    ) -> Self {
        Self::for_test(
            issuer,
            subject,
            client,
            token,
            expires_at,
            principal_pseudonym,
            client_pseudonym,
        )
    }
}

impl fmt::Debug for VerifiedCaller {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedCaller")
            .field("principal", &self.principal_pseudonym)
            .field("client", &self.client_pseudonym)
            .finish_non_exhaustive()
    }
}

/// Read-only identity claims from the verified inbound access token.
#[derive(Clone, Copy)]
pub struct VerifiedIdentity<'a> {
    caller: &'a VerifiedCaller,
}

impl VerifiedIdentity<'_> {
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.caller.issuer
    }

    #[must_use]
    pub fn subject(&self) -> &str {
        &self.caller.subject
    }
}

impl fmt::Debug for VerifiedIdentity<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("VerifiedIdentity")
            .finish_non_exhaustive()
    }
}

/// Public, non-identifying provider view of a verified caller.
#[derive(Clone, Copy, Debug)]
pub struct CallerContext<'a> {
    caller: &'a VerifiedCaller,
}

impl CallerContext<'_> {
    #[must_use]
    pub fn principal_pseudonym(&self) -> &str {
        &self.caller.principal_pseudonym
    }

    #[must_use]
    pub fn client_pseudonym(&self) -> &str {
        &self.caller.client_pseudonym
    }
}

/// What the edge answers, and for the answers that carry a check, the check
/// that failed. The check is operator-side only in production and reaches a
/// development refusal body through the shared refusal-detail layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Refusal {
    Missing(FailedCheck),
    InvalidToken {
        check: FailedCheck,
        remedy: Option<&'static str>,
    },
    DevelopmentAssertion,
    InsufficientScope {
        scope_claim: String,
    },
    KeySource,
    RateLimited {
        retry_after_seconds: u64,
    },
    Unavailable,
}

impl Refusal {
    const fn invalid_token(check: FailedCheck) -> Self {
        Self::InvalidToken {
            check,
            remedy: None,
        }
    }
}

pub struct ResourceServer {
    issuers: IssuerSet,
    peer_policy: PeerPolicy,
    scope_claims: BTreeMap<String, String>,
    required_scopes: Vec<String>,
    hasher: AuditKeyHasher,
    principal_namespace: String,
    client_namespace: String,
    per_principal: TokenBucketLimiter,
    per_client: TokenBucketLimiter,
    challenge: String,
    scope_challenge: String,
    metadata: Value,
    refusals: Arc<RefusalRecorder>,
    /// When the gateway last logged that it could not admit a request, and
    /// how many requests failed the same way since.
    admit_fault_logged: Mutex<AdmitFaultLog>,
}

#[derive(Default)]
struct AdmitFaultLog {
    logged: Option<Instant>,
    suppressed: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ResourceServerError {
    #[error("the protected resource URL is not usable")]
    Resource,
    #[error("the issuer URL is not usable")]
    Issuer,
    #[error("two issuer entries name one issuer")]
    DuplicateIssuer,
    #[error("the resource-server options are incomplete")]
    Options,
    #[error("the {0} rate limit is not usable")]
    RateLimit(&'static str),
    #[error("the refusal recorder is not usable")]
    Recorder,
}

impl ResourceServer {
    /// The production resource server: [`Self::new_with_posture`] with
    /// [`registry_platform_config::Posture::Production`].
    pub fn new(
        options: &ResourceServerOptions,
        entries: Vec<IssuerEntry>,
        hasher: AuditKeyHasher,
        limits: RateLimitOptions,
    ) -> Result<Self, ResourceServerError> {
        Self::new_with_posture(
            options,
            entries,
            hasher,
            limits,
            registry_platform_config::Posture::Production,
        )
    }

    pub fn new_with_posture(
        options: &ResourceServerOptions,
        entries: Vec<IssuerEntry>,
        hasher: AuditKeyHasher,
        limits: RateLimitOptions,
        posture: registry_platform_config::Posture,
    ) -> Result<Self, ResourceServerError> {
        options.validate_with_posture(posture)?;
        let peer_policy = match posture {
            registry_platform_config::Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
            registry_platform_config::Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
        };
        Self::build(options, entries, hasher, limits, peer_policy)
    }

    fn build(
        options: &ResourceServerOptions,
        entries: Vec<IssuerEntry>,
        hasher: AuditKeyHasher,
        limits: RateLimitOptions,
        peer_policy: PeerPolicy,
    ) -> Result<Self, ResourceServerError> {
        let resource = Url::parse(&options.resource).map_err(|_| ResourceServerError::Resource)?;
        let metadata_url = metadata_url(&resource).ok_or(ResourceServerError::Resource)?;
        if entries.len() != options.issuers.len() {
            return Err(ResourceServerError::Options);
        }
        let issuers = IssuerSet::new(entries, ClaimNames::default())
            .map_err(|error| match error {
                IssuerSetError::DuplicateIss { .. } => ResourceServerError::DuplicateIssuer,
                IssuerSetError::Empty | IssuerSetError::InvalidClaimNames => {
                    ResourceServerError::Issuer
                }
            })?
            .with_peer_policy(peer_policy);
        let options_by_id: BTreeMap<&str, &ResourceServerIssuerOptions> = options
            .issuers
            .iter()
            .map(|issuer| (issuer.id.as_str(), issuer))
            .collect();
        let mut seen_entry_ids = HashSet::with_capacity(options.issuers.len());
        for entry in issuers.entries() {
            if !seen_entry_ids.insert(&*entry.id) {
                return Err(ResourceServerError::Options);
            }
            let Some(option) = options_by_id.get(&*entry.id) else {
                return Err(ResourceServerError::Options);
            };
            if !entry_matches_options(entry, option) {
                return Err(ResourceServerError::Options);
            }
        }
        let scope_claims: BTreeMap<String, String> = options
            .issuers
            .iter()
            .map(|issuer| (issuer.id.clone(), issuer.scope_claim.clone()))
            .collect();
        let authorization_servers: Vec<&str> = issuers
            .entries()
            .map(|entry| entry.verifier().issuer())
            .collect();
        let challenge = format!("Bearer resource_metadata=\"{metadata_url}\"");
        let scope_challenge = format!(
            "Bearer error=\"insufficient_scope\", scope=\"{}\", resource_metadata=\"{metadata_url}\"",
            options.required_scopes.join(" ")
        );
        let per_principal = limiter(limits.per_principal)
            .map_err(|_| ResourceServerError::RateLimit("perPrincipal"))?;
        let per_client =
            limiter(limits.per_client).map_err(|_| ResourceServerError::RateLimit("perClient"))?;
        let refusals =
            Arc::new(RefusalRecorder::new("mcp_edge").map_err(|_| ResourceServerError::Recorder)?);
        let metadata = json!({
            "resource": options.resource.as_str(),
            "authorization_servers": authorization_servers,
            "bearer_methods_supported": ["header"],
            "scopes_supported": &options.required_scopes,
            "resource_name": options.resource_name.as_str(),
        });
        Ok(Self {
            issuers,
            peer_policy,
            scope_claims,
            required_scopes: options.required_scopes.clone(),
            hasher,
            principal_namespace: options.principal_audit_namespace.clone(),
            client_namespace: options.client_audit_namespace.clone(),
            per_principal,
            per_client,
            challenge,
            scope_challenge,
            metadata,
            refusals,
            admit_fault_logged: Mutex::new(AdmitFaultLog::default()),
        })
    }

    /// Counts every refusal by the check that failed. The edge has no metrics
    /// listener, so the counter is read in tests and the log line is the
    /// operator's signal.
    pub(crate) const fn refusal_recorder(&self) -> &Arc<RefusalRecorder> {
        &self.refusals
    }

    #[cfg(test)]
    pub(crate) const fn issuer_set(&self) -> &IssuerSet {
        &self.issuers
    }

    #[must_use]
    pub const fn metadata(&self) -> &Value {
        &self.metadata
    }

    #[cfg(test)]
    pub(crate) fn caller_for_test(
        &self,
        verified: &registry_platform_oidc::VerifiedCaller,
        token: &str,
    ) -> Result<VerifiedCaller, Refusal> {
        self.caller(verified, token)
    }

    async fn authenticate(&self, headers: &HeaderMap) -> Result<VerifiedCaller, Refusal> {
        let token = bearer_token(headers)?;
        let verified = self.issuers.verify(token).await.map_err(caller_refusal)?;
        let caller = self.caller(&verified, token)?;
        admit(&self.per_principal, caller.principal_pseudonym()).await?;
        admit(&self.per_client, caller.client_pseudonym()).await?;
        Ok(caller)
    }

    fn caller(
        &self,
        verified: &registry_platform_oidc::VerifiedCaller,
        token: &str,
    ) -> Result<VerifiedCaller, Refusal> {
        if refuses_development_assertion(&verified.token, self.peer_policy) {
            return Err(Refusal::DevelopmentAssertion);
        }
        // The edge never reads `verified.kind`: it passes the verified token
        // on and the downstream service resolves the kind.
        let claims = &verified.token.claims;
        if claims.extra.contains_key("act") || claims.extra.contains_key("may_act") {
            return Err(Refusal::invalid_token(FailedCheck::Delegation));
        }
        let issuer = claims
            .iss
            .as_deref()
            .filter(|issuer| !issuer.is_empty())
            .ok_or_else(|| Refusal::invalid_token(FailedCheck::TokenClaims))?;
        let subject = claims
            .sub
            .as_deref()
            .filter(|subject| !subject.is_empty())
            .ok_or_else(|| Refusal::invalid_token(FailedCheck::TokenClaims))?;
        let client = verified
            .token
            .matched_client_id()
            .ok()
            .flatten()
            .ok_or_else(|| Refusal::invalid_token(FailedCheck::TokenClient))?;
        let expires_at = claims
            .exp
            .ok_or_else(|| Refusal::invalid_token(FailedCheck::TokenClaims))?;
        let present: HashSet<&str> = verified.token.scopes.iter().map(String::as_str).collect();
        if !self
            .required_scopes
            .iter()
            .all(|scope| present.contains(scope.as_str()))
        {
            let scope_claim = self
                .scope_claims
                .get(&*verified.issuer_id)
                .cloned()
                .unwrap_or_else(|| "scope".to_owned());
            return Err(Refusal::InsufficientScope { scope_claim });
        }
        Ok(VerifiedCaller {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            token: Zeroizing::new(token.to_owned()),
            expires_at,
            principal_pseudonym: self.pseudonym(&self.principal_namespace, issuer, subject)?,
            client_pseudonym: self.pseudonym(&self.client_namespace, issuer, client)?,
        })
    }

    fn pseudonym(&self, namespace: &str, issuer: &str, value: &str) -> Result<String, Refusal> {
        self.hasher
            .audit_reference_hash(namespace, "", &json!([issuer, value]).to_string())
            .map_err(|_| Refusal::Unavailable)
    }

    /// Counts and logs the refusal, then builds its answer.
    pub(crate) fn refuse(&self, refusal: Refusal) -> Response {
        let note = refusal.note();
        match note {
            Some(note) => {
                let declared = match &refusal {
                    Refusal::InsufficientScope { scope_claim } => Some(
                        DeclaredScope::new(scope_claim)
                            .with_required_scope(self.required_scopes.join(" ")),
                    ),
                    _ => None,
                };
                record_refusal!(self.refusals, note, declared = declared.as_ref());
            }
            // The gateway could not derive a pseudonym or run its limiter.
            // That is a fault of this service, not a check a caller failed.
            None => {
                if let Some(suppressed) = self.admit_fault_due(Instant::now()) {
                    tracing::error!(suppressed, "the gateway could not admit a request");
                }
            }
        }
        let mut response = self.refusal_response(&refusal);
        if let Some(note) = note {
            response.extensions_mut().insert(note);
        }
        response
    }

    /// `Some` at most once per `ADMIT_FAULT_LOG_WINDOW`, so a limiter that has
    /// reached its capacity cannot write a line for every request. The value
    /// is how many requests failed the same way since the last line.
    fn admit_fault_due(&self, now: Instant) -> Option<u64> {
        let mut log = self
            .admit_fault_logged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if log
            .logged
            .is_some_and(|logged| now.saturating_duration_since(logged) < ADMIT_FAULT_LOG_WINDOW)
        {
            log.suppressed = log.suppressed.saturating_add(1);
            return None;
        }
        log.logged = Some(now);
        Some(std::mem::take(&mut log.suppressed))
    }

    fn refusal_response(&self, refusal: &Refusal) -> Response {
        let (status, challenge) = match refusal {
            Refusal::DevelopmentAssertion => (
                StatusCode::UNAUTHORIZED,
                Some(
                    self.challenge
                        .replacen("Bearer ", "Bearer error=\"invalid_token\", ", 1),
                ),
            ),
            Refusal::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, None),
            Refusal::Missing(check) => (
                refusal_status_for_check(*check),
                Some(self.challenge.clone()),
            ),
            Refusal::InvalidToken { check, .. } => {
                let status = refusal_status_for_check(*check);
                let challenge = (status == StatusCode::UNAUTHORIZED).then(|| {
                    self.challenge
                        .replacen("Bearer ", "Bearer error=\"invalid_token\", ", 1)
                });
                (status, challenge)
            }
            Refusal::InsufficientScope { .. } => (
                refusal_status_for_check(FailedCheck::Scope),
                Some(self.scope_challenge.clone()),
            ),
            Refusal::KeySource => (
                refusal_status_for_check(FailedCheck::KeySourceUnavailable),
                None,
            ),
            Refusal::RateLimited { .. } => (refusal_status_for_check(FailedCheck::RateLimit), None),
        };
        let mut response = problem(status, refusal.code(), refusal.detail());
        let headers = response.headers_mut();
        if let Some(challenge) = challenge.and_then(|value| HeaderValue::from_str(&value).ok()) {
            headers.insert(header::WWW_AUTHENTICATE, challenge);
        }
        if let Refusal::RateLimited {
            retry_after_seconds,
        } = *refusal
        {
            headers.insert(header::RETRY_AFTER, HeaderValue::from(retry_after_seconds));
        }
        response
    }
}

fn caller_refusal(refusal: registry_platform_oidc::CallerRefusal) -> Refusal {
    if matches!(
        refusal.error,
        registry_platform_oidc::OidcError::DevelopmentAssertion
    ) {
        return Refusal::DevelopmentAssertion;
    }
    let check = refusal.failed_check();
    if check.class() == RefusalClass::Unavailable {
        return Refusal::KeySource;
    }
    Refusal::InvalidToken {
        check,
        remedy: refusal.remedy,
    }
}

/// Map any failed check to its HTTP refusal status through the shared
/// [`RefusalClass`], so a new check cannot get a status without a class.
///
/// `HostOrigin` is a Streamable HTTP transport-layer DNS rebinding rejection
/// before bearer authentication and answers `403 Forbidden` without a Bearer
/// challenge.
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
pub(crate) const fn refusal_status_for_check(check: FailedCheck) -> StatusCode {
    if matches!(check, FailedCheck::HostOrigin) {
        return StatusCode::FORBIDDEN;
    }
    match check.class() {
        RefusalClass::Credential => StatusCode::UNAUTHORIZED,
        RefusalClass::Admission => StatusCode::FORBIDDEN,
        RefusalClass::Unavailable => {
            if matches!(check, FailedCheck::RateLimit) {
                StatusCode::TOO_MANY_REQUESTS
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }
}

fn validate_options(
    options: &ResourceServerOptions,
    posture: registry_platform_config::Posture,
) -> Result<(), ResourceServerError> {
    let Ok(resource) = Url::parse(&options.resource) else {
        return Err(ResourceServerError::Resource);
    };
    if !valid_protected_url(&resource, posture) || resource.path() != crate::MCP_PATH {
        return Err(ResourceServerError::Resource);
    }
    if options.issuers.is_empty() {
        return Err(ResourceServerError::Issuer);
    }
    let mut seen_ids = HashSet::new();
    let mut seen_issuers = HashSet::new();
    for entry in &options.issuers {
        let Ok(issuer) = Url::parse(&entry.issuer) else {
            return Err(ResourceServerError::Issuer);
        };
        if (posture == registry_platform_config::Posture::Production
            && (entry.allow_insecure_http || issuer.scheme() != "https"))
            || !valid_issuer_url(&issuer, entry.allow_insecure_http)
        {
            return Err(ResourceServerError::Issuer);
        }
        if !seen_issuers.insert(issuer.as_str().to_owned()) {
            return Err(ResourceServerError::DuplicateIssuer);
        }
        if entry.id.is_empty()
            || !seen_ids.insert(entry.id.as_str())
            || entry.audience.is_empty()
            || entry.algorithms.is_empty()
            || entry.allowed_clients.is_empty()
            || entry
                .allowed_clients
                .iter()
                .any(|client| client.is_empty() || client.chars().any(char::is_control))
            || entry.scope_claim.is_empty()
            || RESERVED_SCOPE_CLAIMS.contains(&entry.scope_claim.as_str())
            || (entry.access_token_type == AccessTokenType::Jwt
                && entry.allowed_clients.contains(&entry.audience))
            || entry.maximum_token_lifetime.is_zero()
            || entry.maximum_token_lifetime > MAXIMUM_TOKEN_LIFETIME
        {
            return Err(ResourceServerError::Options);
        }
    }
    if options.required_scopes.is_empty()
        || options.resource_name.is_empty()
        || options.principal_audit_namespace.is_empty()
        || options.client_audit_namespace.is_empty()
    {
        return Err(ResourceServerError::Options);
    }
    Ok(())
}

fn valid_protected_url(url: &Url, posture: registry_platform_config::Posture) -> bool {
    let http_allowed = posture == registry_platform_config::Posture::Development;
    url.host().is_some()
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https" || url.scheme() == "http" && http_allowed)
}

fn valid_issuer_url(url: &Url, allow_insecure_http: bool) -> bool {
    url.host().is_some()
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https"
            || url.scheme() == "http" && (allow_insecure_http || loopback(url)))
}

fn loopback(url: &Url) -> bool {
    url.host_str()
        .is_some_and(|host| loopback_host(host).is_some())
}

fn limiter(options: TokenBucketOptions) -> Result<TokenBucketLimiter, TokenBucketError> {
    TokenBucketLimiter::new(TokenBucketConfig {
        requests_per_minute: options.requests_per_minute,
        burst: options.burst,
    })
}

impl Refusal {
    /// The operator-side refusal note (check and optional setting remedy), or
    /// `None` for a fault of this service.
    #[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
    fn note(&self) -> Option<RefusalNote> {
        match self {
            Self::Missing(check) => Some(RefusalNote::new(*check)),
            Self::InvalidToken { check, remedy } => {
                let mut note = RefusalNote::new(*check);
                if let Some(remedy) = remedy {
                    note = note.with_remedy(remedy);
                }
                Some(note)
            }
            Self::DevelopmentAssertion => Some(RefusalNote::new(FailedCheck::TaskGrantClaims)),
            Self::InsufficientScope { .. } => Some(RefusalNote::new(FailedCheck::Scope)),
            Self::KeySource => Some(RefusalNote::new(FailedCheck::KeySourceUnavailable)),
            Self::RateLimited { .. } => Some(RefusalNote::new(FailedCheck::RateLimit)),
            Self::Unavailable => None,
        }
    }

    const fn code(&self) -> &'static str {
        match self {
            Self::Missing(_) => "unauthorized",
            Self::InvalidToken { check, .. } => match check.class() {
                RefusalClass::Credential => "invalid-token",
                RefusalClass::Admission => "forbidden",
                RefusalClass::Unavailable => {
                    if matches!(check, FailedCheck::RateLimit) {
                        "rate-limited"
                    } else {
                        "temporarily-unavailable"
                    }
                }
            },
            Self::DevelopmentAssertion => DEVELOPMENT_ASSERTION_CODE,
            Self::InsufficientScope { .. } => "insufficient-scope",
            Self::KeySource | Self::Unavailable => "temporarily-unavailable",
            Self::RateLimited { .. } => "rate-limited",
        }
    }

    const fn detail(&self) -> &'static str {
        match self {
            Self::Missing(_) => "A bearer access token is required.",
            Self::InvalidToken { check, .. } => match check.class() {
                RefusalClass::Credential => "The access token is not valid for this resource.",
                RefusalClass::Admission => "The caller is not authorized for this resource.",
                RefusalClass::Unavailable => {
                    if matches!(check, FailedCheck::RateLimit) {
                        "Too many requests; retry after the indicated delay."
                    } else {
                        "The gateway cannot verify the request right now."
                    }
                }
            },
            Self::DevelopmentAssertion => {
                "A production gateway refuses assertions issued in development."
            }
            Self::InsufficientScope { .. } => "The access token lacks a required scope.",
            Self::KeySource | Self::Unavailable => {
                "The gateway cannot verify the request right now."
            }
            Self::RateLimited { .. } => "Too many requests; retry after the indicated delay.",
        }
    }
}

pub(crate) async fn require_caller(
    State(server): State<Arc<ResourceServer>>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    match server.authenticate(request.headers()).await {
        Ok(caller) => {
            request.headers_mut().remove(header::AUTHORIZATION);
            request.extensions_mut().insert(Arc::new(caller));
            next.run(request).await
        }
        Err(refusal) => server.refuse(refusal),
    }
}

async fn admit(limiter: &TokenBucketLimiter, key: &str) -> Result<(), Refusal> {
    match limiter.check(key, 1).await {
        Ok(()) => Ok(()),
        Err(TokenBucketError::Exceeded { retry_after }) => Err(Refusal::RateLimited {
            retry_after_seconds: retry_after_seconds(retry_after),
        }),
        Err(
            TokenBucketError::Configuration
            | TokenBucketError::Capacity
            | TokenBucketError::CostExceedsBurst,
        ) => Err(Refusal::Unavailable),
    }
}

pub(crate) fn retry_after_seconds(retry_after: Duration) -> u64 {
    (retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0)).max(1)
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, Refusal> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values
        .next()
        .ok_or(Refusal::Missing(FailedCheck::CredentialMissing))?;
    if values.next().is_some() {
        return Err(Refusal::invalid_token(FailedCheck::CredentialMalformed));
    }
    let value = value
        .to_str()
        .map_err(|_| Refusal::invalid_token(FailedCheck::CredentialMalformed))?;
    parse_bearer_token(value).map_err(bearer_parse_refusal)
}

#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
const fn bearer_parse_refusal(error: BearerParseError) -> Refusal {
    let check = error.failed_check();
    match error.challenge_class() {
        BearerChallengeClass::BearerRequired => Refusal::Missing(check),
        BearerChallengeClass::InvalidToken => Refusal::invalid_token(check),
    }
}

#[must_use]
pub fn metadata_url(resource: &Url) -> Option<Url> {
    let mut url = resource.clone();
    let path = resource.path().trim_end_matches('/');
    url.set_path(&format!("{METADATA_PREFIX}{path}"));
    url.set_query(None);
    url.set_fragment(None);
    Some(url)
}

/// Build one [`IssuerEntry`] from its options and key fetcher.
#[must_use]
pub fn issuer_entry(
    options: &ResourceServerIssuerOptions,
    fetcher: Arc<JwksFetcher>,
) -> IssuerEntry {
    let verifier = TokenVerifier::new(verifier_config(options), fetcher);
    IssuerEntry::new(options.id.clone(), verifier, options.declared_kinds.clone())
}

fn entry_matches_options(entry: &IssuerEntry, options: &ResourceServerIssuerOptions) -> bool {
    let expected = verifier_config(options);
    let actual = entry.verifier().config();
    actual.issuer == expected.issuer
        && actual.audiences == expected.audiences
        && actual.allowed_algorithms == expected.allowed_algorithms
        && actual.allowed_typ == expected.allowed_typ
        && actual.scope_claim == expected.scope_claim
        && actual.allowed_clients == expected.allowed_clients
        && actual.max_token_lifetime == expected.max_token_lifetime
        && entry.declared_kinds() == &options.declared_kinds
}

fn verifier_config(options: &ResourceServerIssuerOptions) -> TokenVerifierConfig {
    TokenVerifierConfig::access_token_profile(
        options.issuer.clone(),
        vec![options.audience.clone()],
        options
            .algorithms
            .iter()
            .map(|algorithm| algorithm.to_jsonwebtoken())
            .collect(),
        access_token_types(options.access_token_type),
    )
    .with_scope_claim(options.scope_claim.clone())
    .with_allowed_clients(options.allowed_clients.clone())
    .with_max_token_lifetime(Some(options.maximum_token_lifetime))
}

#[cfg(test)]
mod issuer_set_tests;
#[cfg(test)]
mod refusal_tests;

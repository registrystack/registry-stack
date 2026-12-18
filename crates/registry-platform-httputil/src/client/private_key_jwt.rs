//! Token acquisition with a signed client assertion.
//!
//! This is the OAuth 2.0 `client_credentials` grant with the `private_key_jwt`
//! client authentication method of RFC 7523 section 2.2: the client proves who it
//! is by signing a short-lived assertion with a key only it holds, so no shared
//! secret ever leaves the process or sits in a deployment's configuration.
//!
//! It is plain OAuth. Nothing here knows which authorization server it is talking
//! to, and the provider carries no claim, route, or vocabulary belonging to any
//! particular issuer. The request body carries `grant_type`, `client_id`,
//! `client_assertion_type`, and `client_assertion`, plus the optional
//! RFC 8707 `resource` indicator and RFC 6749 `scope` string of
//! [`PrivateKeyJwtConfig`]. The resource and scopes are fixed configuration of
//! the provider, not per-request arguments: one provider instance holds exactly
//! one client, resource, and scope set, so its cache can never hand one
//! configuration's credential to another.
//!
//! The assertion itself is built by
//! [`registry_platform_authcommon::client_assertion`]. This module owns the
//! token request that presents it and the credential it is exchanged for.
//!
//! # What is cached, and for how long
//!
//! An access token is reused until it has less life left than the refresh margin,
//! at which point the next caller acquires a replacement. The margin exists
//! because a credential that is valid when the request is built may have expired
//! by the time the deployment reads it. A server that states no lifetime has given
//! nothing to cache against, so each request acquires its own credential. The
//! deadline is measured against a reading that only moves forward, so correcting
//! the host clock cannot extend how long a credential is presented for.

use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::FetchUrlPolicy;
use async_trait::async_trait;
use chrono::Utc;
use registry_platform_authcommon::client_assertion::{
    sign_client_assertion, ClientAssertionError, ClientAssertionRequest,
    CLIENT_ASSERTION_ALGORITHMS,
};
use registry_platform_crypto::PrivateJwk;
use serde::{Deserialize, Deserializer};
use tokio::sync::{Mutex, RwLock};
use url::Url;
use zeroize::Zeroizing;

use super::{
    outbound::{self, base_url_without_userinfo, OutboundOptions},
    token::{unverified_jwt_claims, BearerToken, TokenError, TokenProvider},
    token_endpoint::{self, Transport, WipedString},
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_REQUEST_TIMEOUT,
};

/// How long an assertion is good for by default, and the longest one this
/// provider will sign.
///
/// Both bound the assertion rather than the token request it is presented on,
/// so they belong to the builder. They are re-exported because an integrator
/// configuring this provider is the one who has to stay inside them.
pub use registry_platform_authcommon::client_assertion::{
    DEFAULT_ASSERTION_LIFETIME_SECONDS, MAXIMUM_ASSERTION_LIFETIME_SECONDS,
};

/// What the constructor signs to prove the client key can sign at all.
///
/// It carries a space and no `.`, so it cannot be read as the
/// `base64url(header).base64url(claims)` a client assertion is signed over. The
/// signature is discarded, and could not stand in for one even if it were not.
const CLIENT_KEY_PROBE: &[u8] = b"registry-platform-httputil client key usability probe";

/// How much of an access token's remaining life is treated as already spent.
pub const DEFAULT_REFRESH_MARGIN_SECONDS: i64 = 30;

/// The grant this provider asks for. The client authenticates as itself, on its
/// own behalf, which is the closed grant this provider supports.
const GRANT_TYPE: &str = "client_credentials";
pub(super) const AUTHORIZATION_CODE_GRANT_TYPE: &str = "authorization_code";
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_SUBJECT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// The RFC 8693 section 3 type of the token presented as `subject_token`.
///
/// A signed assertion, or an access or ID token the host has already verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubjectTokenType {
    /// `urn:ietf:params:oauth:token-type:jwt`
    Jwt,
    /// `urn:ietf:params:oauth:token-type:access_token`
    AccessToken,
    /// `urn:ietf:params:oauth:token-type:id_token`
    IdToken,
}

impl SubjectTokenType {
    /// The registered token type identifier sent as `subject_token_type`.
    #[must_use]
    pub fn as_urn(&self) -> &'static str {
        match self {
            Self::Jwt => JWT_SUBJECT_TOKEN_TYPE,
            Self::AccessToken => ACCESS_TOKEN_TYPE,
            Self::IdToken => "urn:ietf:params:oauth:token-type:id_token",
        }
    }
}

/// The grant one token request asks for.
enum Grant<'a> {
    ClientCredentials,
    Exchange(ExchangeGrant<'a>),
    AuthorizationCode(AuthorizationCodeGrant<'a>),
}

/// The authorization-code members of one token request (RFC 6749 section
/// 4.1.3, with the RFC 7636 section 4.5 verifier).
struct AuthorizationCodeGrant<'a> {
    code: &'a str,
    redirect_uri: &'a Url,
    code_verifier: &'a str,
}

/// The one-shot response to an ID token exchange.
#[derive(Debug)]
pub struct ExchangedIdToken {
    pub access_token: BearerToken,
    /// Monotonic deadline from the bounded response lifetime.
    pub expires_at: Option<Instant>,
    /// Seconds stated by the issuer, before any lifetime clamp.
    pub expires_in: Option<i64>,
    /// Validated scope tokens stated in the token response `scope` parameter,
    /// when the issuer included one.
    pub granted_scopes: Option<Vec<String>>,
}

/// What an authorization code was redeemed for: the signed-in user's access
/// token, when it stops being worth presenting, and the OpenID Connect ID token
/// when the issuer returned one.
///
/// The ID token is returned unverified. A caller that relies on it verifies it
/// (issuer, audience, nonce, expiry) before reading any claim.
pub struct RedeemedAuthorizationCode {
    access_token: BearerToken,
    expires_at: Option<Instant>,
    id_token: Option<Zeroizing<String>>,
}

impl RedeemedAuthorizationCode {
    #[must_use]
    pub fn access_token(&self) -> &BearerToken {
        &self.access_token
    }

    /// Hand the access token to a caller that keeps it for the signed-in
    /// user's session. The token is moved, never copied, so it stays in one
    /// zeroizing owner.
    #[must_use]
    pub fn into_access_token(self) -> BearerToken {
        self.access_token
    }

    /// A monotonic deadline from the issuer's stated `expires_in`, clamped to
    /// [`MAXIMUM_CACHED_TOKEN_LIFETIME_SECONDS`](super::MAXIMUM_CACHED_TOKEN_LIFETIME_SECONDS). `None` when the issuer
    /// stated no usable lifetime.
    #[must_use]
    pub fn expires_at(&self) -> Option<Instant> {
        self.expires_at
    }

    /// The unverified ID token, if the issuer returned one.
    #[must_use]
    pub fn id_token(&self) -> Option<&str> {
        self.id_token.as_ref().map(|token| token.as_str())
    }
}

impl fmt::Debug for RedeemedAuthorizationCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedeemedAuthorizationCode")
            .field("expires_at", &self.expires_at)
            .field("has_id_token", &self.id_token.is_some())
            .finish_non_exhaustive()
    }
}

/// The token-exchange members of one token request.
struct ExchangeGrant<'a> {
    subject_token: &'a str,
    subject_token_type: SubjectTokenType,
    /// The client's own access token, sent as `actor_token` with the
    /// access-token type.
    actor_token: Option<&'a BearerToken>,
}

/// The client authentication method of RFC 7523 section 2.2.
const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Longest individual scope this provider will request, and the most scopes it
/// will request at once.
///
/// The per-token bound is the one the stack's client registries already hold
/// (a 1..=256 byte RFC 6749 scope-token); the count bound keeps one
/// configuration's canonical `scope` value inside the form-encoding budget
/// below on its own.
pub const MAXIMUM_REQUESTED_SCOPE_BYTES: usize = 256;
pub const MAXIMUM_REQUESTED_SCOPES: usize = 32;

/// Longest canonical `scope` value this provider will send, and longest
/// response `scope` value it will read.
///
/// `MAXIMUM_REQUESTED_SCOPES` tokens of `MAXIMUM_REQUESTED_SCOPE_BYTES` bytes
/// plus separators bound the sent value at 8_288 bytes; the tighter budget
/// here keeps the encoded form parameter inside ordinary transport limits
/// while leaving room for a server that answers with the granted superset.
pub const MAXIMUM_SCOPE_PARAMETER_BYTES: usize = 4 * 1024;

/// Longest RFC 8707 resource indicator this provider will send.
const MAXIMUM_RESOURCE_URI_BYTES: usize = 4 * 1024;

/// Validate the caller's original URI bytes before a parser can trim or encode
/// them into a different identifier. Percent escapes must be complete.
fn valid_resource_uri_bytes(resource: &str) -> bool {
    let bytes = resource.as_bytes();
    if bytes.is_empty() || bytes.len() > MAXIMUM_RESOURCE_URI_BYTES {
        return false;
    }
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        if !byte.is_ascii_alphanumeric() && !b"-._~:/?[]@!$&'()*+,;=".contains(&byte) {
            return false;
        }
        index += 1;
    }
    true
}

/// Whether `resource` is one bounded RFC 8707 absolute URI, represented in
/// exact ASCII URI bytes with no fragment or userinfo.
///
/// This checks the original string before URL parsing can trim whitespace or
/// percent-encode raw Unicode. It is suitable for configuration preflight as
/// well as [`PrivateKeyJwt`] construction.
pub fn valid_resource_uri(resource: &str) -> bool {
    if !valid_resource_uri_bytes(resource) {
        return false;
    }
    Url::parse(resource).is_ok_and(|parsed| {
        !parsed.scheme().is_empty()
            && parsed.fragment().is_none()
            && parsed.username().is_empty()
            && parsed.password().is_none()
    })
}

/// One RFC 6749 scope-token: at least one byte, and only the bytes the
/// grammar's `scope-token` production allows.
pub fn valid_scope_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
        })
}

/// Validate the exact scope list accepted by [`PrivateKeyJwt`] without keys or I/O.
/// The list must be nonempty, unique and within the provider's token and wire bounds.
pub fn validate_requested_scopes(scopes: &[String]) -> Result<(), TokenError> {
    let refuse = |reason| TokenError::Configuration { reason };
    if scopes.is_empty() {
        return Err(refuse("the requested scopes must state at least one scope"));
    }
    if scopes.len() > MAXIMUM_REQUESTED_SCOPES {
        return Err(refuse("the requested scopes must be at most 32 values"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for value in scopes {
        if value.len() > MAXIMUM_REQUESTED_SCOPE_BYTES || !valid_scope_token(value) {
            return Err(refuse(
                "the requested scopes must be 1..=256 byte RFC 6749 scope-tokens",
            ));
        }
        if !seen.insert(value.as_str()) {
            return Err(refuse("the requested scopes must not repeat a value"));
        }
    }
    if scopes.join(" ").len() > MAXIMUM_SCOPE_PARAMETER_BYTES {
        return Err(refuse("the requested scopes must encode within 4096 bytes"));
    }
    Ok(())
}

/// Split a scope string as RFC 6749 defines it: one or more scope-tokens
/// separated by exactly one space each. A leading or trailing space, a doubled
/// space, or a byte outside the `scope-token` set is a value no
/// conformance-checking server would have sent or accepted, so it is refused
/// rather than guessed at. An empty string is outside the grammar too, but
/// Keycloak states it for a grant whose client scopes are all kept out of the
/// token scope, so it is read as granting no scope: any requested scope is
/// then refused as narrowed.
fn split_scope_string(value: &str) -> Result<Vec<&str>, ()> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    if value.len() > MAXIMUM_SCOPE_PARAMETER_BYTES {
        return Err(());
    }
    let tokens: Vec<&str> = value.split(' ').collect();
    if tokens.iter().any(|token| !valid_scope_token(token)) {
        return Err(());
    }
    Ok(tokens)
}

/// Parse an issuer's standard scope claim as an OAuth scope string (bounded by
/// [`MAXIMUM_SCOPE_PARAMETER_BYTES`]) or an array of scope tokens. Any
/// malformed member makes the whole claim unusable.
pub fn scope_claim_tokens(claim: &serde_json::Value) -> Option<Vec<&str>> {
    match claim {
        serde_json::Value::String(value) => split_scope_string(value).ok(),
        serde_json::Value::Array(values) => values
            .iter()
            .map(|value| value.as_str().filter(|token| valid_scope_token(token)))
            .collect(),
        _ => None,
    }
}

type ReportMissingScopes = dyn Fn(&[&str]) + Send + Sync;

/// The two readings the provider reasons about.
///
/// They are separate because they answer different questions. An assertion claim
/// is a wall-clock time the authorization server checks against its own clock,
/// so nothing else will do there. A cache deadline is only ever compared against
/// a later reading of the same clock, and a wall-clock one would move whenever
/// the host clock is corrected. Both come from one source a test can drive,
/// rather than from readings of the host taken wherever they are needed.
pub(crate) trait Clock: Send + Sync {
    fn unix_seconds(&self) -> i64;

    /// A reading that only ever moves forward, however the host clock is set.
    fn monotonic(&self) -> Instant;
}

/// The host clock.
struct SystemClock;

impl Clock for SystemClock {
    fn unix_seconds(&self) -> i64 {
        Utc::now().timestamp()
    }

    fn monotonic(&self) -> Instant {
        Instant::now()
    }
}

/// What an integrator decides before the provider can authenticate.
pub struct PrivateKeyJwtConfig {
    token_endpoint: Url,
    client_id: String,
    client_key: PrivateJwk,
    audience: Option<String>,
    resource: Option<String>,
    scopes: Option<Vec<String>>,
    client_credentials_scope_check: Option<Box<ReportMissingScopes>>,
    assertion_lifetime_seconds: i64,
    refresh_margin_seconds: i64,
    request_timeout: Duration,
    connect_timeout: Duration,
    user_agent: Option<String>,
    trusted_root_certificates: Option<Zeroizing<Vec<u8>>>,
    fetch_url_policy: Option<FetchUrlPolicy>,
}

impl PrivateKeyJwtConfig {
    /// Check the nonsecret client identity and credential transport fields.
    /// This performs no key import, certificate loading or network access.
    ///
    /// # Errors
    /// Returns the same configuration refusals as provider construction for an
    /// empty client/audience or an unsafe token endpoint.
    pub fn check_identity(
        token_endpoint: &Url,
        client_id: &str,
        audience: &str,
    ) -> Result<(), TokenError> {
        let refuse = |reason: &'static str| TokenError::Configuration { reason };
        if client_id.trim().is_empty() {
            return Err(refuse("the client identifier must not be empty"));
        }
        if audience.trim().is_empty() {
            return Err(refuse("the assertion audience must not be empty"));
        }
        // The assertion authenticates the client, so it is as sensitive in transit
        // as the access token it is exchanged for, and the same transport rule
        // applies to both.
        token_endpoint::check_endpoint(
            token_endpoint,
            "the token endpoint must carry no credentials or fragment",
            "the token endpoint must use HTTPS, or HTTP with a loopback host",
        )?;
        Ok(())
    }

    /// Authenticate as `client_id` at `token_endpoint`, signing with
    /// `client_key`.
    ///
    /// `client_key` may sign with EdDSA, ES256, RS256, ES384, or RS384, and must
    /// carry a key identifier: the identifier is how the authorization server
    /// selects the registered public key to check the assertion against. The
    /// assertion header names whichever of the five the key states, so the
    /// server needs that algorithm among the ones it accepts.
    #[must_use]
    pub fn new(token_endpoint: Url, client_id: impl Into<String>, client_key: PrivateJwk) -> Self {
        Self {
            token_endpoint,
            client_id: client_id.into(),
            client_key,
            audience: None,
            resource: None,
            scopes: None,
            client_credentials_scope_check: None,
            assertion_lifetime_seconds: DEFAULT_ASSERTION_LIFETIME_SECONDS,
            refresh_margin_seconds: DEFAULT_REFRESH_MARGIN_SECONDS,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            user_agent: None,
            trusted_root_certificates: None,
            fetch_url_policy: None,
        }
    }

    /// State the assertion audience: the authorization server's issuer
    /// identifier, exactly as its RFC 8414 metadata publishes it.
    ///
    /// RFC 10070 section 4 makes the issuer identifier the sole audience of a
    /// client assertion and has the server refuse any other value, its token
    /// endpoint included. There is no default, and a provider whose
    /// configuration states none is refused when it is built. An assertion
    /// whose audience the server does not recognize is refused as an
    /// authentication failure, with no indication of which claim was wrong.
    ///
    /// Must not be empty; an empty value is refused when the provider is built
    /// rather than here.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// State the RFC 8707 resource indicator the token is requested for.
    ///
    /// The value is the resource server's registered identifier — what the
    /// issued access token's audience must name back — not a URL the client
    /// fetches. It must be one absolute URI carrying no fragment and no
    /// userinfo; a value that breaks that rule is refused when the provider is
    /// built rather than here.
    ///
    /// The resource is fixed configuration of this provider. A deployment that
    /// must address a second resource server configures a second provider, so
    /// neither provider's cache can substitute the other's credential.
    #[must_use]
    pub fn with_resource(mut self, resource: impl Into<String>) -> Self {
        self.resource = Some(resource.into());
        self
    }

    /// State the scopes the token is requested for, in the order requested.
    ///
    /// Each value must be a nonempty RFC 6749 scope-token of at most
    /// [`MAXIMUM_REQUESTED_SCOPE_BYTES`] bytes, no two may repeat, at most
    /// [`MAXIMUM_REQUESTED_SCOPES`] may be stated, and their canonical
    /// space-delimited encoding must stay within
    /// [`MAXIMUM_SCOPE_PARAMETER_BYTES`]; a set that breaks any of those is
    /// refused when the provider is built rather than here. A requested scope
    /// may narrow the client's registered permission set; it can never widen
    /// it, and this provider does not ask the server to.
    ///
    /// When scopes are configured and the token response states a `scope`, the
    /// provider requires every configured scope to be present in it before the
    /// credential is used or cached.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item: Into<String>>) -> Self {
        self.scopes = Some(scopes.into_iter().map(Into::into).collect());
        self
    }

    /// Also require the issuer-returned client-credentials access token to
    /// contain every configured scope before it can be used or cached.
    ///
    /// A missing or unusable standard JWT scope claim fails the check. The
    /// reporter receives only configured names missing from the response or
    /// claim. Resource servers still verify the token.
    #[must_use]
    pub fn with_client_credentials_scope_check(
        mut self,
        report_missing: impl Fn(&[&str]) + Send + Sync + 'static,
    ) -> Self {
        self.client_credentials_scope_check = Some(Box::new(report_missing));
        self
    }

    /// Must be within `1..=MAXIMUM_ASSERTION_LIFETIME_SECONDS`; an out-of-range
    /// value is refused when the provider is built rather than here.
    #[must_use]
    pub fn with_assertion_lifetime_seconds(mut self, seconds: i64) -> Self {
        self.assertion_lifetime_seconds = seconds;
        self
    }

    /// Treat this much of an access token's remaining life as already spent.
    ///
    /// Must not be negative; a negative value is refused when the provider is
    /// built rather than here.
    #[must_use]
    pub fn with_refresh_margin_seconds(mut self, seconds: i64) -> Self {
        self.refresh_margin_seconds = seconds;
        self
    }

    /// Bound one outbound request to the token endpoint.
    #[must_use]
    pub fn with_attempt_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Trust exactly these PEM-encoded certificate authorities for the token
    /// endpoint's TLS certificate, instead of the platform's own store.
    #[must_use]
    pub fn with_trusted_root_certificates(mut self, pem_bundle: impl Into<Vec<u8>>) -> Self {
        self.trusted_root_certificates = Some(Zeroizing::new(pem_bundle.into()));
        self
    }

    /// Validate and DNS-pin the token endpoint immediately before every POST.
    ///
    /// Existing consumers retain their configured-endpoint behavior unless
    /// they opt in. Discovery-driven clients should always opt in, using
    /// [`FetchUrlPolicy::strict`] unless the endpoint may be on loopback, where
    /// [`FetchUrlPolicy::https_or_loopback`] admits plain HTTP to the loopback class.
    #[must_use]
    pub fn with_fetch_url_policy(mut self, policy: FetchUrlPolicy) -> Self {
        self.fetch_url_policy = Some(policy);
        self
    }
}

impl fmt::Debug for PrivateKeyJwtConfig {
    /// The client key and the pinned certificate material are withheld, as is any
    /// userinfo in the token endpoint. Only the operational choices and the public
    /// identifiers are rendered.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateKeyJwtConfig")
            .field(
                "token_endpoint",
                &base_url_without_userinfo(&self.token_endpoint),
            )
            .field("client_id", &self.client_id)
            .field("audience", &self.audience)
            .field("resource", &self.resource)
            .field("scopes", &self.scopes)
            .field(
                "assertion_lifetime_seconds",
                &self.assertion_lifetime_seconds,
            )
            .field("refresh_margin_seconds", &self.refresh_margin_seconds)
            .field("request_timeout", &self.request_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("user_agent", &self.user_agent)
            .field("uses_dns_pinned_fetch", &self.fetch_url_policy.is_some())
            .finish_non_exhaustive()
    }
}

/// An access token, and the monotonic instant it stops being worth presenting.
struct CachedToken {
    token: BearerToken,
    expires_at: Instant,
}

/// A [`TokenProvider`] that authenticates with a signed assertion and caches what
/// it is issued.
pub struct PrivateKeyJwt {
    http: reqwest::Client,
    token_endpoint: Url,
    client_id: String,
    audience: String,
    resource: Option<String>,
    /// The configured scopes in their canonical space-delimited encoding,
    /// parsed once when the provider is built.
    scope: Option<String>,
    /// The configured scopes as a set, for the response-scope check.
    requested_scopes: Vec<String>,
    client_credentials_scope_check: Option<Box<ReportMissingScopes>>,
    assertion_lifetime_seconds: i64,
    refresh_margin_seconds: i64,
    client_key: PrivateJwk,
    key_id: String,
    fetch_url_policy: Option<FetchUrlPolicy>,
    request_timeout: Duration,
    connect_timeout: Duration,
    user_agent: Option<String>,
    trusted_root_certificates: Option<Zeroizing<Vec<u8>>>,
    clock: Arc<dyn Clock>,
    /// The credential in hand, if it is still worth presenting.
    cached: RwLock<Option<CachedToken>>,
    /// Held for the length of one token request, so concurrent callers wait for
    /// that request instead of opening one each.
    refresh_lock: Mutex<()>,
}

impl PrivateKeyJwt {
    /// The fixed resource indicator and scopes selected for this provider.
    /// Consumers can preflight a narrowly scoped bootstrap before it is used.
    #[must_use]
    pub fn configured_resource_and_scopes(&self) -> (Option<&str>, &[String]) {
        (self.resource.as_deref(), &self.requested_scopes)
    }

    /// `assertion_audience` is the issuer identifier the caller states as the
    /// assertion audience, compared exactly as RFC 10070 section 4 has the
    /// server compare it.
    pub(super) fn matches_discovered_binding(
        &self,
        client_id: &str,
        token_endpoint: &Url,
        assertion_audience: &str,
        resource: &str,
        scopes: &[String],
    ) -> bool {
        self.client_id == client_id
            && self.token_endpoint == *token_endpoint
            && self.audience == assertion_audience
            && self.resource.as_deref() == Some(resource)
            // RFC 6749 section 3.3 scopes are a set carried as a
            // space-delimited list, and both sides refuse a repeated value
            // where they are built, so equal lengths and equal membership are
            // equal sets. Comparing the order the caller happened to write
            // would refuse a profile that names the same request.
            && self.requested_scopes.len() == scopes.len()
            && self
                .requested_scopes
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                == scopes.iter().collect::<std::collections::BTreeSet<_>>()
    }

    /// Exchange one externally signed JWT assertion for an access token.
    ///
    /// The resource and scopes are fixed when this provider is constructed.
    /// Each call authenticates with a fresh client assertion and performs its
    /// own request. Task credentials never read or replace the service-token
    /// cache, including when two tasks use the same client concurrently.
    /// The consuming resource server must verify the returned token's bounds.
    pub async fn exchange(&self, subject_token: &str) -> Result<BearerToken, TokenError> {
        self.exchange_acquired(subject_token, SubjectTokenType::Jwt, None, None)
            .await
            .map(|acquired| acquired.token)
    }

    /// Exchange an already verified ID token once, with a fixed resource and
    /// optional scopes. The caller checks the returned token's audience,
    /// subject and lifetime policy before using it.
    pub async fn exchange_id_token(&self, id_token: &str) -> Result<ExchangedIdToken, TokenError> {
        if self.resource.is_none() {
            return Err(TokenError::Configuration {
                reason: "ID token exchange requires a configured resource",
            });
        }
        let acquired = self
            .exchange_for_subject(id_token, SubjectTokenType::IdToken, None, None)
            .await?;
        Ok(ExchangedIdToken {
            access_token: acquired.token,
            expires_at: acquired.expires_at,
            expires_in: acquired.expires_in,
            granted_scopes: acquired.response_scopes,
        })
    }

    /// Exchange `subject_token` of the stated type, optionally presenting
    /// `actor_token` as the access token of the party acting for the subject.
    ///
    /// A stated `fetch_url_policy` replaces this provider's own for this one
    /// request, so a provider shared by many contexts is never changed by the
    /// policy one of them applies.
    pub(super) async fn exchange_acquired(
        &self,
        subject_token: &str,
        subject_token_type: SubjectTokenType,
        actor_token: Option<&BearerToken>,
        fetch_url_policy: Option<&FetchUrlPolicy>,
    ) -> Result<AcquiredToken, TokenError> {
        self.exchange_binding()?;
        self.exchange_for_subject(
            subject_token,
            subject_token_type,
            actor_token,
            fetch_url_policy,
        )
        .await
    }

    async fn exchange_for_subject(
        &self,
        subject_token: &str,
        subject_token_type: SubjectTokenType,
        actor_token: Option<&BearerToken>,
        fetch_url_policy: Option<&FetchUrlPolicy>,
    ) -> Result<AcquiredToken, TokenError> {
        if subject_token.is_empty()
            || subject_token.len() > super::MAX_ASSERTION_BYTES
            || !subject_token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(TokenError::Invalid {
                reason: "the subject assertion must be bounded non-empty visible ASCII",
            });
        }
        self.acquire_for_grant(
            self.clock.unix_seconds(),
            self.clock.monotonic(),
            Grant::Exchange(ExchangeGrant {
                subject_token,
                subject_token_type,
                actor_token,
            }),
            fetch_url_policy,
        )
        .await
    }

    /// Redeem an authorization code for the signed-in user's access token,
    /// with the PKCE `code_verifier` and the `redirect_uri` the authorization
    /// request named.
    ///
    /// The configured resource is sent as the RFC 8707 `resource` parameter.
    /// Scopes belong to the authorization request, so none is sent here, but
    /// a response scope missing a configured scope is refused as for every
    /// other grant. Each call authenticates with a fresh client assertion and
    /// never reads or replaces the service-token cache. Malformed inputs are
    /// refused before any request is made.
    pub async fn redeem_authorization_code(
        &self,
        code: &str,
        redirect_uri: &Url,
        code_verifier: &str,
    ) -> Result<RedeemedAuthorizationCode, TokenError> {
        token_endpoint::check_redemption_inputs(code, redirect_uri, code_verifier)?;
        let acquired = self
            .acquire_for_grant(
                self.clock.unix_seconds(),
                self.clock.monotonic(),
                Grant::AuthorizationCode(AuthorizationCodeGrant {
                    code,
                    redirect_uri,
                    code_verifier,
                }),
                None,
            )
            .await?;
        Ok(RedeemedAuthorizationCode {
            access_token: acquired.token,
            expires_at: acquired.expires_at,
            id_token: acquired.id_token,
        })
    }

    /// Redeem a code with PKCE and a fresh client assertion for its unverified
    /// ID token. The request names no resource. The caller verifies the token
    /// before relying on its claims.
    pub async fn redeem_identity_code(
        &self,
        code: &str,
        redirect_uri: &Url,
        code_verifier: &str,
    ) -> Result<Zeroizing<String>, TokenError> {
        token_endpoint::check_redemption_inputs(code, redirect_uri, code_verifier)?;
        self.post_grant(
            self.clock.unix_seconds(),
            &Grant::AuthorizationCode(AuthorizationCodeGrant {
                code,
                redirect_uri,
                code_verifier,
            }),
            None,
            None,
        )
        .await?
        .into_identity_token()
        .await
    }

    /// Whether `other` authenticates as the same client at the same token
    /// endpoint, so a credential it acquires is this client's own.
    pub(super) fn is_same_client(&self, other: &Self) -> bool {
        self.client_id == other.client_id && self.token_endpoint == other.token_endpoint
    }

    pub(super) fn exchange_binding(&self) -> Result<(&str, &str, &[String]), TokenError> {
        Ok((
            &self.client_id,
            self.resource.as_deref().ok_or(TokenError::Configuration {
                reason: "token exchange requires a configured resource and scopes",
            })?,
            if self.scope.is_some() {
                &self.requested_scopes
            } else {
                return Err(TokenError::Configuration {
                    reason: "token exchange requires a configured resource and scopes",
                });
            },
        ))
    }

    /// Refuse a configuration that cannot authenticate, cannot protect its
    /// assertion in transit, or cannot produce an assertion the server it
    /// registered with can verify.
    ///
    /// Every one of these would otherwise fail once per request, as an
    /// authentication refusal whose code says nothing about which part was wrong.
    pub fn new(config: PrivateKeyJwtConfig) -> Result<Self, TokenError> {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    pub(crate) fn with_clock(
        config: PrivateKeyJwtConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TokenError> {
        let refuse = |reason: &'static str| TokenError::Configuration { reason };

        // RFC 10070 section 4 leaves exactly one audience a server accepts, the
        // issuer identifier, and the provider cannot derive it from the token
        // endpoint, so it is stated or the provider is not built.
        let audience = config.audience.clone().ok_or_else(|| {
            refuse("the assertion audience must be stated as the authorization server's issuer identifier")
        })?;
        PrivateKeyJwtConfig::check_identity(&config.token_endpoint, &config.client_id, &audience)?;
        // The assertion header names the algorithm so the server can verify
        // without guessing, which means it must state what this key actually
        // signs with rather than one fixed name. Restricting the client to a
        // single algorithm would refuse keys a conforming authorization server
        // accepts: `token_endpoint_auth_signing_alg_values_supported` is the
        // server's choice to publish, not this client's to narrow. Parsing a
        // `PrivateJwk` already refuses any algorithm the crypto crate does not
        // support. ML-DSA client assertions are not offered yet, so this arm also
        // refuses the ML-DSA keys the crypto crate parses and keeps the client to
        // the classical algorithms.
        // Checking here rather than leaving it to the builder is what keeps the
        // promise this constructor makes: a key that cannot produce an assertion
        // is refused now, not once per request.
        if !config
            .client_key
            .algorithm()
            .is_ok_and(|algorithm| CLIENT_ASSERTION_ALGORITHMS.contains(&algorithm))
        {
            return Err(refuse(
                "the client key must state a supported signing algorithm",
            ));
        }
        let key_id = config
            .client_key
            .kid
            .clone()
            .filter(|kid| !kid.trim().is_empty())
            .ok_or_else(|| refuse("the client key must carry a key identifier"))?;
        // Stating an algorithm is not the same as being able to sign with it. A
        // P-256 scalar of zero and an RSA key whose components disagree are both
        // well-formed enough to parse, and are rejected only where the key is
        // imported, which is at signing time. Signing once here keeps the promise
        // this constructor makes: a key that cannot sign is refused now rather
        // than once per request, as an authentication failure that names nothing.
        // EdDSA never reaches this, since every 32-byte string is a valid Ed25519
        // seed, which is why signing with EdDSA alone hid the gap.
        //
        // The probe is deliberately not shaped like a JWS signing input, so the
        // signature it discards could not be presented as a client assertion.
        let probe = registry_platform_crypto::sign(CLIENT_KEY_PROBE, &config.client_key)
            .map_err(|_| refuse("the client key cannot sign a client assertion"))?;
        // A JWK carrying one pair's `d` beside another pair's public fields
        // produces assertions no server can verify: the public half an adopter
        // registers is derived from those fields, so the server would see a
        // valid signature over a key it was never given. Verifying the probe
        // against this key's own public half is what proves the two belong
        // together.
        //
        // ES256 and ES384 no longer reach this, because importing an EC pair
        // compares the two halves and the signing probe above already refused
        // the key. EdDSA, RS256, and RS384 import the private half alone and
        // still sign happily, so the check stays.
        registry_platform_crypto::verify(CLIENT_KEY_PROBE, &probe, &config.client_key.public())
            .map_err(|_| refuse("the client key's halves belong to different key pairs"))?;
        // Ties the message below to the constant, so the constant cannot drift
        // from the number the message states.
        const _: () = assert!(MAXIMUM_ASSERTION_LIFETIME_SECONDS == 300);
        if !(1..=MAXIMUM_ASSERTION_LIFETIME_SECONDS).contains(&config.assertion_lifetime_seconds) {
            return Err(refuse(
                "the assertion lifetime must be within 1..=300 seconds",
            ));
        }
        if config.refresh_margin_seconds < 0 {
            return Err(refuse("the refresh margin must not be negative"));
        }
        if config.request_timeout.is_zero() || config.connect_timeout.is_zero() {
            return Err(refuse("the timeouts must be greater than zero"));
        }
        // The resource indicator is an identifier, not a URL this client
        // fetches, so it is validated as RFC 8707 section 2.1 defines the
        // parameter: one absolute URI carrying no fragment. Userinfo has no
        // meaning in an identifier and would smuggle a credential into the
        // form body, so it is refused outright.
        if let Some(resource) = &config.resource {
            let invalid =
                || refuse("the resource must be one absolute URI without a fragment or userinfo");
            if !valid_resource_uri(resource) {
                return Err(invalid());
            }
        }
        // Scope grammar and bounds are checked here rather than per request,
        // for the same reason as every other refusal above: a set the provider
        // would refuse to send belongs in one construction-time failure.
        let (scope, requested_scopes) = if let Some(scopes) = &config.scopes {
            validate_requested_scopes(scopes)?;
            (Some(scopes.join(" ")), scopes.clone())
        } else {
            (None, Vec::new())
        };

        if config.client_credentials_scope_check.is_some() && requested_scopes.is_empty() {
            return Err(refuse(
                "checking the access token scope requires configured scopes",
            ));
        }

        let http = outbound::build_client(OutboundOptions {
            request_timeout: config.request_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: config.user_agent.as_deref(),
            trusted_root_certificates: config
                .trusted_root_certificates
                .as_ref()
                .map(|pem| pem.as_slice()),
        })
        .map_err(refuse)?;

        Ok(Self {
            http,
            audience,
            resource: config.resource,
            scope,
            requested_scopes,
            client_credentials_scope_check: config.client_credentials_scope_check,
            token_endpoint: config.token_endpoint,
            client_id: config.client_id,
            assertion_lifetime_seconds: config.assertion_lifetime_seconds,
            refresh_margin_seconds: config.refresh_margin_seconds,
            client_key: config.client_key,
            key_id,
            fetch_url_policy: config.fetch_url_policy,
            request_timeout: config.request_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: config.user_agent,
            trusted_root_certificates: config.trusted_root_certificates,
            clock,
            cached: RwLock::new(None),
            refresh_lock: Mutex::new(()),
        })
    }

    /// The cached credential, if it has more life left than the refresh margin.
    ///
    /// The deadline and `monotonic_now` are both readings of a clock that only
    /// moves forward, so a host clock stepping backward cannot present a spent
    /// credential as a fresh one.
    async fn usable_cached_token(&self, monotonic_now: Instant) -> Option<BearerToken> {
        // A negative margin was refused at construction, so this is the margin
        // the integrator configured.
        let margin = Duration::from_secs(self.refresh_margin_seconds.unsigned_abs());
        let cached = self.cached.read().await;
        cached
            .as_ref()
            .filter(|entry| entry.expires_at.saturating_duration_since(monotonic_now) > margin)
            .map(|entry| entry.token.clone())
    }

    /// One client assertion, valid from `now` for the configured lifetime.
    fn sign_assertion(&self, now: i64) -> Result<Zeroizing<String>, TokenError> {
        sign_client_assertion(
            &self.client_key,
            &ClientAssertionRequest {
                client_id: &self.client_id,
                audience: &self.audience,
                lifetime_seconds: self.assertion_lifetime_seconds,
                issued_at: now,
            },
        )
        .map_err(assertion_refusal)
    }

    /// Exchange one fresh assertion for an access token.
    ///
    /// `now` dates the assertion the authorization server validates, and
    /// `monotonic_now` is what the cache deadline of whatever it issues is
    /// measured from.
    async fn acquire(&self, now: i64, monotonic_now: Instant) -> Result<AcquiredToken, TokenError> {
        self.acquire_for_grant(now, monotonic_now, Grant::ClientCredentials, None)
            .await
    }

    async fn acquire_for_grant(
        &self,
        now: i64,
        monotonic_now: Instant,
        grant: Grant<'_>,
        fetch_url_policy: Option<&FetchUrlPolicy>,
    ) -> Result<AcquiredToken, TokenError> {
        let answer = self
            .post_grant(now, &grant, self.resource.as_deref(), fetch_url_policy)
            .await?;
        let status = answer.status;
        let issued: IssuedToken = answer.into_token_response().await?;
        token_endpoint::require_bearer(&issued.token_type, status)?;
        if matches!(grant, Grant::Exchange(_))
            && issued.issued_token_type.as_deref() != Some(ACCESS_TOKEN_TYPE)
        {
            return Err(TokenError::Protocol { status });
        }
        // A stated response scope is a claim about what the credential may do,
        // so it is held to the same grammar as the request scope and checked
        // before the credential is used or cached. An absent scope keeps
        // RFC 6749 section 5.1's meaning: unchanged from what was requested,
        // and the consumers of this credential still enforce their own scopes.
        let scope_check = self
            .client_credentials_scope_check
            .as_deref()
            .filter(|_| matches!(grant, Grant::ClientCredentials));
        let response_scopes = if let Some(granted) = &issued.scope {
            let granted_tokens =
                split_scope_string(granted).map_err(|_| TokenError::Protocol { status })?;
            self.require_scopes(&granted_tokens, scope_check)?;
            Some(
                granted_tokens
                    .into_iter()
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            )
        } else {
            None
        };
        let (lifetime_stated, expires_at) =
            token_endpoint::lifetime_deadline(issued.expires_in, monotonic_now);
        // Moved rather than copied, so the credential ends up in the buffer
        // `BearerToken` wipes on drop.
        let token = BearerToken::new(issued.access_token.into_inner())
            .map_err(token_endpoint::unusable_token(status))?;
        if let Some(check) = scope_check {
            let claims = unverified_jwt_claims(token.expose());
            let tokens = claims
                .as_ref()
                .and_then(|claims| claims.get("scope"))
                .and_then(scope_claim_tokens)
                .unwrap_or_default();
            self.require_scopes(&tokens, Some(check))?;
        }
        Ok(AcquiredToken {
            token,
            lifetime_stated,
            expires_in: issued.expires_in.flatten(),
            // A stated lifetime is what makes caching possible. Without one, or
            // with one already elapsed, the credential is used once and dropped.
            expires_at,
            // Only a code redemption hands an ID token to its caller; any other
            // grant's is dropped here, wiped on drop.
            id_token: issued
                .id_token
                .filter(|_| matches!(grant, Grant::AuthorizationCode(_)))
                .map(WipedString::into_zeroizing),
            response_scopes,
        })
    }

    fn require_scopes(
        &self,
        granted: &[&str],
        report_missing: Option<&ReportMissingScopes>,
    ) -> Result<(), TokenError> {
        let missing: Vec<_> = self
            .requested_scopes
            .iter()
            .map(String::as_str)
            .filter(|scope| !granted.contains(scope))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        if let Some(report_missing) = report_missing {
            report_missing(&missing);
        }
        Err(TokenError::ScopeNarrowed)
    }

    /// `fetch_url_policy`, when stated, replaces the configured policy for
    /// this request only.
    async fn post_grant(
        &self,
        now: i64,
        grant: &Grant<'_>,
        resource: Option<&str>,
        fetch_url_policy: Option<&FetchUrlPolicy>,
    ) -> Result<token_endpoint::Answer, TokenError> {
        let assertion = self.sign_assertion(now)?;
        // The assertion is a credential, so it lives in a scrubbed buffer here
        // and the request body built from it is wiped when the request ends. The
        // assertion is also single use, and its lifetime is bounded.
        //
        // The body `client_id` repeats the identity the assertion proves, which
        // RFC 6749 section 3.2.1 permits for this client-authentication method
        // and servers that route on it require. The resource and scope
        // parameters appear exactly once each, and only when configured. The
        // serializer is scoped to this block so it is dropped before the
        // exchange below, keeping the future this runs in `Send`.
        let body = Zeroizing::new({
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair(
                "grant_type",
                match grant {
                    Grant::ClientCredentials => GRANT_TYPE,
                    Grant::Exchange(_) => TOKEN_EXCHANGE_GRANT_TYPE,
                    Grant::AuthorizationCode(_) => AUTHORIZATION_CODE_GRANT_TYPE,
                },
            );
            form.append_pair("client_id", &self.client_id);
            form.append_pair("client_assertion_type", CLIENT_ASSERTION_TYPE);
            form.append_pair("client_assertion", &assertion);
            if let Grant::AuthorizationCode(redemption) = grant {
                form.append_pair("code", redemption.code);
                form.append_pair("redirect_uri", redemption.redirect_uri.as_str());
                form.append_pair("code_verifier", redemption.code_verifier);
            }
            if let Grant::Exchange(exchange) = grant {
                form.append_pair("subject_token", exchange.subject_token);
                form.append_pair("subject_token_type", exchange.subject_token_type.as_urn());
                form.append_pair("requested_token_type", ACCESS_TOKEN_TYPE);
                // RFC 8693 section 2.1 requires `actor_token_type` exactly
                // when `actor_token` is present.
                if let Some(actor) = exchange.actor_token {
                    form.append_pair("actor_token", actor.expose());
                    form.append_pair("actor_token_type", ACCESS_TOKEN_TYPE);
                }
            }
            // The authorization request carried the scope of a code; RFC 6749
            // section 4.1.3 gives its redemption none.
            if let (Some(scope), false) =
                (&self.scope, matches!(grant, Grant::AuthorizationCode(_)))
            {
                form.append_pair("scope", scope);
            }
            if let Some(resource) = resource {
                form.append_pair("resource", resource);
            }
            form.finish()
        });

        token_endpoint::post_form(
            Transport {
                http: &self.http,
                fetch_url_policy: fetch_url_policy.or(self.fetch_url_policy.as_ref()),
                request_timeout: self.request_timeout,
                connect_timeout: self.connect_timeout,
                user_agent: self.user_agent.as_deref(),
                trusted_root_certificates: self
                    .trusted_root_certificates
                    .as_deref()
                    .map(|value| value.as_slice()),
            },
            &self.token_endpoint,
            body,
        )
        .await
    }
}

#[async_trait]
impl TokenProvider for PrivateKeyJwt {
    async fn bearer_token(&self) -> Result<BearerToken, TokenError> {
        if let Some(token) = self.usable_cached_token(self.clock.monotonic()).await {
            return Ok(token);
        }
        // The refresh lock serializes acquisition: one caller holds it and
        // performs a token request while the rest wait their turn for it. The
        // freshness check below spares a waiter its own request only when the
        // caller ahead of it cached something; a credential that could not be
        // cached, or a failed request, sends the next waiter to acquire its own
        // in turn. A wait is therefore bounded by the number of callers ahead of
        // it times the configured request timeout, not by that timeout alone.
        let _refreshing = self.refresh_lock.lock().await;
        let now = self.clock.unix_seconds();
        let monotonic_now = self.clock.monotonic();
        if let Some(token) = self.usable_cached_token(monotonic_now).await {
            return Ok(token);
        }

        let acquired = self.acquire(now, monotonic_now).await?;
        let mut cached = self.cached.write().await;
        // An uncacheable credential clears the cache rather than leaving a stale
        // entry behind it.
        *cached = acquired.expires_at.map(|expires_at| CachedToken {
            token: acquired.token.clone(),
            expires_at,
        });
        Ok(acquired.token)
    }
}

impl fmt::Debug for PrivateKeyJwt {
    /// The client key and the cached credential are withheld. What is rendered is
    /// what an operator needs to recognize which provider this is.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateKeyJwt")
            .field(
                "token_endpoint",
                &base_url_without_userinfo(&self.token_endpoint),
            )
            .field("client_id", &self.client_id)
            .field("uses_dns_pinned_fetch", &self.fetch_url_policy.is_some())
            .field("audience", &self.audience)
            .field("resource", &self.resource)
            .field("scopes", &self.requested_scopes.as_slice())
            .field(
                "assertion_lifetime_seconds",
                &self.assertion_lifetime_seconds,
            )
            .field("refresh_margin_seconds", &self.refresh_margin_seconds)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// A credential and what may be assumed about how long it lasts.
pub(super) struct AcquiredToken {
    pub(super) token: BearerToken,
    /// Whether the issuer stated a lifetime, whatever that lifetime was.
    /// An absent `expires_at` beside `true` is an issuer saying the credential
    /// is already spent; beside `false` it is an issuer saying nothing.
    pub(super) lifetime_stated: bool,
    pub(super) expires_at: Option<Instant>,
    expires_in: Option<i64>,
    /// The OpenID Connect ID token an authorization-code redemption returned.
    id_token: Option<Zeroizing<String>>,
    /// Validated scope tokens stated in the token response `scope` parameter.
    response_scopes: Option<Vec<String>>,
}

/// The success response of RFC 6749 section 5.1, in the members this client uses.
#[derive(Deserialize)]
struct IssuedToken {
    access_token: WipedString,
    token_type: String,
    /// Member presence outside, stated value inside. RFC 6749 section 5.1
    /// makes this member optional, and an issuer that sends it as JSON null
    /// has still spoken about the lifetime, so the two cases are kept apart
    /// rather than collapsed into one absent value.
    #[serde(default, deserialize_with = "present_value")]
    expires_in: Option<Option<i64>>,
    scope: Option<String>,
    issued_token_type: Option<String>,
    id_token: Option<WipedString>,
}

/// Read a member as present, whatever it holds.
///
/// Serde reads a JSON null into `Option<T>` as `None`, which is the same value
/// an absent member produces. This runs only for a member that is there, so the
/// outer `Option` it wraps the result in reports presence and the inner one
/// reports what was stated.
pub(super) fn present_value<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

/// Report a refusal from the assertion builder in this provider's own words.
///
/// Every refusal the builder makes about its inputs was ruled out when the
/// provider was built, and the one it makes about its own output cannot happen
/// for a claim set of strings and numbers, so reaching any of them means a
/// configuration that passed those checks still cannot produce an assertion. It
/// stays an explicit failure rather than a retry, because no later request would
/// sign either. The match is exhaustive so a refusal added to the builder has to
/// be given a reason here, rather than arriving as one the adopter cannot act
/// on.
fn assertion_refusal(error: ClientAssertionError) -> TokenError {
    let reason = match error {
        ClientAssertionError::EmptyClientId => "the client identifier must not be empty",
        ClientAssertionError::EmptyAudience => "the assertion audience must not be empty",
        ClientAssertionError::MissingKeyId => "the client key must carry a key identifier",
        ClientAssertionError::UnsupportedAlgorithm => {
            "the client key must state a supported signing algorithm"
        }
        ClientAssertionError::LifetimeOutOfRange => {
            "the assertion lifetime must be within 1..=300 seconds"
        }
        ClientAssertionError::NotSerializable => "the client assertion cannot be serialized",
        ClientAssertionError::CannotSign => "the client key cannot sign a client assertion",
    };
    TokenError::Configuration { reason }
}

#[cfg(test)]
mod tests {
    use std::{
        net::TcpListener,
        sync::{
            atomic::{AtomicI64, AtomicU64, Ordering},
            Arc,
        },
        time::{Duration, Instant},
    };

    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ed25519_dalek::SigningKey;
    use p256::elliptic_curve::Generate as _;
    use registry_platform_crypto::{verify, PrivateJwk, PublicJwk};
    use serde_json::{json, Value};
    use url::Url;
    use wiremock::{
        matchers::{body_string_contains, header, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    use super::*;
    use crate::client::{
        token_endpoint::{JSON_MEDIA_TYPE, MAXIMUM_CACHED_TOKEN_LIFETIME_SECONDS},
        OAuthErrorCode, TokenError, TokenProvider, TransportKind,
    };

    /// The instant the offline assertions in this module are centered on.
    const NOW: i64 = 1_785_000_000;
    const CLIENT_ID: &str = "urn:example:client:relying-party";
    const KEY_ID: &str = "client-key-2026-01";
    const TOKEN_PATH: &str = "/token";
    /// A credential text no server in this module ever varies, so a test can
    /// assert on which credential a caller received.
    const ISSUED_CREDENTIAL: &str = "issued-access-token";
    const TOKEN_LIFETIME_SECONDS: i64 = 300;

    /// A clock a test moves by hand, so cache arithmetic is asserted rather than
    /// waited out.
    ///
    /// Both readings move together under [`TestClock::set`], as they do on a host
    /// whose clock nothing is correcting. A test that needs them to disagree,
    /// which is what a correction looks like, moves the wall reading on its own.
    struct TestClock {
        unix_seconds: AtomicI64,
        unix_origin: i64,
        monotonic_origin: Instant,
        monotonic_elapsed_seconds: AtomicU64,
    }

    impl TestClock {
        fn new(now: i64) -> Self {
            Self {
                unix_seconds: AtomicI64::new(now),
                unix_origin: now,
                monotonic_origin: Instant::now(),
                monotonic_elapsed_seconds: AtomicU64::new(0),
            }
        }

        /// Both readings are now at `now`, which is what time passing looks like.
        fn set(&self, now: i64) {
            self.unix_seconds.store(now, Ordering::Relaxed);
            let elapsed = u64::try_from(now - self.unix_origin)
                .expect("a test moves this clock forward from where it started");
            self.monotonic_elapsed_seconds
                .store(elapsed, Ordering::Relaxed);
        }

        /// Move the wall reading back, leaving the monotonic reading where it is.
        /// That is what an NTP correction, a virtual machine resume, or an
        /// operator setting the clock by hand does to a running process.
        fn step_wall_clock_backward(&self, seconds: i64) {
            self.unix_seconds.fetch_sub(seconds, Ordering::Relaxed);
        }
    }

    impl Clock for TestClock {
        fn unix_seconds(&self) -> i64 {
            self.unix_seconds.load(Ordering::Relaxed)
        }

        fn monotonic(&self) -> Instant {
            self.monotonic_origin
                + Duration::from_secs(self.monotonic_elapsed_seconds.load(Ordering::Relaxed))
        }
    }

    /// A fresh EdDSA client key, generated here so no test carries key material
    /// in the tree.
    fn client_key(key_id: Option<&str>) -> PrivateJwk {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("the test host supplies randomness");
        let key = SigningKey::from_bytes(&seed);
        let mut document = json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            "d": URL_SAFE_NO_PAD.encode(key.to_bytes()),
        });
        if let Some(key_id) = key_id {
            document["kid"] = json!(key_id);
        }
        PrivateJwk::parse(&document.to_string()).expect("the test key parses")
    }

    /// A fresh ES256 client key in the shape adopter tooling writes.
    fn es256_client_key(key_id: Option<&str>) -> PrivateJwk {
        let key = p256::ecdsa::SigningKey::generate();
        let point = key.verifying_key().to_sec1_point(false);
        let mut document = json!({
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "x": URL_SAFE_NO_PAD.encode(point.x().expect("an uncompressed P-256 point has x")),
            "y": URL_SAFE_NO_PAD.encode(point.y().expect("an uncompressed P-256 point has y")),
            "d": URL_SAFE_NO_PAD.encode(key.to_bytes()),
        });
        if let Some(key_id) = key_id {
            document["kid"] = json!(key_id);
        }
        PrivateJwk::parse(&document.to_string()).expect("the test key parses")
    }

    /// A test-only 2048-bit RSA client key. RSA keys are too slow to generate per
    /// test and the workspace carries no RSA generator, so unlike the EdDSA and
    /// ES256 keys above this one is a constant. It is the same test-only key
    /// `registry-platform-crypto` already pins for its RS256 tests, so it puts no
    /// new key material in the tree. It authenticates nothing.
    const RSA_CLIENT_JWK: &str = r#"{"kty":"RSA","kid":"registry-platform-client-rs256-test","alg":"RS256","n":"yIgEn3IXWI3CRyUY0gvZ-kJ55EC36MRFvj-ICsitN1-50phRS4CKMBRwbHwjgeTkbMDndOCmVfIbyKhJjOMIPxAzIHeMn9oWj5i-s8nlSgjHZpvCTnRbwZhbq6mEVoHJliX36IfV_iUopcwSL5lPd2wZmJ-msUmZFs6CTRExu0JGUJScOwFO5dqxBwiKyh7yGEPXI3u4tc3_47SZYxyde7fb-o3wl2RBJ28upa2jVRP9r-WjOGjE6tbZ35HnVUY4ECdYWzsiotg_XA9QVWa-pAKXV2Flr-gocCQ9E2qrSYjEbNXuFjPtMnuL6AHi0o5PiwT1dllcl925hpKd7Xt60w","e":"AQAB","d":"ATDtMhpe_z1-GTUV7NLO3V_Z0kb8W1YXkC7JbJTAdcE-FdKJrtu84Q87WpxG0tPcutFPLqW12QAQp2fbmxhZ6VrfVYneeOlEjO14ukqM_g35Z-eRDmYhwoFYrEWGqlH9XrZysHhKFZyKHW_G0lJV-Ks8Na_RFNNIXeVedVMQiytAFXibTHvdAdIrBGtt0M4tlQOCeRwnuoAQU-a5VB7rKGpxnJtUA7F_jjeX6jQPnUhkOXs20pPRey-i-jxwBbsF4XijHgTnGwAo5uOoY9b0kOmOb3Hs5TVqZCb3a4JoYAqZBbWrkKxccJTGMqLHCe0MBgQzKqP5KyrHRgQdzlmTnQ","p":"5xhkHe5lD7tUYJAFffHiRpy4unHfKDvTEASu8RBgWvHP2Hu5XLQU5n6DvI47LsW42swTcT6Ce1pWB2LK3SjKcw9FPEEGg8m5-tmfixaRq4DBaK0hj17763HmnYR0eQC0n_5y-My8WSC1y80T-AhKHJ_3xTtLXQd5Z9bf9MEiKS8","q":"3iRoiwbnn8oRJMjZUZhqKB-GVa7AJV0SUqXiUsBAJnqtbhuIESbkJKpt5eULeUQgdNkoG65KD-jXFUipWX1zlentc1FliCaB46jntqtxUsui8LNwKw_eb3nujQO7H1He4NJ5pfaLfRcmBOLwB-u2Z1cxrRDWhIgiHtGaAdQ7F50","dp":"j4h9vn1wNbozaRpq3tPap-L1dY_-e93UdPGDuuRiBHqGjr4h3itXg-X2aqmopp9V9kekl8SshHMSVdoNiBmqzJYieY8lvbsQkXaTem8VIQGCn0JRQtxK-eyvwQwgz3sZtPn0bQW0wmLnp2KD0Z1McsUEvnLalzhqNo2mYj2Guy8","dq":"0T6ySuLCIz2PUHrwWW-b7xdizirBS3CT5c3jldcJljVQT7sXPDDKDc-LnVVWrW-Csw4qPYi6sqm8j4vWGTmWOswSouE1Jj4_c1aSjPqI0FiIrvoW2jkkaRUNoz60cBgKPPOFKtNFKRs48LljJ9LcChOT81U8-7HPkgAVdUuYLfE","qi":"PnMeCE0dvWDLp2Dn1wsxtl-a0qjpkT9cp8EkvHYjCvVqqWqrVv84CoEo-1wA9j_VDvCG6T4n0UO9K0jfBf5yvPnahSQCLJk2nw-2uZ9YzBZKwkm21wU6hTknPst5Vk5ZbYJmzqXsCqEB5T2Bn5vqeXMe3SOB5hD2CbTFFfp3TC4"}"#;

    fn rs256_client_key() -> PrivateJwk {
        PrivateJwk::parse(RSA_CLIENT_JWK).expect("the test key parses")
    }

    /// A test-only P-384 client key. It restates the key material
    /// `registry-platform-authcommon` and `registry-platform-crypto` already pin
    /// for their own ES384 tests under a client `kid`, so it puts no new key
    /// material in the tree. It authenticates nothing.
    const P384_CLIENT_JWK: &str = r#"{"kty":"EC","crv":"P-384","d":"Cp2oq8BnIF6oQ2KWV-1yiR7Mf0rFOuDZ5nvS9E_9HGEODI76izZiDEFQ5kfSwCAg","x":"TH-XDvwYtzdc43QDOiBjfdQZTCx1k9Rz5ELDu_2NS8JWcCv8HlfK0T9rYijDIcAY","y":"eLx0gh3VmCC2DeubmC0CdDgno7aEBYEkz5Legyg-2GoLlFohSIop3zKCGSjhg7Ta","alg":"ES384","kid":"client-key-es384-2026-01"}"#;

    fn es384_client_key() -> PrivateJwk {
        PrivateJwk::parse(P384_CLIENT_JWK).expect("the test key parses")
    }

    /// The pinned RSA key restated under `alg`, which is the only difference
    /// between an RS256 and an RS384 RSA JWK.
    fn rs384_client_key() -> PrivateJwk {
        let mut key = rs256_client_key();
        key.alg = Some("RS384".to_owned());
        key
    }

    /// An ES256 key that parses and states its algorithm, yet cannot sign: zero
    /// is a well-formed 32-byte scalar and an invalid P-256 private key.
    ///
    /// There is no EdDSA counterpart, because every 32-byte string is a valid
    /// Ed25519 seed. That asymmetry is why signing with EdDSA alone never
    /// exposed the gap this case covers.
    fn unsignable_es256_client_key() -> PrivateJwk {
        let mut key = es256_client_key(Some(KEY_ID));
        key.d = Some(URL_SAFE_NO_PAD.encode([0u8; 32]));
        key
    }

    /// An RS256 key that parses and states its algorithm, yet cannot sign: each
    /// component is well-formed on its own, but `p` no longer divides `n`.
    fn unsignable_rs256_client_key() -> PrivateJwk {
        let mut key = rs256_client_key();
        key.p = key.q.clone();
        key
    }

    /// An EdDSA key whose two halves belong to different key pairs. It signs,
    /// and nothing it signs verifies against the public half an adopter would
    /// register from this same document.
    fn mismatched_eddsa_client_key() -> PrivateJwk {
        let mut key = client_key(Some(KEY_ID));
        key.x = client_key(None).x.clone();
        key
    }

    /// The ES256 counterpart: `d` from one pair, `x` and `y` from another.
    ///
    /// Unlike its EdDSA sibling this one never signs, since importing a P-256
    /// pair compares the halves. It is refused as a key that cannot sign rather
    /// than as one whose probe fails to verify.
    fn mismatched_es256_client_key() -> PrivateJwk {
        let mut key = es256_client_key(Some(KEY_ID));
        let other = es256_client_key(None);
        key.x = other.x.clone();
        key.y = other.y.clone();
        key
    }

    fn endpoint(base: &str) -> Url {
        format!("{base}{TOKEN_PATH}")
            .parse()
            .expect("the token endpoint parses")
    }

    /// The issuer identifier of the authorization server serving
    /// `token_endpoint`, which every server in this module publishes as the
    /// origin its token endpoint sits under.
    fn issuer(token_endpoint: &Url) -> String {
        token_endpoint.origin().ascii_serialization()
    }

    fn config(token_endpoint: Url, client_key: PrivateJwk) -> PrivateKeyJwtConfig {
        let audience = issuer(&token_endpoint);
        PrivateKeyJwtConfig::new(token_endpoint, CLIENT_ID, client_key).with_audience(audience)
    }

    /// A provider on a test clock, against a token endpoint that answers with one
    /// credential.
    fn provider(token_endpoint: Url, clock: &Arc<TestClock>) -> PrivateKeyJwt {
        PrivateKeyJwt::with_clock(
            config(token_endpoint, client_key(Some(KEY_ID))),
            clock.clone(),
        )
        .expect("the provider is usable as configured")
    }

    /// The token response a compliant authorization server returns.
    fn issued(expires_in: Option<i64>) -> ResponseTemplate {
        issued_with_scope(expires_in, None)
    }

    /// The token response a compliant authorization server returns, with the
    /// optional `scope` member of RFC 6749 section 5.1 stated.
    fn issued_with_scope(expires_in: Option<i64>, scope: Option<&str>) -> ResponseTemplate {
        let mut body = json!({
            "access_token": ISSUED_CREDENTIAL,
            "token_type": "Bearer",
        });
        if let Some(expires_in) = expires_in {
            body["expires_in"] = json!(expires_in);
        }
        if let Some(scope) = scope {
            body["scope"] = json!(scope);
        }
        ResponseTemplate::new(200).set_body_json(body)
    }

    async fn token_endpoint_serving(response: ResponseTemplate) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(TOKEN_PATH))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .respond_with(response)
            .mount(&server)
            .await;
        server
    }

    async fn token_requests(server: &MockServer) -> usize {
        server
            .received_requests()
            .await
            .expect("the mock server records its requests")
            .len()
    }

    #[test]
    fn dns_pinning_is_opt_in_for_existing_configurations() {
        let clock = Arc::new(TestClock::new(NOW));
        let provider = provider(endpoint("https://tokens.example.org"), &clock);

        assert!(provider.fetch_url_policy.is_none());
        assert!(format!("{provider:?}").contains("uses_dns_pinned_fetch: false"));
    }

    #[tokio::test]
    async fn opted_in_dev_policy_dns_pins_the_token_request() {
        let server = token_endpoint_serving(issued(Some(300))).await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_fetch_url_policy(FetchUrlPolicy::https_or_loopback()),
            clock,
        )
        .expect("the DNS-pinned provider is usable");

        provider
            .bearer_token()
            .await
            .expect("the approved loopback endpoint issues a token");
        assert_eq!(token_requests(&server).await, 1);
    }

    #[tokio::test]
    async fn opted_in_strict_policy_rejects_a_hostname_resolving_to_loopback() {
        let clock = Arc::new(TestClock::new(NOW));
        let provider = PrivateKeyJwt::with_clock(
            config(endpoint("https://localhost"), client_key(Some(KEY_ID)))
                .with_fetch_url_policy(FetchUrlPolicy::strict()),
            clock,
        )
        .expect("URL-shape validation precedes DNS policy validation");

        assert!(matches!(
            provider
                .bearer_token()
                .await
                .expect_err("strict policy rejects loopback DNS"),
            TokenError::Configuration {
                reason: "the token endpoint is not permitted by the outbound fetch policy"
            }
        ));
    }

    #[tokio::test]
    async fn a_dns_pinned_token_request_does_not_follow_a_redirect() {
        let elsewhere = token_endpoint_serving(issued(Some(300))).await;
        let server = token_endpoint_serving(ResponseTemplate::new(302).insert_header(
            "location",
            format!("{}{TOKEN_PATH}", elsewhere.uri()).as_str(),
        ))
        .await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_fetch_url_policy(FetchUrlPolicy::https_or_loopback()),
            clock,
        )
        .expect("the DNS-pinned provider is usable");

        assert!(matches!(
            provider
                .bearer_token()
                .await
                .expect_err("a redirect is not a token response"),
            TokenError::Protocol { status: 302 }
        ));
        assert_eq!(
            token_requests(&elsewhere).await,
            0,
            "the client assertion must not follow a redirect"
        );
    }

    fn parts(assertion: &str) -> (Value, Value, Vec<u8>) {
        let segments: Vec<&str> = assertion.split('.').collect();
        assert_eq!(segments.len(), 3, "an assertion carries three segments");
        let decode = |segment: &str| {
            let bytes = URL_SAFE_NO_PAD
                .decode(segment)
                .expect("the segment is base64url");
            serde_json::from_slice::<Value>(&bytes).expect("the segment carries JSON")
        };
        let signature = URL_SAFE_NO_PAD
            .decode(segments[2])
            .expect("the signature is base64url");
        (decode(segments[0]), decode(segments[1]), signature)
    }

    fn signing_input(assertion: &str) -> &str {
        let boundary = assertion
            .rfind('.')
            .expect("an assertion carries three segments");
        &assertion[..boundary]
    }

    /// RFC 7523 section 2.2 fixes the claim set the token endpoint reads, and
    /// RFC 10070 section 4 fixes its audience as the issuer identifier and its
    /// type as a client authentication JWT. The header names the key so the
    /// server can select it without guessing.
    #[test]
    fn an_assertion_carries_the_claims_the_token_endpoint_requires() {
        let key = client_key(Some(KEY_ID));
        let public: PublicJwk = key.public();
        let secret = key
            .d
            .clone()
            .expect("the test key carries private material");
        let token_endpoint = endpoint("https://tokens.example.org");
        let clock = Arc::new(TestClock::new(NOW));
        let provider =
            PrivateKeyJwt::with_clock(config(token_endpoint.clone(), key), clock.clone())
                .expect("the provider is usable as configured");

        let assertion = provider
            .sign_assertion(NOW)
            .expect("the assertion is signed");
        let (header, claims, signature) = parts(&assertion);

        assert_eq!(
            header,
            json!({"alg": "EdDSA", "typ": "client-authentication+jwt", "kid": KEY_ID})
        );
        assert_eq!(claims["iss"], json!(CLIENT_ID));
        assert_eq!(claims["sub"], json!(CLIENT_ID));
        assert_eq!(claims["aud"], json!(issuer(&token_endpoint)));
        assert_eq!(claims["iat"], json!(NOW));
        assert_eq!(
            claims["exp"],
            json!(NOW + DEFAULT_ASSERTION_LIFETIME_SECONDS)
        );
        assert_eq!(
            claims["jti"]
                .as_str()
                .expect("the assertion carries a jti")
                .len(),
            26,
            "the jti is a ULID"
        );
        let members: std::collections::BTreeSet<&str> = claims
            .as_object()
            .expect("the claims are an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            members,
            ["aud", "exp", "iat", "iss", "jti", "sub"]
                .into_iter()
                .collect(),
            "the assertion carries exactly the claims the profile fixes"
        );
        verify(signing_input(&assertion).as_bytes(), &signature, &public)
            .expect("the assertion verifies under the client key");
        assert!(
            !assertion.contains(&secret),
            "the assertion carries the private key"
        );
    }

    /// The header must name the algorithm the key actually signs with, for every
    /// algorithm the stack registers. A server selects the verification algorithm
    /// from this header, so a fixed `alg` would either refuse the key outright or
    /// present a signature under a name that does not describe it.
    ///
    /// ES256 is the case an adopter meets first: it is what adopter tooling writes
    /// for a locally generated client key.
    #[test]
    fn an_assertion_names_the_algorithm_the_client_key_states() {
        for (expected_alg, key) in [
            ("EdDSA", client_key(Some(KEY_ID))),
            ("ES256", es256_client_key(Some(KEY_ID))),
            ("RS256", rs256_client_key()),
            ("ES384", es384_client_key()),
            ("RS384", rs384_client_key()),
        ] {
            let key_id = key.kid.clone().expect("the test key carries a kid");
            let public: PublicJwk = key.public();
            let clock = Arc::new(TestClock::new(NOW));
            let provider = PrivateKeyJwt::with_clock(
                config(endpoint("https://tokens.example.org"), key),
                clock,
            )
            .unwrap_or_else(|error| {
                panic!("a {expected_alg} client key is usable as configured: {error}")
            });

            let assertion = provider
                .sign_assertion(NOW)
                .unwrap_or_else(|error| panic!("the {expected_alg} assertion is signed: {error}"));
            let (header, _, signature) = parts(&assertion);

            assert_eq!(
                header,
                json!({"alg": expected_alg, "typ": "client-authentication+jwt", "kid": key_id})
            );
            verify(signing_input(&assertion).as_bytes(), &signature, &public).unwrap_or_else(
                |error| {
                    panic!("the {expected_alg} assertion verifies under the client key: {error}")
                },
            );
        }
    }

    /// A replay-checking token endpoint refuses a repeated `jti`, so a fresh one
    /// per request is what makes a second token request possible at all.
    #[test]
    fn every_assertion_gets_its_own_jti() {
        let clock = Arc::new(TestClock::new(NOW));
        let provider = provider(endpoint("https://tokens.example.org"), &clock);

        let first = provider
            .sign_assertion(NOW)
            .expect("the assertion is signed");
        let second = provider
            .sign_assertion(NOW)
            .expect("the assertion is signed");

        let (_, first_claims, _) = parts(&first);
        let (_, second_claims, _) = parts(&second);
        assert_ne!(first_claims["jti"], second_claims["jti"]);
        assert_eq!(first_claims["iat"], second_claims["iat"]);
    }

    /// The assertion carries the stated audience exactly as written, with no
    /// normalization, because RFC 10070 section 4 has the server compare it with
    /// its issuer identifier by Simple String Comparison.
    #[test]
    fn the_assertion_audience_is_the_stated_value_as_written() {
        let clock = Arc::new(TestClock::new(NOW));
        let provider = PrivateKeyJwt::with_clock(
            config(
                endpoint("https://tokens.example.org"),
                client_key(Some(KEY_ID)),
            )
            .with_audience("https://tokens.example.org/"),
            clock.clone(),
        )
        .expect("the provider is usable as configured");

        let assertion = provider
            .sign_assertion(NOW)
            .expect("the assertion is signed");
        let (_, claims, _) = parts(&assertion);
        assert_eq!(claims["aud"], json!("https://tokens.example.org/"));
    }

    /// The request the token endpoint receives is the form-encoded grant the
    /// profile fixes, and it carries the assertion rather than a secret.
    #[tokio::test]
    async fn the_token_request_states_the_grant_and_the_authentication_method() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(TOKEN_PATH))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .and(header("accept", "application/json"))
            .and(body_string_contains("grant_type=client_credentials"))
            .and(body_string_contains(
                "client_id=urn%3Aexample%3Aclient%3Arelying-party",
            ))
            .and(body_string_contains(
                "client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer",
            ))
            .and(body_string_contains("client_assertion="))
            .respond_with(issued(Some(TOKEN_LIFETIME_SECONDS)))
            .mount(&server)
            .await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = provider(endpoint(&server.uri()), &clock);

        let token = provider
            .bearer_token()
            .await
            .expect("the token endpoint issued a credential");

        assert_eq!(token.expose(), ISSUED_CREDENTIAL);
        assert_eq!(token_requests(&server).await, 1);
    }

    /// The body of the one request a provider makes, decoded from form
    /// encoding, so a test can count parameters rather than substring-match a
    /// body it cannot parse.
    async fn request_form_body(server: &MockServer) -> Vec<(String, String)> {
        let requests = server
            .received_requests()
            .await
            .expect("the mock server records its requests");
        let body = String::from_utf8(requests[0].body.clone())
            .expect("the token request body is form-encoded ASCII");
        url::form_urlencoded::parse(body.as_bytes())
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect()
    }

    #[tokio::test]
    async fn task_exchanges_do_not_share_or_replace_the_service_token_cache() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(TOKEN_PATH))
            .and(body_string_contains("grant_type=client_credentials"))
            .respond_with(issued(Some(TOKEN_LIFETIME_SECONDS)))
            .expect(1)
            .mount(&server)
            .await;
        for (subject, credential) in [("grant-one", "task-one"), ("grant-two", "task-two")] {
            Mock::given(method("POST"))
                .and(path(TOKEN_PATH))
                .and(body_string_contains(format!("subject_token={subject}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "access_token": credential,
                    "token_type": "Bearer",
                    "issued_token_type": ACCESS_TOKEN_TYPE,
                    "expires_in": 300,
                    "scope": "records:read"
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        let clock = Arc::new(TestClock::new(NOW));
        let configured = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_resource("urn:registry:records")
                .with_scopes(["records:read"]),
            clock,
        )
        .unwrap();
        assert_eq!(
            configured.bearer_token().await.unwrap().expose(),
            ISSUED_CREDENTIAL
        );
        let (first, second) = tokio::join!(
            configured.exchange("grant-one"),
            configured.exchange("grant-two")
        );
        assert_eq!(first.unwrap().expose(), "task-one");
        assert_eq!(second.unwrap().expose(), "task-two");
        assert_eq!(
            configured.bearer_token().await.unwrap().expose(),
            ISSUED_CREDENTIAL
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 3);
        let mut assertion_ids = std::collections::BTreeSet::new();
        for request in requests {
            let form: std::collections::BTreeMap<_, _> = url::form_urlencoded::parse(&request.body)
                .into_owned()
                .collect();
            let (_, claims, _) = parts(&form["client_assertion"]);
            assert!(assertion_ids.insert(claims["jti"].as_str().unwrap().to_owned()));
            assert!(!form.contains_key("client_secret"));
            assert!(!form.contains_key("actor_token"));
            if form.contains_key("subject_token") {
                assert_eq!(form["grant_type"], TOKEN_EXCHANGE_GRANT_TYPE);
                assert_eq!(form["subject_token_type"], JWT_SUBJECT_TOKEN_TYPE);
                assert_eq!(form["requested_token_type"], ACCESS_TOKEN_TYPE);
                assert_eq!(form["resource"], "urn:registry:records");
                assert_eq!(form["scope"], "records:read");
            }
        }
    }

    #[tokio::test]
    async fn id_token_exchange_preserves_the_raw_lifetime_and_sends_the_exact_form() {
        for (scopes, lifetime) in [
            (None, Some(i64::MAX)),
            (Some(["records:read"]), Some(-1)),
            (None, None),
        ] {
            let mut answer = json!({
                "access_token": ISSUED_CREDENTIAL,
                "token_type": "Bearer",
                "issued_token_type": ACCESS_TOKEN_TYPE,
            });
            if let Some(lifetime) = lifetime {
                answer["expires_in"] = json!(lifetime);
            }
            let server =
                token_endpoint_serving(ResponseTemplate::new(200).set_body_json(answer)).await;
            let endpoint = endpoint(&server.uri());
            let key = client_key(Some(KEY_ID));
            let public = key.public();
            let mut config = config(endpoint.clone(), key).with_resource("urn:registry:records");
            if let Some(scopes) = scopes {
                config = config.with_scopes(scopes);
            }
            let client = PrivateKeyJwt::with_clock(config, Arc::new(TestClock::new(NOW))).unwrap();
            let token = client.exchange_id_token("verified-id-token").await.unwrap();
            assert!(token.access_token.expose() == ISSUED_CREDENTIAL);
            assert_eq!(token.expires_in, lifetime);
            assert_eq!(
                token.expires_at.is_some(),
                lifetime.is_some_and(|seconds| seconds > 0)
            );
            assert!(!format!("{token:?}").contains(ISSUED_CREDENTIAL));
            let form = request_form_body(&server).await;
            assert_eq!(form.len(), if scopes.is_some() { 9 } else { 8 });
            let mut form: std::collections::BTreeMap<_, _> = form.into_iter().collect();
            let assertion = form.remove("client_assertion").unwrap();
            let (_, claims, signature) = parts(&assertion);
            assert_eq!(claims["aud"], issuer(&endpoint));
            assert_eq!(claims["iss"], CLIENT_ID);
            assert_eq!(claims["sub"], CLIENT_ID);
            verify(signing_input(&assertion).as_bytes(), &signature, &public).unwrap();
            if scopes.is_some() {
                assert_eq!(form.remove("scope").as_deref(), Some("records:read"));
            }
            assert_eq!(
                form,
                [
                    ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
                    ("client_id", CLIENT_ID),
                    ("client_assertion_type", CLIENT_ASSERTION_TYPE),
                    ("subject_token", "verified-id-token"),
                    (
                        "subject_token_type",
                        "urn:ietf:params:oauth:token-type:id_token"
                    ),
                    ("requested_token_type", ACCESS_TOKEN_TYPE),
                    ("resource", "urn:registry:records"),
                ]
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .into_iter()
                .collect()
            );
        }
    }

    #[tokio::test]
    async fn identity_code_redemption_uses_pkce_and_signed_auth_without_a_resource() {
        let server = token_endpoint_serving(ResponseTemplate::new(200).set_body_json(json!({
            "id_token": "identity-code-test"
        })))
        .await;
        let token = code_provider(&server)
            .redeem_identity_code("synthetic-code", &redirect_uri(), CODE_VERIFIER)
            .await
            .unwrap();
        assert!(token.as_str() == "identity-code-test");
        let form: std::collections::BTreeMap<_, _> =
            request_form_body(&server).await.into_iter().collect();
        assert_eq!(form.len(), 7);
        assert_eq!(form["code_verifier"], CODE_VERIFIER);
        assert_eq!(form["client_assertion_type"], CLIENT_ASSERTION_TYPE);
        assert!(!form.contains_key("resource"));
        assert!(!form.contains_key("scope"));
    }

    #[tokio::test]
    async fn exchange_requires_explicit_destination_and_bounded_subject_before_io() {
        let server = MockServer::start().await;
        let clock = Arc::new(TestClock::new(NOW));
        let ordinary = provider(endpoint(&server.uri()), &clock);
        assert!(matches!(
            ordinary.exchange("grant").await,
            Err(TokenError::Configuration { .. })
        ));
        let configured = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_resource("urn:registry:records")
                .with_scopes(["records:read"]),
            clock,
        )
        .unwrap();
        for invalid in ["", "subject\r\ncanary", &"a".repeat(32 * 1024 + 1)] {
            let error = configured.exchange(invalid).await.unwrap_err();
            assert!(matches!(error, TokenError::Invalid { .. }));
            assert!(!error.to_string().contains("canary"));
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn exchange_requires_every_requested_scope_even_when_the_issuer_narrows() {
        for (scopes, accepted) in [
            (vec!["records:read", "records:write"], false),
            (vec!["records:read"], true),
        ] {
            let server = token_endpoint_serving(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "scope-test-credential",
                "token_type": "Bearer", "expires_in": 300,
                "issued_token_type": ACCESS_TOKEN_TYPE,
                "scope": "records:read"
            })))
            .await;
            let client = PrivateKeyJwt::with_clock(
                config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                    .with_resource("urn:registry:records")
                    .with_scopes(scopes),
                Arc::new(TestClock::new(NOW)),
            )
            .unwrap();
            let result = client.exchange("task-grant").await;
            if accepted {
                assert!(result.is_ok());
            } else {
                assert_eq!(result.unwrap_err(), TokenError::ScopeNarrowed);
            }
        }
    }

    #[tokio::test]
    async fn exchange_rejects_missing_or_wrong_issued_type_and_narrowed_scope() {
        for (issued_type, scope) in [
            (None, "records:read"),
            (Some(JWT_SUBJECT_TOKEN_TYPE), "records:read"),
            (Some(ACCESS_TOKEN_TYPE), "other:read"),
        ] {
            let mut body = json!({
                "access_token": "synthetic-credential-canary",
                "token_type": "Bearer", "expires_in": 300, "scope": scope
            });
            if let Some(kind) = issued_type {
                body["issued_token_type"] = json!(kind);
            }
            let server =
                token_endpoint_serving(ResponseTemplate::new(200).set_body_json(body)).await;
            let configured = PrivateKeyJwt::with_clock(
                config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                    .with_resource("urn:registry:records")
                    .with_scopes(["records:read"]),
                Arc::new(TestClock::new(NOW)),
            )
            .unwrap();
            let error = configured.exchange("grant").await.unwrap_err();
            assert!(!error.to_string().contains("canary"));
            if issued_type == Some(ACCESS_TOKEN_TYPE) {
                assert_eq!(error, TokenError::ScopeNarrowed);
            } else {
                assert!(matches!(error, TokenError::Protocol { status: 200 }));
            }
        }
    }

    /// A configured resource and scope set are sent once each, the scope as one
    /// canonical space-delimited parameter, and nothing of either when no
    /// configuration states them. This is the request half of RFC 8707 and
    /// RFC 6749 section 3.3 as the ThunderID-style issuers read them.
    #[tokio::test]
    async fn a_configured_resource_and_scopes_are_sent_once_each() {
        let server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let clock = Arc::new(TestClock::new(NOW));
        let configured = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_resource("urn:registry:evidence")
                .with_scopes(["evidence:invoke", "records:read"]),
            clock.clone(),
        )
        .expect("the provider is usable as configured");

        configured.bearer_token().await.expect("a credential");
        let body = request_form_body(&server).await;
        let count = |name: &str| body.iter().filter(|(key, _)| key == name).count();
        assert_eq!(count("resource"), 1, "the resource parameter is not unique");
        assert_eq!(count("scope"), 1, "the scope parameter is not unique");
        assert_eq!(
            body.iter()
                .find(|(key, _)| key == "resource")
                .expect("the resource is present")
                .1,
            "urn:registry:evidence"
        );
        assert_eq!(
            body.iter()
                .find(|(key, _)| key == "scope")
                .expect("the scope is present")
                .1,
            "evidence:invoke records:read",
            "the scopes are one canonical space-delimited parameter"
        );

        // Unconfigured: the parameters are absent, not empty.
        let plain_server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let unconfigured = provider(endpoint(&plain_server.uri()), &clock);
        unconfigured.bearer_token().await.expect("a credential");
        let body = request_form_body(&plain_server).await;
        assert!(!body.iter().any(|(key, _)| key == "resource"));
        assert!(!body.iter().any(|(key, _)| key == "scope"));
    }

    #[tokio::test]
    async fn scoped_client_credentials_only_add_the_scope_form_parameter() {
        for scoped in [false, true] {
            let server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
            let mut config = config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_resource("urn:registry:evidence");
            if scoped {
                config = config.with_scopes(["evidence:invoke", "records:read"]);
            }
            let provider = PrivateKeyJwt::with_clock(config, Arc::new(TestClock::new(NOW)))
                .expect("valid configuration");
            provider.bearer_token().await.expect("a credential");

            let form = request_form_body(&server).await;
            let assertion = &form
                .iter()
                .find(|(name, _)| name == "client_assertion")
                .unwrap()
                .1;
            let requests = server.received_requests().await.unwrap();
            let body = &requests[0].body;
            let scope = if scoped {
                "&scope=evidence%3Ainvoke+records%3Aread"
            } else {
                ""
            };
            // Use each request's fresh assertion to compare every encoded byte.
            let expected = format!(
                "grant_type=client_credentials&client_id=urn%3Aexample%3Aclient%3Arelying-party&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion={assertion}{scope}&resource=urn%3Aregistry%3Aevidence"
            );
            assert!(
                body == expected.as_bytes(),
                "the encoded token form differs"
            );
        }
    }

    /// The assertion audience and the resource indicator answer different
    /// questions — who checks the client's authentication versus which
    /// resource server the credential is for — so a provider configured with
    /// both must not let one stand in for the other.
    #[tokio::test]
    async fn the_assertion_audience_is_never_the_resource_indicator() {
        let server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_audience("https://issuer.example.org")
                .with_resource("urn:registry:evidence")
                .with_scopes(["evidence:invoke"]),
            clock.clone(),
        )
        .expect("the provider is usable as configured");

        let assertion = provider
            .sign_assertion(NOW)
            .expect("the assertion is signed");
        let (_, claims, _) = parts(&assertion);
        assert_eq!(claims["aud"], json!("https://issuer.example.org"));
        assert_ne!(
            claims["aud"],
            json!("urn:registry:evidence"),
            "the resource indicator was substituted for the assertion audience"
        );
        provider.bearer_token().await.expect("a credential");
        let body = request_form_body(&server).await;
        assert_eq!(
            body.iter()
                .find(|(key, _)| key == "resource")
                .expect("the resource is present")
                .1,
            "urn:registry:evidence"
        );
    }

    /// Two providers built from two configurations never hand each other a
    /// credential: the cache belongs to one immutable configuration, and the
    /// second provider's request carries its own resource and scopes. This is
    /// the configuration-isolation half of the scope and resource contract.
    #[tokio::test]
    async fn providers_do_not_share_credentials_across_configurations() {
        let read_server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let write_server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let clock = Arc::new(TestClock::new(NOW));
        let reader = PrivateKeyJwt::with_clock(
            config(endpoint(&read_server.uri()), client_key(Some(KEY_ID)))
                .with_resource("urn:registry:evidence")
                .with_scopes(["evidence:invoke"]),
            clock.clone(),
        )
        .expect("the provider is usable as configured");
        let writer = PrivateKeyJwt::with_clock(
            config(endpoint(&write_server.uri()), client_key(Some(KEY_ID)))
                .with_resource("urn:registry:other")
                .with_scopes(["evidence:invoke", "records:write"]),
            clock,
        )
        .expect("the provider is usable as configured");

        let first = reader
            .bearer_token()
            .await
            .expect("the reader acquires a credential");
        let second = writer
            .bearer_token()
            .await
            .expect("the writer acquires its own credential");
        assert_eq!(first.expose(), ISSUED_CREDENTIAL);
        assert_eq!(second.expose(), ISSUED_CREDENTIAL);
        // Each provider made exactly its own request; neither reused the other.
        assert_eq!(token_requests(&read_server).await, 1);
        assert_eq!(token_requests(&write_server).await, 1);
        // A reuse of the reader is served from its own cache, still alone.
        reader.bearer_token().await.expect("the cached credential");
        assert_eq!(token_requests(&read_server).await, 1);
        let writer_body = request_form_body(&write_server).await;
        assert_eq!(
            writer_body
                .iter()
                .find(|(key, _)| key == "scope")
                .expect("the writer states its scopes")
                .1,
            "evidence:invoke records:write"
        );
    }

    /// A server that states a `scope` missing a requested scope has issued a
    /// credential the deployment cannot use where it meant to. The provider
    /// refuses it before use and caches nothing, so the next caller asks the
    /// server again rather than replaying the narrowed credential.
    #[tokio::test]
    async fn a_response_scope_missing_a_requested_scope_is_refused_and_not_cached() {
        let server = token_endpoint_serving(issued_with_scope(
            Some(TOKEN_LIFETIME_SECONDS),
            Some("records:read"),
        ))
        .await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_scopes(["records:read", "records:write"]),
            clock,
        )
        .expect("the provider is usable as configured");

        assert_eq!(
            provider
                .bearer_token()
                .await
                .expect_err("the scope was narrowed"),
            TokenError::ScopeNarrowed
        );
        // Nothing was cached: the next acquisition reaches the server again.
        assert_eq!(
            provider
                .bearer_token()
                .await
                .expect_err("the narrowed credential was cached"),
            TokenError::ScopeNarrowed
        );
        assert_eq!(
            token_requests(&server).await,
            2,
            "a refused credential was replayed from the cache"
        );
    }

    #[tokio::test]
    async fn a_client_credentials_scope_claim_is_checked_before_the_cache() {
        let payload = URL_SAFE_NO_PAD.encode(br#"{"scope":"records:read"}"#);
        let server = token_endpoint_serving(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": format!("header.{payload}.signature"),
            "token_type": "Bearer",
            "expires_in": TOKEN_LIFETIME_SECONDS,
        })))
        .await;
        let reports = Arc::new(std::sync::Mutex::new(Vec::new()));
        let report = reports.clone();
        let provider = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_scopes(["records:read", "records:write"])
                .with_client_credentials_scope_check(move |missing| {
                    report
                        .lock()
                        .unwrap()
                        .extend(missing.iter().map(|name| (*name).to_owned()))
                }),
            Arc::new(TestClock::new(NOW)),
        )
        .expect("valid configuration");
        assert_eq!(
            provider.bearer_token().await.unwrap_err(),
            TokenError::ScopeNarrowed
        );
        assert!(provider.cached.read().await.is_none());
        assert_eq!(*reports.lock().unwrap(), ["records:write"]);
    }

    #[tokio::test]
    async fn a_covering_client_credentials_scope_claim_is_used_and_cached() {
        let payload = URL_SAFE_NO_PAD.encode(br#"{"scope":["records:read","records:write"]}"#);
        let server = token_endpoint_serving(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": format!("header.{payload}.signature"),
            "token_type": "Bearer",
            "expires_in": TOKEN_LIFETIME_SECONDS,
        })))
        .await;
        let provider = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_scopes(["records:read", "records:write"])
                .with_client_credentials_scope_check(|_| panic!("scope claim covered the request")),
            Arc::new(TestClock::new(NOW)),
        )
        .expect("valid configuration");
        provider.bearer_token().await.expect("covering claim");
        provider.bearer_token().await.expect("cached credential");
        assert_eq!(token_requests(&server).await, 1);
    }

    /// A stated response scope that covers the request, or one that grants
    /// more than was requested, is accepted and cached; an absent scope keeps
    /// RFC 6749's unchanged-scope meaning and is accepted for the same
    /// lifetime.
    #[tokio::test]
    async fn a_covering_or_absent_response_scope_is_accepted_and_cached() {
        for granted in [
            Some("records:read records:write"),
            Some("records:read records:write admin"),
            None,
        ] {
            let server =
                token_endpoint_serving(issued_with_scope(Some(TOKEN_LIFETIME_SECONDS), granted))
                    .await;
            let clock = Arc::new(TestClock::new(NOW));
            let provider = PrivateKeyJwt::with_clock(
                config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                    .with_scopes(["records:read", "records:write"]),
                clock,
            )
            .expect("the provider is usable as configured");

            provider.bearer_token().await.expect("a credential");
            provider
                .bearer_token()
                .await
                .expect("the cached credential");
            assert_eq!(
                token_requests(&server).await,
                1,
                "the credential for granted scope {granted:?} was not cached"
            );
        }
    }

    /// A malformed stated scope (doubled separators, a trailing separator, or
    /// bytes outside the scope-token set) is a response this provider cannot
    /// reason about, so it is refused as a protocol failure and cached nothing.
    #[tokio::test]
    async fn a_malformed_response_scope_is_a_protocol_failure() {
        for malformed in [
            "records:read  records:write",
            "records:read ",
            "re\u{00e9}cords",
        ] {
            let server = token_endpoint_serving(issued_with_scope(
                Some(TOKEN_LIFETIME_SECONDS),
                Some(malformed),
            ))
            .await;
            let clock = Arc::new(TestClock::new(NOW));
            let provider = PrivateKeyJwt::with_clock(
                config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                    .with_scopes(["records:read"]),
                clock,
            )
            .expect("the provider is usable as configured");

            assert_eq!(
                provider
                    .bearer_token()
                    .await
                    .expect_err("a malformed scope string is not a usable response"),
                TokenError::Protocol { status: 200 },
                "malformed scope {malformed:?}"
            );
        }
    }

    /// Keycloak states `"scope": ""` for a client-credentials grant whose client
    /// scopes are all kept out of the token scope. The empty statement grants
    /// no scope: a provider that requested none accepts and caches the
    /// credential, and one that requested scopes refuses it as narrowed.
    #[tokio::test]
    async fn an_empty_response_scope_grants_no_scope() {
        let server =
            token_endpoint_serving(issued_with_scope(Some(TOKEN_LIFETIME_SECONDS), Some(""))).await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = provider(endpoint(&server.uri()), &clock);
        provider.bearer_token().await.expect("a credential");
        provider
            .bearer_token()
            .await
            .expect("the cached credential");
        assert_eq!(token_requests(&server).await, 1);

        let server =
            token_endpoint_serving(issued_with_scope(Some(TOKEN_LIFETIME_SECONDS), Some(""))).await;
        let provider = PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID))).with_scopes(["records:read"]),
            Arc::new(TestClock::new(NOW)),
        )
        .expect("the provider is usable as configured");
        assert_eq!(
            provider
                .bearer_token()
                .await
                .expect_err("an empty scope does not cover a requested scope"),
            TokenError::ScopeNarrowed
        );
    }

    /// A credential is reused while it has more life left than the refresh margin,
    /// and a caller arriving inside the margin gets a fresh one instead of a
    /// credential that may expire in flight.
    #[tokio::test]
    async fn a_cached_credential_is_reused_until_the_refresh_margin() {
        let server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = provider(endpoint(&server.uri()), &clock);

        provider.bearer_token().await.expect("a first credential");
        assert_eq!(token_requests(&server).await, 1);

        // Well inside the cached lifetime.
        clock.set(NOW + TOKEN_LIFETIME_SECONDS - DEFAULT_REFRESH_MARGIN_SECONDS - 1);
        provider
            .bearer_token()
            .await
            .expect("the cached credential");
        assert_eq!(
            token_requests(&server).await,
            1,
            "a usable cached credential was discarded"
        );

        // The first instant inside the refresh margin.
        clock.set(NOW + TOKEN_LIFETIME_SECONDS - DEFAULT_REFRESH_MARGIN_SECONDS);
        provider
            .bearer_token()
            .await
            .expect("a replacement credential");
        assert_eq!(
            token_requests(&server).await,
            2,
            "a credential inside the refresh margin was reused"
        );
    }

    /// A host clock steps backward for ordinary reasons: an NTP correction, a
    /// virtual machine resuming, an operator setting it by hand. A credential
    /// whose deadline was a wall-clock time would look fresh again for as long as
    /// the step was wide, and the provider would keep presenting a credential the
    /// authorization server has already expired.
    #[tokio::test]
    async fn a_cached_credential_is_not_reused_after_the_host_clock_steps_backward() {
        let server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = provider(endpoint(&server.uri()), &clock);

        provider.bearer_token().await.expect("a first credential");
        assert_eq!(token_requests(&server).await, 1);

        // The whole stated lifetime really elapsed, so the credential is spent.
        clock.set(NOW + TOKEN_LIFETIME_SECONDS);
        // Then the host clock is corrected far enough backward that its reading
        // is before the credential was issued at all.
        clock.step_wall_clock_backward(TOKEN_LIFETIME_SECONDS * 2);
        assert!(
            clock.unix_seconds() < NOW,
            "the correction lands before the credential was issued"
        );

        provider
            .bearer_token()
            .await
            .expect("a replacement credential");
        assert_eq!(
            token_requests(&server).await,
            2,
            "a spent credential was replayed after the host clock stepped backward"
        );
    }

    /// A stated lifetime the issuer never bounded, such as `i64::MAX`, must not
    /// keep a credential cached for the life of the process. The provider clamps
    /// it to its own configured maximum before caching.
    #[tokio::test]
    async fn an_unbounded_stated_lifetime_is_clamped_to_the_configured_maximum() {
        let server = token_endpoint_serving(issued(Some(i64::MAX))).await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = provider(endpoint(&server.uri()), &clock);

        provider.bearer_token().await.expect("a first credential");
        assert_eq!(token_requests(&server).await, 1);

        // Well inside the clamped lifetime, despite the issuer stating an
        // effectively unbounded one.
        clock.set(NOW + MAXIMUM_CACHED_TOKEN_LIFETIME_SECONDS - DEFAULT_REFRESH_MARGIN_SECONDS - 1);
        provider
            .bearer_token()
            .await
            .expect("the cached credential");
        assert_eq!(
            token_requests(&server).await,
            1,
            "a usable cached credential was discarded"
        );

        // The first instant inside the refresh margin of the clamped lifetime.
        clock.set(NOW + MAXIMUM_CACHED_TOKEN_LIFETIME_SECONDS - DEFAULT_REFRESH_MARGIN_SECONDS);
        provider
            .bearer_token()
            .await
            .expect("a replacement credential");
        assert_eq!(
            token_requests(&server).await,
            2,
            "an unbounded stated lifetime was cached past the configured maximum"
        );
    }

    /// A server that states no lifetime, or one that is already zero or
    /// negative, has told the client nothing it may cache against, so every
    /// request acquires its own credential rather than writing an unusable one
    /// into the cache.
    #[tokio::test]
    async fn a_credential_without_a_stated_lifetime_is_not_cached() {
        for expires_in in [None, Some(0), Some(-1)] {
            let server = token_endpoint_serving(issued(expires_in)).await;
            let clock = Arc::new(TestClock::new(NOW));
            let provider = provider(endpoint(&server.uri()), &clock);

            provider.bearer_token().await.expect("a first credential");
            provider.bearer_token().await.expect("a second credential");

            assert_eq!(
                token_requests(&server).await,
                2,
                "expires_in {expires_in:?} was cached"
            );
        }
    }

    /// Many callers starting at once must not each open a token request. The
    /// first one performs it and the rest use what it cached.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_make_one_token_request() {
        let server = token_endpoint_serving(
            issued(Some(TOKEN_LIFETIME_SECONDS)).set_delay(Duration::from_millis(50)),
        )
        .await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = Arc::new(provider(endpoint(&server.uri()), &clock));

        let callers: Vec<_> = (0..20)
            .map(|_| {
                let provider = provider.clone();
                tokio::spawn(async move { provider.bearer_token().await })
            })
            .collect();
        for caller in callers {
            let token = caller
                .await
                .expect("the caller task ran")
                .expect("every caller received a credential");
            assert_eq!(token.expose(), ISSUED_CREDENTIAL);
        }

        assert_eq!(
            token_requests(&server).await,
            1,
            "concurrent callers stampeded the token endpoint"
        );
    }

    /// Tokio's asynchronous mutex is not poisoned when a guard is dropped
    /// mid-await, unlike `std::sync::Mutex`. A caller abandoned while it holds
    /// the refresh lock, whether by cancellation or a panic elsewhere in the
    /// same task, must still let the next caller acquire the lock and receive
    /// a credential rather than waiting on a lock nothing will ever release.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_acquisition_releases_the_refresh_lock_for_the_next_caller() {
        let server = token_endpoint_serving(
            issued(Some(TOKEN_LIFETIME_SECONDS)).set_delay(Duration::from_millis(200)),
        )
        .await;
        let clock = Arc::new(TestClock::new(NOW));
        let provider = Arc::new(provider(endpoint(&server.uri()), &clock));

        let abandoned = {
            let provider = provider.clone();
            tokio::spawn(async move { provider.bearer_token().await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        abandoned.abort();
        let _ = abandoned.await;

        let token = tokio::time::timeout(Duration::from_secs(2), provider.bearer_token())
            .await
            .expect("the refresh lock was not left held by the abandoned acquisition")
            .expect("a subsequent caller still receives a credential");
        assert_eq!(token.expose(), ISSUED_CREDENTIAL);
        // The abandoned task's own request reaching the server proves it was
        // past the lock acquisition, and the response delay of four times the
        // abort delay proves it was still awaiting that request, so still
        // holding the lock, when the abort landed.
        assert_eq!(
            token_requests(&server).await,
            2,
            "the abandoned task never reached the token request it would have held the lock for"
        );
    }

    /// A declined request reports a supported code and nothing else. Descriptions
    /// and unknown code spellings are server-authored text, so they must not reach
    /// the caller's diagnostic.
    #[tokio::test]
    async fn a_declined_token_request_reports_only_the_supported_code() {
        let cases = [
            (
                400,
                json!({"error": "invalid_request"}).to_string(),
                JSON_MEDIA_TYPE,
                TokenError::Refused {
                    code: OAuthErrorCode::InvalidRequest,
                },
            ),
            (
                401,
                json!({"error": "invalid_client", "error_description": "canary assertion detail"})
                    .to_string(),
                JSON_MEDIA_TYPE,
                TokenError::Refused {
                    code: OAuthErrorCode::InvalidClient,
                },
            ),
            (
                400,
                json!({
                    "error": "invalid_target",
                    "error_description": "canary resource detail"
                })
                .to_string(),
                JSON_MEDIA_TYPE,
                TokenError::Refused {
                    code: OAuthErrorCode::InvalidTarget,
                },
            ),
            (
                400,
                json!({"error": "canary_extension_code"}).to_string(),
                JSON_MEDIA_TYPE,
                TokenError::Refused {
                    code: OAuthErrorCode::Other,
                },
            ),
            (
                400,
                "canary not json at all".to_owned(),
                JSON_MEDIA_TYPE,
                TokenError::Protocol { status: 400 },
            ),
            (
                403,
                json!({"error": "invalid_client"}).to_string(),
                JSON_MEDIA_TYPE,
                TokenError::Protocol { status: 403 },
            ),
            (
                500,
                json!({"error": "server_error"}).to_string(),
                JSON_MEDIA_TYPE,
                TokenError::Protocol { status: 500 },
            ),
            // A real authorization server states a charset parameter on its
            // JSON responses; the essence the gate compares against must
            // still match with one present.
            (
                400,
                json!({"error": "invalid_request"}).to_string(),
                "application/json; charset=utf-8",
                TokenError::Refused {
                    code: OAuthErrorCode::InvalidRequest,
                },
            ),
        ];

        for (status, body, media_type, expected) in cases {
            let server = token_endpoint_serving(
                ResponseTemplate::new(status).set_body_raw(body.clone(), media_type),
            )
            .await;
            let clock = Arc::new(TestClock::new(NOW));
            let provider = provider(endpoint(&server.uri()), &clock);

            let error = provider
                .bearer_token()
                .await
                .expect_err("the token endpoint declined");
            assert_eq!(error, expected, "status {status}");
            let rendered = error.to_string();
            assert!(!rendered.contains("canary"), "{rendered}");
        }
    }

    /// A 400 or 401 body is read as a refusal only when it is announced in the
    /// media type the request asked for. An intermediary that answers in a
    /// different media type, or none at all, never reached the authorization
    /// server's own refusal logic, so it must be reported as a protocol failure
    /// rather than as a refusal the adopter cannot act on.
    #[tokio::test]
    async fn a_declined_status_in_the_wrong_media_type_is_a_protocol_failure() {
        let refusal = json!({"error": "invalid_request"}).to_string();
        let cases = [
            (
                400,
                ResponseTemplate::new(400).set_body_bytes(refusal.clone()),
                "absent content type",
            ),
            (
                401,
                ResponseTemplate::new(401).set_body_raw(refusal.clone(), "text/plain"),
                "wrong content type",
            ),
        ];

        for (status, response, label) in cases {
            let server = token_endpoint_serving(response).await;
            let clock = Arc::new(TestClock::new(NOW));
            let provider = provider(endpoint(&server.uri()), &clock);

            let error = provider
                .bearer_token()
                .await
                .expect_err("the answer is not a usable refusal");
            assert_eq!(error, TokenError::Protocol { status }, "{label}");
        }
    }

    /// An answer that is not a usable token response is a protocol failure, never
    /// a credential. Each of these would otherwise become a request the deployment
    /// refuses for a reason the adopter cannot see.
    #[tokio::test]
    async fn an_unusable_token_response_is_refused() {
        let cases = [
            (
                "a success in the wrong media type",
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/plain")
                    .set_body_string(
                        json!({"access_token": "canary", "token_type": "Bearer"}).to_string(),
                    ),
            ),
            (
                "a success carrying no credential",
                ResponseTemplate::new(200).set_body_json(json!({"token_type": "Bearer"})),
            ),
            (
                "a credential the service request cannot present",
                ResponseTemplate::new(200).set_body_json(
                    json!({"access_token": "canary", "token_type": "mac", "expires_in": 300}),
                ),
            ),
            (
                "a credential that is not header safe",
                ResponseTemplate::new(200)
                    .set_body_json(json!({"access_token": "canary token", "token_type": "Bearer"})),
            ),
            (
                "an unreadable success body",
                ResponseTemplate::new(200).set_body_raw("{", "application/json"),
            ),
            (
                "a redirect instead of an answer",
                ResponseTemplate::new(302).insert_header("location", "https://elsewhere.invalid/"),
            ),
        ];

        for (description, response) in cases {
            let server = token_endpoint_serving(response).await;
            let clock = Arc::new(TestClock::new(NOW));
            let provider = provider(endpoint(&server.uri()), &clock);

            let error = provider
                .bearer_token()
                .await
                .expect_err("the answer is not a usable token response");
            let rendered = error.to_string();
            assert!(!rendered.contains("canary"), "{description}: {rendered}");
            assert!(
                matches!(
                    error,
                    TokenError::Protocol { .. } | TokenError::Invalid { .. }
                ),
                "{description}: {error:?}"
            );
        }
    }

    /// A token the server sent that this client cannot present is the server's
    /// fault, so it is a protocol failure whichever client read the answer.
    #[tokio::test]
    async fn an_unusable_token_in_the_answer_is_a_protocol_failure() {
        for access_token in ["has space", ""] {
            let server = token_endpoint_serving(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"access_token": access_token, "token_type": "Bearer"})),
            )
            .await;
            let clock = Arc::new(TestClock::new(NOW));
            let provider = provider(endpoint(&server.uri()), &clock);

            let error = provider
                .bearer_token()
                .await
                .expect_err("the answer carries an unusable token");

            assert_eq!(error, TokenError::Protocol { status: 200 });
        }
    }

    /// A token endpoint that never answers is reported as a transport failure, so
    /// a caller can tell an unreachable server from a refusal.
    #[tokio::test]
    async fn a_token_endpoint_that_cannot_be_reached_reports_a_transport_failure() {
        // The port is reserved and released, so the connection attempt is refused
        // rather than answered.
        let reservation =
            TcpListener::bind(("127.0.0.1", 0)).expect("a loopback port is available");
        let port = reservation
            .local_addr()
            .expect("the reservation has an address")
            .port();
        drop(reservation);
        let clock = Arc::new(TestClock::new(NOW));
        let provider = provider(endpoint(&format!("http://127.0.0.1:{port}")), &clock);

        let error = provider
            .bearer_token()
            .await
            .expect_err("nothing is listening");
        assert_eq!(
            error,
            TokenError::Transport {
                kind: TransportKind::Connect
            }
        );
    }

    #[test]
    fn requested_scope_validation_preserves_reasons_and_exact_bounds() {
        for (scopes, reason) in [
            (vec![], "the requested scopes must state at least one scope"),
            (
                (0..33).map(|i| format!("scope:{i}")).collect(),
                "the requested scopes must be at most 32 values",
            ),
            (
                vec!["a".repeat(257)],
                "the requested scopes must be 1..=256 byte RFC 6749 scope-tokens",
            ),
            (
                vec!["bad scope".into()],
                "the requested scopes must be 1..=256 byte RFC 6749 scope-tokens",
            ),
            (
                vec!["read".into(), "read".into()],
                "the requested scopes must not repeat a value",
            ),
            (
                (0..16)
                    .map(|i| format!("{i:x}{}", "a".repeat(255)))
                    .collect(),
                "the requested scopes must encode within 4096 bytes",
            ),
        ] {
            assert_eq!(
                validate_requested_scopes(&scopes),
                Err(TokenError::Configuration { reason })
            );
        }
        for scopes in [
            (0..32).map(|i| format!("scope:{i}")).collect::<Vec<_>>(),
            vec!["a".repeat(256)],
            (0..16)
                .map(|i| format!("{i:x}{}", "a".repeat(if i == 15 { 255 } else { 254 })))
                .collect(),
        ] {
            validate_requested_scopes(&scopes).unwrap();
        }
    }

    /// A provider that could not authenticate, could not protect its assertion in
    /// transit, or could not sign at all fails at construction rather than once
    /// per request.
    #[test]
    fn nonsecret_identity_check_keeps_the_constructor_transport_and_identity_rules() {
        for endpoint in [
            "https://identity.invalid/token?realm=test",
            "http://127.0.0.1:1/token",
            "http://[::1]:1/token",
            "http://localhost:1/token",
        ] {
            let endpoint = Url::parse(endpoint).unwrap();
            PrivateKeyJwtConfig::check_identity(&endpoint, "client", "urn:identity:test").unwrap();
        }
        for (endpoint, client, audience, reason) in [
            (
                "https://identity.test/token",
                "",
                "https://identity.test",
                "the client identifier must not be empty",
            ),
            (
                "https://identity.test/token",
                "  ",
                "https://identity.test",
                "the client identifier must not be empty",
            ),
            (
                "https://identity.test/token",
                "client",
                "  ",
                "the assertion audience must not be empty",
            ),
            (
                "https://user@identity.test/token",
                "client",
                "https://identity.test",
                "the token endpoint must carry no credentials or fragment",
            ),
            (
                "https://identity.test/token#fragment",
                "client",
                "https://identity.test",
                "the token endpoint must carry no credentials or fragment",
            ),
            (
                "http://identity.test/token",
                "client",
                "https://identity.test",
                "the token endpoint must use HTTPS, or HTTP with a loopback host",
            ),
        ] {
            assert!(
                matches!(PrivateKeyJwtConfig::check_identity(&Url::parse(endpoint).unwrap(),client,audience),Err(TokenError::Configuration {reason:actual}) if actual==reason)
            );
        }
    }

    /// RFC 10070 section 4 makes the authorization server's issuer identifier the
    /// sole audience of a client assertion, so the provider has no audience of
    /// its own to fall back on, and a configuration that states none is refused
    /// when the provider is built.
    #[test]
    fn a_configuration_that_states_no_assertion_audience_is_refused() {
        let error = PrivateKeyJwt::new(PrivateKeyJwtConfig::new(
            endpoint("https://tokens.example.org"),
            CLIENT_ID,
            client_key(Some(KEY_ID)),
        ))
        .expect_err("a configuration without an assertion audience is refused");
        assert_eq!(
            error,
            TokenError::Configuration {
                reason: "the assertion audience must be stated as the authorization server's issuer identifier"
            }
        );
    }

    #[test]
    fn an_unusable_provider_configuration_is_refused() {
        let cases: Vec<(&str, PrivateKeyJwtConfig)> = vec![
            (
                "the client identifier must not be empty",
                PrivateKeyJwtConfig::new(
                    endpoint("https://tokens.example.org"),
                    "   ",
                    client_key(Some(KEY_ID)),
                )
                .with_audience("https://tokens.example.org"),
            ),
            (
                "the token endpoint must use HTTPS, or HTTP with a loopback host",
                config(
                    endpoint("http://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                ),
            ),
            (
                "the token endpoint must carry no credentials or fragment",
                config(
                    "https://client:canary@tokens.example.org/token"
                        .parse()
                        .expect("the endpoint parses"),
                    client_key(Some(KEY_ID)),
                ),
            ),
            (
                "the token endpoint must carry no credentials or fragment",
                config(
                    "https://tokens.example.org/token#canary"
                        .parse()
                        .expect("the endpoint parses"),
                    client_key(Some(KEY_ID)),
                ),
            ),
            (
                "the assertion audience must not be empty",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_audience(""),
            ),
            (
                "the assertion audience must not be empty",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_audience("   "),
            ),
            (
                "the client key must carry a key identifier",
                config(endpoint("https://tokens.example.org"), client_key(None)),
            ),
            (
                "the client key must carry a key identifier",
                config(endpoint("https://tokens.example.org"), {
                    let mut key = es256_client_key(None);
                    key.kid = None;
                    key
                }),
            ),
            (
                "the assertion lifetime must be within 1..=300 seconds",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_assertion_lifetime_seconds(0),
            ),
            (
                "the assertion lifetime must be within 1..=300 seconds",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_assertion_lifetime_seconds(MAXIMUM_ASSERTION_LIFETIME_SECONDS + 1),
            ),
            (
                "the refresh margin must not be negative",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_refresh_margin_seconds(-1),
            ),
            (
                "the timeouts must be greater than zero",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_attempt_timeout(Duration::ZERO),
            ),
            (
                "the client key cannot sign a client assertion",
                config(
                    endpoint("https://tokens.example.org"),
                    unsignable_es256_client_key(),
                ),
            ),
            (
                "the client key cannot sign a client assertion",
                config(
                    endpoint("https://tokens.example.org"),
                    unsignable_rs256_client_key(),
                ),
            ),
            (
                "the client key's halves belong to different key pairs",
                config(
                    endpoint("https://tokens.example.org"),
                    mismatched_eddsa_client_key(),
                ),
            ),
            (
                "the client key cannot sign a client assertion",
                config(
                    endpoint("https://tokens.example.org"),
                    mismatched_es256_client_key(),
                ),
            ),
            (
                "the pinned certificate authority bundle carries no certificate",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_trusted_root_certificates(Vec::new()),
            ),
            (
                "the pinned certificate authority bundle exceeds the accepted byte bound",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_trusted_root_certificates(vec![
                    b'x';
                    crate::MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES
                        + 1
                ]),
            ),
            (
                "the pinned certificate authority bundle is not readable PEM",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_trusted_root_certificates(
                    b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".to_vec(),
                ),
            ),
            (
                "the resource must be one absolute URI without a fragment or userinfo",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_resource("registry:evidence#fragment"),
            ),
            (
                "the resource must be one absolute URI without a fragment or userinfo",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_resource("https://client:canary@registry.example.org/"),
            ),
            (
                "the resource must be one absolute URI without a fragment or userinfo",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_resource("/relative/path"),
            ),
            (
                "the resource must be one absolute URI without a fragment or userinfo",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_resource(""),
            ),
            (
                "the requested scopes must state at least one scope",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_scopes(Vec::<String>::new()),
            ),
            (
                "the requested scopes must be 1..=256 byte RFC 6749 scope-tokens",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_scopes(["records:read", ""]),
            ),
            (
                "the requested scopes must be 1..=256 byte RFC 6749 scope-tokens",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_scopes(["records:read", "re\u{00e9}cords"]),
            ),
            (
                "the requested scopes must be 1..=256 byte RFC 6749 scope-tokens",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_scopes(["a".repeat(MAXIMUM_REQUESTED_SCOPE_BYTES + 1)]),
            ),
            (
                "the requested scopes must not repeat a value",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_scopes(["records:read", "records:read"]),
            ),
            (
                "the requested scopes must be at most 32 values",
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_scopes((0..=MAXIMUM_REQUESTED_SCOPES).map(|index| format!("scope:{index}"))),
            ),
        ];

        for (reason, candidate) in cases {
            let error = PrivateKeyJwt::new(candidate).expect_err(reason);
            assert_eq!(error, TokenError::Configuration { reason });
        }
    }

    /// ML-DSA client assertions are not offered yet, so an ML-DSA client key is
    /// refused at construction, and the refusal names no key material.
    #[test]
    fn an_ml_dsa_client_key_is_refused_at_construction() {
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

        let mut key = generate_private_jwk(GeneratedKeyAlgorithm::MlDsa65).expect("ML-DSA-65 key");
        key.kid = Some(KEY_ID.to_owned());
        let seed = key.priv_key.clone().expect("seed");
        let error = PrivateKeyJwt::new(config(endpoint("https://tokens.example.org"), key))
            .expect_err("an ML-DSA client key must be refused");
        assert_eq!(
            error,
            TokenError::Configuration {
                reason: "the client key must state a supported signing algorithm"
            }
        );
        assert!(!format!("{error} {error:?}").contains(&seed));
    }

    /// A key, a cached credential, and an assertion are all secrets. None of them
    /// may reach a rendering.
    #[tokio::test]
    async fn debug_output_never_carries_the_client_key_or_the_credential() {
        let server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let key = client_key(Some(KEY_ID));
        let secret = key
            .d
            .clone()
            .expect("the test key carries private material");
        let candidate = config(endpoint(&server.uri()), key);
        let rendered = format!("{candidate:?}");
        assert!(!rendered.contains(&secret), "{rendered}");

        let clock = Arc::new(TestClock::new(NOW));
        let provider = PrivateKeyJwt::with_clock(candidate, clock.clone())
            .expect("the provider is usable as configured");
        provider.bearer_token().await.expect("a credential");
        let rendered = format!("{provider:?}");
        assert!(!rendered.contains(&secret), "{rendered}");
        assert!(!rendered.contains(ISSUED_CREDENTIAL), "{rendered}");
        assert!(rendered.contains(KEY_ID), "the key identifier is public");
    }

    /// A caller can put userinfo in the token endpoint it names, and a rendering
    /// that carried it through would print that credential wherever the
    /// configuration is rendered: a wider `Debug`, a panic message, a tracing
    /// field.
    #[test]
    fn debug_output_withholds_userinfo_the_caller_put_in_the_token_endpoint() {
        let candidate = config(
            Url::parse("https://client:s3cr3t@issuer.example.org/token?secret-query=canary")
                .expect("the token endpoint parses"),
            client_key(Some(KEY_ID)),
        );

        let rendered = format!("{candidate:?}");

        assert!(!rendered.contains("s3cr3t"), "{rendered}");
        assert!(!rendered.contains("secret-query"), "{rendered}");
        assert!(!rendered.contains("canary"), "{rendered}");
        // The separator is what makes a userinfo component one, and no other
        // field of this rendering carries it, so its absence is what proves none
        // was rendered under any spelling.
        assert!(!rendered.contains('@'), "{rendered}");
        // The endpoint still has to be recognizable, or the rendering is no use
        // for telling one misconfigured deployment from another.
        assert!(rendered.contains("issuer.example.org/token"), "{rendered}");

        let provider = PrivateKeyJwt::new(config(
            Url::parse("https://issuer.example.org/token?secret-query=canary")
                .expect("the token endpoint parses"),
            client_key(Some(KEY_ID)),
        ))
        .expect("a query-bearing token endpoint remains usable");
        let rendered = format!("{provider:?}");
        assert!(!rendered.contains("secret-query"), "{rendered}");
        assert!(!rendered.contains("canary"), "{rendered}");
        assert!(rendered.contains("issuer.example.org/token"), "{rendered}");
    }
    #[test]
    fn resource_indicator_requires_exact_ascii_uri_bytes() {
        for resource in [
            " urn:registry:evidence",
            "urn:registry:evidence ",
            "urn:registry:evidence\n",
            "urn:registry:café",
            "https://registry.example.org/{record}",
            "urn:registry:evidence%GG",
            "urn:registry:evidence%2",
        ] {
            assert!(!valid_resource_uri(resource));
            let error = PrivateKeyJwt::new(
                config(
                    endpoint("https://tokens.example.org"),
                    client_key(Some(KEY_ID)),
                )
                .with_resource(resource),
            )
            .expect_err("the raw resource bytes are not an RFC 3986 URI");
            assert_eq!(
                error,
                TokenError::Configuration {
                    reason: "the resource must be one absolute URI without a fragment or userinfo"
                }
            );
        }
        let overlong = format!("urn:registry:{}", "a".repeat(MAXIMUM_RESOURCE_URI_BYTES));
        assert!(!valid_resource_uri(&overlong));
        assert!(PrivateKeyJwt::new(
            config(
                endpoint("https://tokens.example.org"),
                client_key(Some(KEY_ID))
            )
            .with_resource(overlong)
        )
        .is_err());
        assert!(valid_resource_uri("urn:registry:evidence%20record"));
        PrivateKeyJwt::new(
            config(
                endpoint("https://tokens.example.org"),
                client_key(Some(KEY_ID)),
            )
            .with_resource("urn:registry:evidence%20record"),
        )
        .expect("a complete ASCII percent escape is accepted");
    }

    const REDIRECT_URI: &str = "https://review.example.org/signed-in";
    const CODE_VERIFIER: &str = "verifier-0123456789-0123456789-0123456789-0123456789";

    fn redirect_uri() -> Url {
        Url::parse(REDIRECT_URI).expect("the redirect URI parses")
    }

    fn code_provider(server: &MockServer) -> PrivateKeyJwt {
        PrivateKeyJwt::with_clock(
            config(endpoint(&server.uri()), client_key(Some(KEY_ID)))
                .with_resource("urn:registry:records")
                .with_scopes(["openid", "records:read"]),
            Arc::new(TestClock::new(NOW)),
        )
        .expect("the provider is usable as configured")
    }

    /// The authorization-code grant of RFC 6749 section 4.1.3 with the PKCE
    /// verifier of RFC 7636 section 4.5, authenticated by the same client
    /// assertion, naming the configured resource and no scope.
    #[tokio::test]
    async fn an_authorization_code_is_redeemed_with_its_verifier_and_the_client_assertion() {
        let server = token_endpoint_serving(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ISSUED_CREDENTIAL,
            "token_type": "Bearer",
            "expires_in": TOKEN_LIFETIME_SECONDS,
            "scope": "openid records:read",
            "id_token": "synthetic-id-token",
        })))
        .await;
        let provider = code_provider(&server);

        let redeemed = provider
            .redeem_authorization_code("synthetic-code", &redirect_uri(), CODE_VERIFIER)
            .await
            .expect("the code is redeemed");

        assert_eq!(redeemed.access_token().expose(), ISSUED_CREDENTIAL);
        assert_eq!(redeemed.id_token(), Some("synthetic-id-token"));
        assert!(redeemed.expires_at().is_some());
        let form = request_form_body(&server).await;
        let names: Vec<&str> = form.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "grant_type",
                "client_id",
                "client_assertion_type",
                "client_assertion",
                "code",
                "redirect_uri",
                "code_verifier",
                "resource",
            ]
        );
        let value = |name: &str| {
            form.iter()
                .find(|(candidate, _)| candidate == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(value("grant_type"), Some("authorization_code"));
        assert_eq!(value("code"), Some("synthetic-code"));
        assert_eq!(value("redirect_uri"), Some(REDIRECT_URI));
        assert_eq!(value("code_verifier"), Some(CODE_VERIFIER));
        assert_eq!(value("resource"), Some("urn:registry:records"));
        // The redeemed credential is the signed-in user's, never the client's
        // own, so it neither reads nor fills the service-token cache.
        assert!(provider.cached.read().await.is_none());
    }

    #[tokio::test]
    async fn a_redeemed_code_hands_its_access_token_to_the_caller() {
        let server = token_endpoint_serving(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ISSUED_CREDENTIAL,
            "token_type": "Bearer",
            "expires_in": TOKEN_LIFETIME_SECONDS,
            "scope": "openid records:read",
        })))
        .await;
        let redeemed = code_provider(&server)
            .redeem_authorization_code("synthetic-code", &redirect_uri(), CODE_VERIFIER)
            .await
            .expect("the code is redeemed");

        let token = redeemed.into_access_token();

        assert_eq!(token.expose(), ISSUED_CREDENTIAL);
    }

    #[tokio::test]
    async fn authorization_code_redemption_refuses_malformed_inputs_before_io() {
        let server = token_endpoint_serving(issued(Some(TOKEN_LIFETIME_SECONDS))).await;
        let provider = code_provider(&server);
        let long_code = "c".repeat(4 * 1024 + 1);
        for (code, verifier) in [
            ("", CODE_VERIFIER),
            ("code\r\ncanary", CODE_VERIFIER),
            (long_code.as_str(), CODE_VERIFIER),
            ("synthetic-code", "too-short-canary"),
            (
                "synthetic-code",
                "verifier+canary-0123456789-0123456789-0123456789",
            ),
        ] {
            let error = provider
                .redeem_authorization_code(code, &redirect_uri(), verifier)
                .await
                .expect_err("the malformed input is refused");
            assert!(matches!(error, TokenError::Invalid { .. }), "{error:?}");
            assert!(!error.to_string().contains("canary"));
        }
        let with_fragment = Url::parse("https://review.example.org/signed-in#canary").unwrap();
        let error = provider
            .redeem_authorization_code("synthetic-code", &with_fragment, CODE_VERIFIER)
            .await
            .expect_err("a redirect URI with a fragment is refused");
        assert!(matches!(error, TokenError::Invalid { .. }));
        assert_eq!(token_requests(&server).await, 0);
    }

    #[tokio::test]
    async fn a_redeemed_code_states_no_expiry_when_the_issuer_states_no_lifetime() {
        let server = token_endpoint_serving(issued_with_scope(None, None)).await;
        let redeemed = code_provider(&server)
            .redeem_authorization_code("synthetic-code", &redirect_uri(), CODE_VERIFIER)
            .await
            .expect("the code is redeemed");
        assert!(redeemed.expires_at().is_none());
        assert!(redeemed.id_token().is_none());
    }

    #[tokio::test]
    async fn a_redeemed_code_missing_a_requested_scope_is_refused() {
        let server = token_endpoint_serving(issued_with_scope(
            Some(TOKEN_LIFETIME_SECONDS),
            Some("openid"),
        ))
        .await;
        let error = code_provider(&server)
            .redeem_authorization_code("synthetic-code", &redirect_uri(), CODE_VERIFIER)
            .await
            .expect_err("a narrowed grant is refused");
        assert_eq!(error, TokenError::ScopeNarrowed);
    }

    #[tokio::test]
    async fn a_declined_code_reports_only_the_registered_code() {
        let server = token_endpoint_serving(ResponseTemplate::new(400).set_body_json(json!({
            "error": "invalid_grant",
            "error_description": "canary"
        })))
        .await;
        let error = code_provider(&server)
            .redeem_authorization_code("synthetic-code", &redirect_uri(), CODE_VERIFIER)
            .await
            .expect_err("the declined code is refused");
        assert_eq!(
            error,
            TokenError::Refused {
                code: OAuthErrorCode::InvalidGrant
            }
        );
    }

    #[tokio::test]
    async fn a_redeemed_code_renders_without_its_credentials() {
        let server = token_endpoint_serving(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": ISSUED_CREDENTIAL,
            "token_type": "Bearer",
            "expires_in": TOKEN_LIFETIME_SECONDS,
            "id_token": "synthetic-id-token",
        })))
        .await;
        let redeemed = code_provider(&server)
            .redeem_authorization_code("synthetic-code", &redirect_uri(), CODE_VERIFIER)
            .await
            .expect("the code is redeemed");
        let rendered = format!("{redeemed:?}");
        assert!(!rendered.contains(ISSUED_CREDENTIAL), "{rendered}");
        assert!(!rendered.contains("synthetic-id-token"), "{rendered}");
    }

    #[test]
    fn scope_claim_tokens_parses_strings_and_arrays_within_bounds() {
        assert_eq!(scope_claim_tokens(&json!("")), Some(vec![]));
        assert_eq!(
            scope_claim_tokens(&json!("records:read casework:work")),
            Some(vec!["records:read", "casework:work"])
        );
        assert_eq!(scope_claim_tokens(&json!([])), Some(vec![]));
        assert_eq!(
            scope_claim_tokens(&json!(["records:read", "casework:work"])),
            Some(vec!["records:read", "casework:work"])
        );
        let at_limit = "a".repeat(MAXIMUM_SCOPE_PARAMETER_BYTES);
        assert_eq!(
            scope_claim_tokens(&json!(at_limit)),
            Some(vec![at_limit.as_str()])
        );
        let over_limit = "a".repeat(MAXIMUM_SCOPE_PARAMETER_BYTES + 1);
        for malformed in [
            json!(over_limit),
            json!(" records:read"),
            json!("records:read "),
            json!("records:read  casework:work"),
            json!("records:read\tcasework:work"),
            json!(["records:read", "bad scope"]),
            json!(["records:read", 42]),
            json!(42),
            json!(null),
            json!(true),
            json!({"scope": "records:read"}),
        ] {
            assert_eq!(scope_claim_tokens(&malformed), None, "{malformed}");
        }
    }
}

// SPDX-License-Identifier: Apache-2.0

//! The OAuth2 machinery: rendering the fixed token
//! request, reading the answer as Evidence reads it, the clamped cache,
//! the per-exchange budget, and the 401 rule's decisions.
//!
//! The token endpoint is a fixed destination bound in the runtime
//! config, never derived from a response. The send itself is the
//! engine's: [`TokenSend`] hands one rendered request to the endpoint's
//! own outbound client, which carries the endpoint's trust profile and
//! mTLS identity. Acquisition holds the endpoint's cache lock across
//! the send, which is the single-flight refresh: concurrent exchanges
//! over one endpoint serialize behind one token request, and a waiter
//! wakes to a fresh credential. Waiters queue for at most
//! [`TOKEN_ADMISSION_TIMEOUT`]; past that bound a waiter is shed before
//! any request is sent, a deliberate refusal that keeps a stalled
//! authorization server from parking engine workers, and the send
//! itself is bounded by [`TOKEN_SEND_CEILING`], the platform's request
//! timeout.
//!
//! Token responses are read as Evidence reads them: `token_type` must be
//! `Bearer` in any case; a missing `expires_in` takes the operator's
//! `assumedLifetimeSeconds` and fails as a credential error without one;
//! the lifetime is anchored when the request is sent, not when the reply
//! arrives; the cache is clamped to `maximumCacheSeconds`; unknown
//! members are ignored; scope narrowing is refused. The body decode
//! itself is the platform's open-member RFC 6749 decoder, which this
//! layer maps onto its own fault vocabulary.

use crate::auth::{
    material::{basic_payload, form_body, ProtectedText},
    AuthError, AuthEvent,
};
use registry_adapter_core::CredentialPlacement;
use registry_platform_config::SecretResolver;
use registry_platform_httputil::client::DEFAULT_REQUEST_TIMEOUT;
use registry_platform_httputil::destination::oauth::{
    decode_rfc6749_error_code, decode_rfc6749_token_response, Rfc6749TokenDecodeError,
};
use registry_platform_httputil::{
    TransportKind, DEFAULT_ASSERTION_LIFETIME_SECONDS, MAXIMUM_TOKEN_RESPONSE_BYTES,
};
use registry_platform_yaml::{ExternalId, SecretReference};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use tokio::time::timeout;
use zeroize::Zeroizing;

/// What a token request accepts, fixed.
pub const TOKEN_REQUEST_ACCEPT: &str = "application/json";
/// What a token request body always is, fixed.
pub const TOKEN_REQUEST_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";
/// The RFC 7523 client-assertion type indicator, fixed.
pub const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The longest token request body this layer renders; the members it
/// carries are operator configuration and one credential, and a body
/// beyond this bound is a misconfiguration, not a sendable request.
pub const MAXIMUM_TOKEN_REQUEST_BYTES: usize = 16 * 1024;
/// The longest credential a token response may carry, matching the
/// platform's bearer bound.
pub(crate) const MAXIMUM_CREDENTIAL_BYTES: usize = 8 * 1024;
/// The longest scope member a token response may state, Evidence's
/// bound; a stated scope must equal the requested scope exactly.
pub(crate) const MAXIMUM_RESPONSE_SCOPE_BYTES: usize = 512;
/// How long one waiter may queue for the endpoint's cache lock behind an
/// in-flight refresh before its own acquisition refuses, the admission
/// bound of the single-flight refresh: a stalled authorization server
/// must not park every engine worker that shares the endpoint. Five
/// seconds, deliberately shorter than the send ceiling: a waiter that
/// would wait out a whole send is shed instead, and the journal records
/// the shed, never a transport failure that did not happen.
pub(crate) const TOKEN_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);
/// The ceiling one token send may take, the platform's request timeout.
/// The layer enforces it around the send itself, so the single-flight
/// window never depends on a `TokenSend` implementation's own timeout
/// discipline.
pub(crate) const TOKEN_SEND_CEILING: Duration = DEFAULT_REQUEST_TIMEOUT;

/// Why the token endpoint did not yield a credential. Every rendering is
/// fixed text; the registered code names are the RFC spellings, and an
/// unregistered spelling collapses to one fixed name, never server
/// text. The HTTP status decides the fault before any body is read, so
/// no gateway error page can masquerade as a malformed response and no
/// outage as a rejected credential, and every unusable 2xx (a page, an
/// unparseable body, unusable token members) is the one credential
/// fault, which no fallback may mask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenFault {
    /// The token request did not complete on the transport.
    Transport {
        /// The coarse transport failure kind.
        kind: TransportKind,
    },
    /// The acquisition gave up at the endpoint's admission bound before
    /// any request was sent: the deliberate shed of a wedged endpoint,
    /// catchable as a timeout, never recorded as a transport failure.
    AdmissionShed,
    /// The platform's destination policy refused the token send before
    /// it went out: the engine refusing to egress is never a transport
    /// outcome and is never catchable. The detail is the refusal's
    /// static journal name, from the same closed mapping the data path
    /// names its refusals with; the rendering stays fixed text.
    EgressRefused {
        /// The static journal name of the boundary refusal.
        detail: &'static str,
    },
    /// The token answer's head was unusable before any body was read,
    /// the token projection of the data path's malformed-head class.
    HeadUnusable,
    /// The token endpoint declined to issue a credential.
    Refused {
        /// The registered RFC 6749 or RFC 8707 code name, or the fixed
        /// name for an unregistered spelling.
        code: &'static str,
    },
    /// The token endpoint answered with a redirect, which this client
    /// never follows: the token endpoint is a fixed destination, never
    /// one a response derives.
    Redirect,
    /// The token endpoint is unavailable: 429 or a server error, which
    /// is catchable and retryable, not a judgment on the credential.
    Unavailable {
        /// The HTTP status.
        status: u16,
    },
    /// The token response stated a scope that does not include every
    /// scope the deployment requested.
    ScopeNarrowed,
    /// The answer stated no `expires_in` and the deployment set no
    /// `assumedLifetimeSeconds`; the credential arrangement is unusable,
    /// which is a credential error, not a protocol one.
    NoLifetime,
    /// The credential in the answer is not presentable: missing, empty,
    /// out of bounds, not the visible ASCII a header carries, or inside
    /// a 2xx body that is not a JSON object this layer can read. Every
    /// unusable 2xx is this one credential fault, so no fallback can
    /// mask a refused issuance as a catchable protocol hiccup.
    Invalid,
}

impl fmt::Display for TokenFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport { kind } => {
                write!(formatter, "the token request did not complete: {kind}")
            }
            Self::AdmissionShed => formatter.write_str(
                "the token acquisition was shed at the admission bound before any request was sent",
            ),
            Self::EgressRefused { .. } => formatter.write_str(
                "the token request was refused by the destination policy before it was sent",
            ),
            Self::HeadUnusable => {
                formatter.write_str("the token answer's head was not usable, so no body was read")
            }
            Self::Refused { code } => {
                write!(
                    formatter,
                    "the token endpoint declined to issue a token: {code}"
                )
            }
            Self::Redirect => formatter.write_str("the token endpoint answered with a redirect"),
            Self::Unavailable { status } => {
                write!(
                    formatter,
                    "the token endpoint is unavailable: status {status}"
                )
            }
            Self::ScopeNarrowed => {
                formatter.write_str("the token response does not include every requested scope")
            }
            Self::NoLifetime => formatter
                .write_str("the token response stated no lifetime and the deployment assumes none"),
            Self::Invalid => formatter
                .write_str("the token response carries no credential this client can present"),
        }
    }
}

/// How one rendered token request authenticates its client, typed so no
/// transport ever parses a scheme off credential text: the platform's
/// destination authorization owns the `Basic ` prefix and appends it at
/// render time, so the payload here travels without one.
#[derive(Debug, Clone)]
pub enum TokenClientAuthentication {
    /// No client authentication header; the body carries every
    /// credential, as the form-body and signed-assertion placements do.
    None,
    /// The Basic payload, the base64 of `client_id:client_secret`,
    /// without the scheme prefix.
    BasicHeader {
        /// The base64 payload in a zeroizing buffer.
        payload: ProtectedText,
    },
}

/// One rendered token request: the fixed destination, the typed client
/// authentication, and the form body, which carries every other
/// credential. The transport adds the fixed `accept` and `content-type`
/// headers and never logs the body. No `PartialEq`: the body is a
/// secret buffer, and equality of secrets is never asked.
#[derive(Debug)]
pub struct TokenRequest {
    /// The fixed token endpoint, absolute.
    pub url: String,
    /// The typed client authentication, for the `basic-header`
    /// placement.
    pub authentication: TokenClientAuthentication,
    /// The `application/x-www-form-urlencoded` body.
    pub body: ProtectedText,
}

/// What came back from one token send. The body is the caller's to
/// bound; this layer refuses one beyond
/// [`MAXIMUM_TOKEN_RESPONSE_BYTES`]. Deliberately not `Clone`: the body
/// carries an issued credential, and the one buffer it arrives in is
/// zeroizing, erased the moment the answer is read.
pub struct TokenWire {
    /// The HTTP status.
    pub status: u16,
    /// The media type without parameters, as the transport read it;
    /// `None` when the response carried no usable `content-type`.
    pub media_type: Option<String>,
    /// The response body bytes in a zeroizing buffer.
    pub body: Zeroizing<Vec<u8>>,
}

/// Why a token send did not reach a response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFailure {
    /// A transport-level outcome: the send went out and the exchange
    /// failed in one of the coarse ways [`TransportKind`] names.
    Transport(TransportKind),
    /// The platform's destination policy refused the send before it
    /// went out: the engine refusing to egress is not a transport
    /// outcome, and a `TokenSend` implementation must never fold it
    /// into a transport kind. The name is the refusal's static journal
    /// name, from the closed mapping the data path reports its
    /// boundary refusals with, so both paths journal the same word.
    PolicyRefused {
        /// The static journal name of the boundary refusal.
        journal_name: &'static str,
    },
    /// The answer's head was unusable before any body was read, the
    /// token projection of the data path's malformed-head class.
    HeadUnusable,
}

impl fmt::Display for TransportFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(kind) => {
                write!(formatter, "the token request did not complete: {kind}")
            }
            Self::PolicyRefused { .. } => formatter.write_str(
                "the token request was refused by the destination policy before it was sent",
            ),
            Self::HeadUnusable => {
                formatter.write_str("the token answer's head was not usable, so no body was read")
            }
        }
    }
}

/// The one projection of a token send failure onto this layer's faults,
/// total over [`TransportFailure`]: the engine and the journal read the
/// same fault from one failure, and the class mapping in
/// [`crate::auth`] keeps the token path agreeing with the data path on
/// every platform outcome.
pub(crate) fn token_transport_fault(failure: TransportFailure) -> TokenFault {
    match failure {
        TransportFailure::Transport(
            kind @ (TransportKind::Connect
            | TransportKind::Timeout
            | TransportKind::Exchange
            | TransportKind::ResponseTooLarge),
        ) => TokenFault::Transport { kind },
        // A kind this build predates may be a policy refusal in disguise:
        // the engine got no answer it understands, so the fault is the
        // egress refusal, the same fault a destination policy raises,
        // never a transport failure the class denies.
        TransportFailure::Transport(_) => TokenFault::EgressRefused {
            detail: "unclassified-transport-kind",
        },
        TransportFailure::PolicyRefused { journal_name } => TokenFault::EgressRefused {
            detail: journal_name,
        },
        TransportFailure::HeadUnusable => TokenFault::HeadUnusable,
    }
}

/// Sends one token request through the endpoint's own outbound client:
/// the same trust profile and the same mTLS identity as the endpoint's
/// data sends.
///
/// The send is asynchronous and its future must be `Send`: the
/// acquisition polls it while holding the endpoint's cache lock, and the
/// engine polls many acquisitions at once. The layer bounds every send
/// by the cache's send ceiling, the platform's request timeout, so the
/// single-flight window never depends on this implementation's timeout
/// discipline; a well-behaved implementation still sets its own,
/// shorter request timeout, which is what answers first in the normal
/// case.
pub trait TokenSend: Send + Sync {
    /// Send one rendered token request.
    fn send<'a>(
        &'a self,
        request: &'a TokenRequest,
    ) -> Pin<Box<dyn Future<Output = Result<TokenWire, TransportFailure>> + Send + 'a>>;
}

/// The inputs of one RFC 7523 client assertion, everything the signer
/// needs and nothing it does not: the client id, the audience compared
/// by Simple String Comparison, the resolved private key, and the
/// assertion's issuance instant and lifetime.
pub struct ClientAssertion<'a> {
    /// The client id the assertion names.
    pub client_id: &'a str,
    /// The audience the assertion is bound to.
    pub audience: &'a str,
    /// The resolved private key, in the signer's hands only.
    pub key: &'a ProtectedText,
    /// When the assertion was issued, Unix seconds.
    pub issued_at_unix: i64,
    /// How long the assertion is good for.
    pub lifetime_seconds: i64,
}

/// Signs one RFC 7523 client assertion from the resolved private key.
/// The engine provides the implementation; the adapter's concrete
/// signer is the platform's client-assertion routine, which the runtime
/// crate links once its manifest carries the crypto dependency. The
/// signer runs inside an acquisition's asynchronous context, so it must
/// be shareable across threads.
pub trait ClientAssertionSigner: Send + Sync {
    /// Sign one client assertion; the returned text is the JWS the token
    /// request carries as its `client_assertion`.
    fn sign_client_assertion(
        &self,
        request: ClientAssertion<'_>,
    ) -> Result<ProtectedText, AuthError>;
}

/// What the engine does with one upstream status, by the 401 rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamStatusAction {
    /// No credential action; the send's own status rules apply.
    Continue,
    /// An OAuth2 kind's cached credential was invalidated; repeat the
    /// send once with a fresh one.
    RetryWithFreshCredential,
    /// The uncatchable `credential.rejected`: the upstream refused the
    /// deployment's credential after the single refresh, or the kind is
    /// static and holds nothing to refresh.
    CredentialRejected,
}

/// How the client proves its identity at the token endpoint.
#[derive(Debug, Clone, PartialEq)]
enum ClientAuthentication {
    /// The shared secret, by placement.
    ClientSecret {
        secret_ref: SecretReference,
        placement: CredentialPlacement,
    },
    /// The signed assertion; the audience is the authorization server's
    /// issuer identifier exactly as the operator wrote it, because RFC
    /// 10070 section 4 compares it by Simple String Comparison against
    /// the issuer the server publishes.
    PrivateKeyJwt {
        key_ref: SecretReference,
        audience: String,
    },
}

/// The optional token-request parameters an OAuth2 credential may carry,
/// validated at compile time and rendered in a fixed order.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct TokenRequestParameters {
    /// The `scope` form parameter.
    pub(crate) scope: Option<String>,
    /// The `audience` form parameter.
    pub(crate) audience: Option<String>,
    /// The RFC 8707 `resource` form parameter.
    pub(crate) resource: Option<String>,
}

/// One endpoint's fixed token endpoint plan, owning that endpoint's
/// token cache. The cache lives in the plan, not in the caller's
/// context, so a credential cached for one endpoint can never be served
/// to another: the pairing of cache and endpoint is structural, and
/// every clone of a plan shares its one cache.
pub struct TokenEndpointPlan {
    endpoint: ExternalId,
    url: String,
    client_id_ref: SecretReference,
    client_authentication: ClientAuthentication,
    parameters: TokenRequestParameters,
    maximum_cache: Duration,
    assumed_lifetime: Option<Duration>,
    cache: Arc<TokenCache>,
}

impl fmt::Debug for TokenEndpointPlan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The cache is omitted from every rendering: it holds an issued
        // credential.
        formatter
            .debug_struct("TokenEndpointPlan")
            .field("endpoint", &self.endpoint)
            .field("url", &self.url)
            .field("client_id_ref", &self.client_id_ref)
            .field("client_authentication", &self.client_authentication)
            .field("parameters", &self.parameters)
            .field("maximum_cache", &self.maximum_cache)
            .field("assumed_lifetime", &self.assumed_lifetime)
            .finish()
    }
}

impl Clone for TokenEndpointPlan {
    fn clone(&self) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            url: self.url.clone(),
            client_id_ref: self.client_id_ref.clone(),
            client_authentication: self.client_authentication.clone(),
            parameters: self.parameters.clone(),
            maximum_cache: self.maximum_cache,
            assumed_lifetime: self.assumed_lifetime,
            cache: Arc::clone(&self.cache),
        }
    }
}

/// The operator's cache bounds of one OAuth2 credential: the ceiling a
/// response's lifetime is clamped to and the lifetime assumed when the
/// response states none. Bundled so the plan constructors stay within
/// the argument-count bound.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct CacheBounds {
    /// The `maximumCacheSeconds` ceiling.
    pub(crate) maximum: Duration,
    /// The `assumedLifetimeSeconds` stand-in.
    pub(crate) assumed: Option<Duration>,
}

impl TokenEndpointPlan {
    pub(crate) fn share_cache_from(&mut self, shared: &Self) -> bool {
        if self.endpoint != shared.endpoint
            || self.url != shared.url
            || self.client_id_ref != shared.client_id_ref
            || self.client_authentication != shared.client_authentication
            || self.parameters != shared.parameters
            || self.maximum_cache != shared.maximum_cache
            || self.assumed_lifetime != shared.assumed_lifetime
        {
            return false;
        }
        self.cache = Arc::clone(&shared.cache);
        true
    }

    #[cfg(test)]
    pub(crate) fn shares_cache_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cache, &other.cache)
    }

    /// Plan the shared-secret kind. Every field arrives validated by
    /// [`crate::auth::AuthPlan::compile`].
    #[must_use]
    pub(crate) fn client_secret(
        endpoint: ExternalId,
        url: String,
        client_id_ref: SecretReference,
        secret_ref: SecretReference,
        placement: CredentialPlacement,
        parameters: TokenRequestParameters,
        bounds: CacheBounds,
    ) -> Self {
        Self {
            endpoint,
            url,
            client_id_ref,
            client_authentication: ClientAuthentication::ClientSecret {
                secret_ref,
                placement,
            },
            parameters,
            maximum_cache: bounds.maximum,
            assumed_lifetime: bounds.assumed,
            cache: Arc::new(TokenCache::new()),
        }
    }

    /// Plan the signed-assertion kind; the assertion audience is the
    /// authorization server's issuer identifier exactly as the operator
    /// wrote it.
    #[must_use]
    pub(crate) fn private_key_jwt(
        endpoint: ExternalId,
        url: String,
        client_id_ref: SecretReference,
        key_ref: SecretReference,
        assertion_audience: String,
        parameters: TokenRequestParameters,
        bounds: CacheBounds,
    ) -> Self {
        Self {
            endpoint,
            url,
            client_id_ref,
            client_authentication: ClientAuthentication::PrivateKeyJwt {
                key_ref,
                audience: assertion_audience,
            },
            parameters,
            maximum_cache: bounds.maximum,
            assumed_lifetime: bounds.assumed,
            cache: Arc::new(TokenCache::new()),
        }
    }

    /// The endpoint this plan's cache and budget allowance are keyed by.
    #[must_use]
    pub fn endpoint(&self) -> &ExternalId {
        &self.endpoint
    }

    /// The fixed destination, absolute, as the runtime config bound it.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Whether the plan authenticates its client by the Basic
    /// authorization header, which decides the token template the
    /// egress layer freezes: the Basic placement rides the reviewed
    /// authorization slot, every other placement rides the body alone.
    pub(crate) fn authenticates_by_basic_header(&self) -> bool {
        matches!(
            &self.client_authentication,
            ClientAuthentication::ClientSecret {
                placement: CredentialPlacement::BasicHeader,
                ..
            }
        )
    }

    /// The endpoint's token cache this plan owns; every clone of the
    /// plan shares it.
    #[must_use]
    pub fn cache(&self) -> &TokenCache {
        &self.cache
    }

    /// The cache ceiling the operator set.
    #[must_use]
    pub fn maximum_cache(&self) -> Duration {
        self.maximum_cache
    }

    /// The local references startup checks for either placement of a
    /// shared client secret. Private-key JWT has its own signing check.
    pub(crate) fn client_secret_references(&self) -> Option<[&SecretReference; 2]> {
        match &self.client_authentication {
            ClientAuthentication::ClientSecret { secret_ref, .. } => {
                Some([&self.client_id_ref, secret_ref])
            }
            ClientAuthentication::PrivateKeyJwt { .. } => None,
        }
    }

    /// Resolve and prove a private-key JWT credential without sending a
    /// token request. Startup uses this to refuse a missing or unusable
    /// signing key before the deployment serves callers. Other token
    /// authentication kinds do no work here.
    pub(crate) fn preflight_private_key_jwt(
        &self,
        resolver: &SecretResolver,
        signer: &dyn ClientAssertionSigner,
    ) -> Result<(), AuthError> {
        if matches!(
            &self.client_authentication,
            ClientAuthentication::PrivateKeyJwt { .. }
        ) {
            self.render(resolver, signer).map(drop)
        } else {
            Ok(())
        }
    }

    /// Render one token request from resolved secrets.
    ///
    /// Every resolved secret is folded into the rendered request and
    /// dropped here; nothing the caller keeps outlives the request
    /// except the request itself. The client id is identifying, not
    /// authenticating, and travels as text, in the body or as the Basic
    /// username; under the Basic placement the body omits it, because
    /// RFC 6749 section 2.3.1 allows one client authentication method
    /// per request and Evidence's `token_request` omits it there too.
    /// The secret and the private key stay in zeroizing buffers from
    /// resolution to the wire.
    fn render(
        &self,
        resolver: &SecretResolver,
        signer: &dyn ClientAssertionSigner,
    ) -> Result<TokenRequest, AuthError> {
        let client_id = resolve_text(resolver, &self.client_id_ref)?;
        let mut authentication = TokenClientAuthentication::None;
        let mut secret = None;
        let mut assertion = None;
        if let ClientAuthentication::ClientSecret {
            secret_ref,
            placement,
        } = &self.client_authentication
        {
            let resolved = resolve_protected(resolver, secret_ref)?;
            str::from_utf8(resolved.as_bytes()).map_err(|_| AuthError::Credential)?;
            match placement {
                CredentialPlacement::BasicHeader => {
                    let payload = basic_payload(client_id.as_bytes(), resolved.as_bytes())
                        .map_err(|_| AuthError::Credential)?;
                    authentication = TokenClientAuthentication::BasicHeader { payload };
                }
                CredentialPlacement::FormBody => secret = Some(resolved),
            }
        }
        if let ClientAuthentication::PrivateKeyJwt { key_ref, audience } =
            &self.client_authentication
        {
            let key = resolve_binary(resolver, key_ref)?;
            let issued_at_unix = unix_now()?;
            assertion = Some(signer.sign_client_assertion(ClientAssertion {
                client_id: &client_id,
                audience,
                key: &key,
                issued_at_unix,
                lifetime_seconds: DEFAULT_ASSERTION_LIFETIME_SECONDS,
            })?);
        }
        let secret_text = secret
            .as_ref()
            .map(|secret| str::from_utf8(secret.as_bytes()))
            .transpose()
            .map_err(|_| AuthError::Credential)?;
        let assertion_text = assertion
            .as_ref()
            .map(|assertion| str::from_utf8(assertion.as_bytes()))
            .transpose()
            .map_err(|_| AuthError::Credential)?;
        let mut pairs: Vec<(&str, &str)> = vec![("grant_type", "client_credentials")];
        if let Some(scope) = self.parameters.scope.as_deref() {
            pairs.push(("scope", scope));
        }
        if let Some(audience) = self.parameters.audience.as_deref() {
            pairs.push(("audience", audience));
        }
        if let Some(resource) = self.parameters.resource.as_deref() {
            pairs.push(("resource", resource));
        }
        // RFC 6749 section 2.3.1 allows one client authentication
        // method per request: the Basic placement names the client in
        // the header alone, so the body omits client_id there.
        let authenticates_by_basic_header = self.authenticates_by_basic_header();
        if !authenticates_by_basic_header {
            pairs.push(("client_id", &client_id));
        }
        if let Some(secret) = secret_text {
            pairs.push(("client_secret", secret));
        }
        if let Some(assertion) = assertion_text {
            pairs.push(("client_assertion_type", CLIENT_ASSERTION_TYPE));
            pairs.push(("client_assertion", assertion));
        }
        let body = form_body(&pairs);
        if body.len() > MAXIMUM_TOKEN_REQUEST_BYTES {
            return Err(AuthError::Credential);
        }
        Ok(TokenRequest {
            url: self.url.clone(),
            authentication,
            body,
        })
    }
}

/// The current instant as Unix seconds, for the client assertion's
/// `iat`. A clock the platform reports before the epoch refuses rather
/// than signing an assertion stamped `iat = 0`, which the server would
/// reject as a confusing token refusal.
fn unix_now() -> Result<i64, AuthError> {
    unix_instant(SystemTime::now())
}

/// The Unix seconds of one instant, the pure half of [`unix_now`] so
/// the refusals are testable. A `SystemTime` on the platforms this
/// builds for can neither precede the epoch nor overflow `i64` seconds;
/// a platform that reports either refuses rather than sign a false
/// instant.
fn unix_instant(now: SystemTime) -> Result<i64, AuthError> {
    let elapsed = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AuthError::Credential)?;
    i64::try_from(elapsed.as_secs()).map_err(|_| AuthError::Credential)
}

/// How many token sends one endpoint's allowance holds per exchange.
const TOKEN_SENDS_PER_EXCHANGE: u8 = 2;

/// The exchange's token budget: at most [`TOKEN_SENDS_PER_EXCHANGE`]
/// token sends per endpoint per exchange, outside `maximumUpstreamCalls`
/// and bounded separately.
/// Keyed by endpoint: one endpoint's refreshes never spend another
/// endpoint's allowance.
#[derive(Debug, Default)]
pub struct TokenBudget {
    remaining: BTreeMap<ExternalId, u8>,
}

impl TokenBudget {
    /// A fresh exchange's budget.
    #[must_use]
    pub const fn new_exchange() -> Self {
        Self {
            remaining: BTreeMap::new(),
        }
    }

    /// Sends left for one endpoint in this exchange.
    #[must_use]
    pub fn remaining(&self, endpoint: &ExternalId) -> u8 {
        self.remaining
            .get(endpoint)
            .copied()
            .unwrap_or(TOKEN_SENDS_PER_EXCHANGE)
    }

    fn consume(&mut self, endpoint: &ExternalId) -> Result<(), AuthError> {
        let allowance = self
            .remaining
            .entry(endpoint.clone())
            .or_insert(TOKEN_SENDS_PER_EXCHANGE);
        if *allowance == 0 {
            return Err(AuthError::BudgetExhausted);
        }
        *allowance -= 1;
        Ok(())
    }
}

/// One cached credential, erased when dropped, with the instant it
/// stops being fresh and the generation that names its issuance.
struct CachedToken {
    token: ProtectedText,
    expires_at: Instant,
    generation: u64,
}

/// The guarded cache state: the cached issuance, if any, and the
/// generation counter every store advances. The counter lives under the
/// same lock as the store, so generations are handed out in store
/// order, and an issuance's name survives its own replacement.
#[derive(Default)]
struct CacheState {
    cached: Option<CachedToken>,
    generation: u64,
}

impl CacheState {
    /// Store one issued credential under the next generation; returns
    /// the generation stored. The acquisition calls this on its success
    /// path, holding the guard it kept across the send.
    fn store_next(&mut self, token: ProtectedText, expires_at: Instant) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        let generation = self.generation;
        self.cached = Some(CachedToken {
            token,
            expires_at,
            generation,
        });
        generation
    }
}

/// One endpoint's token cache, owned by that endpoint's
/// [`TokenEndpointPlan`] and shared by every exchange over it: every
/// binding with the same credential shares freshness, because the
/// deployment holds one client identity per endpoint. The lock never
/// poisons: a send that panics releases it, and the next waiter starts
/// a fresh acquisition. Both waits are bounded: a lock waiter at
/// `admission_timeout`, a send at `send_ceiling`.
pub struct TokenCache {
    state: Mutex<CacheState>,
    admission_timeout: Duration,
    send_ceiling: Duration,
}

impl fmt::Debug for TokenCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The guarded state holds an issued credential, so it renders
        // as the fixed note; only the two bounds are named.
        formatter
            .debug_struct("TokenCache")
            .field("admission_bound", &self.admission_timeout)
            .field("send_ceiling", &self.send_ceiling)
            .field("state", &"[REDACTED]")
            .finish()
    }
}

impl TokenCache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(CacheState::default()),
            admission_timeout: TOKEN_ADMISSION_TIMEOUT,
            send_ceiling: TOKEN_SEND_CEILING,
        }
    }

    /// Discard the cached credential only when it is still the issuance
    /// `sent` names, the 401 rule's compare-and-invalidate: the send
    /// that drew the 401 clears its own issuance, and a concurrent
    /// refresh's fresher issuance survives it. A generation the cache
    /// never issued clears nothing, and there is no unconditional
    /// eviction: a credential with no generation invalidates nothing,
    /// because the acquisition stored nothing for it. Returns whether
    /// the cache actually cleared, so the journal records an
    /// invalidation only when one happened.
    ///
    /// The lock wait is bounded by the same admission bound an
    /// acquisition waits under, so a wedged refresh cannot park a 401
    /// handler behind it indefinitely. A give-up at the bound clears
    /// nothing and reports that; the 401 rule still answers that the
    /// send must retry, which is the deliberate shed of an endpoint
    /// whose refresh holds the lock past the bound.
    pub async fn invalidate_if(&self, sent: u64) -> bool {
        let Ok(mut guard) = timeout(self.admission_timeout, self.state.lock()).await else {
            return false;
        };
        let matches = guard
            .cached
            .as_ref()
            .is_some_and(|cached| cached.generation == sent);
        if matches {
            guard.cached = None;
            true
        } else {
            false
        }
    }

    /// How much cached freshness remains, for operators and tests;
    /// `None` when nothing is cached or when the query could not take
    /// the cache lock within the admission bound, the same shed the
    /// acquisition and the 401 rule wait under.
    pub async fn remaining_lifetime(&self) -> Option<Duration> {
        let guard = timeout(self.admission_timeout, self.state.lock())
            .await
            .ok()?;
        guard
            .cached
            .as_ref()
            .map(|cached| cached.expires_at.saturating_duration_since(Instant::now()))
    }
}

impl Default for TokenCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Acquire one credential, from cache or from the fixed token endpoint.
///
/// The acquisition holds the endpoint's cache lock from the miss through
/// the store, which is the single-flight refresh: concurrent exchanges
/// serialize behind the one request in flight, which the cache's send
/// ceiling bounds, and each waiter holds the lock for at most the
/// cache's admission bound before refusing. The lifetime anchor is
/// taken just before the send, the earliest moment the issuer could
/// have issued, so a cached credential can never outlive its real
/// expiry. An issuance that earns no cache lifetime is never stored,
/// Evidence's rule, so the returned generation is `None` for it and a
/// 401 about that send invalidates nothing.
pub(crate) async fn acquire_token(
    plan: &TokenEndpointPlan,
    budget: &mut TokenBudget,
    resolver: &SecretResolver,
    send: &dyn TokenSend,
    signer: &dyn ClientAssertionSigner,
    events: &mut Vec<AuthEvent>,
) -> Result<(ProtectedText, Option<u64>), AuthError> {
    acquire_token_with_render(plan, budget, || plan.render(resolver, signer), send, events).await
}

/// Run the one token acquisition algorithm with a caller-supplied request
/// renderer. Production passes the secret-resolving renderer above; offline
/// replay passes a sealed synthetic renderer. Cache admission, budget
/// charging, response validation, lifetime clamping, and generation storage
/// remain one implementation.
pub(crate) async fn acquire_token_with_render<F>(
    plan: &TokenEndpointPlan,
    budget: &mut TokenBudget,
    render: F,
    send: &dyn TokenSend,
    events: &mut Vec<AuthEvent>,
) -> Result<(ProtectedText, Option<u64>), AuthError>
where
    F: FnOnce() -> Result<TokenRequest, AuthError>,
{
    let cache = plan.cache.as_ref();
    let mut guard = match timeout(cache.admission_timeout, cache.state.lock()).await {
        Ok(guard) => guard,
        Err(_elapsed) => {
            // No request was sent, so the journal records the shed and
            // never a transport failure; the class stays the catchable
            // timeout a route may treat as a transient outage.
            events.push(fault_event(TokenFault::AdmissionShed));
            return Err(AuthError::Token(TokenFault::AdmissionShed));
        }
    };
    if let Some(cached) = guard.cached.as_ref() {
        if Instant::now() < cached.expires_at {
            events.push(AuthEvent::TokenCacheHit);
            return Ok((cached.token.clone(), Some(cached.generation)));
        }
    }
    // An exhausted allowance refuses before the render: no secret is
    // resolved and no assertion is signed for a send that cannot be
    // paid for. The check spends nothing; the charge below still happens
    // only once the request renders.
    if budget.remaining(&plan.endpoint) == 0 {
        events.push(AuthEvent::TokenBudgetExhausted);
        return Err(AuthError::BudgetExhausted);
    }
    // The allowance is spent only once the request actually renders: a
    // secret that cannot resolve never spends a send that never went out.
    let request = render()?;
    budget
        .consume(&plan.endpoint)
        .inspect_err(|_| events.push(AuthEvent::TokenBudgetExhausted))?;
    let anchored = Instant::now();
    events.push(AuthEvent::TokenRequested);
    // The ceiling around the send is this layer's, not the
    // implementation's: a `TokenSend` without a working timeout cannot
    // wedge the endpoint's single-flight window past it.
    let wire = match timeout(cache.send_ceiling, send.send(&request)).await {
        Ok(Ok(wire)) => wire,
        Ok(Err(failure)) => {
            // One total projection decides the fault, and the journal
            // records the same fault's event, so the two never
            // disagree about what happened to the send.
            let fault = token_transport_fault(failure);
            events.push(fault_event(fault));
            return Err(AuthError::Token(fault));
        }
        // The send outlived the ceiling: the request went out and no
        // answer came back in time, which is a transport timeout.
        Err(_elapsed) => {
            let fault = TokenFault::Transport {
                kind: TransportKind::Timeout,
            };
            events.push(fault_event(fault));
            return Err(AuthError::Token(fault));
        }
    };
    match read_answer(
        wire,
        plan.parameters.scope.as_deref(),
        plan.assumed_lifetime,
    ) {
        Ok((token, lifetime)) => {
            let cache_lifetime = clamped_lifetime(lifetime, plan.maximum_cache);
            // Evidence's rule: an issuance that earns no cache lifetime
            // is never stored, so an already-expired credential does not
            // linger in memory for nothing.
            let generation = if cache_lifetime.is_zero() {
                None
            } else {
                let expires_at = anchored + cache_lifetime;
                Some(guard.store_next(token.clone(), expires_at))
            };
            events.push(AuthEvent::TokenIssued);
            Ok((token, generation))
        }
        Err(fault) => {
            // The answer's own fault decides the event, through the one
            // total mapping; the transport, egress, and shed faults
            // never reach this arm, because they are decided before the
            // answer is read.
            events.push(fault_event(fault));
            Err(AuthError::Token(fault))
        }
    }
}

/// The one event a fault records: every journal line about a token
/// fault comes from this total mapping, so the journal and the fault
/// can never disagree about what happened.
fn fault_event(fault: TokenFault) -> AuthEvent {
    match fault {
        TokenFault::Transport { kind } => AuthEvent::TokenTransportFailed { kind: kind.kind() },
        TokenFault::HeadUnusable => AuthEvent::TokenTransportFailed {
            kind: "malformed-head",
        },
        TokenFault::EgressRefused { detail } => AuthEvent::TokenEgressRefused { detail },
        TokenFault::AdmissionShed => AuthEvent::TokenAdmissionShed,
        TokenFault::Refused { code } => AuthEvent::TokenRefused { code },
        TokenFault::Redirect => AuthEvent::TokenRedirected,
        TokenFault::Unavailable { status } => AuthEvent::TokenUnavailable { status },
        TokenFault::ScopeNarrowed | TokenFault::NoLifetime | TokenFault::Invalid => {
            AuthEvent::TokenProtocolRefused
        }
    }
}

/// Read one answer: the status decides the fault class before any body
/// is read, then the media type, then the body through the platform's
/// open-member RFC 6749 decode, mapped onto this layer's faults.
fn read_answer(
    wire: TokenWire,
    expected_scope: Option<&str>,
    assumed_lifetime: Option<Duration>,
) -> Result<(ProtectedText, Duration), TokenFault> {
    if (300..=399).contains(&wire.status) {
        return Err(TokenFault::Redirect);
    }
    if wire.status == 400 || wire.status == 401 {
        let code = decode_rfc6749_error_code(&wire.body, MAXIMUM_TOKEN_RESPONSE_BYTES as usize);
        return Err(TokenFault::Refused {
            code: code.as_str(),
        });
    }
    if wire.status == 429 || (500..=599).contains(&wire.status) {
        return Err(TokenFault::Unavailable {
            status: wire.status,
        });
    }
    if !(200..300).contains(&wire.status) {
        // Any other status (403, 404, 405, 1xx, ...) says the token
        // endpoint is misconfigured for this deployment, which is a
        // deployment credential fault, so it is uncatchable. The refused
        // code is the fixed name for a code outside the registered sets.
        return Err(TokenFault::Refused {
            code: registry_platform_httputil::OAuthErrorCode::Other.as_str(),
        });
    }
    let media_is_json = wire
        .media_type
        .as_deref()
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
    if !media_is_json {
        // A 2xx that is not a JSON answer (a WAF page, a captive
        // portal) carries no credential: it is the same credential
        // fault as any other unusable 2xx, uncatchable so a fallback
        // cannot mask the refused issuance.
        return Err(TokenFault::Invalid);
    }
    let (token, lifetime) = decode_rfc6749_token_response(
        &wire.body,
        MAXIMUM_TOKEN_RESPONSE_BYTES as usize,
        MAXIMUM_CREDENTIAL_BYTES,
        MAXIMUM_RESPONSE_SCOPE_BYTES,
        expected_scope,
        assumed_lifetime,
    )
    .map_err(credential_fault)?;
    // The decoded credential moves once, from the platform's zeroizing
    // buffer into this layer's.
    Ok((
        ProtectedText::from_bytes(token.credential_bytes()),
        lifetime,
    ))
}

/// The one total mapping from the platform decode's faults onto this
/// layer's: an unusable 2xx is always the one credential fault, so no
/// fallback can mask a refused issuance as a catchable protocol hiccup; only the narrowed scope and the unstated lifetime
/// carry their own names.
fn credential_fault(fault: Rfc6749TokenDecodeError) -> TokenFault {
    match fault {
        Rfc6749TokenDecodeError::ScopeNarrowed => TokenFault::ScopeNarrowed,
        Rfc6749TokenDecodeError::LifetimeUnstated => TokenFault::NoLifetime,
        Rfc6749TokenDecodeError::Unreadable
        | Rfc6749TokenDecodeError::CredentialUnusable
        | Rfc6749TokenDecodeError::TokenTypeUnusable
        | Rfc6749TokenDecodeError::StatedLifetimeUnusable
        | Rfc6749TokenDecodeError::ScopeUnusable => TokenFault::Invalid,
    }
}

/// The cache lifetime a response earns: the response's own lifetime,
/// clamped to the operator's ceiling.
fn clamped_lifetime(lifetime: Duration, maximum: Duration) -> Duration {
    lifetime.min(maximum)
}

/// Resolve one reference to identifying text, the client id: it names the
/// client and never authenticates it, so it travels as text. A value that
/// is not UTF-8 is a misconfigured file rather than a credential.
fn resolve_text(
    resolver: &SecretResolver,
    reference: &SecretReference,
) -> Result<String, AuthError> {
    let secret = resolver
        .resolve(reference.as_str())
        .map_err(|_| AuthError::Credential)?;
    str::from_utf8(secret.expose_secret())
        .map_err(|_| AuthError::Credential)
        .map(str::to_owned)
}

/// Resolve one reference to a zeroizing buffer; every authenticating
/// value enters the layer this way.
pub(crate) fn resolve_protected(
    resolver: &SecretResolver,
    reference: &SecretReference,
) -> Result<ProtectedText, AuthError> {
    let secret = resolver
        .resolve(reference.as_str())
        .map_err(|_| AuthError::Credential)?;
    Ok(ProtectedText::from_bytes(secret.expose_secret()))
}

/// Resolve one reference to bounded bytes, for private key material,
/// which may carry any byte.
pub(crate) fn resolve_binary(
    resolver: &SecretResolver,
    reference: &SecretReference,
) -> Result<ProtectedText, AuthError> {
    let parsed = registry_platform_config::SecretReference::parse(reference.as_str())
        .map_err(|_| AuthError::Credential)?;
    let secret = resolver
        .resolve_binary_reference(&parsed)
        .map_err(|_| AuthError::Credential)?;
    Ok(ProtectedText::from_bytes(secret.expose_secret()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_yaml::SecretProvider;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn secret(name: &str) -> SecretReference {
        SecretReference::new(format!("secret:env/{name}")).expect("secret reference")
    }

    fn resolver() -> SecretResolver {
        SecretResolver::new([SecretProvider::Environment], "").expect("resolver")
    }

    fn file_secret(name: &str) -> SecretReference {
        SecretReference::new(format!("secret:file/{name}")).expect("secret reference")
    }

    fn write_file_secret(root: &std::path::Path, name: &str, value: &[u8]) {
        let path = root.join(name);
        std::fs::write(&path, value).expect("synthetic secret is written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .expect("synthetic secret is owner-only");
        }
    }

    fn endpoint_id(name: &str) -> ExternalId {
        ExternalId::new(name).expect("endpoint id")
    }

    fn client_secret_plan(
        placement: CredentialPlacement,
        cache_seconds: u64,
        assumed: Option<u64>,
        id_env: &str,
        secret_env: &str,
    ) -> TokenEndpointPlan {
        TokenEndpointPlan::client_secret(
            endpoint_id("case-api"),
            "https://token.example.invalid/token".to_owned(),
            secret(id_env),
            secret(secret_env),
            placement,
            TokenRequestParameters::default(),
            CacheBounds {
                maximum: Duration::from_secs(cache_seconds),
                assumed: assumed.map(Duration::from_secs),
            },
        )
    }

    /// A signer that binds the resolved key into its assertion, the way
    /// a real signature is bound to its key; the bound text lets tests
    /// prove where key material travels.
    struct FixedSigner;

    impl ClientAssertionSigner for FixedSigner {
        fn sign_client_assertion(
            &self,
            request: ClientAssertion<'_>,
        ) -> Result<ProtectedText, AuthError> {
            let key = String::from_utf8_lossy(request.key.as_bytes());
            Ok(ProtectedText::from_str_value(&format!(
                "assertion.{}.{}.{}",
                request.client_id, request.audience, key
            )))
        }
    }

    /// Replays one fixed response and records the destinations asked.
    struct ScriptedSend {
        status: u16,
        media_type: Option<&'static str>,
        body: &'static str,
        requests: std::sync::Mutex<Vec<String>>,
    }

    impl ScriptedSend {
        fn always(status: u16, media_type: Option<&'static str>, body: &'static str) -> Self {
            Self {
                status,
                media_type,
                body,
                requests: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn token_request_count(&self) -> usize {
            self.requests.lock().expect("requests").len()
        }
    }

    impl TokenSend for ScriptedSend {
        fn send<'a>(
            &'a self,
            request: &'a TokenRequest,
        ) -> Pin<Box<dyn Future<Output = Result<TokenWire, TransportFailure>> + Send + 'a>>
        {
            Box::pin(async move {
                self.requests
                    .lock()
                    .expect("requests")
                    .push(request.url.clone());
                Ok(TokenWire {
                    status: self.status,
                    media_type: self.media_type.map(str::to_owned),
                    body: Zeroizing::new(self.body.as_bytes().to_vec()),
                })
            })
        }
    }

    /// One 2xx answer read the way the layer reads it: bearer in any
    /// case, a positive integer `expires_in`, unknown members ignored,
    /// scope matching when configured.
    #[test]
    fn token_responses_read_as_evidence_reads_them() {
        let (token, lifetime) = read_body(
            br#"{"access_token":"at","token_type":"bEaReR","expires_in":600,"ext":"ignored"}"#,
            None,
            None,
        )
        .expect("a readable response");
        assert_eq!(token.as_bytes(), b"at");
        assert_eq!(lifetime, Duration::from_secs(600));

        assert_eq!(
            read_body(
                br#"{"access_token":"at","token_type":"Bearer"}"#,
                None,
                None
            )
            .unwrap_err(),
            TokenFault::NoLifetime,
            "the missing lifetime is a credential error, not a protocol one"
        );
        let (_, lifetime) = read_body(
            br#"{"access_token":"at","token_type":"Bearer"}"#,
            None,
            Some(Duration::from_secs(60)),
        )
        .expect("the assumed lifetime stands in");
        assert_eq!(lifetime, Duration::from_secs(60));
    }

    /// Read one 2xx JSON answer through the layer's own read path.
    fn read_body(
        body: &[u8],
        expected_scope: Option<&str>,
        assumed_lifetime: Option<Duration>,
    ) -> Result<(ProtectedText, Duration), TokenFault> {
        read_answer(
            TokenWire {
                status: 200,
                media_type: Some("application/json".to_owned()),
                body: Zeroizing::new(body.to_vec()),
            },
            expected_scope,
            assumed_lifetime,
        )
    }

    /// The platform decode's faults map in exactly one way onto this
    /// layer's: only the narrowed scope and the unstated lifetime keep
    /// their own names; every other unusable answer is the one
    /// credential fault, which no fallback may mask.
    #[test]
    fn platform_decode_faults_map_onto_layer_faults() {
        assert_eq!(
            credential_fault(Rfc6749TokenDecodeError::ScopeNarrowed),
            TokenFault::ScopeNarrowed
        );
        assert_eq!(
            credential_fault(Rfc6749TokenDecodeError::LifetimeUnstated),
            TokenFault::NoLifetime
        );
        for fault in [
            Rfc6749TokenDecodeError::Unreadable,
            Rfc6749TokenDecodeError::CredentialUnusable,
            Rfc6749TokenDecodeError::TokenTypeUnusable,
            Rfc6749TokenDecodeError::StatedLifetimeUnusable,
            Rfc6749TokenDecodeError::ScopeUnusable,
        ] {
            assert_eq!(credential_fault(fault), TokenFault::Invalid, "{fault:?}");
        }
    }

    /// A present but unusable `expires_in` is never rescued by the
    /// assumed lifetime: zero, negatives, fractions, and strings all
    /// refuse.
    #[test]
    fn unusable_expires_in_never_takes_the_assumed_lifetime() {
        let bodies: [&[u8]; 5] = [
            br#"{"access_token":"at","token_type":"Bearer","expires_in":0}"#,
            br#"{"access_token":"at","token_type":"Bearer","expires_in":-1}"#,
            br#"{"access_token":"at","token_type":"Bearer","expires_in":600.0}"#,
            br#"{"access_token":"at","token_type":"Bearer","expires_in":"600"}"#,
            br#"{"access_token":"at","token_type":"Bearer","expires_in":1e3}"#,
        ];
        for body in bodies {
            assert_eq!(
                read_body(body, None, Some(Duration::from_secs(60))).unwrap_err(),
                TokenFault::Invalid,
                "{} must refuse",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// The credential itself must be presentable: a string of visible
    /// ASCII within the platform bound; `token_type` must be bearer.
    #[test]
    fn credentials_must_be_presentable() {
        let bodies: [&[u8]; 7] = [
            br#"{"token_type":"Bearer","expires_in":60}"#,
            br#"{"access_token":"","token_type":"Bearer","expires_in":60}"#,
            br#"{"access_token":7,"token_type":"Bearer","expires_in":60}"#,
            br#"{"access_token":"has space","token_type":"Bearer","expires_in":60}"#,
            br#"{"access_token":"folded\ncred","token_type":"Bearer","expires_in":60}"#,
            br#"{"access_token":"at","token_type":"MAC","expires_in":60}"#,
            br#"{"access_token":"at","expires_in":60}"#,
        ];
        for body in bodies {
            assert_eq!(
                read_body(body, None, None).unwrap_err(),
                TokenFault::Invalid,
                "{} must refuse",
                String::from_utf8_lossy(body)
            );
        }
        let long = format!(
            "{{\"access_token\":\"{}\",\"token_type\":\"Bearer\",\"expires_in\":60}}",
            "a".repeat(MAXIMUM_CREDENTIAL_BYTES + 1)
        );
        assert_eq!(
            read_body(long.as_bytes(), None, None).unwrap_err(),
            TokenFault::Invalid
        );
    }

    /// A stated scope must include every scope the deployment requested,
    /// be non-empty, and stay within Evidence's bound; a response
    /// without scope is fine.
    #[test]
    fn scope_narrowing_refuses() {
        assert_eq!(
            read_body(
                br#"{"access_token":"at","token_type":"Bearer","expires_in":60,"scope":"read"}"#,
                Some("read write"),
                None,
            )
            .unwrap_err(),
            TokenFault::ScopeNarrowed
        );
        read_body(
            br#"{"access_token":"at","token_type":"Bearer","expires_in":60,"scope":"read write"}"#,
            Some("read write"),
            None,
        )
        .expect("an equal scope is fine");
        assert_eq!(
            read_body(
                br#"{"access_token":"at","token_type":"Bearer","expires_in":60,"scope":""}"#,
                None,
                None,
            )
            .unwrap_err(),
            TokenFault::Invalid
        );
        let long = format!(
            "{{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":60,\"scope\":\"{}\"}}",
            "s".repeat(513)
        );
        assert_eq!(
            read_body(long.as_bytes(), None, None).unwrap_err(),
            TokenFault::Invalid
        );
    }

    /// A 2xx body beyond the platform bound refuses, as does one that
    /// is not one JSON object: both are the credential fault, the same
    /// as any other unusable 2xx, never a catchable protocol class.
    #[test]
    fn unreadable_bodies_refuse() {
        let oversized = vec![b' '; MAXIMUM_TOKEN_RESPONSE_BYTES as usize + 1];
        assert_eq!(
            read_body(&oversized, None, None).unwrap_err(),
            TokenFault::Invalid
        );
        assert_eq!(
            read_body(b"[]", None, None).unwrap_err(),
            TokenFault::Invalid
        );
        assert_eq!(
            read_body(br#"{"a":1,"a":2}"#, None, None).unwrap_err(),
            TokenFault::Invalid
        );
    }

    /// A 400 refusal keeps the registered code name it states, and an
    /// unregistered spelling collapses to the one fixed name.
    #[test]
    fn refused_codes_keep_their_registered_names() {
        let refused = |body: &'static str| match read_answer(
            TokenWire {
                status: 400,
                media_type: Some("application/json".to_owned()),
                body: Zeroizing::new(body.as_bytes().to_vec()),
            },
            None,
            None,
        ) {
            Err(TokenFault::Refused { code }) => code,
            other => panic!("a 400 refusal is the refused fault: {other:?}"),
        };
        assert_eq!(refused(r#"{"error":"invalid_client"}"#), "invalid_client");
        assert_eq!(refused(r#"{"error":"invalid_target"}"#), "invalid_target");
        assert_eq!(
            refused(r#"{"error":"canary_extension"}"#),
            "unregistered-error-code"
        );
        assert_eq!(refused(""), "unregistered-error-code");
    }

    /// The cache lifetime a response earns is the response's own,
    /// clamped to the operator's ceiling, and a zero ceiling caches
    /// nothing.
    #[test]
    fn cache_lifetimes_clamp() {
        assert_eq!(
            clamped_lifetime(Duration::from_secs(600), Duration::from_secs(3600)),
            Duration::from_secs(600)
        );
        assert_eq!(
            clamped_lifetime(Duration::from_secs(600), Duration::from_secs(60)),
            Duration::from_secs(60)
        );
        assert_eq!(
            clamped_lifetime(Duration::from_secs(600), Duration::ZERO),
            Duration::ZERO
        );
    }

    /// A budget starts at two for an endpoint and refuses the third; the
    /// allowance is the endpoint's own, so spending one leaves the other
    /// untouched.
    #[test]
    fn budgets_hold_two_sends_per_endpoint() {
        let case_api = endpoint_id("case-api");
        let audit_api = endpoint_id("audit-api");
        let mut budget = TokenBudget::new_exchange();
        assert_eq!(budget.remaining(&case_api), 2);
        budget
            .consume(&case_api)
            .expect("the first send is in budget");
        budget
            .consume(&case_api)
            .expect("the second send is in budget");
        assert_eq!(budget.remaining(&case_api), 0);
        assert_eq!(
            budget.consume(&case_api).unwrap_err(),
            AuthError::BudgetExhausted
        );
        assert_eq!(
            budget.remaining(&audit_api),
            2,
            "another endpoint's allowance is untouched"
        );
        budget
            .consume(&audit_api)
            .expect("the other endpoint still sends");
    }

    /// One acquisition, one cache hit: the second send under the same
    /// plan's cache asks the endpoint nothing.
    #[tokio::test]
    async fn the_cache_answers_the_second_send() {
        std::env::set_var("ADAPTER_TEST_CACHE_ID", "cid-cache");
        std::env::set_var("ADAPTER_TEST_CACHE_SECRET", "csecret-cache");
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let plan = client_secret_plan(
            CredentialPlacement::BasicHeader,
            3600,
            None,
            "ADAPTER_TEST_CACHE_ID",
            "ADAPTER_TEST_CACHE_SECRET",
        );
        let mut budget = TokenBudget::new_exchange();
        let mut events = Vec::new();
        let (first, _) = acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .expect("the first acquisition issues");
        assert_eq!(first.as_bytes(), b"at");
        let (second, _) = acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .expect("the cache answers");
        assert_eq!(second.as_bytes(), b"at");
        assert_eq!(send.token_request_count(), 1);
        assert!(events.contains(&AuthEvent::TokenCacheHit));
        assert!(events.contains(&AuthEvent::TokenIssued));
    }

    /// A zero cache ceiling never caches: every acquisition sends, and
    /// no issuance is stored to linger already expired.
    #[tokio::test]
    async fn a_zero_ceiling_never_caches() {
        std::env::set_var("ADAPTER_TEST_ZERO_ID", "cid-zero");
        std::env::set_var("ADAPTER_TEST_ZERO_SECRET", "csecret-zero");
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let mut budget = TokenBudget::new_exchange();
        let mut events = Vec::new();
        let plan = client_secret_plan(
            CredentialPlacement::FormBody,
            0,
            None,
            "ADAPTER_TEST_ZERO_ID",
            "ADAPTER_TEST_ZERO_SECRET",
        );
        let (_, generation) = acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .expect("the first acquisition issues");
        assert!(
            generation.is_none(),
            "an issuance with no cache lifetime stores nothing"
        );
        assert!(plan.cache().remaining_lifetime().await.is_none());
        acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .expect("the second acquisition sends again");
        assert_eq!(send.token_request_count(), 2);
    }

    /// A render failure never spends the send's allowance: the budget
    /// is consumed only after the request renders, so a secret that
    /// cannot resolve is charged nothing for a send that never went out.
    #[tokio::test]
    async fn a_render_failure_spends_no_allowance() {
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let mut budget = TokenBudget::new_exchange();
        let mut events = Vec::new();
        // No test sets these environment names, so resolution fails.
        let plan = TokenEndpointPlan::client_secret(
            endpoint_id("case-api"),
            "https://token.example.invalid/token".to_owned(),
            secret("ADAPTER_TEST_RENDER_MISSING_ID"),
            secret("ADAPTER_TEST_RENDER_MISSING_SECRET"),
            CredentialPlacement::FormBody,
            TokenRequestParameters::default(),
            CacheBounds {
                maximum: Duration::from_secs(3600),
                assumed: None,
            },
        );
        let error = acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .unwrap_err();
        assert_eq!(error, AuthError::Credential);
        assert_eq!(
            budget.remaining(&endpoint_id("case-api")),
            TOKEN_SENDS_PER_EXCHANGE,
            "the failed render spent nothing"
        );
        assert_eq!(send.token_request_count(), 0, "nothing was sent");
        assert!(
            !events.contains(&AuthEvent::TokenBudgetExhausted),
            "the budget was never consulted with a failure"
        );
    }

    /// Client credentials are text in both RFC 6749 placements. A file
    /// containing arbitrary bytes must therefore refuse while the request is
    /// still rendering, before either the token budget or endpoint is used.
    #[tokio::test]
    async fn a_binary_client_secret_refuses_before_either_placement_sends() {
        let root = tempfile::tempdir().expect("synthetic secret root");
        write_file_secret(root.path(), "client-id", b"cid-binary-secret");
        write_file_secret(root.path(), "client-secret", b"secret-\x80");
        let resolver =
            SecretResolver::new([SecretProvider::File], root.path()).expect("file-backed resolver");
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );

        for placement in [
            CredentialPlacement::BasicHeader,
            CredentialPlacement::FormBody,
        ] {
            let plan = TokenEndpointPlan::client_secret(
                endpoint_id("case-api"),
                "https://token.example.invalid/token".to_owned(),
                file_secret("client-id"),
                file_secret("client-secret"),
                placement,
                TokenRequestParameters::default(),
                CacheBounds {
                    maximum: Duration::from_secs(3600),
                    assumed: None,
                },
            );
            let mut budget = TokenBudget::new_exchange();
            let error = acquire_token(
                &plan,
                &mut budget,
                &resolver,
                &send,
                &FixedSigner,
                &mut Vec::new(),
            )
            .await
            .expect_err("a binary client secret is not formable text");
            assert_eq!(error, AuthError::Credential, "{placement:?}");
            assert_eq!(
                budget.remaining(plan.endpoint()),
                TOKEN_SENDS_PER_EXCHANGE,
                "{placement:?} spent token allowance"
            );
            assert_eq!(
                send.token_request_count(),
                0,
                "{placement:?} sent a request"
            );
        }
    }

    /// RFC 8707's resource indicator is one exact form member under either
    /// client-secret placement. Basic changes only where the client
    /// authenticates; it cannot drop or rewrite the requested resource.
    #[test]
    fn a_resource_indicator_is_exact_under_both_client_secret_placements() {
        std::env::set_var("ADAPTER_TEST_RESOURCE_ID", "cid-resource");
        std::env::set_var("ADAPTER_TEST_RESOURCE_SECRET", "csecret-resource");
        let parameters = TokenRequestParameters {
            resource: Some("urn:registry:evidence".to_owned()),
            ..TokenRequestParameters::default()
        };

        for (placement, expected) in [
            (
                CredentialPlacement::BasicHeader,
                "grant_type=client_credentials&resource=urn%3Aregistry%3Aevidence",
            ),
            (
                CredentialPlacement::FormBody,
                "grant_type=client_credentials&resource=urn%3Aregistry%3Aevidence\
                 &client_id=cid-resource&client_secret=csecret-resource",
            ),
        ] {
            let request = TokenEndpointPlan::client_secret(
                endpoint_id("case-api"),
                "https://token.example.invalid/token".to_owned(),
                secret("ADAPTER_TEST_RESOURCE_ID"),
                secret("ADAPTER_TEST_RESOURCE_SECRET"),
                placement,
                parameters.clone(),
                CacheBounds {
                    maximum: Duration::from_secs(3600),
                    assumed: None,
                },
            )
            .render(&resolver(), &FixedSigner)
            .expect("the fixed resource request renders");
            assert_eq!(
                str::from_utf8(request.body.as_bytes()).expect("form body is text"),
                expected,
                "{placement:?}"
            );
        }
    }

    /// Private-key JWT key material is interpreted before the request budget
    /// and token transport. Malformed, public-only, duplicate-member, and
    /// internally inconsistent documents therefore all refuse without a send.
    #[tokio::test]
    async fn unusable_private_jwks_refuse_before_the_token_request() {
        const PRIVATE_JWK: &str = r#"{"kty":"OKP","crv":"Ed25519","d":"2oPoxdKuO7Kpd-3JLfNW_4xwpFxItbS-fxe03ZybYEw","x":"1aj_rLJsGFgw-5v925EMmeZj5JqP44xegafEKfZbdxc","alg":"EdDSA","kid":"did:web:issuer.test#key-1"}"#;
        let root = tempfile::tempdir().expect("synthetic secret root");
        write_file_secret(root.path(), "client-id", b"cid-private-jwt");
        let resolver =
            SecretResolver::new([SecretProvider::File], root.path()).expect("file-backed resolver");
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let public_only =
            PRIVATE_JWK.replace(",\"d\":\"2oPoxdKuO7Kpd-3JLfNW_4xwpFxItbS-fxe03ZybYEw\"", "");
        let duplicate_member = PRIVATE_JWK.replace(
            "\"kid\":\"did:web:issuer.test#key-1\"",
            "\"kid\":\"first\",\"kid\":\"second\"",
        );
        let mismatched_halves = PRIVATE_JWK.replace(
            "1aj_rLJsGFgw-5v925EMmeZj5JqP44xegafEKfZbdxc",
            "3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
        );
        let cases = [
            ("malformed", "not-json".to_owned()),
            ("public-only", public_only),
            ("duplicate-member", duplicate_member),
            ("mismatched-halves", mismatched_halves),
        ];

        for (label, document) in cases {
            write_file_secret(root.path(), "client-key", document.as_bytes());
            let plan = TokenEndpointPlan::private_key_jwt(
                endpoint_id("case-api"),
                "https://token.example.invalid/token".to_owned(),
                file_secret("client-id"),
                file_secret("client-key"),
                "https://token.example.invalid/token".to_owned(),
                TokenRequestParameters::default(),
                CacheBounds {
                    maximum: Duration::from_secs(3600),
                    assumed: None,
                },
            );
            let mut budget = TokenBudget::new_exchange();
            let error = acquire_token(
                &plan,
                &mut budget,
                &resolver,
                &send,
                &crate::auth::PlatformAssertionSigner,
                &mut Vec::new(),
            )
            .await
            .expect_err("an unusable private key refuses");
            assert_eq!(error, AuthError::Credential, "{label}");
            assert_eq!(
                budget.remaining(plan.endpoint()),
                TOKEN_SENDS_PER_EXCHANGE,
                "{label} spent token allowance"
            );
            assert_eq!(send.token_request_count(), 0, "{label} sent a request");
        }
    }

    /// An exhausted allowance refuses before the render: no assertion is
    /// signed and nothing is sent for a send that cannot be paid for,
    /// and the refusal's check leaves the allowance untouched.
    #[tokio::test]
    async fn an_exhausted_budget_refuses_before_the_render() {
        use super::super::BUDGET_EXHAUSTED_CLASS;
        std::env::set_var("ADAPTER_TEST_SPEND_ID", "cid-spend");
        std::env::set_var("ADAPTER_TEST_SPEND_KEY", "key-pem");
        struct Counts(std::sync::Mutex<usize>);
        impl ClientAssertionSigner for Counts {
            fn sign_client_assertion(
                &self,
                _request: ClientAssertion<'_>,
            ) -> Result<ProtectedText, AuthError> {
                *self.0.lock().expect("signs") += 1;
                Ok(ProtectedText::from_str_value("assertion"))
            }
        }
        let signer = Counts(std::sync::Mutex::new(0));
        let url = "https://token.example.invalid/token";
        let plan = TokenEndpointPlan::private_key_jwt(
            endpoint_id("case-api"),
            url.to_owned(),
            secret("ADAPTER_TEST_SPEND_ID"),
            secret("ADAPTER_TEST_SPEND_KEY"),
            url.to_owned(),
            TokenRequestParameters::default(),
            CacheBounds {
                maximum: Duration::from_secs(3600),
                assumed: None,
            },
        );
        let mut budget = TokenBudget::new_exchange();
        budget
            .consume(plan.endpoint())
            .expect("the first send is in budget");
        budget
            .consume(plan.endpoint())
            .expect("the second send is in budget");
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let mut events = Vec::new();
        let error = acquire_token(&plan, &mut budget, &resolver(), &send, &signer, &mut events)
            .await
            .unwrap_err();
        assert_eq!(error, AuthError::BudgetExhausted);
        assert_eq!(error.class(), BUDGET_EXHAUSTED_CLASS);
        assert_eq!(events, vec![AuthEvent::TokenBudgetExhausted]);
        assert_eq!(*signer.0.lock().expect("signs"), 0, "nothing was signed");
        assert_eq!(send.token_request_count(), 0, "nothing was sent");
        assert_eq!(
            budget.remaining(plan.endpoint()),
            0,
            "the refusal is a check, not a charge"
        );
    }

    /// A refused token endpoint surfaces the registered code name and
    /// nothing else; a redirect and a wrong media type are protocol
    /// failures that name only their status.
    #[tokio::test]
    async fn refusals_surface_fixed_names() {
        use super::super::CREDENTIAL_REJECTED_CLASS;
        std::env::set_var("ADAPTER_TEST_REFUSED_ID", "cid-refused");
        std::env::set_var("ADAPTER_TEST_REFUSED_SECRET", "csecret-refused");
        let refused = ScriptedSend::always(
            401,
            Some("application/json"),
            r#"{"error":"invalid_client","error_description":"server text about the credential"}"#,
        );
        let mut events = Vec::new();
        let error = acquire_token(
            &client_secret_plan(
                CredentialPlacement::BasicHeader,
                3600,
                None,
                "ADAPTER_TEST_REFUSED_ID",
                "ADAPTER_TEST_REFUSED_SECRET",
            ),
            &mut TokenBudget::new_exchange(),
            &resolver(),
            &refused,
            &FixedSigner,
            &mut events,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AuthError::Token(TokenFault::Refused {
                code: "invalid_client"
            })
        );
        assert!(!error.to_string().contains("server text"), "{error}");
        assert_eq!(
            events,
            vec![
                AuthEvent::TokenRequested,
                AuthEvent::TokenRefused {
                    code: "invalid_client"
                },
            ]
        );

        let redirect = ScriptedSend::always(302, Some("application/json"), "");
        let error = acquire_token(
            &client_secret_plan(
                CredentialPlacement::BasicHeader,
                3600,
                None,
                "ADAPTER_TEST_REFUSED_ID",
                "ADAPTER_TEST_REFUSED_SECRET",
            ),
            &mut TokenBudget::new_exchange(),
            &resolver(),
            &redirect,
            &FixedSigner,
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(error, AuthError::Token(TokenFault::Redirect));

        let html = ScriptedSend::always(
            200,
            Some("text/html"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":60}"#,
        );
        let error = acquire_token(
            &client_secret_plan(
                CredentialPlacement::BasicHeader,
                3600,
                None,
                "ADAPTER_TEST_REFUSED_ID",
                "ADAPTER_TEST_REFUSED_SECRET",
            ),
            &mut TokenBudget::new_exchange(),
            &resolver(),
            &html,
            &FixedSigner,
            &mut Vec::new(),
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AuthError::Token(TokenFault::Invalid),
            "a 2xx that is not a JSON answer carries no credential"
        );
        assert_eq!(
            error.class(),
            CREDENTIAL_REJECTED_CLASS,
            "the html form is rejected like every unusable 2xx, so no fallback can mask it"
        );
    }

    /// A destination-policy refusal is not a transport outcome: the
    /// fault is the uncatchable egress refusal, the journal keeps its
    /// own value-free event, and nothing is issued.
    #[tokio::test]
    async fn a_policy_refused_send_is_egress_refused() {
        use std::future::Future;
        use std::pin::Pin;

        struct PolicyRefuses;
        impl TokenSend for PolicyRefuses {
            fn send<'a>(
                &'a self,
                _request: &'a TokenRequest,
            ) -> Pin<Box<dyn Future<Output = Result<TokenWire, TransportFailure>> + Send + 'a>>
            {
                Box::pin(async {
                    Err(TransportFailure::PolicyRefused {
                        journal_name: "policy.denied-destination",
                    })
                })
            }
        }
        std::env::set_var("ADAPTER_TEST_EGRESS_ID", "cid-egress");
        std::env::set_var("ADAPTER_TEST_EGRESS_SECRET", "csecret-egress");
        let mut events = Vec::new();
        let error = acquire_token(
            &client_secret_plan(
                CredentialPlacement::BasicHeader,
                3600,
                None,
                "ADAPTER_TEST_EGRESS_ID",
                "ADAPTER_TEST_EGRESS_SECRET",
            ),
            &mut TokenBudget::new_exchange(),
            &resolver(),
            &PolicyRefuses,
            &FixedSigner,
            &mut events,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AuthError::Token(TokenFault::EgressRefused {
                detail: "policy.denied-destination"
            })
        );
        assert_eq!(
            error.class(),
            "egress.refused",
            "the engine refusing to egress is uncatchable"
        );
        assert_eq!(
            events,
            [
                AuthEvent::TokenRequested,
                AuthEvent::TokenEgressRefused {
                    detail: "policy.denied-destination"
                }
            ],
            "no token was issued and no transport kind was recorded"
        );
    }

    /// The status decides the fault and its class before any body is
    /// read: a redirect is a redirect, an outage is catchable
    /// `upstream.http`, an unparseable 400/401 body is still the
    /// uncatchable credential rejection, and a 2xx that is not a usable
    /// token response is a credential fault.
    #[tokio::test]
    async fn statuses_decide_the_fault_and_class() {
        use super::super::CREDENTIAL_REJECTED_CLASS;
        std::env::set_var("ADAPTER_TEST_STATUS_ID", "cid-status");
        std::env::set_var("ADAPTER_TEST_STATUS_SECRET", "csecret-status");
        async fn fault_of(
            status: u16,
            media_type: Option<&'static str>,
            body: &'static str,
        ) -> AuthError {
            let send = ScriptedSend::always(status, media_type, body);
            acquire_token(
                &client_secret_plan(
                    CredentialPlacement::BasicHeader,
                    3600,
                    None,
                    "ADAPTER_TEST_STATUS_ID",
                    "ADAPTER_TEST_STATUS_SECRET",
                ),
                &mut TokenBudget::new_exchange(),
                &resolver(),
                &send,
                &FixedSigner,
                &mut Vec::new(),
            )
            .await
            .unwrap_err()
        }
        let cases: [(u16, Option<&'static str>, &'static str, TokenFault, &str); 11] = [
            // A 401 with an empty body is still the credential rejection.
            (
                401,
                Some("application/json"),
                "",
                TokenFault::Refused {
                    code: "unregistered-error-code",
                },
                CREDENTIAL_REJECTED_CLASS,
            ),
            // So is a 401 whose body is a gateway's HTML error page.
            (
                401,
                Some("text/html"),
                "<html>bad gateway</html>",
                TokenFault::Refused {
                    code: "unregistered-error-code",
                },
                CREDENTIAL_REJECTED_CLASS,
            ),
            // A 400 with a registered code keeps its name.
            (
                400,
                Some("application/json"),
                r#"{"error":"invalid_client"}"#,
                TokenFault::Refused {
                    code: "invalid_client",
                },
                CREDENTIAL_REJECTED_CLASS,
            ),
            // A 503 outage is unavailable, not a judged credential,
            // whatever error body it carries: the status decides the
            // fault, and this case observes the fault, not the read.
            (
                503,
                Some("application/json"),
                r#"{"error":"temporarily_unavailable"}"#,
                TokenFault::Unavailable { status: 503 },
                "upstream.http",
            ),
            (
                429,
                Some("application/json"),
                "",
                TokenFault::Unavailable { status: 429 },
                "upstream.http",
            ),
            // A redirect is a redirect, with or without a body.
            (
                302,
                Some("application/json"),
                r#"{"error":"invalid_client"}"#,
                TokenFault::Redirect,
                "upstream.redirect",
            ),
            (
                302,
                Some("application/json"),
                "",
                TokenFault::Redirect,
                "upstream.redirect",
            ),
            // A misconfigured token endpoint answering 404 is a
            // deployment credential fault, uncatchable.
            (
                404,
                Some("application/json"),
                "",
                TokenFault::Refused {
                    code: "unregistered-error-code",
                },
                CREDENTIAL_REJECTED_CLASS,
            ),
            // A 2xx that is not a usable token response is a credential
            // fault, not a malformed one.
            (
                200,
                Some("application/json"),
                r#"{"access_token":"at","token_type":"mac","expires_in":60}"#,
                TokenFault::Invalid,
                CREDENTIAL_REJECTED_CLASS,
            ),
            (
                200,
                Some("application/json"),
                r#"{"access_token":"at","token_type":"Bearer","expires_in":0}"#,
                TokenFault::Invalid,
                CREDENTIAL_REJECTED_CLASS,
            ),
            // A 2xx that is not a JSON answer at all (a WAF page or a
            // captive portal) is the same credential fault, uncatchable
            // like every unusable 2xx.
            (
                200,
                Some("text/html"),
                "<html>sign in first</html>",
                TokenFault::Invalid,
                CREDENTIAL_REJECTED_CLASS,
            ),
        ];
        for (status, media_type, body, fault, class) in cases {
            let error = fault_of(status, media_type, body).await;
            assert_eq!(error, AuthError::Token(fault), "status {status}");
            assert_eq!(error.class(), class, "status {status}");
        }
    }

    /// Concurrent acquisitions over one endpoint's cache make exactly one
    /// token request: the refresh is single-flight, and clones of the
    /// plan share the one cache.
    #[tokio::test(flavor = "current_thread")]
    async fn acquisition_is_single_flight() {
        std::env::set_var("ADAPTER_TEST_FLIGHT_ID", "cid-flight");
        std::env::set_var("ADAPTER_TEST_FLIGHT_SECRET", "csecret-flight");
        struct SlowSend {
            in_flight: AtomicUsize,
            peak: AtomicUsize,
            requests: AtomicUsize,
        }
        impl TokenSend for SlowSend {
            fn send<'a>(
                &'a self,
                _request: &'a TokenRequest,
            ) -> Pin<Box<dyn Future<Output = Result<TokenWire, TransportFailure>> + Send + 'a>>
            {
                Box::pin(async move {
                    let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    self.peak.fetch_max(current, Ordering::SeqCst);
                    self.requests.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    self.in_flight.fetch_sub(1, Ordering::SeqCst);
                    Ok(TokenWire {
                        status: 200,
                        media_type: Some("application/json".to_owned()),
                        body: Zeroizing::new(
                            br#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#
                                .to_vec(),
                        ),
                    })
                })
            }
        }
        let send = std::sync::Arc::new(SlowSend {
            in_flight: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            requests: AtomicUsize::new(0),
        });
        let plan = std::sync::Arc::new(client_secret_plan(
            CredentialPlacement::BasicHeader,
            3600,
            None,
            "ADAPTER_TEST_FLIGHT_ID",
            "ADAPTER_TEST_FLIGHT_SECRET",
        ));
        let mut tasks = Vec::new();
        for _ in 0..4 {
            // Arc clones of the plan share the endpoint's one cache.
            let plan = std::sync::Arc::clone(&plan);
            let send = std::sync::Arc::clone(&send);
            tasks.push(tokio::spawn(async move {
                let signer = FixedSigner;
                let mut budget = TokenBudget::new_exchange();
                let mut events = Vec::new();
                acquire_token(
                    &plan,
                    &mut budget,
                    &resolver(),
                    send.as_ref(),
                    &signer,
                    &mut events,
                )
                .await
                .expect("every waiter acquires")
            }));
        }
        for task in tasks {
            task.await.expect("joined");
        }
        assert_eq!(send.requests.load(Ordering::SeqCst), 1, "one token request");
        assert_eq!(send.peak.load(Ordering::SeqCst), 1, "no concurrent sends");
    }

    /// The 401 rule's compare-and-invalidate: only the generation the
    /// send carried clears; a concurrent refresh's fresher issuance
    /// survives a stale 401, and a generation the cache never issued
    /// clears nothing. The counter keeps advancing past invalidations,
    /// so a stale generation can never alias a future issuance.
    #[tokio::test]
    async fn invalidate_if_only_clears_the_matching_issuance() {
        async fn store(cache: &TokenCache, token: &str) -> u64 {
            let mut guard = cache.state.lock().await;
            guard.store_next(
                ProtectedText::from_str_value(token),
                Instant::now() + Duration::from_secs(600),
            )
        }
        let cache = TokenCache::new();
        let gen1 = store(&cache, "token-one").await;
        let gen2 = store(&cache, "token-two").await;
        assert_eq!(gen1, 1);
        assert_eq!(gen2, 2, "every store advances the counter");
        // Exchange X drew the 401 on its issuance while exchange Y had
        // already refreshed past it: X's invalidation names gen1 and
        // must leave Y's gen2 in place.
        assert!(
            !cache.invalidate_if(gen1).await,
            "the stale generation cleared nothing, and the answer says so"
        );
        assert!(
            cache.remaining_lifetime().await.is_some(),
            "the fresher issuance survives a stale 401"
        );
        assert!(
            !cache.invalidate_if(99).await,
            "a generation the cache never issued clears nothing"
        );
        assert!(
            cache.remaining_lifetime().await.is_some(),
            "a generation the cache never issued clears nothing"
        );
        assert!(
            cache.invalidate_if(gen2).await,
            "the generation the cache holds clears"
        );
        assert!(
            cache.remaining_lifetime().await.is_none(),
            "the generation the cache holds clears"
        );
        let gen3 = store(&cache, "token-three").await;
        assert_eq!(gen3, 3, "the counter survives invalidation");
    }

    /// The 401 rule's handoff is bounded like an acquisition: a cache
    /// whose lock is held past the admission bound sheds the
    /// invalidation (clearing nothing) and the operator query (answering
    /// `None`) instead of parking them behind a wedged refresh, and
    /// answers normally once the lock frees.
    #[tokio::test]
    async fn a_shed_invalidation_clears_nothing_and_answers_again() {
        let cache = TokenCache {
            state: Mutex::new(CacheState::default()),
            admission_timeout: Duration::from_millis(30),
            send_ceiling: TOKEN_SEND_CEILING,
        };
        let generation = {
            let mut guard = cache.state.lock().await;
            guard.store_next(
                ProtectedText::from_str_value("token-one"),
                Instant::now() + Duration::from_secs(600),
            )
        };
        // Hold the cache lock the way a stalled refresh would.
        let held = cache.state.lock().await;
        assert!(
            !cache.invalidate_if(generation).await,
            "the shed clears nothing"
        );
        assert!(
            cache.remaining_lifetime().await.is_none(),
            "the shed query answers None rather than parking"
        );
        assert!(
            !cache.invalidate_if(99).await,
            "the shed is the answer at the bound, whatever the generation"
        );
        drop(held);
        assert!(
            cache.invalidate_if(generation).await,
            "once the lock frees, the invalidation lands"
        );
        assert!(cache.remaining_lifetime().await.is_none());
    }

    /// A waiter queued behind a stalled refresh gives up at the
    /// admission bound instead of parking its caller: the refusal is the
    /// admission shed, recorded as its own event and never as a
    /// transport failure, no request was sent, and no budget was spent.
    #[tokio::test]
    async fn waiters_give_up_at_the_admission_bound() {
        std::env::set_var("ADAPTER_TEST_WAIT_ID", "cid-wait");
        std::env::set_var("ADAPTER_TEST_WAIT_SECRET", "csecret-wait");
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let mut plan = client_secret_plan(
            CredentialPlacement::BasicHeader,
            3600,
            None,
            "ADAPTER_TEST_WAIT_ID",
            "ADAPTER_TEST_WAIT_SECRET",
        );
        plan.cache = Arc::new(TokenCache {
            state: Mutex::new(CacheState::default()),
            admission_timeout: Duration::from_millis(30),
            send_ceiling: TOKEN_SEND_CEILING,
        });
        // Hold the cache lock the way a stalled refresh would.
        let held = plan.cache.state.lock().await;
        let mut budget = TokenBudget::new_exchange();
        let mut events = Vec::new();
        let error = acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AuthError::Token(TokenFault::AdmissionShed),
            "the shed is its own fault, not a transport outcome"
        );
        assert_eq!(
            error.class(),
            "upstream.timeout",
            "the shed stays catchable"
        );
        assert_eq!(
            events,
            vec![AuthEvent::TokenAdmissionShed],
            "no transport failure is recorded: no packet left"
        );
        assert_eq!(send.token_request_count(), 0);
        assert_eq!(
            budget.remaining(plan.endpoint()),
            2,
            "no budget was spent waiting"
        );
        drop(held);
    }

    /// A send that never answers cannot wedge the endpoint: the layer's
    /// own ceiling around the send bounds the single-flight window, so
    /// the acquisition fails with a transport timeout, the budget shows
    /// the one send it attempted, and the cache lock is free for the
    /// next acquisition.
    #[tokio::test]
    async fn a_send_that_never_answers_is_bounded_by_the_ceiling() {
        struct NeverAnswers;
        impl TokenSend for NeverAnswers {
            fn send<'a>(
                &'a self,
                _request: &'a TokenRequest,
            ) -> Pin<Box<dyn Future<Output = Result<TokenWire, TransportFailure>> + Send + 'a>>
            {
                Box::pin(std::future::pending())
            }
        }
        std::env::set_var("ADAPTER_TEST_CEILING_ID", "cid-ceiling");
        std::env::set_var("ADAPTER_TEST_CEILING_SECRET", "csecret-ceiling");
        let mut plan = client_secret_plan(
            CredentialPlacement::FormBody,
            3600,
            None,
            "ADAPTER_TEST_CEILING_ID",
            "ADAPTER_TEST_CEILING_SECRET",
        );
        plan.cache = Arc::new(TokenCache {
            state: Mutex::new(CacheState::default()),
            admission_timeout: TOKEN_ADMISSION_TIMEOUT,
            send_ceiling: Duration::from_millis(30),
        });
        let mut budget = TokenBudget::new_exchange();
        let mut events = Vec::new();
        let error = acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &NeverAnswers,
            &FixedSigner,
            &mut events,
        )
        .await
        .unwrap_err();
        assert_eq!(
            error,
            AuthError::Token(TokenFault::Transport {
                kind: TransportKind::Timeout
            }),
            "a send that outlives the ceiling is a transport timeout"
        );
        assert_eq!(
            events,
            vec![
                AuthEvent::TokenRequested,
                AuthEvent::TokenTransportFailed { kind: "timeout" }
            ],
            "the request went out and never answered"
        );
        assert_eq!(
            budget.remaining(plan.endpoint()),
            1,
            "the attempted send was charged"
        );
        // The lock is free: the next acquisition takes the cache, sends,
        // and answers normally.
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let mut events = Vec::new();
        let (token, _) = acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .expect("the next acquisition takes the freed lock");
        assert_eq!(token.as_bytes(), b"at");
        assert_eq!(send.token_request_count(), 1);
    }

    /// A send that panics cannot wedge the endpoint: the panic unwinds
    /// through the acquisition, the cache lock releases with the guard,
    /// the lock does not poison, and the next acquisition sends fresh.
    #[tokio::test]
    async fn a_panicking_send_releases_the_cache_lock() {
        struct Panics;
        impl TokenSend for Panics {
            fn send<'a>(
                &'a self,
                _request: &'a TokenRequest,
            ) -> Pin<Box<dyn Future<Output = Result<TokenWire, TransportFailure>> + Send + 'a>>
            {
                Box::pin(async { panic!("the send exploded mid-flight") })
            }
        }
        std::env::set_var("ADAPTER_TEST_PANIC_ID", "cid-panic");
        std::env::set_var("ADAPTER_TEST_PANIC_SECRET", "csecret-panic");
        let plan = client_secret_plan(
            CredentialPlacement::BasicHeader,
            3600,
            None,
            "ADAPTER_TEST_PANIC_ID",
            "ADAPTER_TEST_PANIC_SECRET",
        );
        let spawned = tokio::spawn({
            let plan = plan.clone();
            async move {
                let mut events = Vec::new();
                let _ = acquire_token(
                    &plan,
                    &mut TokenBudget::new_exchange(),
                    &resolver(),
                    &Panics,
                    &FixedSigner,
                    &mut events,
                )
                .await;
            }
        });
        assert!(
            matches!(spawned.await, Err(error) if error.is_panic()),
            "the send's panic surfaces instead of being swallowed"
        );
        // The lock is free and unpoisoned: the next acquisition takes
        // the cache, sends, and answers normally.
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let mut events = Vec::new();
        let (token, _) = acquire_token(
            &plan,
            &mut TokenBudget::new_exchange(),
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .expect("the next acquisition takes the freed lock");
        assert_eq!(token.as_bytes(), b"at");
        assert_eq!(send.token_request_count(), 1);
    }

    /// An acquisition dropped mid-send releases the cache lock and keeps
    /// the charge: the send that entered was charged one send, the
    /// aborted waiter leaves no wedge behind, and the next acquisition
    /// takes the lock and spends the remaining allowance.
    #[tokio::test(flavor = "current_thread")]
    async fn a_dropped_acquisition_releases_the_lock_and_keeps_the_charge() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct EntersThenStalls {
            entered: Arc<AtomicBool>,
        }
        impl TokenSend for EntersThenStalls {
            fn send<'a>(
                &'a self,
                _request: &'a TokenRequest,
            ) -> Pin<Box<dyn Future<Output = Result<TokenWire, TransportFailure>> + Send + 'a>>
            {
                Box::pin(async {
                    self.entered.store(true, Ordering::SeqCst);
                    std::future::pending().await
                })
            }
        }
        std::env::set_var("ADAPTER_TEST_DROP_ID", "cid-drop");
        std::env::set_var("ADAPTER_TEST_DROP_SECRET", "csecret-drop");
        let plan = client_secret_plan(
            CredentialPlacement::BasicHeader,
            3600,
            None,
            "ADAPTER_TEST_DROP_ID",
            "ADAPTER_TEST_DROP_SECRET",
        );
        let entered = Arc::new(AtomicBool::new(false));
        let budget = Arc::new(tokio::sync::Mutex::new(TokenBudget::new_exchange()));
        let spawned = tokio::spawn({
            let plan = plan.clone();
            let budget = Arc::clone(&budget);
            let entered = Arc::clone(&entered);
            async move {
                let mut budget = budget.lock().await;
                let mut events = Vec::new();
                let _ = acquire_token(
                    &plan,
                    &mut budget,
                    &resolver(),
                    &EntersThenStalls { entered },
                    &FixedSigner,
                    &mut events,
                )
                .await;
            }
        });
        while !entered.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        spawned.abort();
        let _ = spawned.await;
        assert_eq!(
            budget.lock().await.remaining(plan.endpoint()),
            TOKEN_SENDS_PER_EXCHANGE - 1,
            "the send that entered was charged, the drop changed nothing else"
        );
        // The lock is free: the next acquisition sends and spends the
        // last allowance.
        let send = ScriptedSend::always(
            200,
            Some("application/json"),
            r#"{"access_token":"at","token_type":"Bearer","expires_in":600}"#,
        );
        let mut budget = budget.lock().await;
        let mut events = Vec::new();
        let (token, _) = acquire_token(
            &plan,
            &mut budget,
            &resolver(),
            &send,
            &FixedSigner,
            &mut events,
        )
        .await
        .expect("the next acquisition takes the freed lock");
        assert_eq!(token.as_bytes(), b"at");
        assert_eq!(send.token_request_count(), 1);
        assert_eq!(
            budget.remaining(plan.endpoint()),
            0,
            "the follow-up spent the last allowance"
        );
    }

    /// The private-key-jwt request carries the assertion in the form
    /// body, with the client id beside it, the fixed assertion type, and
    /// no Basic header; the key's text travels only inside the
    /// assertion.
    #[test]
    fn private_key_jwt_renders_its_assertion_in_the_body() {
        std::env::set_var("ADAPTER_TEST_PKJWT_ID", "cid-pkjwt");
        std::env::set_var("ADAPTER_TEST_PKJWT_KEY", "key-pem");
        let url = "https://token.example.invalid/token";
        let plan = TokenEndpointPlan::private_key_jwt(
            endpoint_id("case-api"),
            url.to_owned(),
            secret("ADAPTER_TEST_PKJWT_ID"),
            secret("ADAPTER_TEST_PKJWT_KEY"),
            url.to_owned(),
            TokenRequestParameters::default(),
            CacheBounds {
                maximum: Duration::from_secs(3600),
                assumed: None,
            },
        );
        let request = plan
            .render(&resolver(), &FixedSigner)
            .expect("a rendered request");
        assert_eq!(request.url, url);
        assert!(
            matches!(request.authentication, TokenClientAuthentication::None),
            "the assertion kind has no Basic header"
        );
        assert_eq!(
            str::from_utf8(request.body.as_bytes()).expect("form bytes"),
            "grant_type=client_credentials&client_id=cid-pkjwt\
             &client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer\
             &client_assertion=assertion.cid-pkjwt.https%3A%2F%2Ftoken.example.invalid%2Ftoken.key-pem"
        );
    }

    /// A platform instant before the epoch refuses outright: the
    /// assertion stamp has no usable value, and the refusal's rendering
    /// is fixed text that carries no time value. This pins the instant
    /// check itself; the stamp tests pin the signing that consumes it.
    #[test]
    fn a_pre_epoch_clock_refuses_the_instant() {
        let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
        let error = unix_instant(before_epoch).unwrap_err();
        assert_eq!(error, AuthError::Credential);
        assert_eq!(
            error.to_string(),
            "the deployment's credential is unusable",
            "the rendering carries no time value"
        );
    }

    /// The assertion's issuance instant is the real current Unix time:
    /// a clock the platform reports before the epoch refuses instead of
    /// signing `iat = 0`, and the signed instant tracks the clock.
    #[test]
    fn the_assertion_is_stamped_with_the_current_unix_instant() {
        let now = unix_now().expect("a clock the platform reports after the epoch");
        assert!(
            now > 1_600_000_000,
            "a plausible present instant, not the epoch: {now}"
        );
        // The signed instant is pinned below by a signer that records
        // it.
        let before = unix_now().expect("a second reading");
        std::env::set_var("ADAPTER_TEST_PKJWT_STAMP_ID", "cid-stamp");
        std::env::set_var("ADAPTER_TEST_PKJWT_STAMP_KEY", "key-pem");
        struct StampsIat(std::sync::Mutex<Vec<i64>>);
        impl ClientAssertionSigner for StampsIat {
            fn sign_client_assertion(
                &self,
                request: ClientAssertion<'_>,
            ) -> Result<ProtectedText, AuthError> {
                self.0.lock().expect("stamps").push(request.issued_at_unix);
                Ok(ProtectedText::from_str_value("assertion"))
            }
        }
        let stamps = std::sync::Arc::new(StampsIat(std::sync::Mutex::new(Vec::new())));
        let url = "https://token.example.invalid/token";
        let plan = TokenEndpointPlan::private_key_jwt(
            endpoint_id("case-api"),
            url.to_owned(),
            secret("ADAPTER_TEST_PKJWT_STAMP_ID"),
            secret("ADAPTER_TEST_PKJWT_STAMP_KEY"),
            url.to_owned(),
            TokenRequestParameters::default(),
            CacheBounds {
                maximum: Duration::from_secs(3600),
                assumed: None,
            },
        );
        plan.render(&resolver(), stamps.as_ref())
            .expect("a rendered request");
        let recorded = stamps.0.lock().expect("stamps").clone();
        assert_eq!(recorded.len(), 1);
        assert!(
            recorded[0] >= before.saturating_sub(1) && recorded[0] <= before + 5,
            "the signed iat is the render-time instant, not zero: {} vs {before}",
            recorded[0]
        );
    }

    /// The Basic placement names the client in the header alone: the
    /// body carries no client_id, because RFC 6749 section 2.3.1 allows
    /// one authentication method per request. The form-body placement
    /// carries client_id beside the secret, with no header.
    #[test]
    fn the_body_carries_client_id_except_under_the_basic_placement() {
        std::env::set_var("ADAPTER_TEST_BODY_ID", "cid-body");
        std::env::set_var("ADAPTER_TEST_BODY_SECRET", "csecret-body");
        let basic = client_secret_plan(
            CredentialPlacement::BasicHeader,
            3600,
            None,
            "ADAPTER_TEST_BODY_ID",
            "ADAPTER_TEST_BODY_SECRET",
        )
        .render(&resolver(), &FixedSigner)
        .expect("a rendered request");
        assert!(
            matches!(
                basic.authentication,
                TokenClientAuthentication::BasicHeader { .. }
            ),
            "the Basic header carries the pair"
        );
        let body = str::from_utf8(basic.body.as_bytes()).expect("form bytes");
        assert!(body.contains("grant_type=client_credentials"), "{body}");
        assert!(
            !body.contains("client_id"),
            "the Basic placement never repeats the client id in the body: {body}"
        );

        let form = client_secret_plan(
            CredentialPlacement::FormBody,
            3600,
            None,
            "ADAPTER_TEST_BODY_ID",
            "ADAPTER_TEST_BODY_SECRET",
        )
        .render(&resolver(), &FixedSigner)
        .expect("a rendered request");
        assert!(
            matches!(form.authentication, TokenClientAuthentication::None),
            "the form placement has no header"
        );
        let body = str::from_utf8(form.body.as_bytes()).expect("form bytes");
        assert!(
            body.contains("client_id=cid-body&client_secret=csecret-body"),
            "the form placement names the client beside its secret: {body}"
        );
    }

    /// The Debug renderings of the request, the plan, and the cache
    /// carry no credential value: a marker as the client secret never
    /// reaches the request's rendering, and a marker as the issued
    /// token never reaches the plan's or the cache's.
    #[tokio::test]
    async fn debug_renderings_carry_no_marker() {
        const MARKER: &str = "c4a-debug-marker-9d2f61";
        std::env::set_var("ADAPTER_TEST_DEBUG_ID", "cid-debug");
        std::env::set_var("ADAPTER_TEST_DEBUG_SECRET", MARKER);
        let plan = client_secret_plan(
            CredentialPlacement::BasicHeader,
            3600,
            None,
            "ADAPTER_TEST_DEBUG_ID",
            "ADAPTER_TEST_DEBUG_SECRET",
        );
        let rendered = format!("{plan:?}");
        assert!(
            !rendered.contains(MARKER),
            "the plan renders references, never the resolved secret"
        );
        let request = plan.render(&resolver(), &FixedSigner).expect("renders");
        let rendered = format!("{request:?}");
        assert!(
            !rendered.contains(MARKER),
            "the request's rendering never carries the body or header values"
        );

        // The issued token is the marker itself, stored in the cache the
        // plan owns; neither rendering may name it.
        std::env::set_var("ADAPTER_TEST_DEBUG2_ID", "cid-debug2");
        std::env::set_var("ADAPTER_TEST_DEBUG2_SECRET", "csecret-debug2");
        let plan = client_secret_plan(
            CredentialPlacement::BasicHeader,
            3600,
            None,
            "ADAPTER_TEST_DEBUG2_ID",
            "ADAPTER_TEST_DEBUG2_SECRET",
        );
        let body: &'static str = Box::leak(
            format!(r#"{{"access_token":"{MARKER}","token_type":"Bearer","expires_in":600}}"#)
                .into_boxed_str(),
        );
        let send = ScriptedSend::always(200, Some("application/json"), body);
        acquire_token(
            &plan,
            &mut TokenBudget::new_exchange(),
            &resolver(),
            &send,
            &FixedSigner,
            &mut Vec::new(),
        )
        .await
        .expect("the marker token issues");
        for (rendered, what) in [
            (format!("{plan:?}"), "the plan"),
            (format!("{:?}", plan.cache()), "the cache"),
        ] {
            assert!(!rendered.contains(MARKER), "the marker leaked into {what}");
        }
    }

    /// A rendered body beyond the bound refuses rather than sends.
    #[test]
    fn oversized_renders_refuse() {
        std::env::set_var("ADAPTER_TEST_OVERSIZE_ID", "cid");
        std::env::set_var("ADAPTER_TEST_OVERSIZE_SECRET", "k".repeat(20 * 1024));
        let plan = TokenEndpointPlan::client_secret(
            endpoint_id("case-api"),
            "https://token.example.invalid/token".to_owned(),
            secret("ADAPTER_TEST_OVERSIZE_ID"),
            secret("ADAPTER_TEST_OVERSIZE_SECRET"),
            CredentialPlacement::FormBody,
            TokenRequestParameters::default(),
            CacheBounds {
                maximum: Duration::from_secs(3600),
                assumed: None,
            },
        );
        assert_eq!(
            plan.render(&resolver(), &FixedSigner).unwrap_err(),
            AuthError::Credential
        );
    }
}

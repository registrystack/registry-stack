//! OIDC discovery, JWKS caching, and JWT verification for registry services.
//!
//! This crate is a verifier-side helper for resource servers. It validates
//! issuer, audience, token type, algorithm, key id, time bounds, optional client
//! identity, and scopes; it does not implement browser login, OAuth
//! authorization endpoints, PKCE, token minting, or refresh flows.

mod access_token_algorithm;
mod authorization_claims;
pub mod call_context;
mod caller_issuer;
mod caller_kind;
mod diagnostics;
mod identity_facts;
pub use identity_facts::call_context_facts;
mod issuer_set;
mod remote_jwks;
use remote_jwks::{parse_remote_jwks, RemoteKeySet};
pub mod mandate;
mod static_jwks;
pub use static_jwks::{public_jwks_document, StaticJwksError};
pub mod task_grant;

pub use registry_platform_httputil::PeerPolicy;

pub use access_token_algorithm::AccessTokenAlgorithm;
pub use authorization_claims::{
    actor_kind, grant_claims, refuses_development_assertion, refuses_development_claim, ActorKind,
    BregPermission, ClaimError, ClaimMember, ClaimNames, GrantBounds, GrantClaims,
    GrantContextError, GrantContextFailureClass, MatchedClientError, SchedulingPermission,
    ASSERTION_ISSUER_CLAIM, DEVELOPMENT_ASSERTION_CODE, POSTURE_CLAIM,
};
pub use caller_issuer::{access_token_types, ActorKindTwice, UnresolvedClients};
pub use caller_kind::{
    caller_kind, refuse_identity_only, CallerKind, CallerKindError, DeclaredKinds,
    OPENID_CONNECT_SCOPES,
};
pub use issuer_set::{
    refuse_delegated_token, refuse_sender_constrained, CallerRefusal, IssuerEntry, IssuerSet,
    IssuerSetError, VerifiedCaller,
};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::errors::ErrorKind as JwtErrorKind;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, JwkSet, KeyAlgorithm};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use registry_platform_httputil::{
    read_bounded, FetchUrlError, FetchUrlPolicy, DEFAULT_VALIDATED_FETCH_TIMEOUT,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::{Mutex, RwLock};

const DEFAULT_DOC_BYTES: u64 = 1024 * 1024;
const DEFAULT_MAX_KID_BYTES: usize = 1024;
const DEFAULT_MAX_NEGATIVE_CACHE_ENTRIES: usize = 1024;
const MIN_RSA_MODULUS_BITS: usize = 2048;

#[derive(Debug, Clone)]
pub struct OidcDiscoveryConfig {
    pub issuer: String,
    /// Override the JWKS URI instead of fetching `/.well-known/openid-configuration`.
    ///
    /// **Security warning:** when this field is set, the normal discovery flow is
    /// skipped entirely. The `issuer` field in the returned `DiscoveryDocument` is
    /// taken verbatim from `OidcDiscoveryConfig::issuer` without verifying that the
    /// JWKS URI is bound to that issuer. JWT `iss` validation still happens at token
    /// verification time, but the binding between issuer and key endpoint is not
    /// checked here. Use this only for controlled deployments where the JWKS URI is
    /// known and trusted out-of-band (e.g. same-cluster key server, test fixtures).
    pub jwks_uri_override: Option<String>,
    pub discovery_timeout: Duration,
    pub max_doc_bytes: u64,
}

/// The outbound URL policy for one operator-declared token issuer.
///
/// Every endpoint the operator declares in configuration, the issuer and a
/// declared JWKS URI alike, is trusted to live on a private network or on
/// loopback. Loopback here means a host written as a literal loopback address
/// or `localhost`; a name that resolves to a loopback address is resolved
/// off-host and is refused. An endpoint returned by a discovery document
/// inherits that trust only on the declared issuer's own origin; a discovered
/// endpoint on another origin remains under the strict public-network policy.
/// Cloud metadata and link-local addresses are denied in every case, and plain
/// HTTP beyond loopback requires the explicit operator setting represented by
/// `allow_insecure_http`.
#[derive(Debug, Clone)]
pub struct IssuerNetworkPolicy {
    issuer: Url,
    allow_insecure_http: bool,
}

impl IssuerNetworkPolicy {
    pub fn new(issuer: &str, allow_insecure_http: bool) -> Result<Self, OidcError> {
        let issuer = Url::parse(issuer).map_err(|_| OidcError::InvalidUrl)?;
        if !issuer.username().is_empty()
            || issuer.password().is_some()
            || issuer.host().is_none()
            || issuer.query().is_some()
            || issuer.fragment().is_some()
            || !matches!(issuer.scheme(), "http" | "https")
        {
            return Err(OidcError::InvalidUrl);
        }
        let loopback = issuer
            .host_str()
            .and_then(registry_platform_httputil::loopback::loopback_host)
            .is_some();
        if issuer.scheme() == "http" && !loopback && !allow_insecure_http {
            return Err(OidcError::InsecureHttpRequiresOptIn);
        }
        Ok(Self {
            issuer,
            allow_insecure_http,
        })
    }

    /// Policy for discovery at the exact declared issuer origin.
    #[must_use]
    pub fn issuer_fetch_policy(&self) -> FetchUrlPolicy {
        FetchUrlPolicy {
            allowed_schemes: if self.issuer.scheme() == "http" {
                vec!["http".to_owned()]
            } else {
                vec!["https".to_owned()]
            },
            allow_localhost: true,
            allow_http_private_network: false,
            allow_http_non_loopback: self.allow_insecure_http,
            deny_private_ranges: false,
            deny_cloud_metadata: true,
        }
    }

    /// Policy for a key endpoint the operator declared in configuration.
    ///
    /// A declared endpoint carries the same operator authority as the declared
    /// issuer, whatever its origin: it may resolve to a private or loopback
    /// address, never to cloud metadata or a link-local address. Plain HTTP is
    /// open on loopback, as the configuration checker accepts it for
    /// supervised local development, and beyond loopback only when
    /// `allow_insecure_http` is set. Use
    /// [`Self::discovered_endpoint_fetch_policy`] for any URL that came from a
    /// discovery document.
    #[must_use]
    pub fn declared_jwks_fetch_policy(&self) -> FetchUrlPolicy {
        FetchUrlPolicy {
            allowed_schemes: vec!["http".to_owned(), "https".to_owned()],
            allow_localhost: true,
            allow_http_private_network: false,
            allow_http_non_loopback: self.allow_insecure_http,
            deny_private_ranges: false,
            deny_cloud_metadata: true,
        }
    }

    /// Policy for an endpoint returned by the issuer's discovery document, such
    /// as its `jwks_uri` or `token_endpoint`. Only the declared issuer's own
    /// origin inherits its private-network and plain HTTP allowance; another
    /// origin stays under the strict public-network policy and must use https,
    /// whatever `allow_insecure_http` says.
    pub fn discovered_endpoint_fetch_policy(
        &self,
        endpoint: &str,
    ) -> Result<FetchUrlPolicy, OidcError> {
        let endpoint = Url::parse(endpoint).map_err(|_| OidcError::InvalidUrl)?;
        if endpoint.origin() == self.issuer.origin() {
            Ok(self.issuer_fetch_policy())
        } else {
            Ok(FetchUrlPolicy {
                allowed_schemes: vec!["https".to_owned()],
                allow_localhost: false,
                allow_http_private_network: false,
                allow_http_non_loopback: false,
                deny_private_ranges: true,
                deny_cloud_metadata: true,
            })
        }
    }
}

/// Fetch discovery for an operator-declared issuer and return the exact URL
/// policy its discovered JWKS endpoint must retain.
pub async fn fetch_discovery_for_issuer(
    cfg: &OidcDiscoveryConfig,
    allow_insecure_http: bool,
) -> Result<(DiscoveryDocument, FetchUrlPolicy), OidcError> {
    let network = IssuerNetworkPolicy::new(&cfg.issuer, allow_insecure_http)?;
    if let Some(jwks_uri) = &cfg.jwks_uri_override {
        if cfg.issuer.trim().is_empty() {
            return Err(OidcError::MissingIssuer);
        }
        let policy = network.declared_jwks_fetch_policy();
        let url = Url::parse(jwks_uri).map_err(|_| OidcError::InvalidUrl)?;
        if let Err(error) = policy
            .validate_for_immediate_fetch_with_timeout(&url, cfg.discovery_timeout)
            .await
        {
            // Nothing is fetched here. A name that does not resolve or a slow
            // lookup is left to the key fetcher, which validates the endpoint
            // again before every fetch and reports the failure then.
            let refused = refusal(OidcEndpoint::DeclaredJwks, error);
            if refused.policy_refusal().is_some() {
                return Err(refused);
            }
        }
        return Ok((
            DiscoveryDocument {
                issuer: cfg.issuer.clone(),
                jwks_uri: jwks_uri.clone(),
                userinfo_endpoint: None,
                extra: Map::new(),
            },
            policy,
        ));
    }

    let mut discovery_url = cfg.issuer.trim_end_matches('/').to_owned();
    discovery_url.push_str("/.well-known/openid-configuration");
    let url = Url::parse(&discovery_url).map_err(|_| OidcError::InvalidUrl)?;
    let validated_url = network
        .issuer_fetch_policy()
        .validate_for_immediate_fetch_with_timeout(&url, cfg.discovery_timeout)
        .await
        .map_err(|error| refusal(OidcEndpoint::Issuer, error))?;
    let response = validated_url
        .read_only_get(DEFAULT_VALIDATED_FETCH_TIMEOUT, &[])?
        .timeout(cfg.discovery_timeout)
        .send()
        .await
        .map_err(OidcError::Transport)?;
    if !response.status().is_success() {
        return Err(OidcError::HttpStatus(response.status().as_u16()));
    }
    let body = read_bounded(response, cfg.max_doc_bytes.max(1)).await?;
    let document: DiscoveryDocument =
        serde_json::from_slice(&body).map_err(|_| OidcError::Parse)?;
    if document.issuer != cfg.issuer {
        return Err(OidcError::IssuerMismatch {
            expected: cfg.issuer.clone(),
            actual: document.issuer,
        });
    }
    let policy = network.discovered_endpoint_fetch_policy(&document.jwks_uri)?;
    let jwks_uri = Url::parse(&document.jwks_uri).map_err(|_| OidcError::InvalidUrl)?;
    let endpoint = if jwks_uri.origin() == network.issuer.origin() {
        OidcEndpoint::Issuer
    } else {
        OidcEndpoint::DiscoveredCrossOriginJwks
    };
    policy
        .validate_for_immediate_fetch_with_timeout(&jwks_uri, cfg.discovery_timeout)
        .await
        .map_err(|error| refusal(endpoint, error))?;
    Ok((document, policy))
}

/// Which endpoint an issuer network refusal concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcEndpoint {
    /// The declared issuer or an endpoint on its own origin.
    Issuer,
    /// A JWKS URI the operator declared in configuration.
    DeclaredJwks,
    /// A JWKS URI a discovery document returned on another origin.
    DiscoveredCrossOriginJwks,
}

/// Name the remedy for a policy refusal, without repeating the address. Other
/// failures, such as DNS errors or timeouts, keep their own description.
fn refusal(endpoint: OidcEndpoint, error: FetchUrlError) -> OidcError {
    let remedy = match (&error, endpoint) {
        (FetchUrlError::HttpRequiresLoopback, _) => {
            "plain http beyond loopback needs allowInsecureHttp: true"
        }
        (FetchUrlError::CloudMetadataDenied { .. }, _) => {
            "cloud metadata addresses are never fetched"
        }
        (
            FetchUrlError::PrivateRangeDenied { .. } | FetchUrlError::LocalhostDenied { .. },
            OidcEndpoint::DiscoveredCrossOriginJwks,
        ) => {
            "a key endpoint discovered on another origin may not resolve to a private or \
             loopback address; serve keys from the issuer's origin or declare the JWKS URI in \
             configuration"
        }
        (FetchUrlError::PrivateRangeDenied { .. }, _) => {
            "link-local and unspecified addresses are never fetched"
        }
        (FetchUrlError::LocalhostDenied { .. }, _) => {
            "a host name that resolves to loopback is refused; write localhost or the loopback \
             address"
        }
        (FetchUrlError::SchemeDenied { .. }, OidcEndpoint::DiscoveredCrossOriginJwks) => {
            "a key endpoint discovered on another origin must use https; \
             allowInsecureHttp covers only the issuer's origin, so serve keys from \
             there or declare the JWKS URI in configuration"
        }
        _ => return OidcError::FetchUrl(error),
    };
    OidcError::EndpointRefused { endpoint, remedy }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

pub async fn fetch_discovery(cfg: &OidcDiscoveryConfig) -> Result<DiscoveryDocument, OidcError> {
    fetch_discovery_with_policy(cfg, &FetchUrlPolicy::strict()).await
}

pub async fn fetch_discovery_with_policy(
    cfg: &OidcDiscoveryConfig,
    fetch_url_policy: &FetchUrlPolicy,
) -> Result<DiscoveryDocument, OidcError> {
    if let Some(jwks_uri) = &cfg.jwks_uri_override {
        // Security: when the normal discovery flow is skipped, the issuer field
        // provides the only binding between the JWKS endpoint and the expected
        // token issuer. An empty issuer would mean tokens could be validated
        // against the override JWKS with no issuer constraint at all.
        if cfg.issuer.trim().is_empty() {
            return Err(OidcError::MissingIssuer);
        }
        let url = Url::parse(jwks_uri).map_err(|_| OidcError::InvalidUrl)?;
        fetch_url_policy
            .validate_for_immediate_fetch_with_timeout(&url, cfg.discovery_timeout)
            .await?;
        return Ok(DiscoveryDocument {
            issuer: cfg.issuer.clone(),
            jwks_uri: jwks_uri.clone(),
            userinfo_endpoint: None,
            extra: Map::new(),
        });
    }
    let mut issuer = cfg.issuer.trim_end_matches('/').to_string();
    issuer.push_str("/.well-known/openid-configuration");
    fetch_discovery_at_with_policy(cfg, &issuer, fetch_url_policy).await
}

/// Fetch discovery metadata from an operator-bound transport URL while
/// retaining `cfg.issuer` as the canonical JWT issuer.
///
/// This is useful when a resource server reaches an issuer through a distinct
/// deployment hostname. The returned discovery document must still declare
/// the exact trusted issuer, and token verification remains bound to that
/// value. A direct JWKS override and an explicit discovery transport are
/// mutually exclusive so one configuration cannot contain two key sources.
pub async fn fetch_discovery_at_with_policy(
    cfg: &OidcDiscoveryConfig,
    discovery_url: &str,
    fetch_url_policy: &FetchUrlPolicy,
) -> Result<DiscoveryDocument, OidcError> {
    if cfg.jwks_uri_override.is_some() {
        return Err(OidcError::ConflictingEndpointConfiguration);
    }
    if cfg.issuer.trim().is_empty() {
        return Err(OidcError::MissingIssuer);
    }
    let url = Url::parse(discovery_url).map_err(|_| OidcError::InvalidUrl)?;
    let validated_url = fetch_url_policy
        .validate_for_immediate_fetch_with_timeout(&url, cfg.discovery_timeout)
        .await?;
    let resp = validated_url
        .read_only_get(DEFAULT_VALIDATED_FETCH_TIMEOUT, &[])?
        .timeout(cfg.discovery_timeout)
        .send()
        .await
        .map_err(OidcError::Transport)?;
    if !resp.status().is_success() {
        return Err(OidcError::HttpStatus(resp.status().as_u16()));
    }
    let body = read_bounded(resp, cfg.max_doc_bytes.max(1)).await?;
    let document: DiscoveryDocument =
        serde_json::from_slice(&body).map_err(|_| OidcError::Parse)?;
    if document.issuer != cfg.issuer {
        return Err(OidcError::IssuerMismatch {
            expected: cfg.issuer.clone(),
            actual: document.issuer,
        });
    }
    let jwks_uri = Url::parse(&document.jwks_uri).map_err(|_| OidcError::InvalidUrl)?;
    fetch_url_policy
        .validate_for_immediate_fetch_with_timeout(&jwks_uri, cfg.discovery_timeout)
        .await?;
    Ok(document)
}

#[derive(Debug, Clone)]
pub struct JwksFetcherConfig {
    pub cache_ttl: Duration,
    pub negative_cache_ttl: Duration,
    pub refresh_cooldown: Duration,
    pub max_doc_bytes: u64,
    pub request_timeout: Duration,
    /// How long past `cache_ttl` a key set already held keeps being served when
    /// the issuer cannot be reached to replace it.
    ///
    /// An expired cache is not a statement that the keys in it are wrong; it is
    /// a statement that they have not been rechecked. Discarding them because
    /// the issuer is briefly unreachable turns an issuer blip into total
    /// rejection here, for keys that would have verified. The allowance is
    /// bounded rather than open-ended because it is also the window in which a
    /// key the issuer has since withdrawn stays trusted, and an attacker who
    /// can keep the issuer unreachable would otherwise hold that window open.
    pub outage_tolerance: Duration,
}

impl JwksFetcherConfig {
    #[must_use]
    pub fn defaults() -> Self {
        Self {
            cache_ttl: Duration::from_secs(600),
            negative_cache_ttl: Duration::from_secs(60),
            refresh_cooldown: Duration::from_secs(30),
            max_doc_bytes: DEFAULT_DOC_BYTES,
            request_timeout: Duration::from_secs(5),
            outage_tolerance: Duration::from_secs(900),
        }
    }
}

#[derive(Debug, Default)]
struct JwksState {
    keys: HashMap<String, Jwk>,
    fetched_at: Option<Instant>,
    last_forced_refresh: Option<Instant>,
    negative: HashMap<String, Instant>,
    /// Since when the issuer has been unreachable while the key set already
    /// held stood in for the replacement, if it is standing in now.
    ///
    /// Kept so a caller can report a deployment that is verifying tokens
    /// against keys it can no longer confirm. Nothing else would say so: every
    /// such request succeeds.
    tolerating_since: Option<Instant>,
    /// How many keys the last accepted fetch held that could not be parsed
    /// and were left out of `keys`.
    skipped_keys: usize,
}

#[allow(clippy::large_enum_variant)]
enum JwksCacheLookup {
    Hit(CachedJwkKey),
    FreshMiss,
    StaleOrEmpty,
    NegativeMiss,
}

struct CachedJwkKey {
    decoding_key: DecodingKey,
    jwk: Jwk,
}

enum JwksSource {
    Http {
        jwks_uri: String,
        fetch_url_policy: FetchUrlPolicy,
        additional_roots: Vec<reqwest::Certificate>,
    },
    Static(JwkSet),
}

pub struct JwksFetcher {
    source: JwksSource,
    config: JwksFetcherConfig,
    state: RwLock<JwksState>,
    refresh_lock: Mutex<()>,
}

impl fmt::Debug for JwksSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Http { .. } => "Http",
            Self::Static(_) => "Static",
        })
    }
}

impl fmt::Debug for JwksFetcher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwksFetcher")
            .field("source", &self.source)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Parse an operator-supplied static JWKS document for
/// [`JwksFetcher::new_static`]: a non-empty key set of RSA or elliptic-curve
/// public keys, each with a non-empty `kid` no other key in the set repeats.
/// A symmetric key, a private-key member or an unnamed key is refused here,
/// at startup, rather than when a token first selects it. The rule on members
/// is [`public_jwks_document`]. An OKP key passes that rule and is refused
/// here with [`StaticJwksError::OctetKeyPair`], which names its position, `kid`
/// and `crv`. An AKP (ML-DSA) key, which serves call-context key sets only, is
/// refused with [`StaticJwksError::AlgorithmKeyPair`], which names its
/// position, `kid` and `alg`. A key with a member of the wrong shape is refused with
/// [`StaticJwksError::KeyShape`], which names its position.
pub fn parse_static_jwks(bytes: &[u8]) -> Result<JwkSet, OidcError> {
    let document = public_jwks_document(bytes)?;
    let keys = document["keys"].as_array().into_iter().flatten();
    for (key, member) in keys.enumerate() {
        if member["kty"] == "AKP" {
            let label = |name: &str| member[name].as_str().map(str::to_owned);
            return Err(StaticJwksError::AlgorithmKeyPair {
                key,
                kid: label("kid"),
                alg: label("alg"),
            }
            .into());
        }
        if member["kty"] == "OKP" {
            let label = |name: &str| member[name].as_str().map(str::to_owned);
            return Err(StaticJwksError::OctetKeyPair {
                key,
                kid: label("kid"),
                crv: label("crv"),
            }
            .into());
        }
        // Parsing each key alone names the one a member of the wrong shape
        // broke, which the whole-set parse below cannot.
        if serde_json::from_value::<Jwk>(member.clone()).is_err() {
            return Err(StaticJwksError::KeyShape { key }.into());
        }
    }
    let jwks: JwkSet = serde_json::from_value(document).map_err(|_| OidcError::Parse)?;
    let all_asymmetric = jwks.keys.iter().all(|key| {
        matches!(
            key.algorithm,
            AlgorithmParameters::RSA(_) | AlgorithmParameters::EllipticCurve(_)
        )
    });
    if all_asymmetric {
        Ok(jwks)
    } else {
        Err(OidcError::InvalidJwk)
    }
}

impl JwksFetcher {
    #[must_use]
    pub fn new(jwks_uri: String, config: JwksFetcherConfig) -> Self {
        Self::new_with_fetch_url_policy(jwks_uri, config, FetchUrlPolicy::strict())
    }

    #[must_use]
    pub fn new_with_fetch_url_policy(
        jwks_uri: String,
        config: JwksFetcherConfig,
        fetch_url_policy: FetchUrlPolicy,
    ) -> Self {
        Self::new_trusting_additional_roots(jwks_uri, config, fetch_url_policy, Vec::new())
    }

    /// Build a fetcher whose key-set requests also trust `additional_roots`,
    /// beside the platform roots.
    ///
    /// For an issuer whose key set is served under a private certificate
    /// authority the deployment names explicitly. The roots are added, never
    /// substituted, and certificate verification stays on.
    #[must_use]
    pub fn new_trusting_additional_roots(
        jwks_uri: String,
        config: JwksFetcherConfig,
        fetch_url_policy: FetchUrlPolicy,
        additional_roots: Vec<reqwest::Certificate>,
    ) -> Self {
        Self {
            source: JwksSource::Http {
                jwks_uri,
                fetch_url_policy,
                additional_roots,
            },
            config,
            state: RwLock::new(JwksState::default()),
            refresh_lock: Mutex::new(()),
        }
    }

    /// Build a fetcher over a fixed in-memory JWKS document.
    ///
    /// Static sources use the same key validation, algorithm binding, cache,
    /// and negative-cache behavior as HTTP sources, but never perform network
    /// or filesystem I/O. The caller remains responsible for establishing the
    /// provenance of the supplied keys and must supply only public keys.
    #[must_use]
    pub fn new_static(jwks: JwkSet, config: JwksFetcherConfig) -> Self {
        Self {
            source: JwksSource::Static(jwks),
            config,
            state: RwLock::new(JwksState::default()),
            refresh_lock: Mutex::new(()),
        }
    }

    /// The configured key-set location, when this fetcher has one.
    ///
    /// A static source has none, which is the honest answer: nothing is
    /// fetched, so there is no address for an operator to go and check.
    #[must_use]
    pub fn jwks_uri(&self) -> Option<&str> {
        match &self.source {
            JwksSource::Http { jwks_uri, .. } => Some(jwks_uri),
            JwksSource::Static(_) => None,
        }
    }

    /// Confirm a usable key set is in hand, fetching one if the cache is empty
    /// or stale.
    ///
    /// This answers the question a resource server has before it accepts
    /// traffic: not whether one particular key exists, but whether the issuer's
    /// keys can be reached at all. A deployment that cannot reach them rejects
    /// every token presented to it, and each rejection is indistinguishable
    /// from an invalid token.
    ///
    /// A fresh cache is proof enough and costs no request, so a probe repeated
    /// every few seconds fetches at most once per `cache_ttl`. A failure is
    /// deliberately not cached: how often to retry an issuer that is down is
    /// the caller's decision, since only the caller knows how often it probes.
    ///
    /// This answers the same question the verification path asks, including
    /// outage tolerance, so it never reports unready a deployment that is in
    /// fact still verifying tokens. Use `outage_duration` to tell the two
    /// apart.
    pub async fn ensure_key_set(&self) -> Result<(), OidcError> {
        if self
            .has_key_set_within(Instant::now(), self.config.cache_ttl)
            .await
        {
            return Ok(());
        }
        let _guard = self.refresh_lock.lock().await;
        if self
            .has_key_set_within(Instant::now(), self.config.cache_ttl)
            .await
        {
            return Ok(());
        }
        match self.refresh(false).await {
            Ok(()) => {
                if self
                    .has_key_set_within(Instant::now(), self.config.cache_ttl)
                    .await
                {
                    Ok(())
                } else {
                    Err(OidcError::EmptyKeySet)
                }
            }
            Err(error) => {
                if self
                    .has_key_set_within(Instant::now(), self.tolerated_age())
                    .await
                {
                    self.begin_tolerating(Instant::now()).await;
                    Ok(())
                } else {
                    Err(error)
                }
            }
        }
    }

    /// How long this fetcher has been serving a key set the issuer could not be
    /// asked to replace, or `None` when the key set is current.
    ///
    /// Exposed so the deployment can say so. A tolerated outage is invisible
    /// from every other vantage point: requests succeed, the key set verifies,
    /// and the only thing that has changed is that nothing has confirmed those
    /// keys for a while.
    pub async fn outage_duration(&self) -> Option<Duration> {
        let now = Instant::now();
        self.state
            .read()
            .await
            .tolerating_since
            .map(|since| now.duration_since(since))
    }

    /// How many keys in the key set last fetched were left out because they
    /// could not be parsed: a key type or curve this crate does not know, or
    /// a key with a member missing or malformed.
    ///
    /// An issuer may publish such keys beside the ones it signs with, and they
    /// are ignored. Exposed so the deployment can report them: a token whose
    /// `kid` names one fails as an unknown key, and nothing else would say why.
    /// The count carries no key material and no `kid`.
    pub async fn skipped_key_count(&self) -> usize {
        self.state.read().await.skipped_keys
    }

    /// The oldest a key set may be and still be served during an outage.
    fn tolerated_age(&self) -> Duration {
        self.config.cache_ttl + self.config.outage_tolerance
    }

    /// Whether the cache holds at least one key and is no older than `allowance`.
    ///
    /// Emptiness matters on its own: a key set with no keys parses, so the
    /// fetch reports success, and every token verified against it then fails
    /// for want of a key.
    async fn has_key_set_within(&self, now: Instant, allowance: Duration) -> bool {
        let state = self.state.read().await;
        !state.keys.is_empty()
            && state
                .fetched_at
                .is_some_and(|fetched| now.duration_since(fetched) <= allowance)
    }

    /// Record that the key set already held is standing in for a replacement,
    /// keeping the start of an outage already under way.
    async fn begin_tolerating(&self, now: Instant) {
        let mut state = self.state.write().await;
        state.tolerating_since.get_or_insert(now);
    }

    /// Replace an aged-out key set, or keep serving the one already held when
    /// the issuer cannot be reached to replace it.
    ///
    /// An expired cache means the keys have not been rechecked, not that they
    /// are wrong. Failing every request for want of a recheck would turn a
    /// short issuer outage into a total one here, using keys that are sitting
    /// in the cache and would have verified.
    async fn refresh_or_tolerate_outage(
        &self,
        kid: &str,
        forced: bool,
    ) -> Result<JwksCacheLookup, OidcError> {
        let error = match self.refresh_and_cached_key(kid, forced).await {
            Ok(lookup) => return Ok(lookup),
            Err(error) => error,
        };
        let now = Instant::now();
        match self.tolerated_key(kid, now).await? {
            Some(key) => {
                self.begin_tolerating(now).await;
                Ok(JwksCacheLookup::Hit(key))
            }
            None => Err(error),
        }
    }

    /// The key already held for `kid`, if the key set is young enough to keep
    /// serving through an outage.
    async fn tolerated_key(
        &self,
        kid: &str,
        now: Instant,
    ) -> Result<Option<CachedJwkKey>, OidcError> {
        let state = self.state.read().await;
        if state
            .fetched_at
            .is_none_or(|fetched| now.duration_since(fetched) > self.tolerated_age())
        {
            return Ok(None);
        }
        let Some(jwk) = state.keys.get(kid) else {
            return Ok(None);
        };
        validate_jwk(jwk)?;
        DecodingKey::from_jwk(jwk)
            .map(|decoding_key| {
                Some(CachedJwkKey {
                    decoding_key,
                    jwk: jwk.clone(),
                })
            })
            .map_err(|_| OidcError::InvalidJwk)
    }

    pub async fn key_for_kid(&self, kid: &str) -> Result<DecodingKey, OidcError> {
        if kid.is_empty() {
            return Err(OidcError::MissingKid);
        }
        if kid.len() > DEFAULT_MAX_KID_BYTES {
            return Err(OidcError::KidTooLong);
        }
        let now = Instant::now();
        match self.cached_key(kid, now).await? {
            JwksCacheLookup::Hit(key) => return Ok(key.decoding_key),
            JwksCacheLookup::NegativeMiss => {
                if self.should_force_refresh(now).await {
                    match self.refresh_and_cached_key(kid, true).await? {
                        JwksCacheLookup::Hit(key) => return Ok(key.decoding_key),
                        JwksCacheLookup::NegativeMiss
                        | JwksCacheLookup::FreshMiss
                        | JwksCacheLookup::StaleOrEmpty => {}
                    }
                }
                return Err(OidcError::UnknownKid);
            }
            JwksCacheLookup::FreshMiss => {}
            JwksCacheLookup::StaleOrEmpty => {
                match self.refresh_or_tolerate_outage(kid, false).await? {
                    JwksCacheLookup::Hit(key) => return Ok(key.decoding_key),
                    JwksCacheLookup::NegativeMiss => return Err(OidcError::UnknownKid),
                    JwksCacheLookup::FreshMiss | JwksCacheLookup::StaleOrEmpty => {
                        self.remember_unknown_kid(kid).await;
                        return Err(OidcError::UnknownKid);
                    }
                }
            }
        }

        if self.should_force_refresh(Instant::now()).await {
            match self.refresh_and_cached_key(kid, true).await? {
                JwksCacheLookup::Hit(key) => return Ok(key.decoding_key),
                JwksCacheLookup::NegativeMiss => return Err(OidcError::UnknownKid),
                JwksCacheLookup::FreshMiss | JwksCacheLookup::StaleOrEmpty => {}
            }
        }
        self.remember_unknown_kid(kid).await;
        Err(OidcError::UnknownKid)
    }

    async fn key_for_kid_matching_alg(
        &self,
        kid: &str,
        header_alg: Algorithm,
    ) -> Result<DecodingKey, OidcError> {
        let key = self.cached_or_refreshed_key(kid).await?;
        validate_jwk_for_header(&key.jwk, header_alg)?;
        Ok(key.decoding_key)
    }

    async fn cached_or_refreshed_key(&self, kid: &str) -> Result<CachedJwkKey, OidcError> {
        if kid.is_empty() {
            return Err(OidcError::MissingKid);
        }
        if kid.len() > DEFAULT_MAX_KID_BYTES {
            return Err(OidcError::KidTooLong);
        }
        let now = Instant::now();
        match self.cached_key(kid, now).await? {
            JwksCacheLookup::Hit(key) => return Ok(key),
            JwksCacheLookup::NegativeMiss => {
                if self.should_force_refresh(now).await {
                    if let JwksCacheLookup::Hit(key) =
                        self.refresh_and_cached_key(kid, true).await?
                    {
                        return Ok(key);
                    }
                }
                return Err(OidcError::UnknownKid);
            }
            JwksCacheLookup::FreshMiss => {}
            JwksCacheLookup::StaleOrEmpty => {
                if let JwksCacheLookup::Hit(key) =
                    self.refresh_or_tolerate_outage(kid, false).await?
                {
                    return Ok(key);
                }
                self.remember_unknown_kid(kid).await;
                return Err(OidcError::UnknownKid);
            }
        }

        if self.should_force_refresh(Instant::now()).await {
            if let JwksCacheLookup::Hit(key) = self.refresh_and_cached_key(kid, true).await? {
                return Ok(key);
            }
        }
        self.remember_unknown_kid(kid).await;
        Err(OidcError::UnknownKid)
    }

    async fn should_force_refresh(&self, now: Instant) -> bool {
        let state = self.state.read().await;
        state
            .last_forced_refresh
            .map(|last| now.duration_since(last) >= self.config.refresh_cooldown)
            .unwrap_or(true)
    }

    async fn remember_unknown_kid(&self, kid: &str) {
        let now = Instant::now();
        let mut state = self.state.write().await;
        state
            .negative
            .retain(|_, seen| now.duration_since(*seen) < self.config.negative_cache_ttl);
        while state.negative.len() >= DEFAULT_MAX_NEGATIVE_CACHE_ENTRIES
            && !state.negative.contains_key(kid)
        {
            evict_oldest_negative_entry(&mut state.negative);
        }
        state.negative.insert(kid.to_string(), now);
    }

    async fn cached_key(&self, kid: &str, now: Instant) -> Result<JwksCacheLookup, OidcError> {
        let state = self.state.read().await;
        if let Some(seen) = state.negative.get(kid) {
            if now.duration_since(*seen) < self.config.negative_cache_ttl {
                return Ok(JwksCacheLookup::NegativeMiss);
            }
        }
        if state
            .fetched_at
            .map(|fetched| now.duration_since(fetched) > self.config.cache_ttl)
            .unwrap_or(true)
        {
            return Ok(JwksCacheLookup::StaleOrEmpty);
        }
        state
            .keys
            .get(kid)
            .map_or(Ok(JwksCacheLookup::FreshMiss), |jwk| {
                validate_jwk(jwk)?;
                DecodingKey::from_jwk(jwk)
                    .map(|decoding_key| {
                        JwksCacheLookup::Hit(CachedJwkKey {
                            decoding_key,
                            jwk: jwk.clone(),
                        })
                    })
                    .map_err(|_| OidcError::InvalidJwk)
            })
    }

    async fn refresh_and_cached_key(
        &self,
        kid: &str,
        forced: bool,
    ) -> Result<JwksCacheLookup, OidcError> {
        let _guard = self.refresh_lock.lock().await;

        match self.cached_key(kid, Instant::now()).await? {
            JwksCacheLookup::Hit(key) => return Ok(JwksCacheLookup::Hit(key)),
            JwksCacheLookup::NegativeMiss if !forced => {
                return Ok(JwksCacheLookup::NegativeMiss);
            }
            JwksCacheLookup::NegativeMiss => {}
            JwksCacheLookup::FreshMiss if !forced => return Ok(JwksCacheLookup::FreshMiss),
            JwksCacheLookup::FreshMiss | JwksCacheLookup::StaleOrEmpty => {}
        }

        if forced && !self.should_force_refresh(Instant::now()).await {
            return self.cached_key(kid, Instant::now()).await;
        }

        self.refresh(forced).await?;
        self.cached_key(kid, Instant::now()).await
    }

    async fn refresh(&self, forced: bool) -> Result<(), OidcError> {
        let fetched = match &self.source {
            JwksSource::Http {
                jwks_uri,
                fetch_url_policy,
                additional_roots,
            } => {
                let url = Url::parse(jwks_uri).map_err(|_| OidcError::InvalidUrl)?;
                let validated_url = fetch_url_policy
                    .validate_for_immediate_fetch_with_timeout(&url, self.config.request_timeout)
                    .await?;
                let resp = validated_url
                    .read_only_get(DEFAULT_VALIDATED_FETCH_TIMEOUT, additional_roots)?
                    .timeout(self.config.request_timeout)
                    .send()
                    .await
                    .map_err(OidcError::Transport)?;
                if !resp.status().is_success() {
                    return Err(OidcError::HttpStatus(resp.status().as_u16()));
                }
                let body = read_bounded(resp, self.config.max_doc_bytes.max(1)).await?;
                parse_remote_jwks(&body)?
            }
            JwksSource::Static(jwks) => RemoteKeySet {
                keys: jwks
                    .keys
                    .iter()
                    .filter_map(|jwk| jwk.common.key_id.clone().map(|kid| (kid, jwk.clone())))
                    .collect(),
                skipped: 0,
            },
        };
        let mut state = self.state.write().await;
        state.keys = fetched.keys;
        state.skipped_keys = fetched.skipped;
        state.fetched_at = Some(Instant::now());
        state.negative.clear();
        state.tolerating_since = None;
        if forced {
            state.last_forced_refresh = Some(Instant::now());
        }
        Ok(())
    }
}

fn validate_jwk(jwk: &Jwk) -> Result<(), OidcError> {
    if let jsonwebtoken::jwk::AlgorithmParameters::RSA(parameters) = &jwk.algorithm {
        let modulus = URL_SAFE_NO_PAD
            .decode(parameters.n.as_bytes())
            .map_err(|_| OidcError::InvalidJwk)?;
        let first_non_zero = modulus
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(modulus.len());
        let significant = &modulus[first_non_zero..];
        let bit_len = significant
            .first()
            .map(|first| (significant.len() - 1) * 8 + (8 - first.leading_zeros() as usize))
            .unwrap_or(0);
        if bit_len < MIN_RSA_MODULUS_BITS {
            return Err(OidcError::InvalidJwk);
        }
    }
    Ok(())
}

/// Check that the key a token's `kid` names can serve the token's header
/// `alg`. A key the source should not publish stays [`OidcError::InvalidJwk`],
/// a key-source fault. A header the key cannot serve, including a `kid` that
/// names an encryption key, is [`OidcError::AlgorithmNotAllowed`]: the caller
/// chose that header, so it is a token fault.
fn validate_jwk_for_header(jwk: &Jwk, header_alg: Algorithm) -> Result<(), OidcError> {
    validate_jwk(jwk)?;
    if jwk_family(jwk) != algorithm_family(header_alg) {
        return Err(OidcError::AlgorithmNotAllowed);
    }
    if let Some(jwk_alg) = explicit_or_inferred_jwk_algorithm(jwk)? {
        if jwk_alg != header_alg {
            return Err(OidcError::AlgorithmNotAllowed);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AlgorithmFamilyKind {
    Hmac,
    Rsa,
    Ec,
    Ed,
}

fn algorithm_family(algorithm: Algorithm) -> AlgorithmFamilyKind {
    match algorithm {
        Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512 => AlgorithmFamilyKind::Hmac,
        Algorithm::RS256
        | Algorithm::RS384
        | Algorithm::RS512
        | Algorithm::PS256
        | Algorithm::PS384
        | Algorithm::PS512 => AlgorithmFamilyKind::Rsa,
        Algorithm::ES256 | Algorithm::ES384 => AlgorithmFamilyKind::Ec,
        Algorithm::EdDSA => AlgorithmFamilyKind::Ed,
    }
}

fn jwk_family(jwk: &Jwk) -> AlgorithmFamilyKind {
    match &jwk.algorithm {
        AlgorithmParameters::OctetKey(_) => AlgorithmFamilyKind::Hmac,
        AlgorithmParameters::RSA(_) => AlgorithmFamilyKind::Rsa,
        AlgorithmParameters::EllipticCurve(_) => AlgorithmFamilyKind::Ec,
        AlgorithmParameters::OctetKeyPair(parameters) => {
            if parameters.curve == EllipticCurve::Ed25519 {
                AlgorithmFamilyKind::Ed
            } else {
                AlgorithmFamilyKind::Ec
            }
        }
    }
}

fn explicit_or_inferred_jwk_algorithm(jwk: &Jwk) -> Result<Option<Algorithm>, OidcError> {
    if let Some(algorithm) = jwk.common.key_algorithm {
        return key_algorithm_to_jwt_algorithm(algorithm).map(Some);
    }
    match &jwk.algorithm {
        AlgorithmParameters::EllipticCurve(parameters) => match parameters.curve {
            EllipticCurve::P256 => Ok(Some(Algorithm::ES256)),
            EllipticCurve::P384 => Ok(Some(Algorithm::ES384)),
            _ => Ok(None),
        },
        AlgorithmParameters::OctetKeyPair(parameters)
            if parameters.curve == EllipticCurve::Ed25519 =>
        {
            Ok(Some(Algorithm::EdDSA))
        }
        _ => Ok(None),
    }
}

/// A key whose declared `alg` is not a signing algorithm cannot verify any
/// token, so a header that names it fails as [`OidcError::AlgorithmNotAllowed`].
fn key_algorithm_to_jwt_algorithm(algorithm: KeyAlgorithm) -> Result<Algorithm, OidcError> {
    match algorithm {
        KeyAlgorithm::HS256 => Ok(Algorithm::HS256),
        KeyAlgorithm::HS384 => Ok(Algorithm::HS384),
        KeyAlgorithm::HS512 => Ok(Algorithm::HS512),
        KeyAlgorithm::ES256 => Ok(Algorithm::ES256),
        KeyAlgorithm::ES384 => Ok(Algorithm::ES384),
        KeyAlgorithm::RS256 => Ok(Algorithm::RS256),
        KeyAlgorithm::RS384 => Ok(Algorithm::RS384),
        KeyAlgorithm::RS512 => Ok(Algorithm::RS512),
        KeyAlgorithm::PS256 => Ok(Algorithm::PS256),
        KeyAlgorithm::PS384 => Ok(Algorithm::PS384),
        KeyAlgorithm::PS512 => Ok(Algorithm::PS512),
        KeyAlgorithm::EdDSA => Ok(Algorithm::EdDSA),
        KeyAlgorithm::RSA1_5
        | KeyAlgorithm::RSA_OAEP
        | KeyAlgorithm::RSA_OAEP_256
        | KeyAlgorithm::UNKNOWN_ALGORITHM => Err(OidcError::AlgorithmNotAllowed),
    }
}

fn assert_algorithm_family_is_not_mixed(algorithms: &[Algorithm]) {
    let Some(first) = algorithms.first().copied() else {
        return;
    };
    let first_is_hmac = algorithm_family(first) == AlgorithmFamilyKind::Hmac;
    assert!(
        algorithms
            .iter()
            .all(
                |algorithm| (algorithm_family(*algorithm) == AlgorithmFamilyKind::Hmac)
                    == first_is_hmac
            ),
        "allowed_algorithms must not mix symmetric and asymmetric algorithms"
    );
}

fn evict_oldest_negative_entry(negative: &mut HashMap<String, Instant>) {
    if let Some(kid) = negative
        .iter()
        .min_by_key(|(_, seen)| **seen)
        .map(|(kid, _)| kid.clone())
    {
        negative.remove(&kid);
    }
}

#[derive(Debug, Clone)]
pub struct TokenVerifierConfig {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub allowed_algorithms: Vec<Algorithm>,
    /// Allowed access-token `typ` header values. Empty denies all access-token
    /// types.
    pub allowed_typ: Vec<String>,
    /// Allowed ID-token `typ` header values. Empty means deny all ID tokens.
    pub allowed_id_typ: Vec<String>,
    /// Allowed UserInfo JWT `typ` header values. Empty means deny all UserInfo JWTs.
    pub allowed_userinfo_typ: Vec<String>,
    pub userinfo_requires_exp: bool,
    pub scope_claim: String,
    pub scope_separator: char,
    pub scope_map: Option<HashMap<String, Vec<String>>>,
    pub allowed_clients: Vec<String>,
    /// Assertion authorities each client may exchange a subject token from,
    /// keyed by client identifier.
    ///
    /// An empty map refuses any token carrying [`ASSERTION_ISSUER_CLAIM`].
    /// Once populated, a token carrying [`ASSERTION_ISSUER_CLAIM`] is accepted
    /// only from a listed client and only for one of that client's listed
    /// authorities, so a client exchanging another authority's assertion is
    /// refused. Tokens that were not obtained by exchange carry no such claim
    /// and are unaffected.
    pub assertion_issuers: BTreeMap<String, Vec<String>>,
    /// Issuer key identifiers that must be rejected even when the key remains
    /// published or cached. Empty preserves the normal JWKS selection policy.
    pub denied_kids: HashSet<String>,
    /// Maximum permitted interval between a token's `iat` and `exp` claims.
    /// When set, both claims are required.
    pub max_token_lifetime: Option<Duration>,
    pub leeway: Duration,
}

impl TokenVerifierConfig {
    /// Build the standard resource-server access-token profile.
    ///
    /// Access tokens must carry one of `allowed_typ`; an empty `allowed_typ`
    /// list fails closed. Related ID tokens and UserInfo JWTs use the project
    /// related-token defaults: ID token `typ` values `JWT` and `id_token`,
    /// UserInfo JWT `typ` value `JWT`, and required UserInfo expiration by
    /// default.
    pub fn access_token_profile(
        issuer: impl Into<String>,
        audiences: Vec<String>,
        allowed_algorithms: Vec<Algorithm>,
        allowed_typ: Vec<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            audiences,
            allowed_algorithms,
            allowed_typ,
            allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
            allowed_userinfo_typ: vec!["JWT".to_string()],
            userinfo_requires_exp: true,
            scope_claim: "scope".to_string(),
            scope_separator: ' ',
            scope_map: None,
            allowed_clients: Vec::new(),
            assertion_issuers: BTreeMap::new(),
            denied_kids: HashSet::new(),
            max_token_lifetime: None,
            leeway: Duration::ZERO,
        }
    }

    /// True when the access-token type set holds `JWT`, in any casing. Then
    /// the verifier refuses a token that carries an ID-token marker: a `nonce`,
    /// `at_hash`, `c_hash` or `s_hash` claim, or a `typ` claim equal to `ID`.
    /// There is no setting to turn it off.
    #[must_use]
    pub fn refuses_id_token_markers(&self) -> bool {
        self.allowed_typ
            .iter()
            .any(|typ| typ.eq_ignore_ascii_case("jwt"))
    }

    #[must_use]
    pub fn with_scope_claim(mut self, scope_claim: impl Into<String>) -> Self {
        self.scope_claim = scope_claim.into();
        self
    }

    #[must_use]
    pub fn with_scope_separator(mut self, scope_separator: char) -> Self {
        self.scope_separator = scope_separator;
        self
    }

    #[must_use]
    /// Restrict which assertion authority each client may exchange from.
    pub fn with_assertion_issuers(
        mut self,
        assertion_issuers: BTreeMap<String, Vec<String>>,
    ) -> Self {
        self.assertion_issuers = assertion_issuers;
        self
    }

    pub fn with_allowed_clients(mut self, allowed_clients: Vec<String>) -> Self {
        self.allowed_clients = allowed_clients;
        self
    }

    #[must_use]
    pub fn with_denied_kids(mut self, denied_kids: HashSet<String>) -> Self {
        self.denied_kids = denied_kids;
        self
    }

    #[must_use]
    pub fn with_max_token_lifetime(mut self, max_token_lifetime: Option<Duration>) -> Self {
        self.max_token_lifetime = max_token_lifetime;
        self
    }

    #[must_use]
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }
}

/// The `allowed_typ` list a single configured access-token type admits
/// under RFC 9068. The access-token media type is spelled `at+jwt` (the
/// recommended short form, RFC 9068 §2.1) or `application/at+jwt`, and a
/// resource server MUST accept both spellings for that one token type
/// while rejecting every other value (RFC 9068 §4), so configuring
/// either spelling admits the pair. Any other configured type admits
/// only itself. Comparison stays case-insensitive like every `typ` check
/// in this module.
#[must_use]
pub fn access_token_typ_set(configured: &str) -> Vec<String> {
    match configured.to_ascii_lowercase().as_str() {
        "at+jwt" | "application/at+jwt" => {
            vec!["at+jwt".to_owned(), "application/at+jwt".to_owned()]
        }
        _ => vec![configured.to_owned()],
    }
}

/// Whether `values` is exactly the two RFC 9068 spellings of the one
/// access-token media type, in either order and casing. Returns false for
/// every other list shape.
#[must_use]
pub fn is_access_token_typ_pair(values: &[String]) -> bool {
    values.len() == 2
        && values
            .iter()
            .filter(|value| value.eq_ignore_ascii_case("at+jwt"))
            .count()
            == 1
        && values
            .iter()
            .filter(|value| value.eq_ignore_ascii_case("application/at+jwt"))
            .count()
            == 1
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Claims {
    #[serde(default)]
    pub sub: Option<String>,
    #[serde(default)]
    pub iss: Option<String>,
    #[serde(default)]
    pub aud: Option<Audience>,
    #[serde(default)]
    pub exp: Option<i64>,
    #[serde(default)]
    pub iat: Option<i64>,
    #[serde(default)]
    pub nbf: Option<i64>,
    #[serde(default)]
    pub azp: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct VerifiedToken {
    pub claims: Claims,
    pub matched_client: Option<String>,
    pub scopes: Vec<String>,
}

impl VerifiedToken {
    /// Return the client id selected by [`TokenVerifier`] without its claim-source prefix.
    ///
    /// The verifier records whether `azp` or `client_id` supplied the matched
    /// value. Authorization consumers normally need the verified client id,
    /// but must not accidentally compare a grant with the prefixed internal
    /// representation.
    pub fn matched_client_id(&self) -> Result<Option<&str>, MatchedClientError> {
        let Some(matched) = self.matched_client.as_deref() else {
            return Ok(None);
        };
        matched
            .strip_prefix("azp:")
            .or_else(|| matched.strip_prefix("client_id:"))
            .filter(|client| !client.is_empty())
            .map(Some)
            .ok_or(MatchedClientError::Malformed)
    }
}

#[derive(Clone, Debug)]
pub struct TokenVerifier {
    config: TokenVerifierConfig,
    fetcher: Arc<JwksFetcher>,
    allowed_clients: HashSet<String>,
    assertion_issuers: BTreeMap<String, BTreeSet<String>>,
    allowed_access_typ: HashSet<String>,
    allowed_id_typ: HashSet<String>,
    allowed_userinfo_typ: HashSet<String>,
    refuse_id_token_markers: bool,
    leaves_assertion_issuer_to_source: bool,
}

impl TokenVerifier {
    #[must_use]
    pub fn new(config: TokenVerifierConfig, fetcher: Arc<JwksFetcher>) -> Self {
        assert_algorithm_family_is_not_mixed(&config.allowed_algorithms);
        let allowed_clients = config.allowed_clients.iter().cloned().collect();
        let assertion_issuers = config
            .assertion_issuers
            .iter()
            .map(|(client, issuers)| (client.clone(), issuers.iter().cloned().collect()))
            .collect();
        let allowed_access_typ = normalize_typ_set(&config.allowed_typ);
        let allowed_id_typ = normalize_typ_set(&config.allowed_id_typ);
        let allowed_userinfo_typ = normalize_typ_set(&config.allowed_userinfo_typ);
        let refuse_id_token_markers = config.refuses_id_token_markers();
        Self {
            config,
            fetcher,
            allowed_clients,
            assertion_issuers,
            allowed_access_typ,
            allowed_id_typ,
            allowed_userinfo_typ,
            refuse_id_token_markers,
            leaves_assertion_issuer_to_source: false,
        }
    }

    /// Admit a token whatever assertion authority it names, because another
    /// service decides that.
    ///
    /// Only for a service that checks a token addressed to a source and then
    /// presents that same token to the source, which verifies it again under
    /// its own `assertionIssuers`. A verifier for the service's own callers
    /// keeps the default, which refuses an unlisted authority.
    #[must_use]
    pub fn leaving_assertion_issuer_to_source(mut self) -> Self {
        self.leaves_assertion_issuer_to_source = true;
        self
    }

    /// The issuer this verifier accepts tokens from.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.config.issuer
    }

    /// The verification settings this verifier enforces.
    #[must_use]
    pub const fn config(&self) -> &TokenVerifierConfig {
        &self.config
    }

    /// True when the verifier admits access tokens typed `JWT`, and so refuses
    /// a token that carries an ID-token claim.
    pub(crate) fn admits_jwt_type(&self) -> bool {
        self.refuse_id_token_markers
    }

    /// The key source this verifier resolves signing keys through.
    ///
    /// Exposed so a resource server can prove at readiness that the issuer's
    /// keys are reachable, rather than discovering they are not one rejected
    /// request at a time.
    #[must_use]
    pub fn key_source(&self) -> &Arc<JwksFetcher> {
        &self.fetcher
    }

    /// Verify an access token, refusing any token carrying `cnf` with
    /// [`OidcError::SenderConstrained`] and any token carrying `act` or
    /// `may_act` with [`OidcError::DelegationNotAccepted`].
    pub async fn verify(&self, token: &str) -> Result<VerifiedToken, OidcError> {
        let verified = self.verify_access_token(token, true, None).await?;
        refuse_sender_constrained(&verified)?;
        refuse_delegated_token(&verified)?;
        Ok(verified)
    }

    /// Verify an access token, enforce `peer_policy` against the development
    /// posture mark after cryptographic, issuer, audience, time, type, and key
    /// checks succeed and before assertion-issuer and client admission, and
    /// refuse any token carrying `cnf` with [`OidcError::SenderConstrained`] or
    /// carrying `act` or `may_act` with [`OidcError::DelegationNotAccepted`].
    pub async fn verify_with_peer_policy(
        &self,
        token: &str,
        peer_policy: PeerPolicy,
    ) -> Result<VerifiedToken, OidcError> {
        let verified = self
            .verify_access_token(token, true, Some(peer_policy))
            .await?;
        refuse_sender_constrained(&verified)?;
        refuse_delegated_token(&verified)?;
        Ok(verified)
    }

    /// Access-token verification that refuses neither `cnf` nor `act` nor
    /// `may_act`. Crate-private, for the delegating path of
    /// [`IssuerSet::verify_with_delegation`] only, which refuses `cnf` and
    /// decides `act` and `may_act` itself.
    pub(crate) async fn verify_access_token_for_delegation(
        &self,
        token: &str,
        peer_policy: Option<PeerPolicy>,
    ) -> Result<VerifiedToken, OidcError> {
        self.verify_access_token(token, true, peer_policy).await
    }

    pub async fn verify_related_token(&self, token: &str) -> Result<VerifiedToken, OidcError> {
        self.verify_id_token(token).await
    }

    async fn verify_access_token(
        &self,
        token: &str,
        enforce_client: bool,
        peer_policy: Option<PeerPolicy>,
    ) -> Result<VerifiedToken, OidcError> {
        let header = decode_header(token).map_err(|_| OidcError::MalformedToken)?;
        if !self.config.allowed_algorithms.contains(&header.alg) {
            return Err(OidcError::AlgorithmNotAllowed);
        }
        enforce_typ(header.typ.as_deref(), &self.allowed_access_typ)?;
        let kid = header.kid.ok_or(OidcError::MissingKid)?;
        self.enforce_kid_allowed(&kid)?;
        let key = self
            .fetcher
            .key_for_kid_matching_alg(&kid, header.alg)
            .await?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.set_audience(&self.config.audiences);
        validation.leeway = self.config.leeway.as_secs();
        validation.validate_nbf = true;
        validation.required_spec_claims = ["iss", "aud", "exp"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let data = decode::<Claims>(token, &key, &validation)
            .map_err(|err| map_jwt_error(err, &self.config.issuer, token))?;
        if self.refuse_id_token_markers && carries_id_token_marker(&data.claims) {
            return Err(OidcError::IdTokenPresented);
        }
        self.enforce_max_token_lifetime(&data.claims)?;
        if peer_policy.is_some_and(|peer_policy| {
            refuses_development_claim(data.claims.extra.get(POSTURE_CLAIM), peer_policy)
        }) {
            return Err(OidcError::DevelopmentAssertion);
        }
        self.enforce_assertion_issuer(&data.claims)?;
        if data.claims.azp.as_deref().is_some_and(str::is_empty)
            || data.claims.client_id.as_deref().is_some_and(str::is_empty)
        {
            return Err(OidcError::ClientNotAllowed);
        }
        let matched_client = if enforce_client {
            self.match_client(&data.claims)?
        } else {
            self.match_client(&data.claims).ok().flatten()
        };
        let scopes = self.scopes(&data.claims)?;
        Ok(VerifiedToken {
            claims: data.claims,
            matched_client,
            scopes,
        })
    }

    async fn verify_id_token(&self, token: &str) -> Result<VerifiedToken, OidcError> {
        let header = decode_header(token).map_err(|_| OidcError::MalformedToken)?;
        if !self.config.allowed_algorithms.contains(&header.alg) {
            return Err(OidcError::AlgorithmNotAllowed);
        }
        enforce_optional_typ(header.typ.as_deref(), &self.allowed_id_typ)?;
        let kid = header.kid.ok_or(OidcError::MissingKid)?;
        self.enforce_kid_allowed(&kid)?;
        let key = self
            .fetcher
            .key_for_kid_matching_alg(&kid, header.alg)
            .await?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.set_issuer(&[self.config.issuer.as_str()]);
        let audiences = self.id_token_audiences();
        validation.set_audience(&audiences);
        validation.leeway = self.config.leeway.as_secs();
        validation.validate_nbf = true;
        validation.required_spec_claims = ["iss", "aud", "exp"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let data = decode::<Claims>(token, &key, &validation)
            .map_err(|err| map_jwt_error(err, &self.config.issuer, token))?;
        self.enforce_max_token_lifetime(&data.claims)?;
        self.enforce_present_azp(&data.claims)?;
        self.enforce_multi_audience_azp(&data.claims, &audiences)?;
        let matched_client = self.match_client(&data.claims).ok().flatten();
        let scopes = self.scopes(&data.claims)?;
        Ok(VerifiedToken {
            claims: data.claims,
            matched_client,
            scopes,
        })
    }

    pub async fn verify_userinfo_jwt(
        &self,
        userinfo_jwt: &str,
        access_token: &VerifiedToken,
    ) -> Result<Claims, OidcError> {
        let issuers = [self.config.issuer.as_str()];
        let client_audience = matched_client_audience(access_token)?;
        let accepted_audiences = [client_audience];
        self.verify_userinfo_jwt_with_claims_policy(
            userinfo_jwt,
            access_token,
            &issuers,
            &accepted_audiences,
        )
        .await
    }

    pub async fn verify_userinfo_jwt_with_claims_policy(
        &self,
        userinfo_jwt: &str,
        access_token: &VerifiedToken,
        accepted_issuers: &[&str],
        accepted_audiences: &[String],
    ) -> Result<Claims, OidcError> {
        let header = decode_header(userinfo_jwt).map_err(|_| OidcError::MalformedToken)?;
        if !self.config.allowed_algorithms.contains(&header.alg) {
            return Err(OidcError::AlgorithmNotAllowed);
        }
        enforce_optional_typ(header.typ.as_deref(), &self.allowed_userinfo_typ)?;
        let kid = header.kid.ok_or(OidcError::MissingKid)?;
        self.enforce_kid_allowed(&kid)?;
        let key = self
            .fetcher
            .key_for_kid_matching_alg(&kid, header.alg)
            .await?;
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.leeway = self.config.leeway.as_secs();
        validation.validate_nbf = true;
        validation.validate_aud = false;
        if self.config.userinfo_requires_exp {
            validation.required_spec_claims = ["exp"].iter().map(|s| (*s).to_string()).collect();
        } else {
            validation.required_spec_claims.clear();
        }
        let data = decode::<Claims>(userinfo_jwt, &key, &validation)
            .map_err(|err| map_jwt_error(err, &self.config.issuer, userinfo_jwt))?;
        self.enforce_max_token_lifetime(&data.claims)?;
        let issuer = data
            .claims
            .iss
            .as_deref()
            .ok_or_else(|| OidcError::IssuerMismatch {
                expected: expected_issuers(accepted_issuers),
                actual: String::new(),
            })?;
        if !accepted_issuers.contains(&issuer) {
            return Err(OidcError::IssuerMismatch {
                expected: expected_issuers(accepted_issuers),
                actual: issuer.to_string(),
            });
        }
        let audience = data
            .claims
            .aud
            .as_ref()
            .ok_or(OidcError::AudienceMismatch)?;
        if !audience_intersects(audience, accepted_audiences) {
            return Err(OidcError::AudienceMismatch);
        }
        let Some(access_sub) = access_token.claims.sub.as_deref() else {
            return Err(OidcError::SubjectMismatch);
        };
        if data.claims.sub.as_deref() != Some(access_sub) {
            return Err(OidcError::SubjectMismatch);
        }
        Ok(data.claims)
    }

    fn enforce_kid_allowed(&self, kid: &str) -> Result<(), OidcError> {
        if self.config.denied_kids.contains(kid) {
            // Treat an explicitly denied key like any other unavailable key so
            // callers cannot distinguish incident-response policy from normal
            // key rotation. This check deliberately precedes JWKS cache access.
            return Err(OidcError::UnknownKid);
        }
        Ok(())
    }

    fn enforce_max_token_lifetime(&self, claims: &Claims) -> Result<(), OidcError> {
        let Some(max_token_lifetime) = self.config.max_token_lifetime else {
            return Ok(());
        };
        let iat = claims.iat.ok_or(OidcError::InvalidTimeClaims)?;
        let exp = claims.exp.ok_or(OidcError::InvalidTimeClaims)?;
        let lifetime_seconds = exp
            .checked_sub(iat)
            .filter(|seconds| *seconds > 0)
            .and_then(|seconds| u64::try_from(seconds).ok())
            .ok_or(OidcError::InvalidTimeClaims)?;
        if Duration::from_secs(lifetime_seconds) > max_token_lifetime {
            return Err(OidcError::InvalidTimeClaims);
        }

        Ok(())
    }

    fn id_token_audiences(&self) -> Vec<String> {
        if self.allowed_clients.is_empty() {
            return self.config.audiences.clone();
        }
        self.allowed_clients.iter().cloned().collect()
    }

    /// Bind an exchanged token to the assertion authority its client may use.
    ///
    /// The claim is present only on tokens the issuer minted from a verified
    /// subject token, so an ordinary client-credentials token passes untouched
    /// and a client that exchanged the wrong authority's assertion is refused
    /// even when the issuer itself applies no per-client connection rule.
    fn enforce_assertion_issuer(&self, claims: &Claims) -> Result<(), OidcError> {
        if self.leaves_assertion_issuer_to_source {
            return Ok(());
        }
        let Some(presented) = claims.extra.get(ASSERTION_ISSUER_CLAIM) else {
            return Ok(());
        };
        let Some(presented) = presented.as_str() else {
            return Err(OidcError::AssertionIssuerNotAllowed);
        };
        let client = claims
            .azp
            .as_deref()
            .or(claims.client_id.as_deref())
            .ok_or(OidcError::AssertionIssuerNotAllowed)?;
        if self
            .assertion_issuers
            .get(client)
            .is_some_and(|issuers| issuers.contains(presented))
        {
            return Ok(());
        }
        Err(OidcError::AssertionIssuerNotAllowed)
    }

    fn match_client(&self, claims: &Claims) -> Result<Option<String>, OidcError> {
        if self.allowed_clients.is_empty() {
            return Ok(None);
        }
        if let Some(azp) = &claims.azp {
            if self.allowed_clients.contains(azp) {
                return Ok(Some(format!("azp:{azp}")));
            }
            return Err(OidcError::ClientNotAllowed);
        }
        if let Some(client_id) = &claims.client_id {
            if self.allowed_clients.contains(client_id) {
                return Ok(Some(format!("client_id:{client_id}")));
            }
        }
        Err(OidcError::ClientNotAllowed)
    }

    fn enforce_present_azp(&self, claims: &Claims) -> Result<(), OidcError> {
        let Some(azp) = claims.azp.as_deref() else {
            return Ok(());
        };
        if self.allowed_clients.is_empty() || self.allowed_clients.contains(azp) {
            return Ok(());
        }
        Err(OidcError::ClientNotAllowed)
    }

    fn enforce_multi_audience_azp(
        &self,
        claims: &Claims,
        accepted_audiences: &[String],
    ) -> Result<(), OidcError> {
        let Some(Audience::Many(audiences)) = claims.aud.as_ref() else {
            return Ok(());
        };
        if audiences.len() <= 1 {
            return Ok(());
        }
        let azp = claims.azp.as_deref().ok_or(OidcError::ClientNotAllowed)?;
        if accepted_audiences.iter().any(|audience| audience == azp) {
            Ok(())
        } else {
            Err(OidcError::ClientNotAllowed)
        }
    }

    fn scopes(&self, claims: &Claims) -> Result<Vec<String>, OidcError> {
        let raw = self.raw_scopes(claims)?;
        let require_mapping = reserved_scope_claim_requires_mapping(&self.config.scope_claim);
        Ok(if let Some(scope_map) = &self.config.scope_map {
            raw.into_iter()
                .flat_map(|scope| {
                    if let Some(mapped) = scope_map.get(&scope) {
                        mapped.clone()
                    } else if require_mapping {
                        Vec::new()
                    } else {
                        vec![scope]
                    }
                })
                .collect()
        } else if require_mapping {
            Vec::new()
        } else {
            raw
        })
    }

    fn raw_scopes(&self, claims: &Claims) -> Result<Vec<String>, OidcError> {
        if let Some(value) = claims.extra.get(&self.config.scope_claim) {
            return scope_values(value, self.config.scope_separator);
        }
        Ok(match self.config.scope_claim.as_str() {
            "sub" => claims.sub.iter().cloned().collect(),
            "client_id" => claims.client_id.iter().cloned().collect(),
            "azp" => claims.azp.iter().cloned().collect(),
            "aud" => match claims.aud.as_ref() {
                Some(Audience::One(value)) if self.config.audiences.contains(value) => {
                    vec![value.clone()]
                }
                Some(Audience::Many(values)) => values
                    .iter()
                    .filter(|value| self.config.audiences.contains(*value))
                    .cloned()
                    .collect(),
                None => Vec::new(),
                _ => Vec::new(),
            },
            _ => Vec::new(),
        })
    }
}

fn reserved_scope_claim_requires_mapping(scope_claim: &str) -> bool {
    matches!(scope_claim, "sub" | "client_id" | "azp" | "aud")
}

fn scope_values(value: &Value, separator: char) -> Result<Vec<String>, OidcError> {
    match value {
        Value::String(s) => Ok(s
            .split(separator)
            .filter(|part| !part.is_empty())
            .map(ToOwned::to_owned)
            .collect()),
        Value::Array(values) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(ToOwned::to_owned)
                    .ok_or(OidcError::InvalidToken)
            })
            .collect(),
        _ => Err(OidcError::InvalidToken),
    }
}

fn audience_intersects(audience: &Audience, accepted: &[String]) -> bool {
    match audience {
        Audience::One(value) => accepted.iter().any(|candidate| candidate == value),
        Audience::Many(values) => values
            .iter()
            .any(|value| accepted.iter().any(|candidate| candidate == value)),
    }
}

/// Claims only an ID token carries: a nonce, a hash of the access token,
/// authorization code or state, or a `typ` claim naming an ID token.
fn carries_id_token_marker(claims: &Claims) -> bool {
    ["nonce", "at_hash", "c_hash", "s_hash"]
        .iter()
        .any(|name| claims.extra.contains_key(*name))
        || claims
            .extra
            .get("typ")
            .and_then(Value::as_str)
            .is_some_and(|typ| typ.eq_ignore_ascii_case("ID"))
}

fn normalize_typ_set(values: &[String]) -> HashSet<String> {
    values.iter().map(|typ| typ.to_ascii_lowercase()).collect()
}

/// Case-insensitive membership test for a JOSE `typ` header against an
/// already-lowercased allow-list (see `normalize_typ_set`). `typ` is commonly
/// already lowercase (`"jwt"`, `"at+jwt"`), so try a direct hit before
/// allocating a lowercased copy for the fallback.
fn typ_in_allow_list(typ: &str, allowed: &HashSet<String>) -> bool {
    allowed.contains(typ) || allowed.contains(&typ.to_ascii_lowercase())
}

fn enforce_typ(typ: Option<&str>, allowed: &HashSet<String>) -> Result<(), OidcError> {
    let typ = typ.ok_or(OidcError::TokenTypeNotAllowed)?;
    if call_context::is_call_context_token_type(typ) {
        return Err(OidcError::TokenTypeNotAllowed);
    }
    if typ_in_allow_list(typ, allowed) {
        Ok(())
    } else {
        Err(OidcError::TokenTypeNotAllowed)
    }
}

/// Like [`enforce_typ`], but a MISSING `typ` header is accepted. The `typ`
/// header is OPTIONAL for ID Tokens and signed UserInfo responses (OpenID
/// Connect Core 1.0), and providers such as eSignet omit it. A present `typ`
/// must still be in the allow-list, and an empty allow-list still denies the
/// token type entirely (used to forbid a token class outright).
fn enforce_optional_typ(typ: Option<&str>, allowed: &HashSet<String>) -> Result<(), OidcError> {
    if allowed.is_empty() {
        return Err(OidcError::TokenTypeNotAllowed);
    }
    match typ {
        None => Ok(()),
        Some(typ) if call_context::is_call_context_token_type(typ) => {
            Err(OidcError::TokenTypeNotAllowed)
        }
        Some(typ) if typ_in_allow_list(typ, allowed) => Ok(()),
        Some(_) => Err(OidcError::TokenTypeNotAllowed),
    }
}

fn expected_issuers(accepted_issuers: &[&str]) -> String {
    accepted_issuers.join(",")
}

fn map_jwt_error(
    error: jsonwebtoken::errors::Error,
    expected_issuer: &str,
    token: &str,
) -> OidcError {
    let issuer_mismatch = || OidcError::IssuerMismatch {
        expected: expected_issuer.to_string(),
        actual: issuer_from_untrusted_payload(token).unwrap_or_default(),
    };
    match error.kind() {
        JwtErrorKind::ExpiredSignature => OidcError::TokenExpired,
        JwtErrorKind::ImmatureSignature => OidcError::TokenNotYetValid,
        JwtErrorKind::InvalidIssuer => issuer_mismatch(),
        JwtErrorKind::InvalidAudience => OidcError::AudienceMismatch,
        JwtErrorKind::MissingRequiredClaim(claim) => match claim.as_str() {
            "aud" => OidcError::AudienceMismatch,
            "iss" => issuer_mismatch(),
            "exp" | "nbf" => OidcError::InvalidTimeClaims,
            _ => OidcError::InvalidToken,
        },
        JwtErrorKind::InvalidClaimFormat(_) => OidcError::InvalidTimeClaims,
        JwtErrorKind::Json(_) if time_claim_is_malformed(token) => OidcError::InvalidTimeClaims,
        JwtErrorKind::InvalidSignature => OidcError::SignatureInvalid,
        _ => OidcError::InvalidToken,
    }
}

/// True when a time claim is present but is not a whole number of seconds
/// [`Claims`] can hold. [`decode`] reports such a claim as a JSON error,
/// after the signature has been verified.
fn time_claim_is_malformed(token: &str) -> bool {
    let Some(payload) = token.split('.').nth(1) else {
        return false;
    };
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(payload) else {
        return false;
    };
    let Ok(claims) = serde_json::from_slice::<Map<String, Value>>(&decoded) else {
        return false;
    };
    ["exp", "nbf", "iat"].iter().any(|name| {
        claims
            .get(*name)
            .is_some_and(|value| !value.is_null() && value.as_i64().is_none())
    })
}

/// The claims of a token, read without verifying it. `None` when the second
/// segment is not a base64url JSON object.
fn untrusted_payload(token: &str) -> Option<Map<String, Value>> {
    let payload = token.split('.').nth(1)?;
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&decoded).ok()
}

/// The `iss` of a token, read without verifying it. Only `iss` is read, so a
/// wrongly typed claim elsewhere does not hide the issuer.
fn issuer_from_untrusted_payload(token: &str) -> Option<String> {
    issuer_claim(&untrusted_payload(token)?)
}

/// The `iss` claim when it is a non-empty string.
fn issuer_claim(claims: &Map<String, Value>) -> Option<String> {
    claims
        .get("iss")
        .and_then(Value::as_str)
        .filter(|issuer| !issuer.is_empty())
        .map(ToOwned::to_owned)
}

fn matched_client_audience(access_token: &VerifiedToken) -> Result<String, OidcError> {
    access_token
        .matched_client_id()
        .map_err(|_| OidcError::ClientNotAllowed)?
        .ok_or(OidcError::ClientNotAllowed)
        .map(ToOwned::to_owned)
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OidcError {
    #[error("transport error: {0}")]
    Transport(#[source] reqwest::Error),
    #[error("bounded read failed: {0}")]
    BoundedRead(#[from] registry_platform_httputil::BoundedReadError),
    #[error("fetch URL denied: {0}")]
    FetchUrl(#[from] FetchUrlError),
    #[error("OIDC endpoint returned HTTP {0}")]
    HttpStatus(u16),
    #[error("invalid url")]
    InvalidUrl,
    #[error("OIDC document did not parse")]
    Parse,
    #[error("issuer mismatch: expected {expected}, actual {actual}")]
    IssuerMismatch { expected: String, actual: String },
    #[error("token is malformed")]
    MalformedToken,
    #[error("token algorithm is not allowed")]
    AlgorithmNotAllowed,
    #[error("token type is not allowed")]
    TokenTypeNotAllowed,
    /// The token carries an ID-token marker where only an access token is
    /// admitted.
    #[error("token is an ID token")]
    IdTokenPresented,
    #[error("token header is missing kid")]
    MissingKid,
    #[error("token header kid is too long")]
    KidTooLong,
    #[error("kid is unknown")]
    UnknownKid,
    #[error("JWK is invalid")]
    InvalidJwk,
    #[error("key set contains no usable keys")]
    EmptyKeySet,
    #[error("static key set refused: {0}")]
    StaticKeySet(#[from] StaticJwksError),
    #[error("token is expired")]
    TokenExpired,
    #[error("token is not yet valid")]
    TokenNotYetValid,
    #[error("token audience does not match")]
    AudienceMismatch,
    /// A UserInfo response names another subject than the access token, or
    /// the access token names none.
    #[error("token subject does not match the access token")]
    SubjectMismatch,
    #[error("token signature is invalid")]
    SignatureInvalid,
    #[error("token is invalid")]
    InvalidToken,
    #[error("token time claims do not satisfy the lifetime requirements")]
    InvalidTimeClaims,
    #[error("client is not allowed")]
    ClientNotAllowed,
    #[error("client may not exchange this assertion authority")]
    AssertionIssuerNotAllowed,
    /// No issuer entry names the token's issuer.
    #[error("token issuer is not configured")]
    IssuerNotConfigured,
    /// The token's actor kind claim contradicts the kind the operator
    /// declared for its issuer or client.
    #[error("token actor kind contradicts the declared kind")]
    ActorKindConflict,
    /// The token's actor kind claim is not a kind the service reads.
    #[error("token actor kind claim cannot be read")]
    ActorKindMalformed,
    /// The token grants no scope beyond OpenID Connect scopes, and the
    /// operator declared no actor kind for its client or issuer.
    #[error("token grants no scope and its actor kind is not declared")]
    IdentityOnly,
    /// The token carries the development posture mark and the verifying peer
    /// policy refuses development assertions.
    #[error("token was issued in the development posture")]
    DevelopmentAssertion,
    /// The token carries an `act` or `may_act` delegation claim that this
    /// service does not accept (including any nested `act`, any `may_act`, or
    /// an `act` rejected by the product's delegation predicate).
    #[error("delegated tokens are not accepted")]
    DelegationNotAccepted,
    /// The token carries `cnf`, which binds it to a proof of possession the
    /// verifying product does not check.
    #[error("token is sender-constrained")]
    SenderConstrained,
    #[error("issuer must not be empty when an endpoint override is configured")]
    MissingIssuer,
    #[error("OIDC discovery and JWKS endpoint overrides are mutually exclusive")]
    ConflictingEndpointConfiguration,
    #[error("the issuer uses plain http beyond loopback; set allowInsecureHttp: true")]
    InsecureHttpRequiresOptIn,
    #[error("{} refused by the issuer network policy: {remedy}", endpoint.describe())]
    EndpointRefused {
        endpoint: OidcEndpoint,
        remedy: &'static str,
    },
}

impl OidcEndpoint {
    fn describe(self) -> &'static str {
        match self {
            Self::Issuer => "issuer endpoint",
            Self::DeclaredJwks => "configured JWKS endpoint",
            Self::DiscoveredCrossOriginJwks => "discovered cross-origin JWKS endpoint",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::static_jwks::tests::{keycloak_realm_jwks, KEYCLOAK_ENC_KID, KEYCLOAK_SIG_KID};
    use axum::{http::StatusCode, response::IntoResponse, routing::get, Json, Router};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use registry_platform_authcommon::FailedCheck;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[test]
    fn declared_private_issuer_and_same_origin_jwks_inherit_the_operator_trust() {
        let network = IssuerNetworkPolicy::new("https://10.20.30.40:8443", false)
            .expect("a declared private HTTPS issuer is valid");
        network
            .issuer_fetch_policy()
            .validate_dns_pinned_for_immediate_fetch(
                &Url::parse("https://10.20.30.40:8443/.well-known/openid-configuration").unwrap(),
            )
            .expect("the declared private issuer is reachable");
        network
            .discovered_endpoint_fetch_policy("https://10.20.30.40:8443/jwks")
            .unwrap()
            .validate_dns_pinned_for_immediate_fetch(
                &Url::parse("https://10.20.30.40:8443/jwks").unwrap(),
            )
            .expect("same-origin keys inherit the declared issuer allowance");
    }

    #[test]
    fn cross_origin_private_jwks_and_metadata_stay_denied() {
        let network = IssuerNetworkPolicy::new("https://10.20.30.40:8443", false).unwrap();
        let cross_origin = Url::parse("https://10.20.30.41:8443/jwks").unwrap();
        let error = network
            .discovered_endpoint_fetch_policy(cross_origin.as_str())
            .unwrap()
            .validate_dns_pinned_for_immediate_fetch(&cross_origin)
            .expect_err("a cross-origin private key endpoint stays confined");
        assert!(matches!(error, FetchUrlError::PrivateRangeDenied { .. }));

        let metadata = Url::parse("https://169.254.169.254/latest/meta-data/").unwrap();
        let error = IssuerNetworkPolicy::new(metadata.as_str(), false)
            .unwrap()
            .issuer_fetch_policy()
            .validate_dns_pinned_for_immediate_fetch(&metadata)
            .expect_err("metadata is denied even when declared");
        assert!(matches!(error, FetchUrlError::CloudMetadataDenied { .. }));
    }

    #[test]
    fn non_loopback_http_requires_the_named_opt_in_while_loopback_does_not() {
        let error = IssuerNetworkPolicy::new("http://10.20.30.40:8080", false)
            .expect_err("private-network HTTP needs an explicit opt-in");
        assert!(error.to_string().contains("allowInsecureHttp: true"));

        let error = IssuerNetworkPolicy::new("http://marker-issuer.internal:8080/realm", false)
            .expect_err("a named private host needs the same opt-in");
        let rendered = error.to_string();
        assert!(rendered.contains("allowInsecureHttp: true"));
        assert!(
            !rendered.contains("marker-issuer"),
            "the refusal must not repeat the configured issuer: {rendered}"
        );

        let opted_in = IssuerNetworkPolicy::new("http://10.20.30.40:8080", true).unwrap();
        opted_in
            .issuer_fetch_policy()
            .validate_dns_pinned_for_immediate_fetch(
                &Url::parse("http://10.20.30.40:8080/.well-known/openid-configuration").unwrap(),
            )
            .expect("the explicit opt-in admits non-loopback HTTP");

        IssuerNetworkPolicy::new("http://127.0.0.1:8080", false)
            .unwrap()
            .issuer_fetch_policy()
            .validate_dns_pinned_for_immediate_fetch(
                &Url::parse("http://127.0.0.1:8080/.well-known/openid-configuration").unwrap(),
            )
            .expect("loopback keeps its development behavior");

        IssuerNetworkPolicy::new("http://[::1]:8080", false)
            .unwrap()
            .issuer_fetch_policy()
            .validate_dns_pinned_for_immediate_fetch(
                &Url::parse("http://[::1]:8080/.well-known/openid-configuration").unwrap(),
            )
            .expect("IPv6 loopback keeps the same development behavior");
    }

    #[test]
    fn a_loopback_issuer_policy_still_needs_the_opt_in_beyond_loopback() {
        let issuer = "http://localhost:8080";
        let private_endpoint =
            Url::parse("http://10.20.30.40:8080/jwks").expect("literal fixture URL");
        let without_opt_in = IssuerNetworkPolicy::new(issuer, false).expect("loopback issuer");
        let with_opt_in = IssuerNetworkPolicy::new(issuer, true).expect("loopback issuer");

        assert!(without_opt_in
            .issuer_fetch_policy()
            .validate_dns_pinned_for_immediate_fetch(&private_endpoint)
            .is_err());
        assert!(with_opt_in
            .issuer_fetch_policy()
            .validate_dns_pinned_for_immediate_fetch(&private_endpoint)
            .is_ok());
    }

    #[test]
    fn issuer_loopback_follows_the_shared_definition() {
        for issuer in [
            "http://127.0.0.1:8080",
            "http://127.0.0.2:8080",
            "http://[::1]:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "http://localhost:8080",
            "http://LOCALHOST:8080",
        ] {
            IssuerNetworkPolicy::new(issuer, false)
                .unwrap_or_else(|error| panic!("{issuer}: {error:?}"));
        }
        for issuer in [
            "http://localhost.:8080",
            "http://issuer.localhost:8080",
            "http://0.0.0.0:8080",
            "http://[::ffff:10.0.0.1]:8080",
        ] {
            let error = IssuerNetworkPolicy::new(issuer, false).expect_err(issuer);
            assert!(
                matches!(error, OidcError::InsecureHttpRequiresOptIn),
                "{issuer}"
            );
        }
    }

    #[test]
    fn a_cross_origin_jwks_must_use_https_even_under_the_http_opt_in() {
        let network = IssuerNetworkPolicy::new("http://93.184.216.34:8080", true).unwrap();
        let plain_keys = Url::parse("http://93.184.216.35:8080/jwks").unwrap();
        let error = network
            .discovered_endpoint_fetch_policy(plain_keys.as_str())
            .unwrap()
            .validate_dns_pinned_for_immediate_fetch(&plain_keys)
            .expect_err("the HTTP opt-in covers only the issuer's origin");
        assert!(matches!(error, FetchUrlError::SchemeDenied { .. }));

        let secure_keys = Url::parse("https://93.184.216.35/jwks").unwrap();
        network
            .discovered_endpoint_fetch_policy(secure_keys.as_str())
            .unwrap()
            .validate_dns_pinned_for_immediate_fetch(&secure_keys)
            .expect("a public cross-origin https key endpoint is accepted");

        let private_keys = Url::parse("https://10.20.30.41/jwks").unwrap();
        let error = network
            .discovered_endpoint_fetch_policy(private_keys.as_str())
            .unwrap()
            .validate_dns_pinned_for_immediate_fetch(&private_keys)
            .expect_err("a cross-origin private key endpoint stays denied");
        assert!(matches!(error, FetchUrlError::PrivateRangeDenied { .. }));
    }

    #[tokio::test]
    async fn a_discovered_cross_origin_plain_http_jwks_names_the_remedy() {
        let issuer = serve_discovery("http://93.184.216.35:8080/jwks").await;
        let cfg = OidcDiscoveryConfig {
            issuer,
            jwks_uri_override: None,
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };
        let error = fetch_discovery_for_issuer(&cfg, true)
            .await
            .expect_err("a discovered cross-origin plain http key endpoint is refused");
        assert_refused(
            error,
            OidcEndpoint::DiscoveredCrossOriginJwks,
            "must use https",
            "93.184.216.35",
        );
    }

    #[tokio::test]
    async fn a_policy_refusal_gives_the_operator_its_remedy_and_other_failures_give_none() {
        let cfg = declared_override("https://issuer.example", "https://169.254.169.254/keys");
        let refused = fetch_discovery_for_issuer(&cfg, false)
            .await
            .expect_err("a declared metadata key endpoint is refused");
        let text = refused
            .policy_refusal()
            .expect("a policy refusal names its remedy");
        assert_eq!(
            text,
            "configured JWKS endpoint refused by the issuer network policy: cloud metadata \
             addresses are never fetched"
        );
        assert!(!text.contains("169.254.169.254"));
        // A name that resolves to loopback is refused by policy, not left as
        // a fetch failure.
        for endpoint in [OidcEndpoint::Issuer, OidcEndpoint::DeclaredJwks] {
            let loopback = refusal(
                endpoint,
                FetchUrlError::LocalhostDenied {
                    ip: std::net::IpAddr::from([127, 0, 0, 1]),
                },
            );
            let text = loopback
                .policy_refusal()
                .expect("a loopback name refusal names its remedy");
            assert!(
                text.ends_with("a host name that resolves to loopback is refused; write localhost or the loopback address"),
                "{text}"
            );
            assert!(!text.contains("127.0.0.1"));
        }
        assert_eq!(
            OidcError::InsecureHttpRequiresOptIn
                .policy_refusal()
                .as_deref(),
            Some("the issuer uses plain http beyond loopback; set allowInsecureHttp: true")
        );
        for other in [
            OidcError::FetchUrl(FetchUrlError::NoAddresses),
            OidcError::HttpStatus(503),
            OidcError::Parse,
            OidcError::IssuerMismatch {
                expected: "https://expected.example".to_owned(),
                actual: "https://actual.example".to_owned(),
            },
        ] {
            assert_eq!(other.policy_refusal(), None, "{other:?}");
        }
    }

    #[tokio::test]
    async fn a_declared_jwks_name_that_does_not_resolve_is_left_to_the_key_fetch() {
        // Startup checks a declared key endpoint against the policy, but
        // fetches nothing from it: a name that does not resolve yet is
        // reported by the key fetcher, as before the check existed.
        let cfg = declared_override("https://issuer.example", "https://keys.invalid/jwks");
        let (document, policy) = fetch_discovery_for_issuer(&cfg, false)
            .await
            .expect("an unresolved declared key endpoint is not a policy refusal");
        assert_eq!(document.jwks_uri, "https://keys.invalid/jwks");
        assert_eq!(
            policy,
            IssuerNetworkPolicy::new("https://issuer.example", false)
                .unwrap()
                .declared_jwks_fetch_policy()
        );
    }

    fn declared_override(issuer: &str, jwks_uri: &str) -> OidcDiscoveryConfig {
        OidcDiscoveryConfig {
            issuer: issuer.to_owned(),
            jwks_uri_override: Some(jwks_uri.to_owned()),
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        }
    }

    fn assert_refused(error: OidcError, expected: OidcEndpoint, remedy: &str, address: &str) {
        match &error {
            OidcError::EndpointRefused {
                endpoint,
                remedy: actual,
            } => {
                assert_eq!(*endpoint, expected);
                assert!(actual.contains(remedy), "unexpected remedy: {actual}");
            }
            other => panic!("expected a policy refusal, got {other:?}"),
        }
        let message = error.to_string();
        assert!(message.contains(remedy), "{message}");
        assert!(
            !message.contains(address),
            "the refusal repeats the address"
        );
    }

    #[tokio::test]
    async fn declared_jwks_on_a_private_container_address_inherits_the_declared_issuer_allowance() {
        // The Compose shape: browsers reach the issuer on localhost, the
        // runtime reaches its keys on the container network.
        let cfg = declared_override(
            "http://localhost:8090",
            "http://172.18.0.3:8090/oauth2/jwks",
        );
        let (_, policy) = fetch_discovery_for_issuer(&cfg, true)
            .await
            .expect("a declared private key endpoint is trusted like the declared issuer");
        assert_eq!(
            policy,
            IssuerNetworkPolicy::new("http://localhost:8090", true)
                .unwrap()
                .declared_jwks_fetch_policy()
        );
    }

    #[tokio::test]
    async fn declared_jwks_on_another_loopback_port_is_accepted_without_the_opt_in() {
        let cfg = declared_override("http://127.0.0.1:8081", "http://127.0.0.1:8082/jwks");
        fetch_discovery_for_issuer(&cfg, false)
            .await
            .expect("a declared loopback key endpoint keeps the development behavior");
        let cfg = declared_override("http://[::1]:8081", "http://[::1]:8082/jwks");
        fetch_discovery_for_issuer(&cfg, false)
            .await
            .expect("IPv6 loopback behaves the same");
    }

    #[tokio::test]
    async fn declared_loopback_http_jwks_under_an_https_issuer_is_accepted_without_the_opt_in() {
        // The configuration checker accepts a plain http loopback jwksSource.uri
        // for supervised local development; the runtime must fetch it too.
        let cfg = declared_override("https://issuer.example", "http://127.0.0.1:8082/jwks");
        fetch_discovery_for_issuer(&cfg, false)
            .await
            .expect("a declared loopback key endpoint needs no opt-in under an https issuer");
        let cfg = declared_override("https://issuer.example", "http://localhost:8082/jwks");
        fetch_discovery_for_issuer(&cfg, false)
            .await
            .expect("localhost behaves the same");
    }

    #[tokio::test]
    async fn declared_plain_http_jwks_beyond_loopback_requires_the_opt_in() {
        // Under an http loopback issuer the http scheme is open, and the
        // non-loopback destination is what needs the opt-in.
        let cfg = declared_override("http://localhost:8090", "http://10.20.30.40:8080/jwks");
        let error = fetch_discovery_for_issuer(&cfg, false)
            .await
            .expect_err("declared plain http beyond loopback needs the opt-in");
        assert_refused(
            error,
            OidcEndpoint::DeclaredJwks,
            "plain http beyond loopback needs allowInsecureHttp: true",
            "10.20.30.40",
        );
        fetch_discovery_for_issuer(&cfg, true)
            .await
            .expect("the opt-in admits the declared plain http key endpoint");

        // Under an https issuer, plain http keys beyond loopback are closed
        // without the opt-in, with the same remedy.
        let cfg = declared_override("https://issuer.example", "http://10.20.30.40:8080/jwks");
        let error = fetch_discovery_for_issuer(&cfg, false)
            .await
            .expect_err("an https issuer keeps https keys beyond loopback without the opt-in");
        assert_refused(
            error,
            OidcEndpoint::DeclaredJwks,
            "plain http beyond loopback needs allowInsecureHttp: true",
            "10.20.30.40",
        );
        fetch_discovery_for_issuer(&cfg, true)
            .await
            .expect("the opt-in admits the declared plain http key endpoint");
    }

    #[tokio::test]
    async fn cloud_metadata_is_refused_for_declared_and_discovered_key_endpoints() {
        let cfg = declared_override("https://issuer.example", "https://169.254.169.254/keys");
        let error = fetch_discovery_for_issuer(&cfg, true)
            .await
            .expect_err("a declared metadata key endpoint is refused");
        assert_refused(
            error,
            OidcEndpoint::DeclaredJwks,
            "cloud metadata",
            "169.254.169.254",
        );

        let issuer = serve_discovery("https://169.254.169.254/keys").await;
        let cfg = OidcDiscoveryConfig {
            issuer,
            jwks_uri_override: None,
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };
        let error = fetch_discovery_for_issuer(&cfg, true)
            .await
            .expect_err("a discovered metadata key endpoint is refused");
        assert_refused(
            error,
            OidcEndpoint::DiscoveredCrossOriginJwks,
            "cloud metadata",
            "169.254.169.254",
        );

        let declared = IssuerNetworkPolicy::new("https://issuer.example", true)
            .unwrap()
            .declared_jwks_fetch_policy();
        let link_local = Url::parse("https://169.254.10.20/keys").unwrap();
        assert!(matches!(
            declared.validate_dns_pinned_for_immediate_fetch(&link_local),
            Err(FetchUrlError::PrivateRangeDenied { .. })
        ));
    }

    #[tokio::test]
    async fn discovered_cross_origin_private_or_loopback_jwks_stays_refused() {
        for (jwks_uri, address) in [
            ("https://10.0.0.1/jwks", "10.0.0.1"),
            ("https://127.0.0.1:1/jwks", "127.0.0.1:1"),
        ] {
            let issuer = serve_discovery(jwks_uri).await;
            let cfg = OidcDiscoveryConfig {
                issuer,
                jwks_uri_override: None,
                discovery_timeout: Duration::from_secs(1),
                max_doc_bytes: DEFAULT_DOC_BYTES,
            };
            let error = fetch_discovery_for_issuer(&cfg, true)
                .await
                .expect_err("a discovered cross-origin private key endpoint is refused");
            assert_refused(
                error,
                OidcEndpoint::DiscoveredCrossOriginJwks,
                "declare the JWKS URI in configuration",
                address,
            );
        }
    }

    async fn serve_discovery(jwks_uri: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("read listener addr");
        let issuer = format!("http://{addr}");
        let document = json!({
            "issuer": issuer,
            "jwks_uri": jwks_uri,
        });
        let app = Router::new().route(
            "/.well-known/openid-configuration",
            get(move || {
                let document = document.clone();
                async move { Json(document) }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });
        issuer
    }

    async fn serve_discovery_document(declared_issuer: &str) -> (String, String) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("read listener addr");
        let transport = format!("http://{addr}/metadata");
        let jwks_uri = format!("http://{addr}/jwks");
        let document = json!({
            "issuer": declared_issuer,
            "jwks_uri": jwks_uri,
        });
        let app = Router::new().route(
            "/metadata",
            get(move || {
                let document = document.clone();
                async move { Json(document) }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("serve test metadata");
        });
        (transport, jwks_uri)
    }

    async fn serve_jwks(document: Arc<RwLock<Value>>, requests: Arc<AtomicUsize>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("read listener addr");
        let app = Router::new().route(
            "/jwks",
            get(move || {
                let document = Arc::clone(&document);
                let requests = Arc::clone(&requests);
                async move {
                    requests.fetch_add(1, Ordering::SeqCst);
                    Json(document.read().await.clone())
                }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });
        format!("http://{addr}/jwks")
    }

    /// A key-set endpoint that can be made unreachable and reachable again,
    /// standing in for an issuer that goes down while this process keeps
    /// running.
    async fn serve_jwks_with_outage(
        document: Arc<RwLock<Value>>,
        outage: Arc<AtomicBool>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let addr = listener.local_addr().expect("read listener addr");
        let app = Router::new().route(
            "/jwks",
            get(move || {
                let document = Arc::clone(&document);
                let outage = Arc::clone(&outage);
                async move {
                    if outage.load(Ordering::SeqCst) {
                        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({}))).into_response();
                    }
                    Json(document.read().await.clone()).into_response()
                }
            }),
        );
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve test app");
        });
        format!("http://{addr}/jwks")
    }

    fn jwks_with_kids(kids: &[&str]) -> Value {
        let keys: Vec<Value> = kids
            .iter()
            .map(|kid| {
                json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "1aj_rLJsGFgw-5v925EMmeZj5JqP44xegafEKfZbdxc",
                    "alg": "EdDSA",
                    "kid": kid,
                })
            })
            .collect();
        json!({ "keys": keys })
    }

    fn jwks_test_config() -> JwksFetcherConfig {
        JwksFetcherConfig {
            cache_ttl: Duration::from_secs(3600),
            negative_cache_ttl: Duration::from_secs(3600),
            refresh_cooldown: Duration::from_secs(3600),
            max_doc_bytes: DEFAULT_DOC_BYTES,
            request_timeout: Duration::from_secs(1),
            outage_tolerance: Duration::from_secs(3600),
        }
    }

    #[test]
    fn the_rfc9068_media_type_admits_both_spellings_as_one_type() {
        let pair = vec!["at+jwt".to_owned(), "application/at+jwt".to_owned()];
        assert_eq!(access_token_typ_set("at+jwt"), pair);
        assert_eq!(access_token_typ_set("application/at+jwt"), pair);
        assert_eq!(access_token_typ_set("APPLICATION/AT+JWT"), pair);
        assert_eq!(access_token_typ_set("JWT"), vec!["JWT".to_owned()]);
        assert!(is_access_token_typ_pair(&access_token_typ_set("at+jwt")));
        assert!(!is_access_token_typ_pair(&access_token_typ_set("JWT")));
    }

    #[test]
    fn only_the_rfc9068_pair_names_one_access_token_type() {
        assert!(is_access_token_typ_pair(&[
            "at+jwt".to_owned(),
            "application/at+jwt".to_owned()
        ]));
        assert!(is_access_token_typ_pair(&[
            "application/at+jwt".to_owned(),
            "at+jwt".to_owned()
        ]));
        assert!(!is_access_token_typ_pair(&[
            "JWT".to_owned(),
            "at+jwt".to_owned()
        ]));
        assert!(!is_access_token_typ_pair(&[
            "at+jwt".to_owned(),
            "at+jwt".to_owned()
        ]));
        assert!(!is_access_token_typ_pair(&[
            "at+jwt".to_owned(),
            "application/at+jwt".to_owned(),
            "JWT".to_owned()
        ]));
        assert!(!is_access_token_typ_pair(&["at+jwt".to_owned()]));
    }

    #[test]
    fn token_verifier_profiles_set_safe_related_token_defaults() {
        let config = TokenVerifierConfig::access_token_profile(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            vec![Algorithm::EdDSA],
            vec!["at+jwt".to_string()],
        )
        .with_scope_claim("permissions")
        .with_scope_separator(',')
        .with_allowed_clients(vec!["client-a".to_string()])
        .with_leeway(Duration::from_secs(30));

        assert_eq!(config.allowed_typ, vec!["at+jwt"]);
        assert_eq!(config.allowed_id_typ, vec!["JWT", "id_token"]);
        assert_eq!(config.allowed_userinfo_typ, vec!["JWT"]);
        assert!(config.userinfo_requires_exp);
        assert_eq!(config.scope_claim, "permissions");
        assert_eq!(config.scope_separator, ',');
        assert_eq!(config.allowed_clients, vec!["client-a"]);
        assert!(config.denied_kids.is_empty());
        assert_eq!(config.max_token_lifetime, None);
        assert_eq!(config.leeway, Duration::from_secs(30));

        let hardened = config
            .with_denied_kids(HashSet::from(["retired-key".to_string()]))
            .with_max_token_lifetime(Some(Duration::from_secs(300)));
        assert!(hardened.denied_kids.contains("retired-key"));
        assert_eq!(hardened.max_token_lifetime, Some(Duration::from_secs(300)));
    }

    fn rsa_jwk_with_modulus_bytes(kid: &str, modulus_bytes: usize) -> Jwk {
        serde_json::from_value(json!({
            "kty": "RSA",
            "kid": kid,
            "alg": "RS256",
            "use": "sig",
            "n": URL_SAFE_NO_PAD.encode(vec![0xff; modulus_bytes]),
            "e": "AQAB",
        }))
        .expect("test RSA JWK parses")
    }

    fn rsa_jwk_with_modulus(kid: &str, modulus: Vec<u8>) -> Jwk {
        serde_json::from_value(json!({
            "kty": "RSA",
            "kid": kid,
            "alg": "RS256",
            "use": "sig",
            "n": URL_SAFE_NO_PAD.encode(modulus),
            "e": "AQAB",
        }))
        .expect("test RSA JWK parses")
    }

    fn jwks_with_oct_key(kid: &str, secret: &[u8]) -> Value {
        json!({
            "keys": [{
                "kty": "oct",
                "kid": kid,
                "alg": "HS256",
                "k": URL_SAFE_NO_PAD.encode(secret),
            }]
        })
    }

    async fn hs256_test_verifier(
        issuer: &str,
        audiences: Vec<String>,
        allowed_clients: Vec<String>,
        kid: &str,
        secret: &[u8],
    ) -> TokenVerifier {
        hs256_test_verifier_with_userinfo_exp_policy(
            issuer,
            audiences,
            allowed_clients,
            kid,
            secret,
            true,
        )
        .await
    }

    async fn hs256_test_verifier_with_userinfo_exp_policy(
        issuer: &str,
        audiences: Vec<String>,
        allowed_clients: Vec<String>,
        kid: &str,
        secret: &[u8],
        userinfo_requires_exp: bool,
    ) -> TokenVerifier {
        let document = Arc::new(RwLock::new(jwks_with_oct_key(kid, secret)));
        let jwks_uri = serve_jwks(document, Arc::new(AtomicUsize::new(0))).await;
        let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        ));
        TokenVerifier::new(
            TokenVerifierConfig {
                issuer: issuer.to_string(),
                audiences,
                allowed_algorithms: vec![Algorithm::HS256],
                allowed_typ: vec!["at+jwt".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp,
                scope_claim: "scope".to_string(),
                scope_separator: ' ',
                scope_map: None,
                allowed_clients,
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        )
    }

    fn signed_hs256_token(kid: &str, claims: Claims, secret: &[u8], typ: Option<&str>) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(kid.to_string());
        header.typ = typ.map(ToOwned::to_owned);
        let mut claims = serde_json::to_value(claims).expect("claims serialize");
        if let Value::Object(map) = &mut claims {
            map.retain(|_, value| !value.is_null());
        }
        encode(&header, &claims, &EncodingKey::from_secret(secret)).expect("sign HS256 test token")
    }

    fn unsigned_token(header: Value, claims: Value) -> String {
        format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    #[test]
    fn oidc_rsa_jwks_require_2048_bit_modulus() {
        let small = rsa_jwk_with_modulus_bytes("small", 128);
        let large = rsa_jwk_with_modulus_bytes("large", 256);
        let short_bit_length = rsa_jwk_with_modulus("short-bit-length", {
            let mut modulus = vec![0_u8; 256];
            modulus[0] = 0x01;
            modulus
        });

        assert!(matches!(validate_jwk(&small), Err(OidcError::InvalidJwk)));
        assert!(matches!(
            validate_jwk(&short_bit_length),
            Err(OidcError::InvalidJwk)
        ));
        validate_jwk(&large).expect("2048-bit RSA key is accepted");
    }

    #[test]
    #[should_panic(
        expected = "allowed_algorithms must not mix symmetric and asymmetric algorithms"
    )]
    fn oidc_verifier_rejects_mixed_symmetric_and_asymmetric_algorithms() {
        assert_algorithm_family_is_not_mixed(&[Algorithm::RS256, Algorithm::HS256]);
    }

    #[test]
    fn oidc_jwk_algorithm_must_match_header_algorithm() {
        let rsa = rsa_jwk_with_modulus_bytes("rsa", 256);
        validate_jwk_for_header(&rsa, Algorithm::RS256).expect("matching alg accepts");
        assert!(matches!(
            validate_jwk_for_header(&rsa, Algorithm::RS384),
            Err(OidcError::AlgorithmNotAllowed)
        ));
        assert!(matches!(
            validate_jwk_for_header(&rsa, Algorithm::ES256),
            Err(OidcError::AlgorithmNotAllowed)
        ));

        let rsa_oaep: Jwk = serde_json::from_value(json!({
            "kty": "RSA",
            "kid": "enc",
            "alg": "RSA-OAEP",
            "use": "enc",
            "n": URL_SAFE_NO_PAD.encode(vec![0xff; 256]),
            "e": "AQAB",
        }))
        .expect("RSA-OAEP JWK parses");
        assert!(matches!(
            validate_jwk_for_header(&rsa_oaep, Algorithm::RS256),
            Err(OidcError::AlgorithmNotAllowed)
        ));

        let short = rsa_jwk_with_modulus_bytes("short", 128);
        assert!(
            matches!(
                validate_jwk_for_header(&short, Algorithm::RS256),
                Err(OidcError::InvalidJwk)
            ),
            "a key the source should not publish stays a key-source fault"
        );

        let oct: Jwk = serde_json::from_value(json!({
            "kty": "oct",
            "kid": "oct",
            "alg": "HS256",
            "k": URL_SAFE_NO_PAD.encode(b"secret"),
        }))
        .expect("oct JWK parses");
        validate_jwk_for_header(&oct, Algorithm::HS256).expect("matching alg accepts");
        assert!(matches!(
            validate_jwk_for_header(&oct, Algorithm::EdDSA),
            Err(OidcError::AlgorithmNotAllowed)
        ));

        let p256: Jwk = serde_json::from_value(json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "f83OJ3D2xF4k1JQWctzS0r8uXH6Gz-l4WfXccj5WHv0",
            "y": "x_FEzRu9dVvZt2pSuGQgH7u9tZxU7I5oUJu-4G8Azjo",
        }))
        .expect("P-256 JWK parses");
        validate_jwk_for_header(&p256, Algorithm::ES256).expect("matching curve accepts");
        assert!(matches!(
            validate_jwk_for_header(&p256, Algorithm::ES384),
            Err(OidcError::AlgorithmNotAllowed)
        ));
    }

    fn keycloak_realm_verifier() -> TokenVerifier {
        let keys = parse_static_jwks(&keycloak_realm_jwks()).expect("a realm key set loads");
        TokenVerifier::new(
            TokenVerifierConfig::access_token_profile(
                "https://keycloak.example/realms/registry",
                vec!["registry-api".to_string()],
                vec![Algorithm::RS256, Algorithm::ES256],
                vec!["at+jwt".to_string()],
            ),
            Arc::new(JwksFetcher::new_static(keys, jwks_test_config())),
        )
    }

    #[tokio::test]
    async fn a_header_the_named_key_cannot_serve_is_a_token_fault() {
        let verifier = keycloak_realm_verifier();
        let claims = json!({
            "iss": "https://keycloak.example/realms/registry",
            "aud": "registry-api",
            "sub": "subject-1",
            "exp": 4_102_444_800_i64,
        });
        for (reason, alg, kid) in [
            (
                "an ES256 header naming the RSA signing key",
                "ES256",
                KEYCLOAK_SIG_KID,
            ),
            (
                "an RS256 header naming the RSA-OAEP encryption key",
                "RS256",
                KEYCLOAK_ENC_KID,
            ),
        ] {
            let header = json!({"alg": alg, "typ": "at+jwt", "kid": kid});
            let token = unsigned_token(header, claims.clone());
            let error = verifier.verify(&token).await.expect_err(reason);
            assert_eq!(
                error.failed_check(),
                FailedCheck::TokenAlgorithm,
                "{reason}: {error:?}"
            );
            assert!(!error.is_key_source_unavailable(), "{reason}");
        }

        let header = json!({"alg": "RS256", "typ": "at+jwt", "kid": KEYCLOAK_SIG_KID});
        let error = verifier
            .verify(&unsigned_token(header, claims))
            .await
            .expect_err("an unsigned token is refused");
        assert!(
            matches!(error, OidcError::SignatureInvalid),
            "the signing key reaches the signature check: {error:?}"
        );
    }

    fn signed_hs256_value(kid: &str, claims: &Value, secret: &[u8]) -> String {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(kid.to_string());
        header.typ = Some("at+jwt".to_string());
        encode(&header, claims, &EncodingKey::from_secret(secret)).expect("sign HS256 test token")
    }

    #[tokio::test]
    async fn a_missing_or_malformed_claim_names_the_check_it_failed() {
        let secret = b"registry-platform-oidc-claim-check-secret";
        let verifier = hs256_test_verifier(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            Vec::new(),
            "kid",
            secret,
        )
        .await;
        let base = json!({
            "iss": "https://issuer.example",
            "aud": "registry-api",
            "sub": "subject-1",
            "exp": 4_102_444_800_i64,
        });
        let without = |name: &str| {
            let mut claims = base.clone();
            claims
                .as_object_mut()
                .expect("claims are an object")
                .remove(name);
            claims
        };
        let with = |name: &str, value: Value| {
            let mut claims = base.clone();
            claims[name] = value;
            claims
        };
        verifier
            .verify(&signed_hs256_value("kid", &base, secret))
            .await
            .expect("the base token verifies");

        for (reason, claims, expected) in [
            ("no aud", without("aud"), FailedCheck::TokenAudience),
            ("no iss", without("iss"), FailedCheck::TokenIssuer),
            ("no exp", without("exp"), FailedCheck::TokenTime),
            (
                "a string exp",
                with("exp", json!("soon")),
                FailedCheck::TokenTime,
            ),
            (
                "a fractional exp",
                with("exp", json!(4_102_444_800.5_f64)),
                FailedCheck::TokenTime,
            ),
            (
                "a negative exp",
                with("exp", json!(-1)),
                FailedCheck::TokenTime,
            ),
            (
                "a string nbf",
                with("nbf", json!("now")),
                FailedCheck::TokenTime,
            ),
            (
                "a negative nbf",
                with("nbf", json!(-1)),
                FailedCheck::TokenTime,
            ),
            (
                "a string iat",
                with("iat", json!("now")),
                FailedCheck::TokenTime,
            ),
            (
                "a numeric sub",
                with("sub", json!(7)),
                FailedCheck::CredentialMalformed,
            ),
        ] {
            let token = signed_hs256_value("kid", &claims, secret);
            let error = verifier.verify(&token).await.expect_err(reason);
            assert_eq!(error.failed_check(), expected, "{reason}: {error:?}");
        }
    }

    fn verifier_for_header_tests() -> TokenVerifier {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["registry-api".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: vec!["JWT".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "scope".to_string(),
                scope_separator: ' ',
                scope_map: None,
                allowed_clients: Vec::new(),
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        )
    }

    #[test]
    fn oidc_allowed_clients_matches_azp_then_client_id_never_sub() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["aud".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: vec!["JWT".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "scope".to_string(),
                scope_separator: ' ',
                scope_map: None,
                allowed_clients: vec!["client-a".to_string()],
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        );
        let base_claims = Claims {
            sub: Some("client-a".to_string()),
            iss: None,
            aud: None,
            exp: None,
            iat: None,
            nbf: None,
            azp: None,
            client_id: None,
            extra: Map::new(),
        };
        assert!(matches!(
            verifier.match_client(&base_claims),
            Err(OidcError::ClientNotAllowed)
        ));
        let claims = Claims {
            client_id: Some("client-a".to_string()),
            ..base_claims.clone()
        };
        assert_eq!(
            verifier.match_client(&claims).unwrap(),
            Some("client_id:client-a".to_string())
        );
        let claims = Claims {
            azp: Some("client-b".to_string()),
            client_id: Some("client-a".to_string()),
            ..base_claims.clone()
        };
        assert!(matches!(
            verifier.match_client(&claims),
            Err(OidcError::ClientNotAllowed)
        ));
        let claims = Claims {
            azp: Some("client-a".to_string()),
            client_id: Some("client-b".to_string()),
            ..base_claims
        };
        assert_eq!(
            verifier.match_client(&claims).unwrap(),
            Some("azp:client-a".to_string())
        );
    }

    fn assertion_issuer_verifier(
        assertion_issuers: BTreeMap<String, Vec<String>>,
    ) -> TokenVerifier {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["aud".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: vec!["at+jwt".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "scope".to_string(),
                scope_separator: ' ',
                scope_map: None,
                allowed_clients: vec!["portal-exchange".to_string(), "task-agent".to_string()],
                assertion_issuers,
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        )
    }

    fn exchanged_claims(client: &str, assertion_issuer: Option<&str>) -> Claims {
        let mut extra = Map::new();
        if let Some(issuer) = assertion_issuer {
            extra.insert(ASSERTION_ISSUER_CLAIM.to_string(), json!(issuer));
        }
        Claims {
            sub: Some("agent-one".to_string()),
            iss: Some("https://issuer.example".to_string()),
            aud: None,
            exp: None,
            iat: None,
            nbf: None,
            azp: Some(client.to_string()),
            client_id: None,
            extra,
        }
    }

    fn seed_demo_assertion_issuers() -> BTreeMap<String, Vec<String>> {
        BTreeMap::from([
            (
                "portal-exchange".to_string(),
                vec!["http://127.0.0.1:4494".to_string()],
            ),
            (
                "task-agent".to_string(),
                vec!["https://casework.example.test".to_string()],
            ),
        ])
    }

    #[test]
    fn unconfigured_assertion_issuers_refuse_exchanged_tokens() {
        let verifier = assertion_issuer_verifier(BTreeMap::new());
        let claims = exchanged_claims("portal-exchange", Some("https://casework.example.test"));
        assert!(matches!(
            verifier.enforce_assertion_issuer(&claims),
            Err(OidcError::AssertionIssuerNotAllowed)
        ));
    }

    #[test]
    fn each_client_exchanges_only_its_own_assertion_authority() {
        let verifier = assertion_issuer_verifier(seed_demo_assertion_issuers());
        for (client, issuer) in [
            ("portal-exchange", "http://127.0.0.1:4494"),
            ("task-agent", "https://casework.example.test"),
        ] {
            assert!(
                verifier
                    .enforce_assertion_issuer(&exchanged_claims(client, Some(issuer)))
                    .is_ok(),
                "{client} exchanges its own authority"
            );
        }
        for (client, issuer) in [
            ("portal-exchange", "https://casework.example.test"),
            ("task-agent", "http://127.0.0.1:4494"),
        ] {
            assert!(
                matches!(
                    verifier.enforce_assertion_issuer(&exchanged_claims(client, Some(issuer))),
                    Err(OidcError::AssertionIssuerNotAllowed)
                ),
                "{client} is refused the crossed authority"
            );
        }
    }

    #[test]
    fn standing_client_credentials_tokens_carry_no_assertion_issuer() {
        let verifier = assertion_issuer_verifier(seed_demo_assertion_issuers());
        assert!(verifier
            .enforce_assertion_issuer(&exchanged_claims("task-agent", None))
            .is_ok());
        assert!(verifier
            .enforce_assertion_issuer(&exchanged_claims("unlisted-client", None))
            .is_ok());
    }

    #[test]
    fn unlisted_or_unidentified_clients_may_present_no_exchanged_token() {
        let verifier = assertion_issuer_verifier(seed_demo_assertion_issuers());
        assert!(matches!(
            verifier.enforce_assertion_issuer(&exchanged_claims(
                "unlisted-client",
                Some("http://127.0.0.1:4494")
            )),
            Err(OidcError::AssertionIssuerNotAllowed)
        ));
        let anonymous = Claims {
            azp: None,
            client_id: None,
            ..exchanged_claims("portal-exchange", Some("http://127.0.0.1:4494"))
        };
        assert!(matches!(
            verifier.enforce_assertion_issuer(&anonymous),
            Err(OidcError::AssertionIssuerNotAllowed)
        ));
    }

    #[test]
    fn a_non_string_assertion_issuer_claim_is_refused() {
        let verifier = assertion_issuer_verifier(seed_demo_assertion_issuers());
        let mut claims = exchanged_claims("portal-exchange", None);
        claims.extra.insert(
            ASSERTION_ISSUER_CLAIM.to_string(),
            json!(["http://127.0.0.1:4494"]),
        );
        assert!(matches!(
            verifier.enforce_assertion_issuer(&claims),
            Err(OidcError::AssertionIssuerNotAllowed)
        ));
    }

    #[test]
    fn client_id_identifies_the_exchanging_client_without_azp() {
        let verifier = assertion_issuer_verifier(seed_demo_assertion_issuers());
        let claims = Claims {
            azp: None,
            client_id: Some("portal-exchange".to_string()),
            ..exchanged_claims("portal-exchange", Some("http://127.0.0.1:4494"))
        };
        assert!(verifier.enforce_assertion_issuer(&claims).is_ok());
    }

    #[test]
    fn reserved_client_id_scope_claim_can_be_mapped() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["aud".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: vec!["JWT".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "client_id".to_string(),
                scope_separator: ' ',
                scope_map: Some(HashMap::from([(
                    "registry-lab-api".to_string(),
                    vec!["social_protection_registry:rows".to_string()],
                )])),
                allowed_clients: Vec::new(),
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        );
        let claims = Claims {
            sub: Some("machine-user".to_string()),
            iss: None,
            aud: None,
            exp: None,
            iat: None,
            nbf: None,
            azp: None,
            client_id: Some("registry-lab-api".to_string()),
            extra: Map::new(),
        };
        assert_eq!(
            verifier.scopes(&claims).expect("valid permission claim"),
            vec!["social_protection_registry:rows".to_string()]
        );
    }

    #[test]
    fn reserved_audience_scope_claim_can_be_mapped() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["registry-lab-api".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: vec!["JWT".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "aud".to_string(),
                scope_separator: ' ',
                scope_map: Some(HashMap::from([(
                    "registry-lab-api".to_string(),
                    vec!["social_protection_registry:rows".to_string()],
                )])),
                allowed_clients: Vec::new(),
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        );
        let claims = Claims {
            sub: Some("machine-user".to_string()),
            iss: None,
            aud: Some(Audience::Many(vec![
                "registry-lab-api".to_string(),
                "other-audience".to_string(),
            ])),
            exp: None,
            iat: None,
            nbf: None,
            azp: None,
            client_id: None,
            extra: Map::new(),
        };
        assert_eq!(
            verifier.scopes(&claims).expect("valid permission claim"),
            vec!["social_protection_registry:rows".to_string()]
        );
    }

    #[test]
    fn unmapped_reserved_scope_claim_values_do_not_grant_scopes() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let cases = vec![
            (
                "sub",
                Claims {
                    sub: Some("machine-user".to_string()),
                    iss: None,
                    aud: None,
                    exp: None,
                    iat: None,
                    nbf: None,
                    azp: None,
                    client_id: None,
                    extra: Map::new(),
                },
            ),
            (
                "client_id",
                Claims {
                    sub: None,
                    iss: None,
                    aud: None,
                    exp: None,
                    iat: None,
                    nbf: None,
                    azp: None,
                    client_id: Some("registry-lab-api".to_string()),
                    extra: Map::new(),
                },
            ),
            (
                "azp",
                Claims {
                    sub: None,
                    iss: None,
                    aud: None,
                    exp: None,
                    iat: None,
                    nbf: None,
                    azp: Some("registry-lab-api".to_string()),
                    client_id: None,
                    extra: Map::new(),
                },
            ),
            (
                "aud",
                Claims {
                    sub: None,
                    iss: None,
                    aud: Some(Audience::One("registry-lab-api".to_string())),
                    exp: None,
                    iat: None,
                    nbf: None,
                    azp: None,
                    client_id: None,
                    extra: Map::new(),
                },
            ),
        ];

        for (scope_claim, claims) in cases {
            let verifier = TokenVerifier::new(
                TokenVerifierConfig {
                    issuer: "https://issuer.example".to_string(),
                    audiences: vec!["registry-lab-api".to_string()],
                    allowed_algorithms: vec![Algorithm::EdDSA],
                    allowed_typ: vec!["JWT".to_string()],
                    allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                    allowed_userinfo_typ: vec!["JWT".to_string()],
                    userinfo_requires_exp: true,
                    scope_claim: scope_claim.to_string(),
                    scope_separator: ' ',
                    scope_map: Some(HashMap::from([(
                        "mapped-machine".to_string(),
                        vec!["social_protection_registry:rows".to_string()],
                    )])),
                    allowed_clients: Vec::new(),
                    assertion_issuers: BTreeMap::new(),
                    denied_kids: HashSet::new(),
                    max_token_lifetime: None,
                    leeway: Duration::from_secs(60),
                },
                Arc::clone(&fetcher),
            );

            assert!(
                verifier
                    .scopes(&claims)
                    .expect("valid permission claim")
                    .is_empty(),
                "{scope_claim} should require an explicit scope_map entry"
            );
        }
    }

    #[test]
    fn reserved_scope_claim_values_without_scope_map_do_not_grant_scopes() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["registry-lab-api".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: vec!["JWT".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "client_id".to_string(),
                scope_separator: ' ',
                scope_map: None,
                allowed_clients: Vec::new(),
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        );
        let claims = Claims {
            sub: None,
            iss: None,
            aud: None,
            exp: None,
            iat: None,
            nbf: None,
            azp: None,
            client_id: Some("social_protection_registry:rows".to_string()),
            extra: Map::new(),
        };

        assert!(verifier
            .scopes(&claims)
            .expect("valid permission claim")
            .is_empty());
    }

    #[test]
    fn unmapped_custom_scope_claim_values_still_pass_through() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["registry-lab-api".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: vec!["JWT".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "permissions".to_string(),
                scope_separator: ' ',
                scope_map: Some(HashMap::from([(
                    "registry:write".to_string(),
                    vec!["registry:writer".to_string()],
                )])),
                allowed_clients: Vec::new(),
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        );
        let mut extra = Map::new();
        extra.insert(
            "permissions".to_string(),
            Value::String("registry:read".to_string()),
        );
        let claims = Claims {
            sub: Some("machine-user".to_string()),
            iss: None,
            aud: Some(Audience::One("registry-lab-api".to_string())),
            exp: None,
            iat: None,
            nbf: None,
            azp: None,
            client_id: None,
            extra,
        };

        assert_eq!(
            verifier.scopes(&claims).expect("valid permission claim"),
            vec!["registry:read".to_string()]
        );
    }

    #[test]
    fn object_scope_claim_is_refused() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["registry-lab-api".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: vec!["JWT".to_string()],
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "realm_access".to_string(),
                scope_separator: ' ',
                scope_map: Some(HashMap::from([(
                    "admin:write".to_string(),
                    vec!["registry:admin".to_string()],
                )])),
                allowed_clients: Vec::new(),
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        );
        let mut extra = Map::new();
        extra.insert(
            "realm_access".to_string(),
            json!({
                "admin:write": false,
                "registry:read": true
            }),
        );
        let claims = Claims {
            sub: Some("machine-user".to_string()),
            iss: None,
            aud: Some(Audience::One("registry-lab-api".to_string())),
            exp: None,
            iat: None,
            nbf: None,
            azp: None,
            client_id: None,
            extra,
        };

        assert!(matches!(
            verifier.scopes(&claims),
            Err(OidcError::InvalidToken)
        ));
    }

    #[tokio::test]
    async fn oidc_rejects_unsigned_or_disallowed_algorithm() {
        let verifier = verifier_for_header_tests();
        let token = unsigned_token(
            json!({ "alg": "none", "typ": "JWT", "kid": "kid" }),
            json!({ "iss": "https://issuer.example", "aud": "registry-api", "exp": 4_102_444_800_i64 }),
        );

        assert!(matches!(
            verifier.verify(&token).await,
            Err(OidcError::AlgorithmNotAllowed | OidcError::MalformedToken)
        ));
    }

    #[tokio::test]
    async fn oidc_rejects_bad_typ_before_jwks_lookup() {
        let verifier = verifier_for_header_tests();
        let token = unsigned_token(
            json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": "kid" }),
            json!({ "iss": "https://issuer.example", "aud": "registry-api", "exp": 4_102_444_800_i64 }),
        );

        assert!(matches!(
            verifier.verify(&token).await,
            Err(OidcError::TokenTypeNotAllowed)
        ));
    }

    #[tokio::test]
    async fn oidc_rejects_missing_access_typ_before_jwks_lookup() {
        let verifier = verifier_for_header_tests();
        let token = unsigned_token(
            json!({ "alg": "EdDSA", "kid": "kid" }),
            json!({ "iss": "https://issuer.example", "aud": "registry-api", "exp": 4_102_444_800_i64 }),
        );

        assert!(matches!(
            verifier.verify(&token).await,
            Err(OidcError::TokenTypeNotAllowed)
        ));
    }

    #[tokio::test]
    async fn access_token_verifier_refuses_a_txn_token() {
        use crate::call_context::{
            access_token_hash, CallContextVerifier, CALL_CONTEXT_TOKEN_TYPE,
        };
        use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm};

        let mut signing_key =
            generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("generate ES256 key");
        signing_key.kid = Some("ctx-sep-k1".to_owned());
        let jwks_bytes =
            serde_json::to_vec(&json!({ "keys": [signing_key.public()] })).expect("jwks bytes");
        let parsed_jwks = parse_static_jwks(&jwks_bytes).expect("parse static JWKS");

        let future_exp = chrono::Utc::now().timestamp() + 45;
        let future_iat = future_exp - 45;
        let synthetic_bearer = "synthetic.bearer.for.separation";
        let trust_domain = "https://service.example";
        let issuer = "https://issuer.example";
        let audience = "https://breg.example/api";

        let sign_jws = |typ: &str, payload: &Value| {
            let header =
                serde_json::to_vec(&json!({ "alg": "ES256", "typ": typ, "kid": "ctx-sep-k1" }))
                    .expect("header bytes");
            let signing_input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(header),
                URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload bytes"))
            );
            let signature = sign(signing_input.as_bytes(), &signing_key).expect("sign txn token");
            format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
        };

        let assert_token_type_refused = |label: &str, err: OidcError| {
            assert!(
                matches!(err, OidcError::TokenTypeNotAllowed),
                "case `{label}` expected TokenTypeNotAllowed, got {err:?}"
            );
            assert_eq!(err.failed_check(), FailedCheck::TokenType, "case `{label}`");
        };

        let standard_payload = json!({
            "txn": "call-sep-01",
            "sub": "synthetic-person-01",
            "aud": trust_domain,
            "iat": future_iat,
            "exp": future_exp,
            "ath": access_token_hash(synthetic_bearer),
            "scope": "submit-form",
            "req_wl": "permits-portal",
            "tctx": {
                "audience": audience,
                "declarationDigest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            },
            "rctx": {
                "callerKind": "person",
                "via": "page",
                "signIn": "citizen",
                "signInIssuer": issuer
            }
        });
        let standard_txn = sign_jws(CALL_CONTEXT_TOKEN_TYPE, &standard_payload);

        // Confirm the standard Txn-Token verifies through CallContextVerifier.
        CallContextVerifier::from_jwks_bytes(trust_domain, &jwks_bytes)
            .expect("call context verifier")
            .verify_token_at(&standard_txn, audience, synthetic_bearer, future_iat + 10)
            .expect("standard Txn-Token verifies as call context");

        // Worst-case variants carrying a matching iss and aud signed by the same ES256 key.
        let mut with_iss_payload = standard_payload;
        with_iss_payload["iss"] = json!(issuer);
        with_iss_payload["aud"] = json!(audience);
        let with_iss_txn = sign_jws(CALL_CONTEXT_TOKEN_TYPE, &with_iss_payload);
        let tokens = [
            ("standard txntoken+jwt", standard_txn.as_str()),
            ("txntoken+jwt with matching iss/aud", with_iss_txn.as_str()),
            (
                "uppercase TXNTOKEN+JWT",
                &sign_jws("TXNTOKEN+JWT", &with_iss_payload),
            ),
            (
                "application/txntoken+jwt",
                &sign_jws("application/txntoken+jwt", &with_iss_payload),
            ),
        ];

        for (profile, allowed_typ) in [
            ("at+jwt", access_token_typ_set("at+jwt")),
            ("JWT", vec!["JWT".to_owned()]),
            (
                "misconfigured txntoken+jwt",
                vec![
                    "txntoken+jwt".to_owned(),
                    "application/txntoken+jwt".to_owned(),
                ],
            ),
        ] {
            let fetcher = Arc::new(JwksFetcher::new_static(
                parsed_jwks.clone(),
                JwksFetcherConfig::defaults(),
            ));
            let access_verifier = TokenVerifier::new(
                TokenVerifierConfig::access_token_profile(
                    issuer,
                    vec![audience.to_owned(), trust_domain.to_owned()],
                    vec![Algorithm::ES256],
                    allowed_typ,
                ),
                fetcher,
            );

            for (case, token) in tokens {
                let label = format!("{profile} / {case}");
                assert_token_type_refused(
                    &format!("access {label}"),
                    access_verifier.verify(token).await.expect_err("refused"),
                );
                assert_token_type_refused(
                    &format!("id_token {label}"),
                    access_verifier
                        .verify_related_token(token)
                        .await
                        .expect_err("refused"),
                );
            }

            let issuer_set = IssuerSet::new(
                vec![IssuerEntry::new(
                    "primary",
                    access_verifier,
                    DeclaredKinds::None,
                )],
                ClaimNames::default(),
            )
            .expect("issuer set");
            assert!(matches!(
                issuer_set
                    .verify(&standard_txn)
                    .await
                    .expect_err("refused")
                    .error,
                OidcError::IssuerNotConfigured
            ));
            assert_token_type_refused(
                &format!("issuer_set {profile}"),
                issuer_set
                    .verify(&with_iss_txn)
                    .await
                    .expect_err("refused")
                    .error,
            );
        }
    }

    #[tokio::test]
    async fn oidc_empty_access_typ_allow_list_rejects_missing_and_present_typ() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig {
                issuer: "https://issuer.example".to_string(),
                audiences: vec!["registry-api".to_string()],
                allowed_algorithms: vec![Algorithm::EdDSA],
                allowed_typ: Vec::new(),
                allowed_id_typ: vec!["JWT".to_string(), "id_token".to_string()],
                allowed_userinfo_typ: vec!["JWT".to_string()],
                userinfo_requires_exp: true,
                scope_claim: "scope".to_string(),
                scope_separator: ' ',
                scope_map: None,
                allowed_clients: Vec::new(),
                assertion_issuers: BTreeMap::new(),
                denied_kids: HashSet::new(),
                max_token_lifetime: None,
                leeway: Duration::from_secs(60),
            },
            fetcher,
        );
        let missing_typ = unsigned_token(
            json!({ "alg": "EdDSA" }),
            json!({ "iss": "https://issuer.example", "aud": "registry-api", "exp": 4_102_444_800_i64 }),
        );
        let present_typ = unsigned_token(
            json!({ "alg": "EdDSA", "typ": "JWT", "kid": "kid" }),
            json!({ "iss": "https://issuer.example", "aud": "registry-api", "exp": 4_102_444_800_i64 }),
        );

        assert!(matches!(
            verifier.verify(&missing_typ).await,
            Err(OidcError::TokenTypeNotAllowed)
        ));
        assert!(matches!(
            verifier.verify(&present_typ).await,
            Err(OidcError::TokenTypeNotAllowed)
        ));
    }

    #[tokio::test]
    async fn oidc_rejects_missing_kid_before_jwks_lookup() {
        let verifier = verifier_for_header_tests();
        let token = unsigned_token(
            json!({ "alg": "EdDSA", "typ": "JWT" }),
            json!({ "iss": "https://issuer.example", "aud": "registry-api", "exp": 4_102_444_800_i64 }),
        );

        assert!(matches!(
            verifier.verify(&token).await,
            Err(OidcError::MissingKid)
        ));
    }

    #[tokio::test]
    async fn oidc_rejects_denied_kid_before_jwks_lookup() {
        let fetcher = Arc::new(JwksFetcher::new(
            "http://127.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig::access_token_profile(
                "https://issuer.example",
                vec!["registry-api".to_string()],
                vec![Algorithm::EdDSA],
                vec!["JWT".to_string()],
            )
            .with_denied_kids(HashSet::from(["denied-kid".to_string()])),
            fetcher,
        );
        let token = unsigned_token(
            json!({ "alg": "EdDSA", "typ": "JWT", "kid": "denied-kid" }),
            json!({ "iss": "https://issuer.example", "aud": "registry-api", "exp": 4_102_444_800_i64 }),
        );

        assert!(matches!(
            verifier.verify(&token).await,
            Err(OidcError::UnknownKid)
        ));
    }

    #[tokio::test]
    async fn selected_permission_claim_rejects_malformed_values_without_fallback() {
        let secret = b"synthetic-permission-claim-test-secret";
        let fetcher = Arc::new(JwksFetcher::new_static(
            serde_json::from_value(jwks_with_oct_key("kid", secret)).expect("static JWKS"),
            jwks_test_config(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig::access_token_profile(
                "https://issuer.example",
                vec!["registry-api".to_string()],
                vec![Algorithm::HS256],
                vec!["at+jwt".to_string()],
            )
            .with_scope_claim("permissions"),
            fetcher,
        );
        for permissions in [
            json!(["record:read", 7]),
            json!([null, "record:read"]),
            json!({"record:read": true}),
            json!(true),
            json!(42),
            json!(null),
        ] {
            let mut claims = test_claims(
                Some("https://issuer.example"),
                Some("registry-api"),
                Some("actor"),
            );
            claims.extra.insert("permissions".to_string(), permissions);
            claims
                .extra
                .insert("scope".to_string(), json!("record:read"));
            // Preserve the selected claim's explicit null; the generic test
            // signer omits nulls to represent absent registered claims. A
            // null `nbf` is itself a malformed time claim, so it is omitted
            // here and the refusal comes from the selected claim.
            let mut claims = serde_json::to_value(claims).expect("claims serialize");
            if let Value::Object(map) = &mut claims {
                map.retain(|name, value| name == "permissions" || !value.is_null());
            }
            let mut header = Header::new(Algorithm::HS256);
            header.kid = Some("kid".to_string());
            header.typ = Some("at+jwt".to_string());
            let token = encode(&header, &claims, &EncodingKey::from_secret(secret))
                .expect("sign synthetic malformed claims");
            let result = verifier.verify(&token).await;
            assert!(matches!(result, Err(OidcError::InvalidToken)), "{result:?}");
        }
        for (permissions, expected) in [
            (
                Some(json!("record:read record:write")),
                vec!["record:read", "record:write"],
            ),
            (
                Some(json!(["record:read", "record:write"])),
                vec!["record:read", "record:write"],
            ),
            (None, vec![]),
        ] {
            let mut claims = test_claims(
                Some("https://issuer.example"),
                Some("registry-api"),
                Some("actor"),
            );
            if let Some(permissions) = permissions {
                claims.extra.insert("permissions".to_string(), permissions);
            }
            claims
                .extra
                .insert("scope".to_string(), json!("unselected:scope"));
            claims
                .extra
                .insert("roles".to_string(), json!(["unselected:role"]));
            let token = signed_hs256_token("kid", claims, secret, Some("at+jwt"));
            assert_eq!(
                verifier
                    .verify(&token)
                    .await
                    .expect("valid selected claim")
                    .scopes,
                expected
            );
        }
    }

    #[tokio::test]
    async fn oidc_max_token_lifetime_rejects_missing_or_invalid_time_bounds() {
        let secret = b"registry-platform-oidc-lifetime-secret";
        let document = Arc::new(RwLock::new(jwks_with_oct_key("kid", secret)));
        let jwks_uri = serve_jwks(document, Arc::new(AtomicUsize::new(0))).await;
        let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        ));
        let verifier = TokenVerifier::new(
            TokenVerifierConfig::access_token_profile(
                "https://issuer.example",
                vec!["registry-api".to_string()],
                vec![Algorithm::HS256],
                vec!["at+jwt".to_string()],
            )
            .with_leeway(Duration::from_secs(60))
            .with_max_token_lifetime(Some(Duration::from_secs(300))),
            fetcher,
        );
        let valid_exp = 4_102_444_800_i64;

        let mut valid_claims = test_claims(
            Some("https://issuer.example"),
            Some("registry-api"),
            Some("subject-1"),
        );
        valid_claims.iat = Some(valid_exp - 300);
        valid_claims.exp = Some(valid_exp);
        let valid = signed_hs256_token("kid", valid_claims, secret, Some("at+jwt"));
        verifier
            .verify(&valid)
            .await
            .expect("token at the configured lifetime boundary verifies");

        let mut missing_iat_claims = test_claims(
            Some("https://issuer.example"),
            Some("registry-api"),
            Some("subject-1"),
        );
        missing_iat_claims.exp = Some(valid_exp);
        let missing_iat = signed_hs256_token("kid", missing_iat_claims, secret, Some("at+jwt"));
        let error = verifier
            .verify(&missing_iat)
            .await
            .expect_err("invalid time bounds are refused");
        assert_eq!(error.failed_check(), FailedCheck::TokenTime);

        let mut missing_exp_claims = test_claims(
            Some("https://issuer.example"),
            Some("registry-api"),
            Some("subject-1"),
        );
        missing_exp_claims.iat = Some(valid_exp - 300);
        missing_exp_claims.exp = None;
        let missing_exp = signed_hs256_token("kid", missing_exp_claims, secret, Some("at+jwt"));
        let error = verifier
            .verify(&missing_exp)
            .await
            .expect_err("invalid time bounds are refused");
        assert_eq!(error.failed_check(), FailedCheck::TokenTime);

        let mut non_positive_claims = test_claims(
            Some("https://issuer.example"),
            Some("registry-api"),
            Some("subject-1"),
        );
        non_positive_claims.iat = Some(valid_exp);
        non_positive_claims.exp = Some(valid_exp);
        let non_positive = signed_hs256_token("kid", non_positive_claims, secret, Some("at+jwt"));
        let error = verifier
            .verify(&non_positive)
            .await
            .expect_err("invalid time bounds are refused");
        assert_eq!(error.failed_check(), FailedCheck::TokenTime);

        let mut overlong_claims = test_claims(
            Some("https://issuer.example"),
            Some("registry-api"),
            Some("subject-1"),
        );
        overlong_claims.iat = Some(valid_exp - 301);
        overlong_claims.exp = Some(valid_exp);
        let overlong = signed_hs256_token("kid", overlong_claims, secret, Some("at+jwt"));
        let error = verifier
            .verify(&overlong)
            .await
            .expect_err("invalid time bounds are refused");
        assert_eq!(error.failed_check(), FailedCheck::TokenTime);
    }

    fn test_claims(issuer: Option<&str>, audience: Option<&str>, subject: Option<&str>) -> Claims {
        Claims {
            sub: subject.map(ToOwned::to_owned),
            iss: issuer.map(ToOwned::to_owned),
            aud: audience.map(|aud| Audience::One(aud.to_string())),
            exp: Some(4_102_444_800_i64),
            iat: None,
            nbf: None,
            azp: Some("citizen-client".to_string()),
            client_id: None,
            extra: Map::new(),
        }
    }

    #[tokio::test]
    async fn oidc_userinfo_jwt_requires_issuer_audience_and_matching_subject() {
        let secret = b"registry-platform-oidc-test-secret";
        let verifier = hs256_test_verifier(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            vec!["citizen-client".to_string()],
            "kid",
            secret,
        )
        .await;
        let access = VerifiedToken {
            claims: test_claims(
                Some("https://issuer.example"),
                Some("registry-api"),
                Some("subject-1"),
            ),
            matched_client: Some("azp:citizen-client".to_string()),
            scopes: Vec::new(),
        };
        let accepted_issuers = ["https://issuer.example/userinfo"];
        let accepted_audiences = vec!["citizen-client".to_string()];

        let valid = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example/userinfo"),
                Some("citizen-client"),
                Some("subject-1"),
            ),
            secret,
            Some("JWT"),
        );
        verifier
            .verify_userinfo_jwt_with_claims_policy(
                &valid,
                &access,
                &accepted_issuers,
                &accepted_audiences,
            )
            .await
            .expect("valid signed UserInfo verifies");

        // A signed UserInfo response without a `typ` header verifies: the `typ`
        // header is OPTIONAL for UserInfo JWTs (OpenID Connect Core 1.0). eSignet
        // omits it.
        let missing_typ = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example/userinfo"),
                Some("citizen-client"),
                Some("subject-1"),
            ),
            secret,
            None,
        );
        verifier
            .verify_userinfo_jwt_with_claims_policy(
                &missing_typ,
                &access,
                &accepted_issuers,
                &accepted_audiences,
            )
            .await
            .expect("UserInfo without a typ header verifies");

        // A present-but-disallowed `typ` is still rejected.
        let wrong_typ = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example/userinfo"),
                Some("citizen-client"),
                Some("subject-1"),
            ),
            secret,
            Some("at+jwt"),
        );
        assert!(matches!(
            verifier
                .verify_userinfo_jwt_with_claims_policy(
                    &wrong_typ,
                    &access,
                    &accepted_issuers,
                    &accepted_audiences,
                )
                .await,
            Err(OidcError::TokenTypeNotAllowed)
        ));

        let mut missing_exp_claims = test_claims(
            Some("https://issuer.example/userinfo"),
            Some("citizen-client"),
            Some("subject-1"),
        );
        missing_exp_claims.exp = None;
        let missing_exp = signed_hs256_token("kid", missing_exp_claims, secret, Some("JWT"));
        assert!(matches!(
            verifier
                .verify_userinfo_jwt_with_claims_policy(
                    &missing_exp,
                    &access,
                    &accepted_issuers,
                    &accepted_audiences,
                )
                .await,
            Err(OidcError::InvalidTimeClaims)
        ));

        let missing_issuer = signed_hs256_token(
            "kid",
            test_claims(None, Some("citizen-client"), Some("subject-1")),
            secret,
            Some("JWT"),
        );
        assert!(matches!(
            verifier
                .verify_userinfo_jwt_with_claims_policy(
                    &missing_issuer,
                    &access,
                    &accepted_issuers,
                    &accepted_audiences,
                )
                .await,
            Err(OidcError::IssuerMismatch { .. })
        ));

        let wrong_issuer = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://evil.example"),
                Some("citizen-client"),
                Some("subject-1"),
            ),
            secret,
            Some("JWT"),
        );
        assert!(matches!(
            verifier
                .verify_userinfo_jwt_with_claims_policy(
                    &wrong_issuer,
                    &access,
                    &accepted_issuers,
                    &accepted_audiences,
                )
                .await,
            Err(OidcError::IssuerMismatch { .. })
        ));

        let missing_audience = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example/userinfo"),
                None,
                Some("subject-1"),
            ),
            secret,
            Some("JWT"),
        );
        assert!(matches!(
            verifier
                .verify_userinfo_jwt_with_claims_policy(
                    &missing_audience,
                    &access,
                    &accepted_issuers,
                    &accepted_audiences,
                )
                .await,
            Err(OidcError::AudienceMismatch)
        ));

        let wrong_audience = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example/userinfo"),
                Some("other-client"),
                Some("subject-1"),
            ),
            secret,
            Some("JWT"),
        );
        assert!(matches!(
            verifier
                .verify_userinfo_jwt_with_claims_policy(
                    &wrong_audience,
                    &access,
                    &accepted_issuers,
                    &accepted_audiences,
                )
                .await,
            Err(OidcError::AudienceMismatch)
        ));

        let wrong_subject = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example/userinfo"),
                Some("citizen-client"),
                Some("subject-2"),
            ),
            secret,
            Some("JWT"),
        );
        let error = verifier
            .verify_userinfo_jwt_with_claims_policy(
                &wrong_subject,
                &access,
                &accepted_issuers,
                &accepted_audiences,
            )
            .await
            .expect_err("a UserInfo response about another subject is refused");
        assert!(matches!(error, OidcError::SubjectMismatch), "{error:?}");
        assert_eq!(error.failed_check(), FailedCheck::TokenClaims, "{error:?}");

        let mut access_without_subject = access.clone();
        access_without_subject.claims.sub = None;
        let error = verifier
            .verify_userinfo_jwt_with_claims_policy(
                &valid,
                &access_without_subject,
                &accepted_issuers,
                &accepted_audiences,
            )
            .await
            .expect_err("an access token without a subject matches no UserInfo response");
        assert!(matches!(error, OidcError::SubjectMismatch), "{error:?}");
        assert_eq!(error.failed_check(), FailedCheck::TokenClaims, "{error:?}");
    }

    #[tokio::test]
    async fn oidc_userinfo_default_helper_uses_matched_client_audience() {
        let secret = b"registry-platform-oidc-default-userinfo-secret";
        let verifier = hs256_test_verifier(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            vec!["citizen-client".to_string()],
            "kid",
            secret,
        )
        .await;
        let access = VerifiedToken {
            claims: test_claims(
                Some("https://issuer.example"),
                Some("registry-api"),
                Some("subject-1"),
            ),
            matched_client: Some("azp:citizen-client".to_string()),
            scopes: Vec::new(),
        };

        let client_audience = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example"),
                Some("citizen-client"),
                Some("subject-1"),
            ),
            secret,
            Some("JWT"),
        );
        verifier
            .verify_userinfo_jwt(&client_audience, &access)
            .await
            .expect("client-audience UserInfo JWT verifies");

        let resource_audience = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example"),
                Some("registry-api"),
                Some("subject-1"),
            ),
            secret,
            Some("JWT"),
        );
        assert!(matches!(
            verifier
                .verify_userinfo_jwt(&resource_audience, &access)
                .await,
            Err(OidcError::AudienceMismatch)
        ));

        let access_without_client = VerifiedToken {
            matched_client: None,
            ..access
        };
        assert!(matches!(
            verifier
                .verify_userinfo_jwt(&client_audience, &access_without_client)
                .await,
            Err(OidcError::ClientNotAllowed)
        ));
    }

    #[tokio::test]
    async fn oidc_userinfo_optional_exp_still_rejects_expired_claim_when_present() {
        let secret = b"registry-platform-oidc-test-secret";
        let verifier = hs256_test_verifier_with_userinfo_exp_policy(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            vec!["citizen-client".to_string()],
            "kid",
            secret,
            false,
        )
        .await;
        let access = VerifiedToken {
            claims: test_claims(
                Some("https://issuer.example"),
                Some("registry-api"),
                Some("subject-1"),
            ),
            matched_client: Some("azp:citizen-client".to_string()),
            scopes: Vec::new(),
        };
        let accepted_issuers = ["https://issuer.example/userinfo"];
        let accepted_audiences = vec!["citizen-client".to_string()];

        let mut missing_exp_claims = test_claims(
            Some("https://issuer.example/userinfo"),
            Some("citizen-client"),
            Some("subject-1"),
        );
        missing_exp_claims.exp = None;
        let missing_exp = signed_hs256_token("kid", missing_exp_claims, secret, Some("JWT"));
        verifier
            .verify_userinfo_jwt_with_claims_policy(
                &missing_exp,
                &access,
                &accepted_issuers,
                &accepted_audiences,
            )
            .await
            .expect("optional exp policy accepts missing exp");

        let mut expired_claims = test_claims(
            Some("https://issuer.example/userinfo"),
            Some("citizen-client"),
            Some("subject-1"),
        );
        expired_claims.exp = Some(1);
        let expired = signed_hs256_token("kid", expired_claims, secret, Some("JWT"));
        assert!(matches!(
            verifier
                .verify_userinfo_jwt_with_claims_policy(
                    &expired,
                    &access,
                    &accepted_issuers,
                    &accepted_audiences,
                )
                .await,
            Err(OidcError::TokenExpired)
        ));
    }

    #[tokio::test]
    async fn oidc_related_id_token_rejects_access_token_type_and_uses_client_audience() {
        let secret = b"registry-platform-id-token-test-secret";
        let verifier = hs256_test_verifier(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            vec!["citizen-client".to_string()],
            "kid",
            secret,
        )
        .await;

        let id_token = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example"),
                Some("citizen-client"),
                Some("subject-1"),
            ),
            secret,
            Some("JWT"),
        );
        verifier
            .verify_related_token(&id_token)
            .await
            .expect("ID token audience is the OIDC client");

        let access_typed = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example"),
                Some("citizen-client"),
                Some("subject-1"),
            ),
            secret,
            Some("at+jwt"),
        );
        assert!(matches!(
            verifier.verify_related_token(&access_typed).await,
            Err(OidcError::TokenTypeNotAllowed)
        ));

        let resource_audience = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example"),
                Some("registry-api"),
                Some("subject-1"),
            ),
            secret,
            Some("JWT"),
        );
        assert!(matches!(
            verifier.verify_related_token(&resource_audience).await,
            Err(OidcError::AudienceMismatch)
        ));
    }

    #[tokio::test]
    async fn oidc_related_id_token_allows_missing_typ() {
        // OpenID Connect Core 1.0 makes the ID Token `typ` header OPTIONAL;
        // eSignet (and other IdPs) omit it. A missing `typ` must verify, while a
        // present-but-disallowed `typ` stays rejected (asserted in the test above).
        let secret = b"registry-platform-id-token-missing-typ-secret";
        let verifier = hs256_test_verifier(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            vec!["citizen-client".to_string()],
            "kid",
            secret,
        )
        .await;

        let id_token = signed_hs256_token(
            "kid",
            test_claims(
                Some("https://issuer.example"),
                Some("citizen-client"),
                Some("subject-1"),
            ),
            secret,
            None,
        );
        verifier
            .verify_related_token(&id_token)
            .await
            .expect("ID token without a typ header verifies");
    }

    #[tokio::test]
    async fn oidc_related_id_token_enforces_azp_for_multi_audience_tokens() {
        let secret = b"registry-platform-id-token-azp-test-secret";
        let verifier = hs256_test_verifier(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            vec!["citizen-client".to_string()],
            "kid",
            secret,
        )
        .await;
        let mut claims = test_claims(
            Some("https://issuer.example"),
            Some("citizen-client"),
            Some("subject-1"),
        );
        claims.aud = Some(Audience::Many(vec![
            "citizen-client".to_string(),
            "other-audience".to_string(),
        ]));
        claims.azp = None;
        let missing_azp = signed_hs256_token("kid", claims.clone(), secret, Some("JWT"));
        assert!(matches!(
            verifier.verify_related_token(&missing_azp).await,
            Err(OidcError::ClientNotAllowed)
        ));

        claims.azp = Some("other-audience".to_string());
        let wrong_azp = signed_hs256_token("kid", claims.clone(), secret, Some("JWT"));
        assert!(matches!(
            verifier.verify_related_token(&wrong_azp).await,
            Err(OidcError::ClientNotAllowed)
        ));

        claims.azp = Some("citizen-client".to_string());
        let valid = signed_hs256_token("kid", claims, secret, Some("JWT"));
        verifier
            .verify_related_token(&valid)
            .await
            .expect("azp matching client audience accepts");
    }

    #[tokio::test]
    async fn oidc_related_id_token_rejects_wrong_present_azp_for_single_audience_tokens() {
        let secret = b"registry-platform-id-token-single-aud-azp-test-secret";
        let verifier = hs256_test_verifier(
            "https://issuer.example",
            vec!["registry-api".to_string()],
            vec!["citizen-client".to_string()],
            "kid",
            secret,
        )
        .await;
        let mut claims = test_claims(
            Some("https://issuer.example"),
            Some("citizen-client"),
            Some("subject-1"),
        );
        claims.azp = Some("other-client".to_string());
        let wrong_azp = signed_hs256_token("kid", claims.clone(), secret, Some("JWT"));
        assert!(matches!(
            verifier.verify_related_token(&wrong_azp).await,
            Err(OidcError::ClientNotAllowed)
        ));

        claims.azp = Some("citizen-client".to_string());
        let valid = signed_hs256_token("kid", claims, secret, Some("JWT"));
        verifier
            .verify_related_token(&valid)
            .await
            .expect("single-audience ID token with allowed azp accepts");
    }

    #[test]
    fn issuer_from_untrusted_payload_extracts_issuer_for_diagnostics() {
        let payload = URL_SAFE_NO_PAD.encode(br#"{"iss":"https://actual.example"}"#);
        let token = format!("header.{payload}.signature");

        assert_eq!(
            issuer_from_untrusted_payload(&token).as_deref(),
            Some("https://actual.example")
        );
        assert_eq!(issuer_from_untrusted_payload("not-a-jwt"), None);
    }

    #[tokio::test]
    async fn discovery_validates_jwks_uri_override() {
        let cfg = OidcDiscoveryConfig {
            issuer: "https://issuer.example".to_string(),
            jwks_uri_override: Some("http://127.0.0.1/jwks".to_string()),
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };
        let err = fetch_discovery_with_policy(&cfg, &FetchUrlPolicy::strict())
            .await
            .expect_err("strict policy rejects http override");
        assert!(matches!(
            err,
            OidcError::FetchUrl(FetchUrlError::SchemeDenied { .. })
        ));

        let document = fetch_discovery_with_policy(&cfg, &FetchUrlPolicy::https_or_loopback())
            .await
            .expect("dev policy accepts loopback override");
        assert_eq!(document.issuer, cfg.issuer);
        assert_eq!(document.jwks_uri, "http://127.0.0.1/jwks");
    }

    #[tokio::test]
    async fn discovery_validates_discovery_url_and_returned_jwks_uri() {
        let issuer = serve_discovery("http://10.0.0.1/jwks").await;
        let cfg = OidcDiscoveryConfig {
            issuer,
            jwks_uri_override: None,
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };
        let err = fetch_discovery(&cfg)
            .await
            .expect_err("strict policy rejects loopback discovery URL before fetch");
        assert!(matches!(
            err,
            OidcError::FetchUrl(FetchUrlError::SchemeDenied { .. })
        ));

        let err = fetch_discovery_with_policy(&cfg, &FetchUrlPolicy::https_or_loopback())
            .await
            .expect_err("dev policy rejects returned private jwks_uri");
        assert!(matches!(
            err,
            OidcError::FetchUrl(FetchUrlError::PrivateRangeDenied { .. })
        ));
    }

    #[tokio::test]
    async fn explicit_discovery_transport_preserves_the_canonical_issuer() {
        let canonical_issuer = "https://issuer.example";
        let (transport, jwks_uri) = serve_discovery_document(canonical_issuer).await;
        let cfg = OidcDiscoveryConfig {
            issuer: canonical_issuer.to_owned(),
            jwks_uri_override: None,
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };

        let document =
            fetch_discovery_at_with_policy(&cfg, &transport, &FetchUrlPolicy::https_or_loopback())
                .await
                .expect("distinct discovery transport accepts exact issuer metadata");
        assert_eq!(document.issuer, canonical_issuer);
        assert_eq!(document.jwks_uri, jwks_uri);

        let (mismatched_transport, _) =
            serve_discovery_document("https://other-issuer.example").await;
        assert!(matches!(
            fetch_discovery_at_with_policy(
                &cfg,
                &mismatched_transport,
                &FetchUrlPolicy::https_or_loopback()
            )
            .await,
            Err(OidcError::IssuerMismatch { .. })
        ));
    }

    #[tokio::test]
    async fn explicit_discovery_transport_refuses_a_second_key_source() {
        let cfg = OidcDiscoveryConfig {
            issuer: "https://issuer.example".to_owned(),
            jwks_uri_override: Some("http://127.0.0.1/jwks".to_owned()),
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };
        assert!(matches!(
            fetch_discovery_at_with_policy(
                &cfg,
                "http://127.0.0.1/metadata",
                &FetchUrlPolicy::https_or_loopback()
            )
            .await,
            Err(OidcError::ConflictingEndpointConfiguration)
        ));

        let empty_issuer = OidcDiscoveryConfig {
            issuer: "   ".to_owned(),
            jwks_uri_override: None,
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };
        assert!(matches!(
            fetch_discovery_at_with_policy(
                &empty_issuer,
                "http://127.0.0.1/metadata",
                &FetchUrlPolicy::https_or_loopback()
            )
            .await,
            Err(OidcError::MissingIssuer)
        ));

        let cfg = OidcDiscoveryConfig {
            issuer: "https://issuer.example".to_owned(),
            jwks_uri_override: None,
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };
        assert!(matches!(
            fetch_discovery_at_with_policy(&cfg, "not a URL", &FetchUrlPolicy::https_or_loopback())
                .await,
            Err(OidcError::InvalidUrl)
        ));
    }

    #[tokio::test]
    async fn static_jwks_fetcher_resolves_keys_without_an_endpoint() {
        let jwks =
            serde_json::from_value(jwks_with_kids(&["static-kid"])).expect("static JWKS parses");
        let fetcher = JwksFetcher::new_static(jwks, jwks_test_config());

        assert!(matches!(&fetcher.source, JwksSource::Static(_)));
        fetcher
            .key_for_kid("static-kid")
            .await
            .expect("static key resolves");
        let err = fetcher
            .key_for_kid("missing-kid")
            .await
            .expect_err("unknown static key is denied");
        assert!(matches!(err, OidcError::UnknownKid));
    }

    #[test]
    fn jwks_fetcher_debug_is_value_free_for_http_and_static_sources() {
        const SENTINEL: &str = "JWKS_DEBUG_SENTINEL";

        let http = JwksFetcher::new(
            format!("https://identity.example.test/jwks?credential={SENTINEL}"),
            jwks_test_config(),
        );
        let static_jwks = serde_json::from_value(json!({
            "keys": [{
                "kty": "oct",
                "k": SENTINEL,
                "kid": "symmetric-test-key"
            }]
        }))
        .expect("symmetric test JWKS parses");
        let static_fetcher = JwksFetcher::new_static(static_jwks, jwks_test_config());

        let rendered = format!("{http:?} {static_fetcher:?}");
        assert!(!rendered.contains(SENTINEL));
        assert!(!rendered.contains("identity.example.test"));
        assert!(rendered.contains("source: Http"));
        assert!(rendered.contains("source: Static"));
    }

    #[tokio::test]
    async fn ensure_key_set_fetches_once_and_then_answers_from_cache() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["readiness-kid"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        );

        // A readiness probe repeated every few seconds must not become an
        // outbound request every few seconds: a fresh cache is proof enough.
        for _ in 0..5 {
            fetcher
                .ensure_key_set()
                .await
                .expect("a reachable issuer key set is ready");
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ensure_key_set_reports_an_unreachable_issuer() {
        // Port 1 on the loopback interface refuses, which is the shape of the
        // failure an operator hits: the address resolves and nothing answers.
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            "http://127.0.0.1:1/jwks".to_owned(),
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        );

        let error = fetcher
            .ensure_key_set()
            .await
            .expect_err("an unreachable issuer key set is not ready");
        assert!(matches!(error, OidcError::Transport(_)));
    }

    #[tokio::test]
    async fn ensure_key_set_rejects_a_key_set_with_no_usable_keys() {
        // The document parses and the fetch succeeds, so nothing below this
        // would fail: only the emptiness distinguishes it from a healthy issuer.
        let document = Arc::new(RwLock::new(jwks_with_kids(&[])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        );

        let error = fetcher
            .ensure_key_set()
            .await
            .expect_err("an empty key set verifies nothing");
        assert!(matches!(error, OidcError::EmptyKeySet));
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn ensure_key_set_is_satisfied_by_a_static_key_set_and_names_no_uri() {
        let keys: JwkSet =
            serde_json::from_value(jwks_with_kids(&["static-kid"])).expect("static key set parses");
        let fetcher = JwksFetcher::new_static(keys, jwks_test_config());

        fetcher
            .ensure_key_set()
            .await
            .expect("a static key set is always in hand");
        assert!(fetcher.jwks_uri().is_none());
    }

    /// An expired cache says the keys have not been rechecked, not that they are
    /// wrong. Discarding them because the issuer is briefly unreachable would
    /// reject every request using keys that are sitting in the cache and would
    /// have verified: a short outage at the issuer becomes a total one here.
    #[tokio::test]
    async fn an_unreachable_issuer_does_not_discard_the_key_set_already_held() {
        let outage = Arc::new(AtomicBool::new(false));
        let jwks_uri = serve_jwks_with_outage(
            Arc::new(RwLock::new(jwks_with_kids(&["held-kid"]))),
            Arc::clone(&outage),
        )
        .await;
        let mut config = jwks_test_config();
        config.cache_ttl = Duration::from_millis(50);
        config.outage_tolerance = Duration::from_secs(3600);
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            config,
            FetchUrlPolicy::https_or_loopback(),
        );

        fetcher
            .key_for_kid("held-kid")
            .await
            .expect("the key set is retrievable to begin with");
        assert_eq!(fetcher.outage_duration().await, None);

        outage.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(120)).await;

        fetcher
            .key_for_kid("held-kid")
            .await
            .expect("a key already held still verifies while the issuer is unreachable");
        assert!(
            fetcher.outage_duration().await.is_some(),
            "the deployment can say it is running on a key set it cannot confirm"
        );
        fetcher
            .ensure_key_set()
            .await
            .expect("readiness reports what the verification path actually does");

        outage.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(60)).await;
        fetcher
            .key_for_kid("held-kid")
            .await
            .expect("the issuer is reachable again");
        assert_eq!(
            fetcher.outage_duration().await,
            None,
            "a reachable issuer ends the outage"
        );
    }

    /// The allowance is bounded because it is also the window in which a key the
    /// issuer has withdrawn stays trusted here. Left open-ended, anyone able to
    /// keep the issuer unreachable could hold that window open.
    #[tokio::test]
    async fn a_key_set_past_its_outage_allowance_is_no_longer_served() {
        let outage = Arc::new(AtomicBool::new(false));
        let jwks_uri = serve_jwks_with_outage(
            Arc::new(RwLock::new(jwks_with_kids(&["expiring-kid"]))),
            Arc::clone(&outage),
        )
        .await;
        let mut config = jwks_test_config();
        config.cache_ttl = Duration::from_millis(20);
        config.outage_tolerance = Duration::from_millis(30);
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            config,
            FetchUrlPolicy::https_or_loopback(),
        );

        fetcher
            .key_for_kid("expiring-kid")
            .await
            .expect("the key set is retrievable to begin with");

        outage.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(200)).await;

        let error = fetcher
            .key_for_kid("expiring-kid")
            .await
            .expect_err("the allowance runs out");
        assert!(matches!(error, OidcError::HttpStatus(503)), "{error:?}");
        assert!(
            fetcher.ensure_key_set().await.is_err(),
            "readiness stops vouching for it at the same moment"
        );
    }

    #[tokio::test]
    async fn jwks_fetcher_caches_keys_until_ttl() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["cached-kid"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        );

        fetcher
            .key_for_kid("cached-kid")
            .await
            .expect("initial lookup fetches key");
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        *document.write().await = jwks_with_kids(&[]);
        fetcher
            .key_for_kid("cached-kid")
            .await
            .expect("cached key is reused while ttl is valid");
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn jwks_fetcher_force_refresh_is_rate_limited_by_cooldown() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["known-kid"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        );

        fetcher
            .key_for_kid("known-kid")
            .await
            .expect("initial lookup fetches key");
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        let err = fetcher
            .key_for_kid("missing-kid-1")
            .await
            .expect_err("fresh unknown kid triggers one forced refresh");
        assert!(matches!(err, OidcError::UnknownKid));
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        let err = fetcher
            .key_for_kid("missing-kid-2")
            .await
            .expect_err("forced refresh cooldown suppresses repeated refreshes");
        assert!(matches!(err, OidcError::UnknownKid));
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn jwks_fetcher_negative_cache_remembers_unknown_kid() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["known-kid"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        );

        fetcher
            .key_for_kid("known-kid")
            .await
            .expect("initial lookup fetches key");
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        let err = fetcher
            .key_for_kid("missing-kid")
            .await
            .expect_err("unknown kid is remembered");
        assert!(matches!(err, OidcError::UnknownKid));
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        let err = fetcher
            .key_for_kid("missing-kid")
            .await
            .expect_err("negative cache answers repeated unknown kid");
        assert!(matches!(err, OidcError::UnknownKid));
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn jwks_fetcher_rejects_overlong_kid_and_bounds_negative_cache() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["known"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        );

        let overlong_kid = "x".repeat(DEFAULT_MAX_KID_BYTES + 1);
        let err = fetcher
            .key_for_kid(&overlong_kid)
            .await
            .expect_err("overlong kid is rejected before fetching");
        assert!(matches!(err, OidcError::KidTooLong));
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        assert!(fetcher.state.read().await.negative.is_empty());

        fetcher
            .key_for_kid("known")
            .await
            .expect("initial lookup fetches key");
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        let now = Instant::now();
        {
            let mut state = fetcher.state.write().await;
            for index in 0..DEFAULT_MAX_NEGATIVE_CACHE_ENTRIES {
                state.negative.insert(format!("miss-{index}"), now);
            }
        }
        fetcher.remember_unknown_kid("overflow").await;

        let state = fetcher.state.read().await;
        assert_eq!(state.negative.len(), DEFAULT_MAX_NEGATIVE_CACHE_ENTRIES);
        assert!(state.negative.contains_key("overflow"));
        let retained_seed_entries = (0..DEFAULT_MAX_NEGATIVE_CACHE_ENTRIES)
            .filter(|index| state.negative.contains_key(&format!("miss-{index}")))
            .count();
        assert_eq!(
            retained_seed_entries,
            DEFAULT_MAX_NEGATIVE_CACHE_ENTRIES - 1
        );
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn jwks_fetcher_singleflights_concurrent_cold_refresh() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["cold-kid"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        ));

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let fetcher = Arc::clone(&fetcher);
            tasks.push(tokio::spawn(async move {
                fetcher
                    .key_for_kid("cold-kid")
                    .await
                    .expect("concurrent lookup gets key");
            }));
        }

        for task in tasks {
            task.await.expect("lookup task joins");
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn jwks_fetcher_singleflights_concurrent_stale_refresh() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["stale-kid"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let mut config = jwks_test_config();
        config.cache_ttl = Duration::from_millis(500);
        let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            config,
            FetchUrlPolicy::https_or_loopback(),
        ));

        fetcher
            .key_for_kid("stale-kid")
            .await
            .expect("initial lookup fetches key");
        assert_eq!(requests.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(600)).await;

        let mut tasks = Vec::new();
        for _ in 0..16 {
            let fetcher = Arc::clone(&fetcher);
            tasks.push(tokio::spawn(async move {
                fetcher
                    .key_for_kid("stale-kid")
                    .await
                    .expect("concurrent stale lookup gets key");
            }));
        }

        for task in tasks {
            task.await.expect("lookup task joins");
        }
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn jwks_fetcher_forced_refresh_loads_rotated_key() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["old-kid"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            jwks_test_config(),
            FetchUrlPolicy::https_or_loopback(),
        );

        fetcher
            .key_for_kid("old-kid")
            .await
            .expect("initial lookup fetches key");
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        *document.write().await = jwks_with_kids(&["rotated"]);
        fetcher
            .key_for_kid("rotated")
            .await
            .expect("fresh unknown kid forces refresh for key rotation");
        assert_eq!(requests.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn jwks_fetcher_retries_negative_kid_after_refresh_cooldown() {
        let document = Arc::new(RwLock::new(jwks_with_kids(&["old-kid"])));
        let requests = Arc::new(AtomicUsize::new(0));
        let jwks_uri = serve_jwks(Arc::clone(&document), Arc::clone(&requests)).await;
        let mut config = jwks_test_config();
        config.refresh_cooldown = Duration::from_millis(50);
        config.negative_cache_ttl = Duration::from_secs(3600);
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            jwks_uri,
            config,
            FetchUrlPolicy::https_or_loopback(),
        );

        fetcher
            .key_for_kid("old-kid")
            .await
            .expect("initial lookup fetches key");
        assert_eq!(requests.load(Ordering::SeqCst), 1);

        let err = fetcher
            .key_for_kid("attacker-miss")
            .await
            .expect_err("unknown kid triggers a forced refresh");
        assert!(matches!(err, OidcError::UnknownKid));
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        *document.write().await = jwks_with_kids(&["rotated"]);
        let err = fetcher
            .key_for_kid("rotated")
            .await
            .expect_err("cooldown suppresses immediate repeated refresh");
        assert!(matches!(err, OidcError::UnknownKid));
        assert_eq!(requests.load(Ordering::SeqCst), 2);

        tokio::time::sleep(Duration::from_millis(60)).await;
        fetcher
            .key_for_kid("rotated")
            .await
            .expect("negative kid is retried after refresh cooldown");
        assert_eq!(requests.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn jwks_refresh_validates_url_before_fetching() {
        let fetcher = JwksFetcher::new_with_fetch_url_policy(
            "http://10.0.0.1/jwks".to_string(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        );

        let err = fetcher
            .key_for_kid("kid")
            .await
            .expect_err("private jwks_uri rejected before transport");
        assert!(matches!(
            err,
            OidcError::FetchUrl(FetchUrlError::PrivateRangeDenied { .. })
        ));
    }

    // OIDC-01: jwks_uri_override with empty issuer must be rejected so that
    // there is always an issuer binding when normal discovery is skipped.
    #[tokio::test]
    async fn discovery_jwks_uri_override_rejects_empty_issuer() {
        for empty_issuer in ["", "   ", "\t"] {
            let cfg = OidcDiscoveryConfig {
                issuer: empty_issuer.to_string(),
                jwks_uri_override: Some("http://127.0.0.1/jwks".to_string()),
                discovery_timeout: Duration::from_secs(1),
                max_doc_bytes: DEFAULT_DOC_BYTES,
            };
            let err = fetch_discovery_with_policy(&cfg, &FetchUrlPolicy::https_or_loopback())
                .await
                .expect_err("empty issuer with override must be rejected");
            assert!(
                matches!(err, OidcError::MissingIssuer),
                "expected MissingIssuer for issuer={empty_issuer:?}, got {err:?}"
            );
        }
    }

    // OIDC-01: a non-empty issuer combined with jwks_uri_override must succeed
    // (the existing security-warning behaviour is preserved).
    #[tokio::test]
    async fn discovery_jwks_uri_override_with_valid_issuer_succeeds() {
        let cfg = OidcDiscoveryConfig {
            issuer: "https://issuer.example".to_string(),
            jwks_uri_override: Some("http://127.0.0.1/jwks".to_string()),
            discovery_timeout: Duration::from_secs(1),
            max_doc_bytes: DEFAULT_DOC_BYTES,
        };
        let document = fetch_discovery_with_policy(&cfg, &FetchUrlPolicy::https_or_loopback())
            .await
            .expect("non-empty issuer with override succeeds under dev policy");
        assert_eq!(document.issuer, "https://issuer.example");
        assert_eq!(document.jwks_uri, "http://127.0.0.1/jwks");
    }

    #[test]
    fn a_static_key_set_with_unknown_public_members_loads() {
        let keys = parse_static_jwks(
            br#"{"issuer":"x","keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB","ext":true,"x5c":["AA"],"x5t":"a","x5t#S256":"b","x5u":"https://x.example/c","use":"enc","future":1}]}"#,
        )
        .expect("unknown public members are ignored");
        assert_eq!(keys.keys.len(), 1);
    }

    #[test]
    fn a_static_key_set_requires_unique_named_asymmetric_keys() {
        let keys = parse_static_jwks(
            br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"},{"kty":"EC","kid":"two","crv":"P-256","x":"f83OJ3D2xF4k1JQWctzS0r8uXH6Gz-l4WfXccj5WHv0","y":"x_FEzRu9dVvZt2pSuGQgH7u9tZxU7I5oUJu-4G8Azjo"}]}"#,
        )
        .expect("RSA and EC keys with distinct kids");
        assert_eq!(keys.keys.len(), 2);

        for (reason, invalid, expected) in [
            ("no keys member", br#"{}"#.as_slice(), "static"),
            ("not JSON", b"not-json", "static"),
            ("an empty key set", br#"{"keys":[]}"#, "static"),
            (
                "a symmetric key",
                br#"{"keys":[{"kty":"oct","kid":"one","k":"AA"}]}"#,
                "static",
            ),
            (
                "a key without kid",
                br#"{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}"#,
                "static",
            ),
            (
                "an empty kid",
                br#"{"keys":[{"kty":"RSA","kid":"","n":"AQAB","e":"AQAB"}]}"#,
                "static",
            ),
            (
                "a repeated kid",
                br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"},{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"}]}"#,
                "static",
            ),
            (
                "a private member",
                br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB","d":"AA"}]}"#,
                "static",
            ),
            (
                "an OKP key",
                br#"{"keys":[{"kty":"OKP","kid":"one","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
                "static",
            ),
        ] {
            let error = parse_static_jwks(invalid).expect_err(reason);
            let kind = match error {
                OidcError::StaticKeySet(_) => "static",
                OidcError::InvalidJwk => "jwk",
                other => panic!("{reason}: unexpected {other:?}"),
            };
            assert_eq!(kind, expected, "{reason}");
        }
    }

    #[test]
    fn an_okp_key_is_refused_with_its_position_and_the_remedy() {
        let error = parse_static_jwks(
            br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"},{"kty":"OKP","kid":"two","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
        )
        .expect_err("an OKP key is refused");
        assert!(
            matches!(
                error,
                OidcError::StaticKeySet(StaticJwksError::OctetKeyPair { key: 1, .. })
            ),
            "{error:?}"
        );
        let text = error.to_string();
        assert!(
            text.contains(r#"key 1 (kid "two", crv "Ed25519") is an OKP key"#),
            "{text}"
        );
        assert!(text.contains("use an RSA or EC key"), "{text}");
        assert!(error.is_key_source_unavailable());
    }

    #[test]
    fn an_akp_key_is_refused_as_unsupported_for_access_tokens_naming_kid_and_alg() {
        let error = parse_static_jwks(
            br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"},{"kty":"AKP","kid":"session-pq","alg":"ML-DSA-65","pub":"AQAB"}]}"#,
        )
        .expect_err("an AKP key is refused");
        assert!(
            matches!(
                error,
                OidcError::StaticKeySet(StaticJwksError::AlgorithmKeyPair { key: 1, .. })
            ),
            "{error:?}"
        );
        let text = error.to_string();
        assert!(
            text.contains(r#"key 1 (kid "session-pq", alg "ML-DSA-65") is an AKP (ML-DSA) key"#),
            "{text}"
        );
        assert!(
            text.contains("not supported for access-token verification"),
            "{text}"
        );
        assert!(text.contains("use an RSA or EC key"), "{text}");
        assert!(error.is_key_source_unavailable());
    }

    #[test]
    fn an_okp_key_without_a_crv_is_named_by_kid_alone() {
        let text = parse_static_jwks(br#"{"keys":[{"kty":"OKP","kid":"only","x":"AA"}]}"#)
            .expect_err("an OKP key is refused")
            .to_string();
        assert!(
            text.contains(r#"key 0 (kid "only") is an OKP key"#),
            "{text}"
        );
        assert!(!text.contains("crv"), "{text}");
    }

    #[test]
    fn an_okp_key_names_are_bounded_and_quoted() {
        let long = "k".repeat(500);
        let document =
            format!(r#"{{"keys":[{{"kty":"OKP","kid":"{long}","crv":"a\nb","x":"AA"}}]}}"#);
        let text = parse_static_jwks(document.as_bytes())
            .expect_err("an OKP key is refused")
            .to_string();
        assert!(!text.contains(&long), "{text}");
        assert!(text.contains(r#"crv "a\nb""#), "{text}");
        assert!(text.len() < 400, "{}", text.len());
    }

    #[test]
    fn a_key_of_the_wrong_shape_is_named_by_position() {
        let error = parse_static_jwks(
            br#"{"keys":[{"kty":"RSA","kid":"one","n":"AQAB","e":"AQAB"},{"kty":"RSA","kid":"two","n":5,"e":"AQAB"}]}"#,
        )
        .expect_err("a key with a numeric modulus is refused");
        assert!(
            matches!(
                error,
                OidcError::StaticKeySet(StaticJwksError::KeyShape { key: 1 })
            ),
            "{error:?}"
        );
        let text = error.to_string();
        assert!(text.contains("key 1 "), "{text}");
        assert!(!text.contains("two"), "{text}");
        assert!(error.is_key_source_unavailable());
    }
}

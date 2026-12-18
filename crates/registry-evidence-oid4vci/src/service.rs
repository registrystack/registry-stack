//! The delivery service and its HTTP boundary.
//!
//! Two entry points, and the difference between them is the whole point of
//! having both: [`DeliveryService::check`] validates everything a serving
//! process needs and takes nothing, while [`serve`] binds the configured
//! listener. An operator can therefore validate an edited configuration on the
//! host that is already serving the old one.
//!
//! # The two identities
//!
//! [`OFFERS_PATH`] is the authorization boundary of this service. It is a
//! resource server for tokens an authorization server issued, verified through
//! [`crate::authorizer`]. Everything this service asks Evidence for goes out
//! under its own client identity, through [`crate::issuer`]. The two are
//! configured by separate documents, built by separate constructors, and share
//! no code path, so neither can be used to reach the other.
//!
//! # What the wallet-facing routes never do
//!
//! No route here signs a credential, and no state held here can. A credential
//! is whatever Evidence returned, passed on byte for byte, and the only key
//! this process holds is the one that authenticates it to the authorization
//! server. A holder's private key stays with the holder: a proof presents a
//! public key, the key is read out of the validated proof, and the type it is
//! read into has no member a private one could be written to.

use std::{
    borrow::Cow,
    collections::BTreeSet,
    future::{Future, IntoFuture},
    io,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Extension, Form, State},
    http::{
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE,
        },
        HeaderMap, HeaderValue, Request, StatusCode,
    },
    middleware::{from_fn, from_fn_with_state, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use registry_evidence_client::{HolderPublicKey, MAXIMUM_HOLDER_KEYS};
use registry_evidence_verifier::sdjwt_vc::holder_thumbprint;
use registry_platform_authcommon::{FailedCheck, RefusalNote};
use registry_platform_config::describe_secret_failure;
use registry_platform_crypto::PublicJwk;
use registry_platform_httpsec::{
    normalize_framework_rejection, request_body_limit, security_headers, CspBuilder,
    FrameworkRejection, TraceContext,
};
use registry_platform_ratelimit::token_bucket::{
    TokenBucketConfig, TokenBucketError, TokenBucketLimiter,
};
use registry_platform_sdjwt::{validate_oid4vci_proof_jwt, Oid4vciProofPolicy, SdJwtError};
use serde::Deserialize;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::{
    audit::{
        CredentialDeliveryAudit, CredentialDeliveryOutcome, DeliveryAudit, DeliveryAuditError,
    },
    authorizer::{AuthorizationError, AuthorizedOffer, MintResourceServer, OfferAuthorizer},
    config::{DeliveryConfig, RateLimitsConfig},
    draft13::{CREDENTIAL_PATH as DRAFT13_CREDENTIAL_PATH, TOKEN_PATH as DRAFT13_TOKEN_PATH},
    issuer::{CredentialIssuer, EvidenceIssuer, IssuanceError},
    metadata::authorization_server_metadata,
    observability::{self, Metrics, Outcome, ProblemCode},
    offer::{
        credential_offer, credential_offer_uri, generate_secret, generate_transaction_code,
        offered_request, OfferError, OfferedRequest, RequestedSubject,
    },
    storage::{CatalogGeneration, KeyRing, Store},
    store::{NonceError, NonceMinter, OfferStore, PreparedRequest, StoreError},
};

mod draft13;

pub const HEALTH_PATH: &str = "/health";
pub const READY_PATH: &str = "/ready";
pub const ISSUER_METADATA_PATH: &str = "/.well-known/openid-credential-issuer";
pub const AUTHORIZATION_SERVER_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";
pub const OFFERS_PATH: &str = "/offers";
pub const TOKEN_PATH: &str = "/token";
pub const NONCE_PATH: &str = "/nonce";
pub const CREDENTIAL_PATH: &str = "/credential";

/// The public listener's route table, shared with the contract drift test.
///
/// `build_app` is driven by this table, so adding a runtime route without
/// adding it to the generated contract is mechanically visible.
#[derive(Clone, Copy)]
pub(crate) enum PublicRoute {
    Health,
    Ready,
    IssuerMetadata,
    AuthorizationServerMetadata,
    Offers,
    Token,
    Nonce,
    Credential,
}

impl PublicRoute {
    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::Health => HEALTH_PATH,
            Self::Ready => READY_PATH,
            Self::IssuerMetadata => ISSUER_METADATA_PATH,
            Self::AuthorizationServerMetadata => AUTHORIZATION_SERVER_METADATA_PATH,
            Self::Offers => OFFERS_PATH,
            Self::Token => TOKEN_PATH,
            Self::Nonce => NONCE_PATH,
            Self::Credential => CREDENTIAL_PATH,
        }
    }
}

pub(crate) const PUBLIC_ROUTES: [PublicRoute; 8] = [
    PublicRoute::Health,
    PublicRoute::Ready,
    PublicRoute::IssuerMetadata,
    PublicRoute::AuthorizationServerMetadata,
    PublicRoute::Offers,
    PublicRoute::Token,
    PublicRoute::Nonce,
    PublicRoute::Credential,
];

const JSON_MEDIA_TYPE: &str = "application/json";

/// The longest proof JWT this service will look at, and the longest payload
/// inside one. A proof carries one public key and three claims, so anything
/// larger is refused before it is parsed rather than after.
const MAXIMUM_PROOF_BYTES: usize = 8_192;
const MAXIMUM_PROOF_PAYLOAD_BYTES: usize = 2_048;

/// How old a wallet's proof may be, and how far ahead of this clock it may be
/// dated. The nonce already bounds the exchange; this bounds the proof itself.
const PROOF_MAX_AGE: Duration = Duration::from_secs(300);
const PROOF_MAX_FUTURE_SKEW: Duration = Duration::from_secs(60);

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("/secretProviders/file/root: {0}. {action}", action = .0.suggested_action())]
    SecretRoot(#[from] registry_platform_config::SecretRootError),
    /// The client key reference did not resolve to a usable private JWK. The
    /// sentence names the field, the reference, and the reason, and never the
    /// key material.
    #[error("the token client key cannot be used: {0}")]
    ClientKey(String),
    #[error("the audit hash key cannot be used: {0}")]
    AuditKey(String),
    #[error("the audit destination cannot be used")]
    Audit(#[from] DeliveryAuditError),
    #[error("the audit destination configuration cannot be used: {0}")]
    AuditDestination(String),
    #[error(transparent)]
    Offers(#[from] crate::authorizer::OfferConfigurationError),
    #[error("the outbound credential client cannot be built: {0}")]
    Issuer(#[from] IssuanceError),
}

/// Everything a serving process holds.
///
/// One immutable configuration, the bounded offer state, and the two halves of
/// the process: the resource server that authorizes offers and the client that
/// asks Evidence for credentials. There is no signing key for credentials here
/// and no holder key.
pub struct DeliveryService {
    config: DeliveryConfig,
    store: Arc<dyn Store>,
    /// The catalog generation every offer and token here is bound to.
    generation: CatalogGeneration,
    /// The generation the Draft 13 compatibility profile's offers and tokens
    /// are bound to. It differs from `generation`, so a code or token of one
    /// profile is unknown to the other.
    draft13_generation: CatalogGeneration,
    nonces: NonceMinter,
    authorizer: Arc<dyn OfferAuthorizer>,
    issuer: Arc<dyn CredentialIssuer>,
    audit: Arc<DeliveryAudit>,
    metrics: Arc<Metrics>,
    limits: Limits,
    /// Single-flight state for request-path store-entries gauge refreshes.
    store_entries_refresh: AtomicU8,
    /// Where every deadline in this process is read against.
    clock: Clock,
}

/// The request budgets of one process.
///
/// Every key a limiter sees is either a fixed endpoint label or a principal an
/// offer token's verified claims named, so no caller can grow a limiter's
/// bounded key table by choosing what it sends.
struct Limits {
    offers: TokenBucketLimiter,
    wallet: TokenBucketLimiter,
}

impl Limits {
    fn new(config: &RateLimitsConfig) -> Self {
        let limiter = |requests_per_minute, burst| {
            TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute,
                burst,
            })
            .expect("the configured limits are validated to be positive")
        };
        Self {
            offers: limiter(config.offers_per_principal_per_minute, config.offer_burst),
            wallet: limiter(
                config.wallet_requests_per_minute,
                config.wallet_request_burst,
            ),
        }
    }
}

/// Admit one request against `limiter`, or the answer that refuses it.
async fn admit(limiter: &TokenBucketLimiter, key: &str) -> Result<(), Response> {
    match limiter.check(key, 1).await {
        Ok(()) => Ok(()),
        Err(error) => Err(limiter_refusal(&error)),
    }
}

/// The answer for a limiter that refused. A spent budget and a limiter out of
/// capacity for new keys are the caller's to retry. A limiter that rejects its
/// own key or cost is a fault of this service, so it is logged without the key
/// and answered as a server error that carries no Retry-After.
fn limiter_refusal(error: &TokenBucketError) -> Response {
    let (wait, check) = match error {
        TokenBucketError::Exceeded { retry_after } => {
            (retry_after.as_secs() + 1, Some(FailedCheck::RateLimit))
        }
        TokenBucketError::Capacity => (CAPACITY_RETRY_SECONDS, None),
        TokenBucketError::Configuration | TokenBucketError::CostExceedsBurst => {
            tracing::error!(
                fault = %error,
                "the rate limiter rejected a request it should always accept"
            );
            return problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "the request could not be admitted",
            );
        }
    };
    let mut response = problem(
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "too many requests; retry after the interval in Retry-After",
    );
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(wait));
    match check {
        Some(check) => refused(response, check),
        None => response,
    }
}

/// The limiter key of an authorized offer principal: a digest, so a client id
/// or subject of any length or spelling is a valid key. The kind tag keeps a
/// client id and a subject with the same text in separate buckets. The
/// authorized client, else the subject, else nobody in particular.
fn offer_limiter_key(authorized: &AuthorizedOffer) -> String {
    let (kind, value) = match (&authorized.client, &authorized.subject) {
        (Some(client), _) => ("client", client.as_str()),
        (None, Some(subject)) => ("subject", subject.as_str()),
        (None, None) => ("unattributed", ""),
    };
    let mut payload = Vec::new();
    for part in [kind, value] {
        // Length-prefixed so adjacent parts cannot run together.
        payload.extend_from_slice(&(part.len() as u64).to_be_bytes());
        payload.extend_from_slice(part.as_bytes());
    }
    let digest =
        registry_platform_crypto::domain_separated_sha256(OFFER_LIMITER_KEY_DOMAIN, &payload);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The domain a principal digest is taken under.
const OFFER_LIMITER_KEY_DOMAIN: &[u8] = b"registry-evidence-oid4vci/offer-limiter-key/v1\0";

/// What a caller is told to wait when the limiter itself is out of capacity.
const CAPACITY_RETRY_SECONDS: u64 = 5;

/// The budget a wallet request spends, by the endpoint it asks. Only the
/// token, nonce and credential endpoints of either profile are budgeted here;
/// offers are budgeted per principal once authorized, and the probes and
/// metadata documents are not budgeted.
fn wallet_endpoint(path: &str) -> Option<&'static str> {
    match path {
        TOKEN_PATH | DRAFT13_TOKEN_PATH => Some("token"),
        NONCE_PATH => Some("nonce"),
        CREDENTIAL_PATH | DRAFT13_CREDENTIAL_PATH => Some("credential"),
        _ => None,
    }
}

async fn limit_wallet_requests(
    State(service): State<Arc<DeliveryService>>,
    request: Request<Body>,
    next: Next,
) -> Response {
    if let Some(endpoint) = wallet_endpoint(request.uri().path()) {
        if let Err(refusal) = admit(&service.limits.wallet, endpoint).await {
            return refusal;
        }
    }
    next.run(request).await
}

/// Re-answer an axum framework rejection in the OAuth error shape. The
/// service's own JSON answers pass through untouched.
async fn normalize_rejections(request: Request<Body>, next: Next) -> Response {
    let response = next.run(request).await;
    let own_json = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with(JSON_MEDIA_TYPE));
    if own_json {
        return response;
    }
    normalize_framework_rejection(response, |kind| match kind {
        FrameworkRejection::Invalid | FrameworkRejection::Unprocessable => problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the request is malformed",
        ),
        FrameworkRejection::BodyTooLarge => problem(
            StatusCode::PAYLOAD_TOO_LARGE,
            "invalid_request",
            "the request body exceeds the limit",
        ),
        FrameworkRejection::UnsupportedMediaType => problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "invalid_request",
            "the request content type is not supported",
        ),
    })
}

/// How a handler reads the current second.
type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

impl std::fmt::Debug for DeliveryService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeliveryService")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl DeliveryService {
    /// Load everything a serving process needs, taking the client key.
    ///
    /// The key is read here, handed to the outbound client that authenticates
    /// with it, and dropped. Nothing else in the process keeps a copy, and the
    /// offer boundary is built from its own document without seeing it.
    pub async fn load(config: DeliveryConfig) -> Result<Self, ServiceError> {
        let issuer = Arc::new(evidence_issuer(&config)?);
        let audit_key = resolve_audit_key(&config)?;
        let destination = config
            .audit
            .destination()
            .map_err(|error| ServiceError::AuditDestination(error.to_string()))?;
        let audit = Arc::new(
            DeliveryAudit::initialize(destination, audit_key, config.posture.posture()).await?,
        );
        let authorizer = Arc::new(
            MintResourceServer::from_config(&config.offers)?.with_posture(config.posture.posture()),
        );
        Ok(Self::with_halves(config, authorizer, issuer, audit))
    }

    /// Assemble a service over an already built resource server and issuer.
    #[must_use]
    pub fn with_halves(
        config: DeliveryConfig,
        authorizer: Arc<dyn OfferAuthorizer>,
        issuer: Arc<dyn CredentialIssuer>,
        audit: Arc<DeliveryAudit>,
    ) -> Self {
        let store = Arc::new(OfferStore::new(&config.store));
        let nonces = NonceMinter::new(config.store.nonce_lifetime_seconds);
        let metrics = Arc::new(
            Metrics::new(config.store.maximum_offers)
                .with_declared_scope(authorizer.declared_scope()),
        );
        let limits = Limits::new(&config.rate_limits);
        Self {
            config,
            store,
            generation: CatalogGeneration::default(),
            draft13_generation: CatalogGeneration::default()
                .for_profile(crate::draft13::GENERATION_LABEL)
                .expect("the default catalog generation has room for the profile label"),
            nonces,
            authorizer,
            issuer,
            audit,
            metrics,
            limits,
            store_entries_refresh: AtomicU8::new(STORE_REFRESH_IDLE),
            clock: Arc::new(now),
        }
    }

    /// Read every deadline against a clock the caller supplies.
    ///
    /// Every deadline this service holds is a whole Unix second, so a test that
    /// needs one to have passed has to be able to say when it passed. Sleeping
    /// past a configured window leaves that to where the boundary fell, and an
    /// entry created just before one holds almost none of the window it was
    /// given. A serving process never comes through here: [`Self::load`] reads
    /// the system clock, and no configuration key reaches this.
    #[doc(hidden)]
    #[must_use]
    pub fn with_clock(mut self, clock: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Hold offer state in `store`, bound to the catalog `generation`.
    ///
    /// Replicas that share one store and serve the same generation serve one
    /// exchange between them; a replica serving another generation refuses it
    /// as unknown. No configuration key reaches this yet: until the reviewed
    /// `oid4vci-profile/v2` selects a backend, [`Self::load`] keeps the
    /// in-memory store of [`Self::with_halves`] and the default generation.
    ///
    /// # Panics
    ///
    /// Panics if `generation` leaves no room for the label that separates the
    /// Draft 13 compatibility profile's state from the 1.0 profile's, which
    /// only a generation within a few characters of the maximum length does.
    #[doc(hidden)]
    #[must_use]
    pub fn with_store(mut self, store: Arc<dyn Store>, generation: CatalogGeneration) -> Self {
        self.store = store;
        self.draft13_generation = generation
            .for_profile(crate::draft13::GENERATION_LABEL)
            .expect("the catalog generation has room for the profile label");
        self.generation = generation;
        self
    }

    /// Mint and verify nonces under keys the caller supplies, so a nonce one
    /// replica minted verifies at another holding the same keys. Like
    /// [`Self::with_store`], no configuration key reaches this yet. The nonce
    /// keys must share no key with the store's tagging or sealing keys; the
    /// caller that holds all three rings checks them with
    /// [`crate::storage::refuse_shared_keys`].
    #[doc(hidden)]
    #[must_use]
    pub fn with_nonce_keys(mut self, keys: KeyRing) -> Self {
        self.nonces = NonceMinter::with_keys(self.config.store.nonce_lifetime_seconds, keys);
        self
    }

    /// The current second, as every deadline in this process is judged against.
    fn now(&self) -> i64 {
        (self.clock)()
    }

    #[must_use]
    pub fn config(&self) -> &DeliveryConfig {
        &self.config
    }

    /// Explicit diagnostic view of the metadata derived from this deployment.
    ///
    /// The command that calls this writes the requested document to stdout.
    /// Operational logs never copy these raw deployment identifiers.
    pub async fn inspect(&self) -> Result<Value, IssuanceError> {
        inspect_with(&self.config, self.issuer.as_ref()).await
    }
}

/// Inspect derived metadata without opening serving state or its audit writer.
///
/// Catalog discovery still uses the configured outbound client identity, but
/// inspection does not resolve the audit secret or create, lock, or append to
/// the configured audit destination.
pub async fn inspect(config: &DeliveryConfig) -> Result<Value, ServiceError> {
    let issuer = evidence_issuer(config)?;
    inspect_with(config, &issuer)
        .await
        .map_err(ServiceError::Issuer)
}

async fn inspect_with(
    config: &DeliveryConfig,
    issuer: &dyn CredentialIssuer,
) -> Result<Value, IssuanceError> {
    let catalog = issuer.catalog().await?;
    let mut inspected = json!({
        "profile": "registry.evidence.oid4vci-profile/v1",
        "credentialIssuerMetadata": catalog.issuer_metadata(config),
        "authorizationServerMetadata": authorization_server_metadata(config),
        "deployment": {
            "replicas": 1,
            "restartInvalidatesOutstandingExchanges": true,
            "metricsEnabled": config.metrics_listener.is_some(),
        }
    });
    if config.draft13_profile {
        inspected["draft13CredentialIssuerMetadata"] =
            crate::draft13::issuer_metadata(&catalog, config);
    }
    Ok(inspected)
}

fn evidence_issuer(config: &DeliveryConfig) -> Result<EvidenceIssuer, ServiceError> {
    if let Some(file) = &config.secret_providers.file {
        registry_platform_config::validate_secret_root(&file.root)?;
    }
    let client_key = resolve_client_key(config)?;
    Ok(EvidenceIssuer::new(config, &client_key)?)
}

/// Resolve the client key through the configured secret providers.
///
/// The key is returned zeroizing, read once, and never logged or rendered: a
/// refusal names the field and the reason only.
fn resolve_client_key(config: &DeliveryConfig) -> Result<Zeroizing<String>, ServiceError> {
    const FIELD: &str = "tokenClient.privateKeyRef";
    let reference = &config.token_client.private_key_ref;
    let refused =
        |error| ServiceError::ClientKey(describe_secret_failure(FIELD, reference.as_str(), &error));
    let secret = config
        .secret_providers
        .resolver(config.development_witness())
        .map_err(refused)?
        .resolve_reference(reference)
        .map_err(refused)?;
    let text = std::str::from_utf8(secret.expose_secret()).map_err(|_| {
        ServiceError::ClientKey(format!(
            "{FIELD} must resolve to a private JWK written as UTF-8 JSON text"
        ))
    })?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Resolve the audit pseudonym key without ever rendering its bytes.
fn resolve_audit_key(config: &DeliveryConfig) -> Result<Zeroizing<Vec<u8>>, ServiceError> {
    const FIELD: &str = "audit.hashKeyRef";
    let reference = &config.audit.key.hash_key_ref;
    let refused =
        |error| ServiceError::AuditKey(describe_secret_failure(FIELD, reference.as_str(), &error));
    let secret = config
        .secret_providers
        .resolver(config.development_witness())
        .map_err(refused)?
        .resolve_binary_reference(reference)
        .map_err(refused)?;
    Ok(Zeroizing::new(secret.expose_secret().to_vec()))
}

/// Build the router over an already loaded service.
///
/// Both fallbacks answer, so an unknown route is a refusal and never an empty
/// success. The configured body limit applies to every route: none of these
/// requests is large, and a wallet that sends a large one is refused before it
/// is parsed. The configured timeout applies to every route as well, and it
/// bounds the whole request, so a body that arrives a byte at a time is bounded
/// by the same limit as a handler that waits on a slow source.
pub fn build_app(service: Arc<DeliveryService>) -> Router {
    let posture = service.config.posture.posture();
    let body_limit = service.config.listener.maximum_request_bytes as usize;
    let request_timeout =
        Duration::from_millis(service.config.listener.request_timeout_milliseconds);
    let metrics = Arc::clone(&service.metrics);
    let routes = PUBLIC_ROUTES
        .into_iter()
        .fold(Router::new(), |router, route| match route {
            PublicRoute::Health => router.route(route.path(), get(health).head(unknown_route)),
            PublicRoute::Ready => router.route(route.path(), get(ready).head(unknown_route)),
            PublicRoute::IssuerMetadata => {
                router.route(route.path(), get(issuer_metadata).head(unknown_route))
            }
            PublicRoute::AuthorizationServerMetadata => {
                router.route(route.path(), get(authorization_server).head(unknown_route))
            }
            PublicRoute::Offers => router.route(route.path(), post(create_offer)),
            PublicRoute::Token => router.route(route.path(), post(token)),
            PublicRoute::Nonce => router.route(route.path(), post(nonce)),
            PublicRoute::Credential => router.route(route.path(), post(credential)),
        })
        .fallback(unknown_route)
        .method_not_allowed_fallback(unknown_route);
    let routes = if service.config.draft13_profile {
        draft13::routes(routes)
    } else {
        routes
    }
    .with_state(Arc::clone(&service));
    routes
        .layer(DefaultBodyLimit::max(body_limit))
        .layer(request_body_limit(body_limit))
        .layer(from_fn_with_state(
            Arc::clone(&service),
            limit_wallet_requests,
        ))
        .layer(from_fn_with_state(
            request_timeout,
            refuse_a_stalled_request,
        ))
        .layer(from_fn(normalize_rejections))
        .layer(security_headers(CspBuilder::deny_by_default(), posture))
        .layer(from_fn_with_state(metrics, observability::observe))
        .layer(registry_platform_httpsec::refusal_detail::name_failed_check(posture))
        .layer(from_fn(add_no_store))
}

/// Data-free request-local state shared by the token and credential handlers
/// and the timeout.
///
/// It carries no code, token, request identifier, or other caller material.
/// It distinguishes a retryable timeout from one that occurred once the
/// request had begun to spend its single-use authorization. A handler marks
/// the stage before it asks the store to spend, not after: a shared store can
/// commit the spend after the request has stopped waiting for the reply, and
/// a timeout in that window must not invite a retry that can only be refused.
///
/// The default, zero, is a request that has spent nothing.
#[derive(Clone, Default)]
struct RequestStage(Arc<AtomicU8>);

impl RequestStage {
    const REDEEMING_CODE: u8 = 1;
    const CLAIMING_TOKEN: u8 = 2;

    fn mark_redeeming_code(&self) {
        self.0.store(Self::REDEEMING_CODE, Ordering::SeqCst);
    }

    fn mark_claiming_token(&self) {
        self.0.store(Self::CLAIMING_TOKEN, Ordering::SeqCst);
    }

    /// What a request that outlived the timeout is told.
    fn timeout_response(&self) -> Response {
        match self.0.load(Ordering::SeqCst) {
            Self::REDEEMING_CODE => unredeemable_code_response(),
            Self::CLAIMING_TOKEN => terminal_credential_response(),
            _ => problem(
                StatusCode::REQUEST_TIMEOUT,
                "invalid_request",
                "the request took longer than this service waits",
            ),
        }
    }
}

/// Bind the configured listener and serve until `shutdown` resolves.
pub async fn serve<F>(service: Arc<DeliveryService>, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    if let Some(fault) = service.config.binding_fault() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, fault));
    }
    let listener = TcpListener::bind(service.config.listener.bind).await?;
    let metrics_listener = if let Some(config) = &service.config.metrics_listener {
        Some(TcpListener::bind(config.bind).await?)
    } else {
        None
    };
    tracing::info!(
        target: "registry_evidence_oid4vci::service",
        "delivery service listening"
    );
    let app = build_app(Arc::clone(&service));
    let metrics_app = observability::metrics_app(
        Arc::clone(&service.metrics),
        service.config.posture.posture(),
    );
    let (stop, stopped) = watch::channel(false);
    let public_stopped = stopped.clone();
    let metrics_stopped = stopped.clone();
    let cleanup_stopped = stopped;
    let cleanup_service = Arc::clone(&service);

    let public = axum::serve(listener, app)
        .with_graceful_shutdown(wait_for_stop(public_stopped))
        .into_future();
    let metrics = async move {
        match metrics_listener {
            Some(listener) => {
                axum::serve(listener, metrics_app)
                    .with_graceful_shutdown(wait_for_stop(metrics_stopped))
                    .into_future()
                    .await
            }
            None => {
                wait_for_stop(metrics_stopped).await;
                Ok(())
            }
        }
    };
    let cleanup = cleanup_expired(cleanup_service, cleanup_stopped);
    tokio::pin!(public);
    tokio::pin!(metrics);
    tokio::pin!(cleanup);
    tokio::pin!(shutdown);

    tokio::select! {
        result = &mut public => {
            let _ = stop.send(true);
            let _ = tokio::join!(&mut metrics, &mut cleanup);
            result
        }
        result = &mut metrics => {
            let _ = stop.send(true);
            let _ = tokio::join!(&mut public, &mut cleanup);
            result
        }
        () = &mut cleanup => {
            let _ = stop.send(true);
            let (public, metrics) = tokio::join!(&mut public, &mut metrics);
            public.and(metrics)
        }
        () = &mut shutdown => {
            let _ = stop.send(true);
            let (public, metrics, _) = tokio::join!(&mut public, &mut metrics, &mut cleanup);
            public.and(metrics)
        }
    }
}

async fn wait_for_stop(mut stopped: watch::Receiver<bool>) {
    while !*stopped.borrow() {
        if stopped.changed().await.is_err() {
            break;
        }
    }
}

/// Periodically release expired request material even when no protocol write
/// arrives. The interval is deliberately much shorter than the minimum state
/// lifetime and carries no per-entry task or timer.
async fn cleanup_expired(service: Arc<DeliveryService>, mut stopped: watch::Receiver<bool>) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = interval.tick() => {
                let expired = service.store.sweep(service.now()).await;
                service.metrics.record_cleanup(expired);
                service
                    .metrics
                    .record_store_entries(service.store.maximum_keyspace_len().await);
            }
            changed = stopped.changed() => {
                if changed.is_err() || *stopped.borrow() {
                    break;
                }
            }
        }
    }
}

async fn health() -> Response {
    json_response(StatusCode::OK, br#"{"status":"ok"}"#.to_vec())
}

/// Readiness tracks required local state. Remote Evidence availability is not
/// part of it, while a stopped or stalled audit destination makes every
/// releasable operation unavailable and therefore makes this process unready.
async fn ready(State(service): State<Arc<DeliveryService>>) -> Response {
    if service.audit.ready().await {
        let mut body = service.config.posture.ready_member();
        body.insert("status".to_owned(), Value::from("ready"));
        axum::Json(body).into_response()
    } else {
        json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            br#"{"status":"not_ready"}"#.to_vec(),
        )
    }
}

/// The published issuer metadata.
///
/// Every entry is derived from what Evidence publishes. When discovery cannot
/// be read, this answers that the metadata is unavailable rather than serving a
/// stale or empty catalog as though it were the answer.
async fn issuer_metadata(
    State(service): State<Arc<DeliveryService>>,
    headers: HeaderMap,
) -> Response {
    let trace = inbound_trace(&headers);
    match service.issuer.catalog_with_trace(trace.as_ref()).await {
        Ok(catalog) => value_response(StatusCode::OK, &catalog.issuer_metadata(&service.config)),
        Err(error) => issuance_response(&service, &error),
    }
}

/// The authorization server metadata for the only grant this service supports.
async fn authorization_server(State(service): State<Arc<DeliveryService>>) -> Response {
    value_response(
        StatusCode::OK,
        &authorization_server_metadata(&service.config),
    )
}

/// What an adopter sends to create an offer.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OfferRequest {
    credential_configuration_id: String,
    subjects: Vec<RequestedSubject>,
    /// Whether the person redeeming the offer must also present a transaction
    /// code. The code is generated here and returned once, to the adopter, over
    /// the channel it authorized on.
    #[serde(default)]
    transaction_code: bool,
}

/// The protocol profile an exchange runs under. The profiles share the offer
/// store, the offer authorization, and the Evidence client, and they share no
/// redeemable state: each has its own catalog generation, so a code or token
/// minted for one is unknown to the other.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Profile {
    /// OpenID4VCI 1.0 Final.
    Final,
    /// The OpenID4VCI Draft 13 compatibility profile.
    Draft13,
}

impl Profile {
    fn generation(self, service: &DeliveryService) -> &CatalogGeneration {
        match self {
            Self::Final => &service.generation,
            Self::Draft13 => &service.draft13_generation,
        }
    }
}

/// Create one 1.0 Final offer.
async fn create_offer(
    State(service): State<Arc<DeliveryService>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    create_offer_for(Profile::Final, service, headers, body).await
}

/// Create one offer for `profile`, against a request the adopter is authorized
/// to make.
///
/// This is the authorization boundary of the service. Everything after it is
/// reached with the secrets created here and with nothing else.
async fn create_offer_for(
    profile: Profile,
    service: Arc<DeliveryService>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let authorized = match authorize_offer(service.authorizer.as_ref(), &headers).await {
        Ok(authorized) => authorized,
        Err(response) => {
            service
                .metrics
                .record_outcome(Outcome::OfferAuthorizationRefused);
            return response;
        }
    };
    if let Err(refusal) = admit(&service.limits.offers, &offer_limiter_key(&authorized)).await {
        return refusal;
    }

    let Ok(body) = std::str::from_utf8(&body) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the offer request is not a document this service accepts",
        );
    };
    let Ok(request) = serde_json::from_str::<OfferRequest>(body) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the offer request is not a document this service accepts",
        );
    };

    let trace = inbound_trace(&headers);
    let catalog = match service.issuer.catalog_with_trace(trace.as_ref()).await {
        Ok(catalog) => catalog,
        Err(error) => return issuance_response(&service, &error),
    };
    // An identifier this catalog does not carry is one Evidence does not
    // publish as holder-bound. Refusing it here is what keeps an
    // audience-scoped assertion from being laundered into a wallet credential.
    let Some(configuration) = catalog.get(&request.credential_configuration_id) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            OfferError::UnknownConfiguration.to_string(),
        );
    };
    let offered = match offered_request(
        configuration,
        &catalog.issued_by,
        &catalog.provided_by,
        catalog.assurance_profile,
        request.subjects,
    ) {
        Ok(offered) => offered,
        Err(error) => {
            return problem(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                error.to_string(),
            );
        }
    };
    let Ok(body) = serde_json::to_string(&offered) else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "the offer could not be recorded",
        );
    };
    let body = Zeroizing::new(body);

    let exchange_id = generate_secret();
    let code = generate_secret();
    let transaction_code = request.transaction_code.then(generate_transaction_code);
    let prepared = PreparedRequest::new(
        &exchange_id,
        &request.credential_configuration_id,
        &body,
        catalog.maximum_holder_keys(),
    );
    let offer_audit = match service
        .audit
        .begin_offer_creation(
            &exchange_id,
            &authorized,
            trace.as_ref().map(|t| &t.trace_id),
        )
        .await
    {
        Ok(audit) => audit,
        Err(_) => return offer_audit_unavailable_response(),
    };
    if let Err(error) = service
        .store
        .remember_offer(
            &code,
            transaction_code.as_ref().map(|code| code.as_str()),
            profile.generation(&service),
            prepared,
            service.now(),
        )
        .await
    {
        if offer_audit.refused().await.is_err() {
            return offer_audit_unavailable_response();
        }
        return store_response(&service, &error, Outcome::StoreSaturated);
    }
    if offer_audit.created().await.is_err() {
        return offer_audit_unavailable_response();
    }
    service.metrics.record_outcome(Outcome::OfferCreated);
    refresh_store_entries_in_background(&service);

    tracing::info!(
        target: "registry_evidence_oid4vci::service",
        "offer created"
    );

    let offer = match profile {
        Profile::Final => credential_offer(
            &service.config.credential_issuer,
            &request.credential_configuration_id,
            &code,
            transaction_code.is_some(),
        ),
        Profile::Draft13 => crate::draft13::credential_offer(
            &crate::draft13::credential_issuer(&service.config),
            &request.credential_configuration_id,
            &code,
            transaction_code.is_some(),
        ),
    };
    let mut answer = json!({
        "credentialOffer": offer,
        "credentialOfferUri": credential_offer_uri(&offer),
        "expiresIn": service.config.store.offer_lifetime_seconds,
    });
    if let Some(transaction_code) = transaction_code.as_ref() {
        // Returned once, to the caller that was authorized to create the offer.
        // It is never logged and never stored in a form that can be read back.
        answer["transactionCode"] = json!(transaction_code.as_str());
    }
    value_response(StatusCode::CREATED, &answer)
}

/// What a wallet sends to redeem a pre-authorized code.
///
/// Deliberately without a `Debug` derive: both members are secrets, and a
/// derived rendering is the usual way one reaches a log.
#[derive(Deserialize)]
struct TokenRequest {
    grant_type: String,
    #[serde(rename = "pre-authorized_code", default)]
    pre_authorized_code: String,
    #[serde(default)]
    tx_code: Option<String>,
}

/// Exchange a pre-authorized code for an access token.
///
/// The response carries no nonce. A wallet asks for one at [`NONCE_PATH`],
/// which is where a nonce this service can recompute comes from.
async fn token(
    State(service): State<Arc<DeliveryService>>,
    Extension(stage): Extension<RequestStage>,
    Form(request): Form<TokenRequest>,
) -> Response {
    let access_token = match redeem_code(Profile::Final, &service, &stage, request).await {
        Ok(access_token) => access_token,
        Err(response) => return response,
    };
    value_response(
        StatusCode::OK,
        &json!({
            "access_token": access_token.as_str(),
            "token_type": "Bearer",
            "expires_in": service.config.store.access_token_lifetime_seconds,
        }),
    )
}

/// Redeem a pre-authorized code under `profile`, handing back the access token
/// it was exchanged for, or the refusal to answer with.
async fn redeem_code(
    profile: Profile,
    service: &Arc<DeliveryService>,
    stage: &RequestStage,
    request: TokenRequest,
) -> Result<Zeroizing<String>, Response> {
    if request.grant_type != crate::PRE_AUTHORIZED_CODE_GRANT_TYPE {
        return Err(problem(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "this service supports the pre-authorized code grant only",
        ));
    }
    let code = Zeroizing::new(request.pre_authorized_code);
    let transaction_code = request.tx_code.map(Zeroizing::new);
    let access_token = generate_secret();
    // Redeeming and binding are one step. A refusal between them would spend
    // the offer and leave the wallet a retryable answer it can never act on.
    stage.mark_redeeming_code();
    if let Err(error) = service
        .store
        .redeem_offer_for_access_token(
            &code,
            transaction_code.as_ref().map(|code| code.as_str()),
            &access_token,
            profile.generation(service),
            service.now(),
        )
        .await
    {
        return Err(store_response(service, &error, Outcome::CodeClaimRefused));
    }
    service.metrics.record_outcome(Outcome::CodeRedeemed);
    // The code is spent and the token bound, so nothing may stand between
    // them and the wallet, the bookkeeping least of all.
    refresh_store_entries_in_background(service);
    Ok(access_token)
}

/// Mint a nonce for the credential request that follows.
///
/// The endpoint requires no authorization, which is what OpenID4VCI 1.0 says
/// and is also the only shape that cannot be used as an oracle: nothing here
/// looks anything up, so nothing here can report whether a credential exists.
/// Nothing about the caller is read either, so the nonce is a freshness
/// challenge rather than a second authorization: it is a keyed tag over its own
/// expiry, and a proof echoing it is bounded by the single-use access token the
/// credential request must also present.
async fn nonce(State(service): State<Arc<DeliveryService>>, body: Bytes) -> Response {
    let Ok(body) = std::str::from_utf8(&body) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the nonce request must be empty",
        );
    };
    let body = body.trim();
    let carries_fields = match serde_json::from_str::<serde_json::Map<String, Value>>(body) {
        Ok(document) => !document.is_empty(),
        Err(_) => !body.is_empty(),
    };
    if carries_fields {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "the nonce request must be empty",
        );
    }
    service.metrics.record_outcome(Outcome::NonceMinted);
    value_response(
        StatusCode::OK,
        &json!({"c_nonce": service.nonces.mint(service.now())}),
    )
}

/// What a wallet sends to collect its credentials.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialRequest {
    credential_configuration_id: String,
    proofs: CredentialProofs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialProofs {
    jwt: Vec<String>,
}

/// Issue one credential per proof, as one Evidence request.
///
/// The access token is claimed before any proof is looked at. A wallet
/// therefore gets one attempt per authorization, which is what keeps this from
/// being a place to try proofs against a live token until one is accepted.
async fn credential(
    State(service): State<Arc<DeliveryService>>,
    Extension(stage): Extension<RequestStage>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let access_token = match bearer_credential(&headers) {
        Ok(access_token) => access_token,
        Err(check) => return unauthorized(check, "a bearer access token is required"),
    };
    let access_token = Zeroizing::new(access_token.to_owned());
    stage.mark_claiming_token();
    let prepared = match service
        .store
        .claim_access_token(&access_token, &service.generation, service.now())
        .await
    {
        Ok(prepared) => prepared,
        Err(StoreError::Unknown) => {
            service.metrics.record_outcome(Outcome::TokenClaimRefused);
            return unauthorized(
                FailedCheck::OneTimeCredential,
                "the access token cannot be used",
            );
        }
        Err(error) => return store_response(&service, &error, Outcome::TokenClaimRefused),
    };
    service.metrics.record_outcome(Outcome::TokenClaimed);

    // The token is spent, so the exchange owes a delivery record before
    // anything else can outlast the request bound. Store bookkeeping follows
    // off the request path: the periodic cleanup sweeps expired entries.
    let trace = inbound_trace(&headers);
    let delivery_audit = match service
        .audit
        .begin_credential_delivery(prepared.exchange_id(), trace.as_ref().map(|t| &t.trace_id))
        .await
    {
        Ok(audit) => audit,
        Err(_) => return credential_audit_unavailable_response(),
    };
    refresh_store_entries_in_background(&service);

    let Ok(body) = std::str::from_utf8(&body) else {
        service.metrics.record_outcome(Outcome::ProofRefused);
        return audited_credential_response(
            delivery_audit,
            CredentialDeliveryOutcome::ProofRefused,
            problem(
                StatusCode::BAD_REQUEST,
                "invalid_credential_request",
                "the credential request is not a document this service accepts",
            ),
        )
        .await;
    };
    let Ok(request) = serde_json::from_str::<CredentialRequest>(body) else {
        service.metrics.record_outcome(Outcome::ProofRefused);
        return audited_credential_response(
            delivery_audit,
            CredentialDeliveryOutcome::ProofRefused,
            problem(
                StatusCode::BAD_REQUEST,
                "invalid_credential_request",
                "the credential request is not a document this service accepts",
            ),
        )
        .await;
    };
    if request.credential_configuration_id != prepared.kind() {
        service.metrics.record_outcome(Outcome::ProofRefused);
        return audited_credential_response(
            delivery_audit,
            CredentialDeliveryOutcome::ProofRefused,
            problem(
                StatusCode::BAD_REQUEST,
                "invalid_credential_request",
                "the credential configuration is not the one this token was issued for",
            ),
        )
        .await;
    }
    if request.proofs.jwt.is_empty()
        || request.proofs.jwt.len() > prepared.maximum_holder_keys()
        || request.proofs.jwt.len() > MAXIMUM_HOLDER_KEYS
    {
        service.metrics.record_outcome(Outcome::ProofRefused);
        return audited_credential_response(
            delivery_audit,
            CredentialDeliveryOutcome::ProofRefused,
            problem(
                StatusCode::BAD_REQUEST,
                "invalid_proof",
                "the proof set is empty or exceeds this deployment's batch ceiling",
            ),
        )
        .await;
    }

    let mut holder_keys = Vec::with_capacity(request.proofs.jwt.len());
    let mut thumbprints = BTreeSet::new();
    for proof in &request.proofs.jwt {
        match holder_key_from_proof(&service, proof) {
            Ok(key) => {
                let Ok(thumbprint) = holder_thumbprint(&key) else {
                    service.metrics.record_outcome(Outcome::ProofRefused);
                    return audited_credential_response(
                        delivery_audit,
                        CredentialDeliveryOutcome::ProofRefused,
                        problem(
                            StatusCode::BAD_REQUEST,
                            "invalid_proof",
                            "the proof presented a key this service cannot forward",
                        ),
                    )
                    .await;
                };
                if !thumbprints.insert(thumbprint) {
                    service.metrics.record_outcome(Outcome::ProofRefused);
                    return audited_credential_response(
                        delivery_audit,
                        CredentialDeliveryOutcome::ProofRefused,
                        problem(
                            StatusCode::BAD_REQUEST,
                            "invalid_proof",
                            "every proof must present a distinct holder key",
                        ),
                    )
                    .await;
                }
                holder_keys.push(key);
            }
            Err(refusal) => {
                tracing::warn!(
                    target: "registry_evidence_oid4vci::service",
                    error = refusal.error,
                    reason = %refusal.description,
                    "proof refused"
                );
                service.metrics.record_outcome(match refusal.nonce_outcome {
                    Some(outcome) => outcome,
                    None => Outcome::ProofRefused,
                });
                return audited_credential_response(
                    delivery_audit,
                    CredentialDeliveryOutcome::ProofRefused,
                    problem(StatusCode::BAD_REQUEST, refusal.error, refusal.description),
                )
                .await;
            }
        }
    }

    let Ok(offered) = serde_json::from_str::<OfferedRequest>(prepared.body()) else {
        return audited_credential_response(
            delivery_audit,
            CredentialDeliveryOutcome::InternalError,
            problem(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "the recorded offer could not be read",
            ),
        )
        .await;
    };
    // One request, carrying every key that was proved together: one
    // authorization decision and one source acquisition behind however many
    // credentials the wallet asked for.
    let credentials = match service
        .issuer
        .issue_with_trace(offered.into_spec(holder_keys), trace.as_ref())
        .await
    {
        Ok(credentials) => credentials,
        Err(error) => {
            let outcome = credential_issuance_audit_outcome(&error);
            return audited_credential_response(
                delivery_audit,
                outcome,
                credential_issuance_response(&service, &error),
            )
            .await;
        }
    };
    service.metrics.record_outcome(Outcome::CredentialIssued);

    if delivery_audit
        .finish(CredentialDeliveryOutcome::Released)
        .await
        .is_err()
    {
        return credential_audit_unavailable_response();
    }

    // Always plural, and always what Evidence signed: this service reads no
    // credential it passes on and rewrites none of them.
    value_response(
        StatusCode::OK,
        &json!({
            "credentials": credentials
                .into_iter()
                .map(|credential| json!({"credential": credential}))
                .collect::<Vec<_>>(),
        }),
    )
}

async fn audited_credential_response(
    audit: CredentialDeliveryAudit,
    outcome: CredentialDeliveryOutcome,
    response: Response,
) -> Response {
    if audit.finish(outcome).await.is_err() {
        credential_audit_unavailable_response()
    } else {
        response
    }
}

fn credential_issuance_audit_outcome(error: &IssuanceError) -> CredentialDeliveryOutcome {
    match error {
        IssuanceError::Refused | IssuanceError::NotAvailable => {
            CredentialDeliveryOutcome::EvidenceRefused
        }
        IssuanceError::Unavailable | IssuanceError::Malformed | IssuanceError::Configuration(_) => {
            CredentialDeliveryOutcome::EvidenceUnavailable
        }
    }
}

/// Why a proof was not accepted.
///
/// Every refusal below is a bad request, so a refusal is the OAuth error code
/// and the fixed description a wallet is told. Neither is built from anything
/// the proof carried: a proof the validator refused is described by the rule it
/// failed, never by a value it presented.
struct ProofRefusal {
    error: &'static str,
    description: Cow<'static, str>,
    nonce_outcome: Option<Outcome>,
}

impl ProofRefusal {
    const fn new(error: &'static str, description: &'static str) -> Self {
        Self {
            error,
            description: Cow::Borrowed(description),
            nonce_outcome: None,
        }
    }

    const fn nonce(description: &'static str, outcome: Outcome) -> Self {
        Self {
            error: "invalid_nonce",
            description: Cow::Borrowed(description),
            nonce_outcome: Some(outcome),
        }
    }

    /// The validator's refusal, with the rule it names appended to the generic
    /// wording so a wallet developer can tell which part of the proof to change.
    fn validation(error: &SdJwtError) -> Self {
        let rule = match error {
            SdJwtError::Oid4vciProofInvalid(check) => check.description(),
            SdJwtError::Oid4vciProofIssuerPresent => {
                "claim `iss` must be absent because a pre-authorized code flow has no authenticated client"
            }
            SdJwtError::Oid4vciProofKeyReferenceUnsupported => {
                "the key reference must be one inline `jwk` or a local `did:jwk` `kid`"
            }
            _ => "the proof could not be validated",
        };
        Self {
            error: "invalid_proof",
            description: Cow::Owned(format!("the proof was not accepted: {rule}")),
            nonce_outcome: None,
        }
    }
}

/// Validate one proof and read the public key it presented.
///
/// The nonce is read from the proof before the signature is checked, and then
/// established by recomputing its keyed tag, which is independent of the
/// signature. The proof validator is then given that nonce and verifies the
/// signature before it parses the same payload bytes again, so no decision here
/// rests on an unverified claim.
fn holder_key_from_proof(
    service: &DeliveryService,
    proof: &str,
) -> Result<HolderPublicKey, ProofRefusal> {
    holder_key_from_proof_with(service, proof, &service.config.credential_issuer, |nonce| {
        service.nonces.verify(nonce, service.now())
    })
}

/// [`holder_key_from_proof`] for a profile that names its own audience and
/// decides for itself whether a nonce is one it issued. Every other rule is
/// shared.
fn holder_key_from_proof_with(
    service: &DeliveryService,
    proof: &str,
    audience: &str,
    verify_nonce: impl FnOnce(&str) -> Result<(), NonceError>,
) -> Result<HolderPublicKey, ProofRefusal> {
    if proof.len() > MAXIMUM_PROOF_BYTES {
        return Err(ProofRefusal::new(
            "invalid_proof",
            "the proof is larger than this service reads",
        ));
    }
    let Some(nonce) = peek_proof_nonce(proof) else {
        return Err(ProofRefusal::new(
            "invalid_proof",
            "the proof was not accepted: the payload does not carry a readable `nonce` claim",
        ));
    };
    match verify_nonce(&nonce) {
        Ok(()) => {}
        Err(NonceError::Expired) => {
            return Err(ProofRefusal::nonce(
                "the nonce has expired",
                Outcome::NonceExpired,
            ))
        }
        Err(NonceError::Invalid) => {
            return Err(ProofRefusal::nonce(
                "the nonce is not one this service issued",
                Outcome::NonceInvalid,
            ))
        }
        Err(NonceError::Tampered) => {
            return Err(ProofRefusal::nonce(
                "the nonce is not one this service issued",
                Outcome::NonceTampered,
            ))
        }
    }
    let policy = Oid4vciProofPolicy {
        audience: audience.to_owned(),
        nonce,
        max_age: PROOF_MAX_AGE,
        max_future_skew: PROOF_MAX_FUTURE_SKEW,
    };
    let claims = validate_oid4vci_proof_jwt(proof, &policy, service.now())
        .map_err(|error| ProofRefusal::validation(&error))?;
    holder_public_key(&claims.holder_jwk).ok_or(ProofRefusal::new(
        "invalid_proof",
        "the proof presented a key this service cannot forward",
    ))
}

/// Read the nonce a proof states, without deciding anything from it.
///
/// Bounded on both the token and its payload, and it reads exactly one member.
fn peek_proof_nonce(proof: &str) -> Option<String> {
    let mut parts = proof.split('.');
    let (_header, payload, _signature) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || payload.len() > MAXIMUM_PROOF_PAYLOAD_BYTES {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let payload: Value = serde_json::from_slice(&decoded).ok()?;
    payload.get("nonce")?.as_str().map(str::to_owned)
}

/// Carry a validated proof's public key into the request to Evidence.
///
/// Only public members are copied, because only public members exist: the
/// target type declares none a private key could be written into, and the
/// deployment refuses a key it does not accept even if one arrived.
fn holder_public_key(jwk: &PublicJwk) -> Option<HolderPublicKey> {
    let key = HolderPublicKey {
        kty: jwk.kty.clone(),
        crv: jwk.crv.clone()?,
        x: jwk.x.clone()?,
        y: jwk.y.clone()?,
        alg: jwk.alg.clone(),
        kid: jwk.kid.clone(),
    };
    key.is_acceptable().then_some(key)
}

/// Map any failed check on the offer boundary to its OAuth JSON refusal
/// response through the shared [`registry_platform_authcommon::RefusalClass`],
/// so a new check cannot get a status without a class.
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
fn offer_refusal_response(check: FailedCheck, missing_credential: bool) -> Response {
    use registry_platform_authcommon::RefusalClass;
    match check.class() {
        RefusalClass::Credential => unauthorized(
            check,
            if missing_credential {
                "a bearer access token is required"
            } else {
                "the presented credential was refused"
            },
        ),
        RefusalClass::Admission => refusal(
            StatusCode::FORBIDDEN,
            "access_denied",
            "the caller is not authorized to create offers",
            check,
        ),
        RefusalClass::Unavailable => {
            if matches!(check, FailedCheck::RateLimit) {
                refused(
                    problem(
                        StatusCode::TOO_MANY_REQUESTS,
                        "temporarily_unavailable",
                        "too many requests; retry after the interval in Retry-After",
                    ),
                    check,
                )
            } else {
                refused(
                    problem(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "temporarily_unavailable",
                        "offers cannot be authorized at the moment",
                    ),
                    check,
                )
            }
        }
    }
}

/// Authorize one offer request, or answer why not.
async fn authorize_offer(
    authorizer: &dyn OfferAuthorizer,
    headers: &HeaderMap,
) -> Result<crate::authorizer::AuthorizedOffer, Response> {
    let credential =
        bearer_credential(headers).map_err(|check| offer_refusal_response(check, true))?;
    authorizer.authorize(credential).await.map_err(|error| {
        let check = error.failed_check();
        match error {
            AuthorizationError::DevelopmentAssertion => unauthorized(
                FailedCheck::TaskGrantClaims,
                "the presented credential was refused",
            ),
            AuthorizationError::Missing => offer_refusal_response(check, true),
            AuthorizationError::Refused(_) | AuthorizationError::KeySource => {
                offer_refusal_response(check, false)
            }
            AuthorizationError::Caller(note) => {
                let mut response = offer_refusal_response(check, false);
                response.extensions_mut().insert(note);
                response
            }
            AuthorizationError::Scope(scope) => {
                let mut response = offer_refusal_response(check, false);
                response.extensions_mut().insert(scope);
                response
            }
        }
    })
}

/// Extract one validated inbound W3C Trace Context v0 header without
/// synthesizing a fallback trace. The identifier is request-local correlation
/// only and never grants authority or enters exchange state.
fn inbound_trace(headers: &HeaderMap) -> Option<TraceContext> {
    TraceContext::from_inbound(headers)
}

/// The bearer credential a request presented, or the check its header failed:
/// no header, or one naming another scheme, is a missing credential. An
/// unreadable header, or the Bearer scheme with no token after it, is a
/// malformed credential.
fn bearer_credential(headers: &HeaderMap) -> Result<&str, FailedCheck> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next().ok_or(FailedCheck::CredentialMissing)?;
    if values.next().is_some() {
        return Err(FailedCheck::CredentialMalformed);
    }
    let value = value
        .to_str()
        .map_err(|_| FailedCheck::CredentialMalformed)?;
    registry_platform_authcommon::parse_bearer_token(value).map_err(|error| {
        const SCHEME: &[u8] = b"Bearer";
        let is_scheme_prefix = value.len() <= SCHEME.len()
            && SCHEME[..value.len()].eq_ignore_ascii_case(value.as_bytes());
        if matches!(
            error,
            registry_platform_authcommon::BearerParseError::Malformed
        ) && !is_scheme_prefix
        {
            FailedCheck::CredentialMissing
        } else {
            error.failed_check()
        }
    })
}

/// The system clock, which is the reading a serving process takes.
fn now() -> i64 {
    Utc::now().timestamp()
}

/// Every store fault, mapped without saying which entry was involved.
///
/// A wallet is told the same thing whether its code was never issued, was
/// already redeemed, or was locked out, because the difference between those is
/// exactly what a caller working through codes would want to learn.
fn store_response(
    service: &Arc<DeliveryService>,
    error: &StoreError,
    claim_refused: Outcome,
) -> Response {
    service.metrics.record_outcome(match error {
        StoreError::Saturated => Outcome::StoreSaturated,
        StoreError::Poisoned | StoreError::Unavailable => Outcome::StoreFault,
        _ => claim_refused,
    });
    refresh_store_entries_in_background(service);
    match error {
        StoreError::Unknown
        | StoreError::AlreadyRedeemed
        | StoreError::TransactionCodeRefused
        | StoreError::LockedOut => {
            refused(unredeemable_code_response(), FailedCheck::OneTimeCredential)
        }
        StoreError::Saturated | StoreError::Poisoned | StoreError::Unavailable => {
            tracing::warn!(
                target: "registry_evidence_oid4vci::service",
                "the offer store cannot take this request"
            );
            problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "this service cannot take the request at the moment",
            )
        }
    }
}

fn unredeemable_code_response() -> Response {
    problem(
        StatusCode::BAD_REQUEST,
        "invalid_grant",
        "the pre-authorized code cannot be redeemed",
    )
}

const STORE_REFRESH_IDLE: u8 = 0;
const STORE_REFRESH_RUNNING: u8 = 1;
const STORE_REFRESH_DIRTY: u8 = 2;

struct RefreshReset<'a>(&'a AtomicU8);

impl Drop for RefreshReset<'_> {
    fn drop(&mut self) {
        self.0.store(STORE_REFRESH_IDLE, Ordering::Release);
    }
}

/// Refresh the store-entries gauge without making the request wait for it.
///
/// Backends whose count is a remote scan opt out (`refresh_entries_on_request`
/// returns `false`) so only the periodic cleanup queries the database. For
/// backends that opt in, concurrent requests coalesce onto a single in-flight
/// task rather than spawning one task per request.
fn refresh_store_entries_in_background(service: &Arc<DeliveryService>) {
    if !service.store.refresh_entries_on_request() {
        return;
    }
    let state = &service.store_entries_refresh;
    let mut current = state.load(Ordering::Acquire);
    loop {
        match current {
            STORE_REFRESH_IDLE => {
                match state.compare_exchange_weak(
                    STORE_REFRESH_IDLE,
                    STORE_REFRESH_RUNNING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(observed) => current = observed,
                }
            }
            STORE_REFRESH_RUNNING => {
                match state.compare_exchange_weak(
                    STORE_REFRESH_RUNNING,
                    STORE_REFRESH_DIRTY,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return,
                    Err(observed) => current = observed,
                }
            }
            _ => return,
        }
    }
    let service = Arc::clone(service);
    tokio::spawn(async move {
        let reset = RefreshReset(&service.store_entries_refresh);
        loop {
            service
                .metrics
                .record_store_entries(service.store.maximum_keyspace_len().await);
            if service
                .store_entries_refresh
                .compare_exchange(
                    STORE_REFRESH_RUNNING,
                    STORE_REFRESH_IDLE,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                std::mem::forget(reset);
                break;
            }
            service
                .store_entries_refresh
                .swap(STORE_REFRESH_RUNNING, Ordering::AcqRel);
        }
    });
}

fn record_issuance_outcome(service: &DeliveryService, error: &IssuanceError) {
    service.metrics.record_outcome(match error {
        IssuanceError::Refused => Outcome::EvidenceRefused,
        IssuanceError::NotAvailable => Outcome::EvidenceNotAvailable,
        IssuanceError::Unavailable | IssuanceError::Malformed | IssuanceError::Configuration(_) => {
            Outcome::EvidenceUnavailable
        }
    });
}

fn warn_on_unusable_issuance(error: &IssuanceError) {
    if matches!(
        error,
        IssuanceError::Unavailable | IssuanceError::Malformed | IssuanceError::Configuration(_)
    ) {
        tracing::warn!(
            target: "registry_evidence_oid4vci::service",
            "the credential source did not answer usably"
        );
    }
}

/// An Evidence failure before a wallet access token has been claimed.
fn issuance_response(service: &DeliveryService, error: &IssuanceError) -> Response {
    record_issuance_outcome(service, error);
    match error {
        IssuanceError::Refused => refusal(
            StatusCode::FORBIDDEN,
            "invalid_credential_request",
            "the credential source refused this request",
            FailedCheck::SourceAuthority,
        ),
        IssuanceError::NotAvailable => problem(
            StatusCode::BAD_REQUEST,
            "invalid_credential_request",
            "the credential source has no evidence for this request",
        ),
        IssuanceError::Unavailable | IssuanceError::Malformed | IssuanceError::Configuration(_) => {
            warn_on_unusable_issuance(error);
            problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "credentials cannot be issued at the moment",
            )
        }
    }
}

/// An Evidence failure after the wallet access token has been claimed.
///
/// The claim is deliberately permanent. Even a transient upstream condition is
/// terminal for this credential request, so the wire must not invite a retry
/// with the token that has already been spent. The private outcome retains the
/// operator distinction while every wallet sees one Final terminal class.
fn credential_issuance_response(service: &DeliveryService, error: &IssuanceError) -> Response {
    record_issuance_outcome(service, error);
    warn_on_unusable_issuance(error);
    match error {
        IssuanceError::Refused => {
            refused(terminal_credential_response(), FailedCheck::SourceAuthority)
        }
        _ => terminal_credential_response(),
    }
}

fn terminal_credential_response() -> Response {
    problem(
        StatusCode::BAD_REQUEST,
        "credential_request_denied",
        "this credential request cannot be completed",
    )
}

fn warn_audit_unavailable() {
    tracing::warn!(
        target: "registry_evidence_oid4vci::service",
        "the audit destination did not accept the required entry"
    );
}

fn offer_audit_unavailable_response() -> Response {
    warn_audit_unavailable();
    problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "this request cannot be completed at the moment",
    )
}

fn credential_audit_unavailable_response() -> Response {
    warn_audit_unavailable();
    terminal_credential_response()
}

async fn unknown_route() -> Response {
    problem(StatusCode::NOT_FOUND, "invalid_request", "no such route")
}

/// The answer carrying the check that refused the caller in its response
/// extensions, which are never serialized. The request observer reads it.
fn refused(mut response: Response, check: FailedCheck) -> Response {
    response.extensions_mut().insert(RefusalNote::new(check));
    response
}

fn unauthorized(check: FailedCheck, description: &'static str) -> Response {
    let mut response = problem_answer(StatusCode::UNAUTHORIZED, "invalid_token", description);
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    refused(response, check)
}

/// Whether a status is an authentication or authorization refusal, which names
/// the check that failed.
fn is_refusal_status(status: StatusCode) -> bool {
    matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
}

/// An authentication or authorization refusal with the check that failed.
fn refusal(
    status: StatusCode,
    error: &'static str,
    description: impl Into<Cow<'static, str>>,
    check: FailedCheck,
) -> Response {
    refused(problem_answer(status, error, description), check)
}

/// One error shape for every answer that is not an authentication or
/// authorization refusal. Those are built by [`refusal`] and [`unauthorized`],
/// which take the failed check.
fn problem(
    status: StatusCode,
    error: &'static str,
    description: impl Into<Cow<'static, str>>,
) -> Response {
    if is_refusal_status(status) {
        tracing::error!(
            target: "registry_evidence_oid4vci::service",
            "a refusal was built without naming its failed check"
        );
        debug_assert!(
            false,
            "a refusal is built with `refusal`, which names its check"
        );
    }
    problem_answer(status, error, description)
}

/// One error shape for every refusal: the OAuth members a wallet already reads,
/// carrying fixed text chosen here and never any part of the request.
fn problem_answer(
    status: StatusCode,
    error: &'static str,
    description: impl Into<Cow<'static, str>>,
) -> Response {
    let description = description.into();
    let mut response = value_response(
        status,
        &json!({"error": error, "error_description": description}),
    );
    response.extensions_mut().insert(ProblemCode(error));
    response
}

fn value_response(status: StatusCode, value: &Value) -> Response {
    json_response(status, value.to_string().into_bytes())
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static(JSON_MEDIA_TYPE))],
        body,
    )
        .into_response()
}

/// Bound how long one request may occupy this service.
///
/// The whole request is inside the bound: reading the body, whatever the
/// handler does with it, and the outbound call behind it. A request that
/// outlives the bound is refused and its work is dropped, so a caller that
/// stalls holds a connection and a task for a configured length of time rather
/// than for as long as it likes.
async fn refuse_a_stalled_request(
    State(bound): State<Duration>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let stage = RequestStage::default();
    request.extensions_mut().insert(stage.clone());
    match tokio::time::timeout(bound, next.run(request)).await {
        Ok(response) => response,
        Err(_) => {
            tracing::warn!(
                target: "registry_evidence_oid4vci::service",
                "a request outlived the configured timeout and was refused"
            );
            stage.timeout_response()
        }
    }
}

/// Nothing this service returns belongs in a shared cache, and the token and
/// credential responses require these headers by RFC 6749 section 5.1. Applying
/// them to every route keeps a route from having to remember.
async fn add_no_store(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bearer_header_is_classified_by_what_it_lacks() {
        let classify = |value: Option<&[u8]>| {
            let mut headers = HeaderMap::new();
            if let Some(value) = value {
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_bytes(value).expect("test header is valid"),
                );
            }
            bearer_credential(&headers).map(str::to_owned)
        };
        assert_eq!(classify(Some(b"Bearer abc")), Ok("abc".to_owned()));
        assert_eq!(classify(Some(b"bearer abc")), Ok("abc".to_owned()));
        assert_eq!(classify(None), Err(FailedCheck::CredentialMissing));
        assert_eq!(
            classify(Some(b"Basic abc")),
            Err(FailedCheck::CredentialMissing)
        );
        assert_eq!(
            classify(Some(b"Basic")),
            Err(FailedCheck::CredentialMissing)
        );
        // Short prefixes of "Bearer" intentionally map to CredentialMalformed
        // to match Evidence's `is_scheme_prefix` rule, while bare non-Bearer
        // schemes such as "Basic" preserve CredentialMissing.
        assert_eq!(classify(Some(b"")), Err(FailedCheck::CredentialMalformed));
        assert_eq!(
            classify(Some(b"Bea")),
            Err(FailedCheck::CredentialMalformed)
        );
        assert_eq!(
            classify(Some(b"Bear")),
            Err(FailedCheck::CredentialMalformed)
        );
        assert_eq!(
            classify(Some(b"Bearer ")),
            Err(FailedCheck::CredentialMalformed)
        );
        assert_eq!(
            classify(Some(b"Bearer")),
            Err(FailedCheck::CredentialMalformed)
        );
        assert_eq!(
            classify(Some(&[0xff, 0xfe])),
            Err(FailedCheck::CredentialMalformed)
        );
    }

    #[test]
    fn bearer_credential_rejects_repeated_whitespace_and_comma_headers() {
        let mut repeated = HeaderMap::new();
        repeated.append(AUTHORIZATION, HeaderValue::from_static("Bearer first"));
        repeated.append(AUTHORIZATION, HeaderValue::from_static("Bearer second"));
        assert_eq!(
            bearer_credential(&repeated),
            Err(FailedCheck::CredentialMalformed)
        );
        for invalid in [
            "Bearer  abc",
            "Bearer abc def",
            "Bearer abc,def",
            "Bearer abc ",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(AUTHORIZATION, HeaderValue::from_static(invalid));
            assert_eq!(
                bearer_credential(&headers),
                Err(FailedCheck::CredentialMalformed),
                "{invalid}"
            );
        }
    }

    #[test]
    fn refusal_answers_carry_their_failed_check() {
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let response = refusal(
                status,
                "invalid_token",
                "refused",
                FailedCheck::CredentialMissing,
            );
            assert_eq!(response.status(), status);
            assert!(response.extensions().get::<RefusalNote>().is_some());
        }
        let response = unauthorized(FailedCheck::CredentialMissing, "refused");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(response.extensions().get::<RefusalNote>().is_some());
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "a refusal is built with `refusal`")]
    fn an_unauthorized_answer_built_without_a_failed_check_is_caught() {
        let _ = problem(StatusCode::UNAUTHORIZED, "invalid_token", "refused");
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "a refusal is built with `refusal`")]
    fn a_forbidden_answer_built_without_a_failed_check_is_caught() {
        let _ = problem(
            StatusCode::FORBIDDEN,
            "invalid_credential_request",
            "refused",
        );
    }

    use std::{
        fs,
        io::Write,
        net::TcpListener as StdTcpListener,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        sync::Mutex,
    };

    use async_trait::async_trait;
    use axum_test::TestServer;
    use registry_evidence_client::HolderBoundRequestSpec;
    use registry_platform_audit::AuditWriter;
    use registry_platform_authcommon::FailedCheck;

    use crate::{
        authorizer::AuthorizedOffer,
        config::{tests::canonical_tempdir, OID4VCI_RUNTIME_API_VERSION, OID4VCI_RUNTIME_KIND},
        metadata::CredentialCatalog,
        storage::{KeyRing, VersionedKey},
        testing::{
            ed25519_private_jwk, private_jwk, proof_jwt, proof_jwt_over_payload_text,
            proof_jwt_with, proof_jwt_with_header, public_jwk, unsigned_proof_jwt,
        },
    };

    const OFFER_TOKEN: &str = "offer-token";
    const OFFER_SUBJECT: &str = "institutional-offer-operator";
    const CONFIGURATION_ID: &str = "urn:example:requirement:holder-bound";

    fn test_audit() -> Arc<DeliveryAudit> {
        test_audit_with(Box::new(io::sink()))
    }

    fn test_audit_with(sink: Box<dyn Write + Send>) -> Arc<DeliveryAudit> {
        test_audit_handle(sink).0
    }

    fn test_audit_handle(sink: Box<dyn Write + Send>) -> (Arc<DeliveryAudit>, AuditWriter) {
        let writer =
            AuditWriter::from_line_sink(sink, registry_platform_config::Posture::Development);
        let audit = Arc::new(
            DeliveryAudit::with_writer(
                writer.clone(),
                b"0123456789abcdef0123456789abcdef".to_vec(),
            )
            .expect("the test audit profile is valid"),
        );
        (audit, writer)
    }

    #[derive(Clone, Default)]
    struct TestLogBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for TestLogBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("log buffer lock")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for TestLogBuffer {
        type Writer = Self;

        fn make_writer(&'writer self) -> Self::Writer {
            self.clone()
        }
    }

    impl TestLogBuffer {
        fn audit_entries(&self) -> Vec<Value> {
            let bytes = self.0.lock().expect("audit buffer lock").clone();
            String::from_utf8(bytes)
                .expect("audit is UTF-8 JSON Lines")
                .lines()
                .map(|line| serde_json::from_str(line).expect("audit entry is JSON"))
                .collect()
        }
    }

    #[derive(Clone)]
    struct FailAfterWrites {
        accepted: usize,
        writes: Arc<Mutex<usize>>,
    }

    impl FailAfterWrites {
        fn new(accepted: usize) -> Self {
            Self {
                accepted,
                writes: Arc::new(Mutex::new(0)),
            }
        }
    }

    impl Write for FailAfterWrites {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut writes = self.writes.lock().expect("failure counter lock");
            if *writes >= self.accepted {
                return Err(io::Error::other("test audit refusal"));
            }
            *writes += 1;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Authorizes exactly one credential, and nothing else.
    ///
    /// It reads no key and no configuration, which is the point: the offer
    /// boundary is reachable without anything belonging to the client half.
    struct StubAuthorizer {
        accepted: String,
    }

    #[async_trait]
    impl OfferAuthorizer for StubAuthorizer {
        async fn authorize(&self, credential: &str) -> Result<AuthorizedOffer, AuthorizationError> {
            if credential.is_empty() {
                return Err(AuthorizationError::Missing);
            }
            if credential != self.accepted {
                return Err(AuthorizationError::Refused(FailedCheck::TokenSignature));
            }
            Ok(AuthorizedOffer {
                client: Some("adopter-front-end".to_owned()),
                subject: Some(OFFER_SUBJECT.to_owned()),
            })
        }
    }

    /// An authorizer that refuses every credential for its scope and declares
    /// the scope gate it enforces.
    struct ScopeGateAuthorizer;

    #[async_trait]
    impl OfferAuthorizer for ScopeGateAuthorizer {
        async fn authorize(&self, _: &str) -> Result<AuthorizedOffer, AuthorizationError> {
            Err(AuthorizationError::Refused(FailedCheck::Scope))
        }

        fn declared_scope(&self) -> Option<registry_platform_authcommon::DeclaredScope> {
            Some(
                registry_platform_authcommon::DeclaredScope::new("scope")
                    .with_required_scope("offers:create"),
            )
        }
    }

    /// An authorizer whose issuer key set cannot be reached.
    struct UnreachableKeySetAuthorizer;

    #[async_trait]
    impl OfferAuthorizer for UnreachableKeySetAuthorizer {
        async fn authorize(&self, _: &str) -> Result<AuthorizedOffer, AuthorizationError> {
            Err(AuthorizationError::KeySource)
        }
    }

    /// Records every request it is asked to issue, and answers with one
    /// credential per holder key.
    struct RecordingIssuer {
        catalog: Arc<CredentialCatalog>,
        requests: Mutex<Vec<HolderBoundRequestSpec>>,
    }

    impl RecordingIssuer {
        fn new() -> Self {
            Self {
                catalog: Arc::new(
                    CredentialCatalog::derive(&crate::metadata::tests::document())
                        .expect("the catalog is valid"),
                ),
                requests: Mutex::new(Vec::new()),
            }
        }

        fn requests(&self) -> Vec<HolderBoundRequestSpec> {
            self.requests
                .lock()
                .expect("the recorder is usable")
                .clone()
        }
    }

    /// The exact text a stub credential is made of, so a test can prove the
    /// service passed it on without touching it.
    fn signed_credential(index: usize) -> String {
        format!("signed.credential.{index}")
    }

    #[async_trait]
    impl CredentialIssuer for RecordingIssuer {
        async fn catalog(&self) -> Result<Arc<CredentialCatalog>, IssuanceError> {
            Ok(Arc::clone(&self.catalog))
        }

        async fn issue(&self, spec: HolderBoundRequestSpec) -> Result<Vec<String>, IssuanceError> {
            let credentials = (0..spec.holder_keys.len()).map(signed_credential).collect();
            self.requests
                .lock()
                .expect("the recorder is usable")
                .push(spec);
            Ok(credentials)
        }
    }

    fn write_deployment(directory: &Path, port: u16, key_mode: u32) -> PathBuf {
        let key_path = directory.join("delivery-client.jwk.json");
        let mut key = fs::File::create(&key_path).expect("create the client key file");
        key.write_all(private_jwk("delivery-client").as_bytes())
            .expect("write the client key file");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(key_mode))
            .expect("set the client key mode");
        let audit_key_path = directory.join("audit-hash-key");
        fs::write(&audit_key_path, b"0123456789abcdef0123456789abcdef")
            .expect("write the audit hash key");
        fs::set_permissions(&audit_key_path, fs::Permissions::from_mode(0o600))
            .expect("set the audit hash key mode");

        let path = directory.join("oid4vci.yaml");
        let text = format!(
            "apiVersion: {OID4VCI_RUNTIME_API_VERSION}\n\
             kind: {OID4VCI_RUNTIME_KIND}\n\
             credentialIssuer: https://wallet.example.org\n\
             listener:\n  bind: 127.0.0.1:{port}\n\
             secretProviders:\n  file:\n    root: {root}\n\
             audit:\n  destination: file\n  path: {root}/audit.jsonl\n  hashKeyRef: secret:file/audit-hash-key\n\
             evidence:\n  baseUrl: https://evidence.example.org\n\
             tokenClient:\n  tokenEndpoint: https://mint.example.org/token\n  clientId: evidence-oid4vci\n  privateKeyRef: secret:file/delivery-client.jwk.json\n  clientAssertionAudience: https://mint.example.org\n\
             offers:\n  issuers:\n    primary:\n      issuer: https://mint.example.org\n      jwksSource: {{type: uri, uri: https://mint.example.org/.well-known/jwks.json}}\n      audience: https://wallet.example.org\n      allowedClients: [adopter-front-end]\n  requiredScopes: [oid4vci:offer]\n",
            root = directory.display(),
        );
        fs::write(&path, text).expect("write the configuration document");
        path
    }

    fn load_deployment(directory: &Path) -> DeliveryConfig {
        DeliveryConfig::load(
            &write_deployment(directory, 8090, 0o600),
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the deployment configuration loads")
    }

    #[tokio::test]
    async fn the_development_body_names_the_failed_check_and_production_does_not() {
        use registry_platform_config::{DeclaredPosture, Posture, PostureReport, PostureSource};
        let directory = canonical_tempdir();
        let openapi = crate::contracts::openapi_document();
        let schema = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&openapi["components"]["schemas"]["Problem"])
            .expect("problem schema compiles");
        for (posture, expected) in [
            (Posture::Production, None),
            (Posture::Development, Some("credential-missing")),
        ] {
            let mut config = load_deployment(directory.path());
            config.posture = PostureReport::new(DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            });
            let (service, _) = wired_service_over(config);
            let response = TestServer::new(build_app(service))
                .post(OFFERS_PATH)
                .json(&offer_body(false))
                .await;
            assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
            let mut problem = response.json::<Value>();
            assert_eq!(problem["failedCheck"].as_str(), expected);
            assert!(schema.is_valid(&problem), "{problem}");
            problem["failedCheck"] = json!(false);
            assert!(!schema.is_valid(&problem), "{problem}");
        }
    }

    /// A service over the two stubs, so a test drives the protocol rather than
    /// the network.
    fn wired_service(directory: &Path) -> (Arc<DeliveryService>, Arc<RecordingIssuer>) {
        wired_service_over(load_deployment(directory))
    }

    /// The same two stubs, over a configuration a test wrote itself.
    fn wired_service_over(config: DeliveryConfig) -> (Arc<DeliveryService>, Arc<RecordingIssuer>) {
        wired_service_over_with_audit(config, test_audit())
    }

    fn wired_service_over_with_audit(
        config: DeliveryConfig,
        audit: Arc<DeliveryAudit>,
    ) -> (Arc<DeliveryService>, Arc<RecordingIssuer>) {
        let issuer = Arc::new(RecordingIssuer::new());
        let service = Arc::new(DeliveryService::with_halves(
            config,
            Arc::new(StubAuthorizer {
                accepted: OFFER_TOKEN.to_owned(),
            }),
            Arc::clone(&issuer) as Arc<dyn CredentialIssuer>,
            audit,
        ));
        (service, issuer)
    }

    /// The selector value an offer asks about.
    ///
    /// Distinctive on purpose: a test that proves a refusal quoted no selector
    /// value has to scan for something that could only have come from the
    /// request.
    const SELECTOR_VALUE: &str = "subject-identifier-value";

    fn offer_body(transaction_code: bool) -> Value {
        json!({
            "credentialConfigurationId": CONFIGURATION_ID,
            "subjects": [{"role": "primary", "selectorValues": {"identifier": SELECTOR_VALUE}}],
            "transactionCode": transaction_code,
        })
    }

    /// A token request, as the form-encoded pairs a wallet sends.
    fn token_form(code: &str, transaction_code: Option<&str>) -> Vec<(String, String)> {
        let mut form = vec![
            (
                "grant_type".to_owned(),
                crate::PRE_AUTHORIZED_CODE_GRANT_TYPE.to_owned(),
            ),
            ("pre-authorized_code".to_owned(), code.to_owned()),
        ];
        if let Some(transaction_code) = transaction_code {
            form.push(("tx_code".to_owned(), transaction_code.to_owned()));
        }
        form
    }

    /// The pre-authorized code an offer response carries.
    fn offered_code(offer: &Value) -> String {
        offer["credentialOffer"]["grants"][crate::PRE_AUTHORIZED_CODE_GRANT_TYPE]
            ["pre-authorized_code"]
            .as_str()
            .expect("the offer carries a pre-authorized code")
            .to_owned()
    }

    /// Walk the whole flow up to the access token, as a wallet would.
    async fn access_token(server: &TestServer) -> String {
        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        let code = offered_code(&created.json());

        let granted = server.post(TOKEN_PATH).form(&token_form(&code, None)).await;
        assert_eq!(granted.status_code(), StatusCode::OK);
        granted.json::<Value>()["access_token"]
            .as_str()
            .expect("the token response carries an access token")
            .to_owned()
    }

    /// Ask for a nonce the way the specification says a wallet does, with no
    /// authorization at all. Every flow below therefore walks the path a
    /// conforming wallet walks.
    async fn minted_nonce(server: &TestServer) -> String {
        let response = server.post(NONCE_PATH).await;
        assert_eq!(response.status_code(), StatusCode::OK);
        response.json::<Value>()["c_nonce"]
            .as_str()
            .expect("the nonce response carries a nonce")
            .to_owned()
    }

    #[tokio::test]
    async fn offer_audit_failure_releases_no_offer() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(FailAfterWrites::new(0))),
        );
        let server = TestServer::new(build_app(Arc::clone(&service)));

        let response = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;

        assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(service.store.len().await, 0);
        assert!(issuer.requests().is_empty());
        let body = response.as_bytes();
        assert!(!body
            .windows(SELECTOR_VALUE.len())
            .any(|window| window == SELECTOR_VALUE.as_bytes()));
    }

    #[tokio::test]
    async fn a_failed_required_audit_destination_makes_the_process_unready() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(FailAfterWrites::new(0))),
        );
        let server = TestServer::new(build_app(service));

        server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await
            .assert_status_service_unavailable();

        server.get(HEALTH_PATH).await.assert_status_ok();
        let readiness = server.get(READY_PATH).await;
        assert_eq!(readiness.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        let body = readiness.json::<Value>();
        assert_eq!(body, json!({"status":"not_ready"}));

        let contract = crate::contracts::openapi_document();
        let response_schema = &contract["paths"][READY_PATH]["get"]["responses"]["503"]["content"]
            ["application/json"]["schema"];
        assert_eq!(
            response_schema["$ref"],
            "#/components/schemas/ReadinessResponse"
        );
        let documented = &contract["components"]["schemas"]["ReadinessResponse"];
        assert!(documented["properties"]["status"]["enum"]
            .as_array()
            .expect("readiness statuses are an array")
            .contains(&body["status"]));
        assert_eq!(documented["additionalProperties"], false);
        assert!(documented["required"]
            .as_array()
            .expect("required readiness members are an array")
            .iter()
            .any(|member| member == "status"));
    }

    #[tokio::test]
    async fn credential_audit_request_failure_precedes_proof_and_evidence_io() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(FailAfterWrites::new(2))),
        );
        let server = TestServer::new(build_app(service));
        let token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("audit-request-failure");
        let request = json!({
            "credential_configuration_id": CONFIGURATION_ID,
            "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
        });

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<Value>()["error"],
            "credential_request_denied"
        );
        assert!(issuer.requests().is_empty());

        let retry = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
            .await;
        assert_eq!(retry.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn credential_audit_response_failure_releases_no_credential() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(FailAfterWrites::new(3))),
        );
        let server = TestServer::new(build_app(service));
        let token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("audit-response-failure");
        let request = json!({
            "credential_configuration_id": CONFIGURATION_ID,
            "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
        });

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<Value>()["error"],
            "credential_request_denied"
        );
        assert_eq!(issuer.requests().len(), 1);
        assert!(!String::from_utf8_lossy(response.as_bytes()).contains("signed.credential"));

        let retry = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
            .await;
        assert_eq!(retry.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn proof_refusal_audit_failure_is_terminal_and_releases_nothing() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(FailAfterWrites::new(3))),
        );
        let server = TestServer::new(build_app(service));
        let token = access_token(&server).await;
        let request = json!({
            "credential_configuration_id": CONFIGURATION_ID,
            "proofs": {"jwt": ["not-a-proof"]},
        });

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<Value>()["error"],
            "credential_request_denied"
        );
        assert!(issuer.requests().is_empty());

        let retry = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
            .await;
        assert_eq!(retry.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn a_real_wallet_flow_links_offer_attribution_to_delivery() {
        let directory = canonical_tempdir();
        let captured = TestLogBuffer::default();
        let (service, issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(captured.clone())),
        );
        let server = TestServer::new(build_app(service));
        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        let code = offered_code(&created.json());
        let granted = server.post(TOKEN_PATH).form(&token_form(&code, None)).await;
        assert_eq!(granted.status_code(), StatusCode::OK);
        let token = granted.json::<Value>()["access_token"]
            .as_str()
            .expect("the token response carries an access token")
            .to_owned();
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("correlated-delivery");
        let proof = proof_jwt(&key, "https://wallet.example.org", &nonce, now());
        let request = json!({
            "credential_configuration_id": CONFIGURATION_ID,
            "proofs": {"jwt": [&proof]},
        });

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
            .await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(issuer.requests().len(), 1);

        let entries = captured.audit_entries();
        assert_eq!(entries.len(), 4);
        let correlation = entries[0]["correlation"]
            .as_str()
            .expect("the offer carries a correlation");
        assert!(entries
            .iter()
            .all(|entry| entry["correlation"] == correlation));
        assert_eq!(entries[1]["record"]["outcome"], "created");
        assert_eq!(entries[3]["record"]["outcome"], "released");
        let rendered = serde_json::to_string(&entries).expect("audit renders");
        for forbidden in [
            "adopter-front-end",
            OFFER_SUBJECT,
            SELECTOR_VALUE,
            CONFIGURATION_ID,
            &code,
            &token,
            &nonce,
            &proof,
            "signed.credential",
        ] {
            assert!(!rendered.contains(forbidden), "audit exposed {forbidden}");
        }
    }

    #[tokio::test]
    async fn a_post_claim_proof_refusal_is_a_terminal_audit_outcome() {
        let directory = canonical_tempdir();
        let captured = TestLogBuffer::default();
        let (service, issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(captured.clone())),
        );
        let server = TestServer::new(build_app(service));
        let token = access_token(&server).await;
        let request = json!({
            "credential_configuration_id": CONFIGURATION_ID,
            "proofs": {"jwt": ["not-a-proof"]},
        });

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&request)
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert!(issuer.requests().is_empty());
        let entries = captured.audit_entries();
        assert_eq!(entries[3]["record"]["outcome"], "proof_refused");
    }

    fn assert_no_trace_headers(response: &axum_test::TestResponse) {
        assert!(response.maybe_header("traceparent").is_none());
        assert!(response.maybe_header("tracestate").is_none());
    }

    fn assert_audit_pair(
        pair: &[Value],
        operation: &str,
        terminal_outcome: &str,
        expected_trace: Option<&str>,
    ) -> String {
        assert_eq!(
            pair.len(),
            2,
            "{operation}/{terminal_outcome}: expected request and response pair"
        );
        let correlation = pair[0]["correlation"]
            .as_str()
            .expect("audit entry carries opaque correlation")
            .to_owned();
        assert_eq!(pair[1]["correlation"], correlation);
        assert_eq!(pair[0]["phase"], "request");
        assert_eq!(pair[1]["phase"], "response");
        assert_eq!(pair[0]["record"]["operation"], operation);
        assert_eq!(pair[0]["record"]["outcome"], "attempted");
        assert_eq!(pair[1]["record"]["operation"], operation);
        assert_eq!(pair[1]["record"]["outcome"], terminal_outcome);
        for entry in pair {
            let record = entry["record"].as_object().expect("record object");
            assert_eq!(
                record.get("traceId").and_then(Value::as_str),
                expected_trace,
                "{operation}/{terminal_outcome}: unexpected traceId"
            );
            if expected_trace.is_none() {
                assert!(
                    !record.contains_key("traceId"),
                    "{operation}/{terminal_outcome}: traceId must be omitted"
                );
            }
            assert!(
                record.keys().all(|key| matches!(
                    key.as_str(),
                    "operation" | "outcome" | "clientPseudonym" | "subjectPseudonym" | "traceId"
                )),
                "{operation}/{terminal_outcome}: unexpected audit record field"
            );
        }
        correlation
    }

    fn assert_audit_excludes(entries: &[Value], forbidden: &[(&str, &str)]) {
        let rendered = serde_json::to_string(entries).expect("audit renders");
        for (label, needle) in forbidden {
            assert!(!rendered.contains(needle), "audit exposed {label}");
        }
    }

    async fn post_traced_offer(
        server: &TestServer,
        traceparents: &[&str],
        tracestate: Option<&str>,
    ) -> axum_test::TestResponse {
        let mut request = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"));
        for value in traceparents {
            request = request.add_header("traceparent", *value);
        }
        if let Some(state) = tracestate {
            request = request.add_header("tracestate", state);
        }
        let response = request.json(&offer_body(false)).await;
        assert_no_trace_headers(&response);
        response
    }

    async fn redeem_code_for_token(
        server: &TestServer,
        code: &str,
        traceparent: Option<&str>,
        tracestate: Option<&str>,
    ) -> String {
        let mut request = server.post(TOKEN_PATH);
        if let Some(value) = traceparent {
            request = request.add_header("traceparent", value);
        }
        if let Some(state) = tracestate {
            request = request.add_header("tracestate", state);
        }
        let granted = request.form(&token_form(code, None)).await;
        assert_eq!(granted.status_code(), StatusCode::OK);
        assert_no_trace_headers(&granted);
        granted.json::<Value>()["access_token"]
            .as_str()
            .expect("the token response carries an access token")
            .to_owned()
    }

    async fn valid_proof_for(server: &TestServer, key: &str) -> String {
        let nonce = minted_nonce(server).await;
        proof_jwt(key, "https://wallet.example.org", &nonce, now())
    }

    async fn post_traced_credential(
        server: &TestServer,
        token: &str,
        proof: &str,
        traceparents: &[&str],
        tracestate: Option<&str>,
    ) -> axum_test::TestResponse {
        let mut request = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"));
        for value in traceparents {
            request = request.add_header("traceparent", *value);
        }
        if let Some(state) = tracestate {
            request = request.add_header("tracestate", state);
        }
        let response = request
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": [proof]},
            }))
            .await;
        assert_no_trace_headers(&response);
        response
    }

    mod trace_forwarding {
        use super::*;
        use crate::draft13 as draft;
        use registry_platform_config::{DeclaredPosture, Posture, PostureReport, PostureSource};

        const CATALOG: &str = "00-1234567890abcdef1234567890abcdef-abcdef0123456789-01";
        const OFFER: &str = "00-0123456789abcdef0123456789abcdef-1122334455667788-01";
        const DELIVERY: &str = "00-fedcba9876543210fedcba9876543210-8877665544332211-00";
        const UNTRACED: &[&[&str]] = &[&[], &["malformed"], &[OFFER, DELIVERY]];

        struct Call {
            path: String,
            parents: Vec<HeaderValue>,
            has_state: bool,
        }

        struct Calls(std::sync::mpsc::Receiver<Call>);

        impl Calls {
            fn assert_one(&self, path: &str, expected: Option<&str>) {
                let call = self.0.try_recv().expect("an Evidence call");
                assert_eq!(call.path, path);
                assert!(!call.has_state);
                let mut values = call.parents.iter();
                assert_eq!(
                    values.next().map(HeaderValue::as_bytes),
                    expected.map(str::as_bytes),
                    "{path}"
                );
                assert!(values.next().is_none());
                assert!(self.0.try_recv().is_err(), "unexpected extra Evidence call");
            }
        }

        async fn record(
            State(calls): State<std::sync::mpsc::Sender<Call>>,
            request: Request<Body>,
            next: Next,
        ) -> Response {
            let headers = request.headers();
            let call = Call {
                path: request.uri().path().to_owned(),
                parents: headers.get_all("traceparent").iter().cloned().collect(),
                has_state: headers.contains_key("tracestate"),
            };
            if call.path != "/oauth2/token" || !call.parents.is_empty() || call.has_state {
                calls.send(call).unwrap();
            }
            next.run(request).await
        }

        fn server() -> (TestServer, TestServer, Calls) {
            let (tx, rx) = std::sync::mpsc::channel();
            let evidence = TestServer::builder()
                .http_transport()
                .build(crate::issuer::tests::evidence_app().layer(from_fn_with_state(tx, record)));
            let mut config = crate::config::tests::valid_config();
            config.draft13_profile = true;
            config.posture = PostureReport::new(DeclaredPosture {
                posture: Posture::Development,
                source: PostureSource::Flag,
            });
            let origin = evidence
                .server_address()
                .unwrap()
                .origin()
                .ascii_serialization();
            config.evidence.base_url = origin.clone();
            config.token_client.token_endpoint = format!("{origin}/oauth2/token");
            config.token_client.client_assertion_audience = origin;
            let issuer = EvidenceIssuer::new(&config, &private_jwk("delivery-client")).unwrap();
            let service = DeliveryService::with_halves(
                config,
                Arc::new(StubAuthorizer {
                    accepted: OFFER_TOKEN.to_owned(),
                }),
                Arc::new(issuer),
                test_audit(),
            );
            (
                TestServer::new(build_app(Arc::new(service))),
                evidence,
                Calls(rx),
            )
        }

        async fn send(
            mut request: axum_test::TestRequest,
            parents: &[&str],
            status: StatusCode,
        ) -> Value {
            for parent in parents {
                request = request.add_header("traceparent", *parent);
            }
            let response = request.add_header("tracestate", "vendor=canary").await;
            assert_eq!(response.status_code(), status);
            assert_no_trace_headers(&response);
            let body = response.json::<Value>();
            assert!(body.get("traceId").is_none());
            body
        }

        fn offer(server: &TestServer, path: &str) -> axum_test::TestRequest {
            server
                .post(path)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
        }

        async fn catalog_miss(path: &str, parents: &[&str], expected: Option<&str>) {
            let (wallet, _evidence, calls) = server();
            if matches!(path, OFFERS_PATH | draft::OFFERS_PATH) {
                send(offer(&wallet, path), parents, StatusCode::CREATED).await;
            } else {
                send(wallet.get(path), parents, StatusCode::OK).await;
            }
            calls.assert_one("/v1/evidence-definitions", expected);
            send(
                wallet.get(ISSUER_METADATA_PATH),
                &[DELIVERY],
                StatusCode::OK,
            )
            .await;
            assert!(calls.0.try_recv().is_err(), "cache hit must not rediscover");
        }

        async fn check_discovery(path: &str, trace: &str) {
            for parents in UNTRACED {
                catalog_miss(path, parents, None).await;
            }
            catalog_miss(path, &[trace], Some(trace)).await;
        }

        #[tokio::test]
        async fn final_metadata_catalog_miss() {
            check_discovery(ISSUER_METADATA_PATH, CATALOG).await;
        }

        #[tokio::test]
        async fn draft13_metadata_catalog_miss() {
            check_discovery(draft::ISSUER_METADATA_PATH, CATALOG).await;
        }

        #[tokio::test]
        async fn final_offer_catalog_miss() {
            check_discovery(OFFERS_PATH, OFFER).await;
        }

        #[tokio::test]
        async fn draft13_offer_catalog_miss() {
            check_discovery(draft::OFFERS_PATH, OFFER).await;
        }

        async fn deliver(wallet: &TestServer, profile: Profile, parents: &[&str]) {
            let (offers, token, credential) = match profile {
                Profile::Final => (OFFERS_PATH, TOKEN_PATH, CREDENTIAL_PATH),
                Profile::Draft13 => (
                    draft::OFFERS_PATH,
                    draft::TOKEN_PATH,
                    draft::CREDENTIAL_PATH,
                ),
            };
            let created = send(offer(wallet, offers), &[OFFER], StatusCode::CREATED).await;
            let grant = send(
                wallet
                    .post(token)
                    .form(&token_form(&offered_code(&created), None)),
                &[],
                StatusCode::OK,
            )
            .await;
            let key = private_jwk("delivery-holder");
            let body = match profile {
                Profile::Final => json!({
                    "credential_configuration_id": CONFIGURATION_ID,
                    "proofs": {"jwt": [valid_proof_for(wallet, &key).await]},
                }),
                Profile::Draft13 => {
                    let audience = created["credentialOffer"]["credential_issuer"]
                        .as_str()
                        .unwrap();
                    let proof =
                        proof_jwt(&key, audience, grant["c_nonce"].as_str().unwrap(), now());
                    json!({
                        "format": "dc+sd-jwt",
                        "vct": "urn:example:evidence-type:holder-bound",
                        "proof": {"proof_type": "jwt", "jwt": proof},
                    })
                }
            };
            let token = grant["access_token"].as_str().unwrap();
            send(
                wallet
                    .post(credential)
                    .add_header("authorization", format!("Bearer {token}"))
                    .json(&body),
                parents,
                StatusCode::OK,
            )
            .await;
        }

        async fn check_delivery(profile: Profile) {
            let (wallet, _evidence, calls) = server();
            send(wallet.get(ISSUER_METADATA_PATH), &[], StatusCode::OK).await;
            calls.assert_one("/v1/evidence-definitions", None);
            deliver(&wallet, profile, &[DELIVERY]).await;
            calls.assert_one("/v1/evidence", Some(DELIVERY));
            for parents in UNTRACED {
                deliver(&wallet, profile, parents).await;
                calls.assert_one("/v1/evidence", None);
            }
        }

        #[tokio::test]
        async fn final_delivery_uses_only_the_current_request() {
            check_delivery(Profile::Final).await;
        }

        #[tokio::test]
        async fn draft13_delivery_uses_only_the_current_request() {
            check_delivery(Profile::Draft13).await;
        }

        #[tokio::test]
        async fn cached_discovery_does_not_contaminate_overlapping_deliveries() {
            let (wallet, _evidence, calls) = server();
            send(
                wallet.get(draft::ISSUER_METADATA_PATH),
                &[CATALOG],
                StatusCode::OK,
            )
            .await;
            calls.assert_one("/v1/evidence-definitions", Some(CATALOG));
            tokio::join!(
                deliver(&wallet, Profile::Final, &[DELIVERY]),
                deliver(&wallet, Profile::Draft13, &[]),
            );
            let mut observed = calls
                .0
                .try_iter()
                .map(|call| {
                    assert_eq!(call.path, "/v1/evidence");
                    assert!(!call.has_state);
                    call.parents
                })
                .collect::<Vec<_>>();
            observed.sort_by_key(Vec::len);
            assert_eq!(observed, [vec![], vec![HeaderValue::from_static(DELIVERY)]]);
        }
    }

    #[tokio::test]
    async fn audited_offer_and_credential_requests_record_valid_inbound_trace_id() {
        const OFFER_TRACE: &str = "0123456789abcdef0123456789abcdef";
        const OFFER_SPAN: &str = "1122334455667788";
        const TOKEN_TRACE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const NONCE_TRACE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const DELIVERY_TRACE: &str = "fedcba9876543210fedcba9876543210";
        const DELIVERY_SPAN: &str = "8877665544332211";

        let offer_tp = format!("00-{OFFER_TRACE}-{OFFER_SPAN}-01");
        let token_tp = format!("00-{TOKEN_TRACE}-1234567890abcdef-01");
        let nonce_tp = format!("00-{NONCE_TRACE}-1234567890abcdef-01");
        let delivery_tp = format!("00-{DELIVERY_TRACE}-{DELIVERY_SPAN}-01");

        let directory = canonical_tempdir();
        let captured = TestLogBuffer::default();
        let (service, issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(captured.clone())),
        );
        let server = TestServer::new(build_app(service));

        let created =
            post_traced_offer(&server, &[offer_tp.as_str()], Some("vendor=offer-canary")).await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        let code = offered_code(&created.json());

        // Unaudited /token and /nonce emit no audit entries and return no trace headers.
        let token = redeem_code_for_token(
            &server,
            &code,
            Some(token_tp.as_str()),
            Some("vendor=token-canary"),
        )
        .await;
        let nonce_response = server
            .post(NONCE_PATH)
            .add_header("traceparent", nonce_tp.as_str())
            .add_header("tracestate", "vendor=nonce-canary")
            .await;
        assert_eq!(nonce_response.status_code(), StatusCode::OK);
        assert_no_trace_headers(&nonce_response);
        let nonce = nonce_response.json::<Value>()["c_nonce"]
            .as_str()
            .expect("nonce")
            .to_owned();
        assert_eq!(captured.audit_entries().len(), 2);

        let key = private_jwk("traced-delivery");
        let proof = proof_jwt(&key, "https://wallet.example.org", &nonce, now());
        let delivered = post_traced_credential(
            &server,
            &token,
            &proof,
            &[delivery_tp.as_str()],
            Some("vendor=delivery-canary"),
        )
        .await;
        assert_eq!(delivered.status_code(), StatusCode::OK);
        assert_eq!(issuer.requests().len(), 1);

        let entries = captured.audit_entries();
        assert_eq!(entries.len(), 4);
        let offer_corr = assert_audit_pair(
            &entries[0..2],
            "offer_creation",
            "created",
            Some(OFFER_TRACE),
        );
        let delivery_corr = assert_audit_pair(
            &entries[2..4],
            "credential_delivery",
            "released",
            Some(DELIVERY_TRACE),
        );
        assert_eq!(offer_corr, delivery_corr);
        assert_ne!(offer_corr, OFFER_TRACE);
        assert_ne!(offer_corr, DELIVERY_TRACE);

        assert_audit_excludes(
            &entries,
            &[
                ("offer-span", OFFER_SPAN),
                ("delivery-span", DELIVERY_SPAN),
                ("token-trace", TOKEN_TRACE),
                ("nonce-trace", NONCE_TRACE),
                ("offer-raw-traceparent", offer_tp.as_str()),
                ("delivery-raw-traceparent", delivery_tp.as_str()),
                ("offer-tracestate", "vendor=offer-canary"),
                ("delivery-tracestate", "vendor=delivery-canary"),
                ("token-tracestate", "vendor=token-canary"),
                ("nonce-tracestate", "vendor=nonce-canary"),
                ("client-canary", "adopter-front-end"),
                ("subject-canary", OFFER_SUBJECT),
                ("selector-canary", SELECTOR_VALUE),
                ("configuration-id", CONFIGURATION_ID),
                ("credential-canary", "signed.credential"),
            ],
        );
    }

    #[tokio::test]
    async fn inbound_trace_id_does_not_bleed_between_offer_and_credential_requests() {
        const OFFER_TRACE: &str = "11111111111111111111111111111111";
        const DELIVERY_TRACE: &str = "22222222222222222222222222222222";
        const CASES: &[(&str, Option<&str>, Option<&str>)] = &[
            ("traced-offer-untraced-delivery", Some(OFFER_TRACE), None),
            ("untraced-offer-traced-delivery", None, Some(DELIVERY_TRACE)),
        ];

        let directory = canonical_tempdir();
        let captured = TestLogBuffer::default();
        let (service, _issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(captured.clone())),
        );
        let server = TestServer::new(build_app(service));
        let key = private_jwk("no-bleed");

        for (label, offer_trace, delivery_trace) in CASES {
            let before = captured.audit_entries().len();
            let offer_tp = offer_trace.map(|id| format!("00-{id}-1122334455667788-01"));
            let delivery_tp = delivery_trace.map(|id| format!("00-{id}-8877665544332211-01"));
            let offer_headers = offer_tp.as_deref();
            let delivery_headers = delivery_tp.as_deref();

            let created = post_traced_offer(&server, offer_headers.as_slice(), None).await;
            assert_eq!(created.status_code(), StatusCode::CREATED, "{label}");
            let code = offered_code(&created.json());
            let token = redeem_code_for_token(&server, &code, None, None).await;
            let proof = valid_proof_for(&server, &key).await;
            let delivered =
                post_traced_credential(&server, &token, &proof, delivery_headers.as_slice(), None)
                    .await;
            assert_eq!(delivered.status_code(), StatusCode::OK, "{label}");

            let entries = captured.audit_entries();
            assert_eq!(entries.len(), before + 4, "{label}");
            let offer_corr = assert_audit_pair(
                &entries[before..before + 2],
                "offer_creation",
                "created",
                *offer_trace,
            );
            let delivery_corr = assert_audit_pair(
                &entries[before + 2..before + 4],
                "credential_delivery",
                "released",
                *delivery_trace,
            );
            assert_eq!(offer_corr, delivery_corr, "{label}");
        }
    }

    #[tokio::test]
    async fn audited_offer_and_credential_refusals_record_valid_inbound_trace_id() {
        const PROOF_REFUSED_TRACE: &str = "33333333333333333333333333333333";
        const EVIDENCE_REFUSED_TRACE: &str = "44444444444444444444444444444444";
        const OFFER_REFUSED_TRACE: &str = "55555555555555555555555555555555";
        const UNAUDITED_TRACE: &str = "66666666666666666666666666666666";

        let proof_refused_tp = format!("00-{PROOF_REFUSED_TRACE}-8877665544332211-01");
        let evidence_refused_tp = format!("00-{EVIDENCE_REFUSED_TRACE}-8877665544332211-01");
        let offer_refused_tp = format!("00-{OFFER_REFUSED_TRACE}-1122334455667788-01");
        let unaudited_tp = format!("00-{UNAUDITED_TRACE}-1122334455667788-01");

        let directory = canonical_tempdir();
        let captured = TestLogBuffer::default();
        let (service, _issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(captured.clone())),
        );
        let server = TestServer::new(build_app(service));

        // 1. Post-claim proof refusal carries inbound traceId and keeps token spent.
        let token = access_token(&server).await;
        let refused = post_traced_credential(
            &server,
            &token,
            "not-a-proof",
            &[proof_refused_tp.as_str()],
            None,
        )
        .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
        let retried = post_traced_credential(
            &server,
            &token,
            "not-a-proof",
            &[unaudited_tp.as_str()],
            None,
        )
        .await;
        assert_eq!(retried.status_code(), StatusCode::UNAUTHORIZED);
        let entries = captured.audit_entries();
        assert_eq!(entries.len(), 4);
        assert_audit_pair(
            &entries[2..4],
            "credential_delivery",
            "proof_refused",
            Some(PROOF_REFUSED_TRACE),
        );

        // 2. Unaudited refusals emit no audit entries even with valid traceparent.
        let before = captured.audit_entries().len();
        let unauth_offer = server
            .post(OFFERS_PATH)
            .add_header("traceparent", unaudited_tp.as_str())
            .json(&offer_body(false))
            .await;
        assert_eq!(unauth_offer.status_code(), StatusCode::UNAUTHORIZED);
        assert_no_trace_headers(&unauth_offer);
        let bad_offer = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .add_header("traceparent", unaudited_tp.as_str())
            .json(&json!({"credentialConfigurationId": "urn:example:unknown", "subjects": []}))
            .await;
        assert_eq!(bad_offer.status_code(), StatusCode::BAD_REQUEST);
        assert_no_trace_headers(&bad_offer);
        assert_eq!(captured.audit_entries().len(), before);
        assert_audit_excludes(
            &captured.audit_entries(),
            &[("unaudited-trace", UNAUDITED_TRACE)],
        );

        // 3. Post-claim Evidence refusal carries inbound traceId on both halves.
        let evidence_captured = TestLogBuffer::default();
        let refusing_service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory.path()),
            Arc::new(StubAuthorizer {
                accepted: OFFER_TOKEN.to_owned(),
            }),
            Arc::new(RefusingIssuer {
                inner: RecordingIssuer::new(),
                catalog_refused: false,
            }),
            test_audit_with(Box::new(evidence_captured.clone())),
        ));
        let refusing_server = TestServer::new(build_app(refusing_service));
        let token = access_token(&refusing_server).await;
        let key = private_jwk("refusing-delivery");
        let proof = valid_proof_for(&refusing_server, &key).await;
        let refused = post_traced_credential(
            &refusing_server,
            &token,
            &proof,
            &[evidence_refused_tp.as_str()],
            None,
        )
        .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            refused.json::<Value>()["error"],
            "credential_request_denied"
        );
        let entries = evidence_captured.audit_entries();
        assert_eq!(entries.len(), 4);
        assert_audit_pair(
            &entries[2..4],
            "credential_delivery",
            "evidence_refused",
            Some(EVIDENCE_REFUSED_TRACE),
        );

        // 4. Audited offer refusal on store saturation carries inbound traceId on both halves.
        let saturated_captured = TestLogBuffer::default();
        let (saturated_server, _service, _issuer) = late_service_refusing(
            Late::Count,
            Some((Late::Offer, || StoreError::Saturated)),
            test_audit_with(Box::new(saturated_captured.clone())),
        );
        let refused_offer =
            post_traced_offer(&saturated_server, &[offer_refused_tp.as_str()], None).await;
        assert_eq!(refused_offer.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        let entries = saturated_captured.audit_entries();
        assert_eq!(entries.len(), 2);
        assert_audit_pair(
            &entries[0..2],
            "offer_creation",
            "refused",
            Some(OFFER_REFUSED_TRACE),
        );
    }

    #[tokio::test]
    async fn malformed_absent_and_duplicate_traceparent_headers_omit_trace_id_without_fallback() {
        const VALID_FIRST: &str = "00-0123456789abcdef0123456789abcdef-1122334455667788-01";
        const VALID_SECOND: &str = "00-fedcba9876543210fedcba9876543210-8877665544332211-00";
        const CASES: &[(&str, &[&str])] = &[
            ("absent", &[]),
            ("malformed-text", &["not-a-traceparent"]),
            (
                "malformed-zero-trace",
                &["00-00000000000000000000000000000000-1122334455667788-01"],
            ),
            (
                "malformed-uppercase",
                &["00-0123456789ABCDEF0123456789abcdef-1122334455667788-01"],
            ),
            (
                "malformed-version",
                &["01-0123456789abcdef0123456789abcdef-1122334455667788-01"],
            ),
            ("duplicate-valid", &[VALID_FIRST, VALID_SECOND]),
            ("duplicate-mixed", &[VALID_FIRST, "not-a-traceparent"]),
        ];

        let directory = canonical_tempdir();
        let captured = TestLogBuffer::default();
        let (service, _issuer) = wired_service_over_with_audit(
            load_deployment(directory.path()),
            test_audit_with(Box::new(captured.clone())),
        );
        let server = TestServer::new(build_app(service));
        let key = private_jwk("invalid-traceparent");

        for (label, header_values) in CASES {
            let before = captured.audit_entries().len();

            let created =
                post_traced_offer(&server, header_values, Some("vendor=invalid-case-canary")).await;
            assert_eq!(created.status_code(), StatusCode::CREATED, "{label}");
            let code = offered_code(&created.json());
            let token = redeem_code_for_token(&server, &code, None, None).await;
            let proof = valid_proof_for(&server, &key).await;

            let delivered = post_traced_credential(
                &server,
                &token,
                &proof,
                header_values,
                Some("vendor=invalid-case-canary"),
            )
            .await;
            assert_eq!(delivered.status_code(), StatusCode::OK, "{label}");

            let refused_token = access_token(&server).await;
            let refused = post_traced_credential(
                &server,
                &refused_token,
                "not-a-proof",
                header_values,
                Some("vendor=invalid-case-canary"),
            )
            .await;
            assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST, "{label}");

            let entries = captured.audit_entries();
            assert_eq!(entries.len(), before + 8, "{label}");
            assert_audit_pair(
                &entries[before..before + 2],
                "offer_creation",
                "created",
                None,
            );
            assert_audit_pair(
                &entries[before + 2..before + 4],
                "credential_delivery",
                "released",
                None,
            );
            assert_audit_pair(
                &entries[before + 4..before + 6],
                "offer_creation",
                "created",
                None,
            );
            assert_audit_pair(
                &entries[before + 6..before + 8],
                "credential_delivery",
                "proof_refused",
                None,
            );
        }

        assert_audit_excludes(
            &captured.audit_entries(),
            &[
                ("first-duplicate-trace", "0123456789abcdef0123456789abcdef"),
                ("second-duplicate-trace", "fedcba9876543210fedcba9876543210"),
                ("malformed-traceparent", "not-a-traceparent"),
                ("invalid-case-tracestate", "vendor=invalid-case-canary"),
            ],
        );
    }

    #[tokio::test]
    async fn timed_out_audited_offer_and_credential_requests_record_unfinished_with_inbound_trace_id(
    ) {
        struct SlowIssuer {
            inner: RecordingIssuer,
        }

        #[async_trait]
        impl CredentialIssuer for SlowIssuer {
            async fn catalog(&self) -> Result<Arc<CredentialCatalog>, IssuanceError> {
                self.inner.catalog().await
            }

            async fn issue(
                &self,
                _spec: HolderBoundRequestSpec,
            ) -> Result<Vec<String>, IssuanceError> {
                tokio::time::sleep(LATE_BY).await;
                Ok(vec![signed_credential(0)])
            }
        }

        const OFFER_UNFINISHED_TRACE: &str = "77777777777777777777777777777777";
        const DELIVERY_UNFINISHED_TRACE: &str = "88888888888888888888888888888888";
        let offer_tp = format!("00-{OFFER_UNFINISHED_TRACE}-1122334455667788-01");
        let delivery_tp = format!("00-{DELIVERY_UNFINISHED_TRACE}-8877665544332211-01");

        // 1. Timed-out offer creation records unfinished with inbound traceId.
        let offer_captured = TestLogBuffer::default();
        let (offer_audit, offer_writer) = test_audit_handle(Box::new(offer_captured.clone()));
        let (offer_server, _service, _issuer) = late_service_with_audit(Late::Offer, offer_audit);
        let timed_out_offer = post_traced_offer(&offer_server, &[offer_tp.as_str()], None).await;
        assert_eq!(timed_out_offer.status_code(), StatusCode::REQUEST_TIMEOUT);
        offer_writer.wait_for_detached_entries();
        assert_audit_pair(
            &offer_captured.audit_entries(),
            "offer_creation",
            "unfinished",
            Some(OFFER_UNFINISHED_TRACE),
        );

        // 2. Timed-out post-claim credential delivery records unfinished with inbound traceId
        //    and leaves the access token spent.
        let directory = canonical_tempdir();
        let mut config = load_deployment(directory.path());
        config.listener.request_timeout_milliseconds = LATE_STORE_TIMEOUT;
        let delivery_captured = TestLogBuffer::default();
        let (delivery_audit, delivery_writer) =
            test_audit_handle(Box::new(delivery_captured.clone()));
        let delivery_service = Arc::new(DeliveryService::with_halves(
            config,
            Arc::new(StubAuthorizer {
                accepted: OFFER_TOKEN.to_owned(),
            }),
            Arc::new(SlowIssuer {
                inner: RecordingIssuer::new(),
            }),
            delivery_audit,
        ));
        let delivery_server = TestServer::new(build_app(delivery_service));
        let token = access_token(&delivery_server).await;
        let key = private_jwk("unfinished-delivery");
        let proof = valid_proof_for(&delivery_server, &key).await;

        let timed_out_delivery = post_traced_credential(
            &delivery_server,
            &token,
            &proof,
            &[delivery_tp.as_str()],
            None,
        )
        .await;
        assert_eq!(timed_out_delivery.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            timed_out_delivery.json::<Value>()["error"],
            "credential_request_denied"
        );

        // Token remains spent; retrying returns 401 and adds no audit entry.
        let retried = post_traced_credential(&delivery_server, &token, &proof, &[], None).await;
        assert_eq!(retried.status_code(), StatusCode::UNAUTHORIZED);

        delivery_writer.wait_for_detached_entries();
        let delivery_entries = delivery_captured.audit_entries();
        assert_eq!(delivery_entries.len(), 4);
        assert_audit_pair(&delivery_entries[0..2], "offer_creation", "created", None);
        assert_audit_pair(
            &delivery_entries[2..4],
            "credential_delivery",
            "unfinished",
            Some(DELIVERY_UNFINISHED_TRACE),
        );
    }

    #[tokio::test]
    async fn loaded_services_apply_posture_to_marked_ordinary_offer_tokens() {
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

        let issuer = registry_platform_testing::MockHttpUpstream::start().await;
        let key = private_jwk("offer-test");
        issuer
            .expect("GET", "/jwks.json")
            .respond_json(200, json!({"keys": [public_jwk(&key)]}))
            .await;
        let token = proof_jwt_with_header(
            &key,
            json!({"alg": "ES256", "typ": "at+jwt", "kid": "offer-test"}),
            json!({
                "iss": issuer.url(),
                "sub": "offer-caller",
                "aud": "https://wallet.example.org",
                "client_id": "adopter-front-end",
                "scope": "oid4vci:offer",
                "iat": now(),
                "exp": now() + 300,
                "registry_posture": "development",
            }),
        );
        for posture in [Posture::Development, Posture::Production] {
            let directory = canonical_tempdir();
            let path = write_deployment(directory.path(), 8090, 0o600);
            let document = fs::read_to_string(&path)
                .unwrap()
                .replace(
                    "      issuer: https://mint.example.org",
                    &format!("      issuer: {}", issuer.url()),
                )
                .replace(
                    "      jwksSource: {type: uri, uri: https://mint.example.org/.well-known/jwks.json}",
                    &format!(
                        "      jwksSource: {{type: uri, uri: {}/jwks.json}}\n      algorithms: [ES256]",
                        issuer.url()
                    ),
                );
            fs::write(&path, document).unwrap();
            let config = DeliveryConfig::load(
                &path,
                DeclaredPosture {
                    posture,
                    source: PostureSource::Flag,
                },
            )
            .unwrap();
            let service = DeliveryService::load(config).await.unwrap();
            let result = service.authorizer.authorize(&token).await;
            match posture {
                Posture::Development => {
                    result.unwrap();
                }
                Posture::Production => assert!(matches!(
                    result,
                    Err(AuthorizationError::DevelopmentAssertion)
                )),
            }
        }
    }

    #[tokio::test]
    async fn loading_a_deployment_binds_nothing() {
        let directory = canonical_tempdir();
        // Hold the configured port while the service loads. A load that bound
        // anything would fail here: sockets are opened by `serve` alone.
        let occupied = StdTcpListener::bind(("127.0.0.1", 0)).expect("hold a port");
        let port = occupied.local_addr().expect("read the held port").port();
        let path = write_deployment(directory.path(), port, 0o600);
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");

        DeliveryService::load(config)
            .await
            .expect("the service loads against an occupied port");
    }

    #[tokio::test]
    async fn loading_refuses_a_client_key_that_is_readable_by_anyone_else() {
        for mode in [0o640, 0o604, 0o644, 0o660] {
            let directory = canonical_tempdir();
            let path = write_deployment(directory.path(), 8090, mode);
            let config = DeliveryConfig::load(
                &path,
                registry_platform_config::DeclaredPosture {
                    posture: registry_platform_config::Posture::Production,
                    source: registry_platform_config::PostureSource::Flag,
                },
            )
            .expect("the configuration loads");

            let error = DeliveryService::load(config)
                .await
                .expect_err("a group or world readable client key must be refused");
            assert!(
                matches!(error, ServiceError::ClientKey(_)),
                "mode {mode:o} must be refused as a key fault, got {error:?}"
            );
        }
    }

    #[tokio::test]
    async fn loading_refuses_a_client_key_that_is_not_there() {
        let directory = canonical_tempdir();
        let path = write_deployment(directory.path(), 8090, 0o600);
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");
        fs::remove_file(directory.path().join("delivery-client.jwk.json"))
            .expect("remove the client key file");

        let error = DeliveryService::load(config)
            .await
            .expect_err("a missing key is refused");
        let ServiceError::ClientKey(sentence) = &error else {
            panic!("a missing key must be refused as a key fault, got {error:?}");
        };
        assert!(
            sentence.contains("tokenClient.privateKeyRef")
                && !sentence.contains("secret:file/delivery-client.jwk.json")
                && sentence.contains("no readable secret"),
            "{sentence}"
        );
    }

    #[tokio::test]
    async fn loading_accepts_an_owner_only_binary_audit_key_with_a_zero_byte() {
        let directory = canonical_tempdir();
        let path = write_deployment(directory.path(), 8090, 0o600);
        let mut audit_key = b"binary-audit-key-material-32-byte".to_vec();
        audit_key[6] = 0;
        assert!(audit_key.len() >= 32);
        let audit_key_path = directory.path().join("audit-hash-key");
        fs::write(&audit_key_path, audit_key).expect("write the binary audit key");
        fs::set_permissions(&audit_key_path, fs::Permissions::from_mode(0o600))
            .expect("keep the audit key owner-only");
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");

        DeliveryService::load(config)
            .await
            .expect("the binary audit key starts the service");
    }

    #[tokio::test]
    async fn loading_refuses_a_weak_audit_key_without_rendering_it() {
        const WEAK_KEY: &str = "weak-audit-key-canary";
        let directory = canonical_tempdir();
        let path = write_deployment(directory.path(), 8090, 0o600);
        let audit_key_path = directory.path().join("audit-hash-key");
        fs::write(&audit_key_path, WEAK_KEY.as_bytes()).expect("write the weak audit key");
        fs::set_permissions(&audit_key_path, fs::Permissions::from_mode(0o600))
            .expect("keep the audit key owner-only");
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");

        let error = DeliveryService::load(config)
            .await
            .expect_err("a weak audit key is refused");
        assert!(matches!(error, ServiceError::Audit(_)), "{error:?}");
        assert!(!error.to_string().contains(WEAK_KEY), "{error}");
        assert!(!format!("{error:?}").contains(WEAK_KEY), "{error:?}");
    }

    /// A key that is not text is refused before it is parsed, and the refusal
    /// carries no byte of it.
    #[tokio::test]
    async fn loading_refuses_a_client_key_that_is_not_text() {
        let directory = canonical_tempdir();
        let path = write_deployment(directory.path(), 8090, 0o600);
        let key_path = directory.path().join("delivery-client.jwk.json");
        fs::write(&key_path, b"\xffKEYMATERIAL").expect("write a binary key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
            .expect("set the client key mode");
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");

        let error = DeliveryService::load(config)
            .await
            .expect_err("a binary key is refused");
        assert!(matches!(error, ServiceError::ClientKey(_)), "{error:?}");
        assert!(!error.to_string().contains("KEYMATERIAL"), "{error}");
    }

    #[tokio::test]
    async fn the_loaded_client_key_never_reaches_debug_output() {
        let directory = canonical_tempdir();
        let config = load_deployment(directory.path());
        let service = DeliveryService::load(config)
            .await
            .expect("the service loads");

        let rendered = format!("{service:?}");
        for member in [
            "kty",
            "\"d\"",
            "delivery-client",
            "https://wallet.example.org",
            "https://mint.example.org",
        ] {
            assert!(
                !rendered.contains(member),
                "the Debug output contains {member}"
            );
        }
        assert!(rendered.contains("DeliveryService"));
    }

    #[test]
    fn operational_logs_omit_deployment_and_offer_canaries() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the test runtime starts");
        let buffer = TestLogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(buffer.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async {
                let directory = canonical_tempdir();
                let (service, _) = wired_service(directory.path());
                let server = TestServer::new(build_app(service));
                let response = server
                    .post(OFFERS_PATH)
                    .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                    .json(&offer_body(false))
                    .await;
                assert_eq!(response.status_code(), StatusCode::CREATED);
            });
        });

        let rendered = String::from_utf8(buffer.0.lock().expect("log buffer lock").clone())
            .expect("logs are UTF-8");
        assert!(rendered.contains("offer created"), "logs: {rendered}");
        assert!(rendered.contains("route=\"/offers\""), "logs: {rendered}");
        for canary in [
            OFFER_TOKEN,
            SELECTOR_VALUE,
            CONFIGURATION_ID,
            "adopter-front-end",
            "evidence-oid4vci",
            "https://wallet.example.org",
            "https://mint.example.org",
        ] {
            assert!(!rendered.contains(canary), "logs rendered {canary}");
        }
    }

    #[tokio::test]
    async fn inspect_reports_the_same_derived_profile_the_service_serves() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let inspected = service.inspect().await.expect("inspection succeeds");
        assert_eq!(
            inspected["profile"],
            json!("registry.evidence.oid4vci-profile/v1")
        );
        assert_eq!(
            inspected["credentialIssuerMetadata"]["batch_credential_issuance"]["batch_size"],
            json!(4)
        );
        assert_eq!(inspected["deployment"]["replicas"], json!(1));
        assert_eq!(inspected["deployment"]["metricsEnabled"], json!(false));
    }

    #[tokio::test]
    async fn the_liveness_and_readiness_probes_answer() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        for path in [HEALTH_PATH, READY_PATH] {
            let response = server.get(path).await;
            assert_eq!(response.status_code(), StatusCode::OK, "path {path}");
            assert_eq!(
                response
                    .headers()
                    .get("cache-control")
                    .map(|v| v.as_bytes()),
                Some(&b"no-store"[..]),
                "path {path}"
            );
        }
    }

    #[tokio::test]
    async fn every_answer_carries_the_shared_security_headers() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        for (label, response) in [
            ("health", server.get(HEALTH_PATH).await),
            ("unknown route", server.get("/nowhere").await),
            ("nonce", server.post(NONCE_PATH).await),
        ] {
            let headers = response.headers();
            assert_eq!(
                headers
                    .get("x-content-type-options")
                    .map(|value| value.as_bytes()),
                Some(&b"nosniff"[..]),
                "{label}"
            );
            assert!(headers.contains_key("content-security-policy"), "{label}");
            assert!(headers.contains_key("strict-transport-security"), "{label}");
            assert_eq!(
                headers.get("cache-control").map(|value| value.as_bytes()),
                Some(&b"no-store"[..]),
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn an_oversized_body_is_refused_in_the_service_error_shape() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let limit = service.config.listener.maximum_request_bytes as usize;
        let server = TestServer::new(build_app(service));

        let response = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .content_type("application/json")
            .bytes(vec![b' '; limit + 1].into())
            .await;
        assert_eq!(response.status_code(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(response.json::<Value>()["error"], json!("invalid_request"));
        assert!(issuer.requests().is_empty());
    }

    #[tokio::test]
    async fn a_framework_rejection_is_answered_in_the_service_error_shape() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        // A token request that is not a form is rejected by the extractor.
        let response = server
            .post(TOKEN_PATH)
            .content_type("application/json")
            .bytes("{}".into())
            .await;
        assert_eq!(response.status_code(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(response.json::<Value>()["error"], json!("invalid_request"));
    }

    #[tokio::test]
    async fn a_token_form_that_cannot_be_decoded_is_an_oauth_invalid_request() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        // A form without `grant_type` fails the extractor, which would answer
        // 422; OAuth 2.0 token errors are 400 with `invalid_request`.
        let response = server
            .post(TOKEN_PATH)
            .form(&[("pre-authorized_code", "a-code")])
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(response.json::<Value>()["error"], json!("invalid_request"));
    }

    fn service_with_rate_limits(
        directory: &Path,
        limits: crate::config::RateLimitsConfig,
    ) -> TestServer {
        let mut config = load_deployment(directory);
        config.rate_limits = limits;
        let (service, _) = wired_service_over(config);
        TestServer::new(build_app(service))
    }

    fn tight_limits() -> crate::config::RateLimitsConfig {
        crate::config::RateLimitsConfig {
            offers_per_principal_per_minute: 1,
            offer_burst: 1,
            wallet_requests_per_minute: 1,
            wallet_request_burst: 1,
        }
    }

    fn assert_rate_limited(response: &axum_test::TestResponse, label: &str) {
        assert_eq!(
            response.status_code(),
            StatusCode::TOO_MANY_REQUESTS,
            "{label}"
        );
        let wait: u64 = response
            .headers()
            .get("retry-after")
            .unwrap_or_else(|| panic!("{label} carries Retry-After"))
            .to_str()
            .expect("Retry-After is text")
            .parse()
            .expect("Retry-After is whole seconds");
        assert!(wait >= 1, "{label}");
        assert_eq!(
            response.json::<Value>()["error"],
            json!("temporarily_unavailable"),
            "{label}"
        );
    }

    #[tokio::test]
    async fn a_burst_past_the_wallet_limit_is_refused_with_retry_after() {
        let directory = canonical_tempdir();
        let server = service_with_rate_limits(directory.path(), tight_limits());

        assert_eq!(server.post(NONCE_PATH).await.status_code(), StatusCode::OK);
        assert_rate_limited(&server.post(NONCE_PATH).await, "second nonce");
        // Each wallet endpoint has its own budget, so a flood of nonce
        // requests does not starve the token or credential endpoints.
        assert_ne!(
            server
                .post(TOKEN_PATH)
                .form(&token_form("x", None))
                .await
                .status_code(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_rate_limited(
            &server.post(TOKEN_PATH).form(&token_form("x", None)).await,
            "second token",
        );
        assert_ne!(
            server
                .post(CREDENTIAL_PATH)
                .json(&json!({}))
                .await
                .status_code(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_rate_limited(
            &server.post(CREDENTIAL_PATH).json(&json!({})).await,
            "second credential",
        );
    }

    #[tokio::test]
    async fn a_burst_of_offers_from_one_principal_is_refused_with_retry_after() {
        let directory = canonical_tempdir();
        let server = service_with_rate_limits(directory.path(), tight_limits());
        let offer = || {
            server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
        };

        assert_ne!(offer().await.status_code(), StatusCode::TOO_MANY_REQUESTS);
        assert_rate_limited(&offer().await, "second offer");
        // A caller that is not authorized is refused as before and never
        // spends the principal's budget or learns it.
        let unauthorized = server.post(OFFERS_PATH).json(&offer_body(false)).await;
        assert_eq!(unauthorized.status_code(), StatusCode::UNAUTHORIZED);
    }

    /// Authorizes a token named for a principal shape, so a test can offer as
    /// a client, as a subject alone, or as neither.
    struct PrincipalAuthorizer {
        client: Option<String>,
        subject: Option<String>,
        token: &'static str,
    }

    #[async_trait]
    impl OfferAuthorizer for PrincipalAuthorizer {
        async fn authorize(&self, credential: &str) -> Result<AuthorizedOffer, AuthorizationError> {
            if credential != self.token {
                return Err(AuthorizationError::Refused(FailedCheck::TokenSignature));
            }
            Ok(AuthorizedOffer {
                client: self.client.clone(),
                subject: self.subject.clone(),
            })
        }
    }

    /// A server over `principals`, tried in order by token, with the tight
    /// offer budget of one request per principal.
    fn server_for_principals(
        directory: &Path,
        principals: Vec<PrincipalAuthorizer>,
    ) -> (TestServer, Arc<RecordingIssuer>) {
        struct Roster(Vec<PrincipalAuthorizer>);

        #[async_trait]
        impl OfferAuthorizer for Roster {
            async fn authorize(
                &self,
                credential: &str,
            ) -> Result<AuthorizedOffer, AuthorizationError> {
                for member in &self.0 {
                    if let Ok(authorized) = member.authorize(credential).await {
                        return Ok(authorized);
                    }
                }
                Err(AuthorizationError::Refused(FailedCheck::TokenSignature))
            }
        }

        let mut config = load_deployment(directory);
        config.rate_limits = tight_limits();
        let issuer = Arc::new(RecordingIssuer::new());
        let service = Arc::new(DeliveryService::with_halves(
            config,
            Arc::new(Roster(principals)),
            Arc::clone(&issuer) as Arc<dyn CredentialIssuer>,
            test_audit(),
        ));
        (TestServer::new(build_app(service)), issuer)
    }

    async fn offer_as(server: &TestServer, token: &str) -> axum_test::TestResponse {
        server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&offer_body(false))
            .await
    }

    #[tokio::test]
    async fn an_offer_from_a_client_id_with_a_space_is_admitted_then_limited() {
        let directory = canonical_tempdir();
        let (server, _) = server_for_principals(
            directory.path(),
            vec![PrincipalAuthorizer {
                client: Some("Adopter Portal".to_owned()),
                subject: None,
                token: "portal-token",
            }],
        );

        let first = offer_as(&server, "portal-token").await;
        assert_ne!(first.status_code(), StatusCode::TOO_MANY_REQUESTS);
        assert!(first.status_code().is_success(), "{first:?}");
        assert_rate_limited(&offer_as(&server, "portal-token").await, "second offer");
    }

    #[tokio::test]
    async fn an_offer_from_a_subject_over_256_bytes_is_admitted() {
        let directory = canonical_tempdir();
        let (server, _) = server_for_principals(
            directory.path(),
            vec![PrincipalAuthorizer {
                client: None,
                subject: Some("s".repeat(257)),
                token: "long-token",
            }],
        );

        let response = offer_as(&server, "long-token").await;
        assert!(response.status_code().is_success(), "{response:?}");
    }

    #[tokio::test]
    async fn a_client_id_and_a_subject_with_the_same_text_have_separate_budgets() {
        let directory = canonical_tempdir();
        let (server, _) = server_for_principals(
            directory.path(),
            vec![
                PrincipalAuthorizer {
                    client: Some("same-text".to_owned()),
                    subject: None,
                    token: "client-token",
                },
                PrincipalAuthorizer {
                    client: None,
                    subject: Some("same-text".to_owned()),
                    token: "subject-token",
                },
            ],
        );

        assert!(offer_as(&server, "client-token")
            .await
            .status_code()
            .is_success());
        assert!(offer_as(&server, "subject-token")
            .await
            .status_code()
            .is_success());
        assert_rate_limited(&offer_as(&server, "client-token").await, "second client");
        assert_rate_limited(&offer_as(&server, "subject-token").await, "second subject");
    }

    #[test]
    fn a_limiter_configuration_fault_is_a_server_error_without_retry_after() {
        let response = limiter_refusal(&TokenBucketError::Configuration);
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(response.headers().get(RETRY_AFTER).is_none());
    }

    #[test]
    fn a_limiter_out_of_capacity_keeps_the_retry_answer() {
        let response = limiter_refusal(&TokenBucketError::Capacity);
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            response.headers().get(RETRY_AFTER),
            Some(&HeaderValue::from(CAPACITY_RETRY_SECONDS))
        );
    }

    #[tokio::test]
    async fn the_probes_and_metadata_are_not_rate_limited() {
        let directory = canonical_tempdir();
        let server = service_with_rate_limits(directory.path(), tight_limits());

        for _ in 0..5 {
            for path in [HEALTH_PATH, READY_PATH, ISSUER_METADATA_PATH] {
                assert_ne!(
                    server.get(path).await.status_code(),
                    StatusCode::TOO_MANY_REQUESTS,
                    "{path}"
                );
            }
        }
    }

    #[tokio::test]
    async fn the_public_get_routes_refuse_implicit_head_requests() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        for path in [
            HEALTH_PATH,
            READY_PATH,
            ISSUER_METADATA_PATH,
            AUTHORIZATION_SERVER_METADATA_PATH,
        ] {
            server
                .method(axum::http::Method::HEAD, path)
                .await
                .assert_status_not_found();
        }
    }

    #[tokio::test]
    async fn an_unknown_route_is_refused_rather_than_answered_emptily() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        for path in ["/", "/credentials", "/.well-known/openid-configuration"] {
            let response = server.get(path).await;
            assert_eq!(response.status_code(), StatusCode::NOT_FOUND, "path {path}");
        }
    }

    #[tokio::test]
    async fn the_published_metadata_is_derived_from_the_evidence_bundle() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let response = server.get(ISSUER_METADATA_PATH).await;
        assert_eq!(response.status_code(), StatusCode::OK);
        let metadata: Value = response.json();
        let supported = &metadata["credential_configurations_supported"];
        assert!(supported[CONFIGURATION_ID].is_object());
        assert_eq!(supported[CONFIGURATION_ID]["format"], json!("dc+sd-jwt"));
        assert!(supported[CONFIGURATION_ID]["proof_types_supported"].is_object());
        // The audience-scoped requirement in the same bundle is not published.
        assert!(supported["urn:example:requirement:audience-scoped"].is_null());
    }

    #[tokio::test]
    async fn pre_authorized_only_metadata_omits_authorization_response_types() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let response = server.get(AUTHORIZATION_SERVER_METADATA_PATH).await;
        assert_eq!(response.status_code(), StatusCode::OK);
        let metadata: Value = response.json();
        assert_eq!(
            metadata["grant_types_supported"],
            json!([crate::PRE_AUTHORIZED_CODE_GRANT_TYPE])
        );
        assert!(metadata.get("response_types_supported").is_none());
        assert!(metadata.get("authorization_endpoint").is_none());
    }

    #[tokio::test]
    async fn an_offer_without_authorization_is_refused() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let unauthenticated = server.post(OFFERS_PATH).json(&offer_body(false)).await;
        assert_eq!(unauthenticated.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            unauthenticated
                .headers()
                .get("www-authenticate")
                .map(|value| value.as_bytes()),
            Some(&b"Bearer"[..])
        );

        let wrong = server
            .post(OFFERS_PATH)
            .add_header("authorization", "Bearer not-the-offer-token")
            .json(&offer_body(false))
            .await;
        assert_eq!(wrong.status_code(), StatusCode::UNAUTHORIZED);

        // Nothing reached Evidence, and no offer was created.
        assert!(issuer.requests().is_empty());
    }

    /// Everything the deployment knows that an unauthorized caller must not
    /// learn from a refusal.
    ///
    /// Each entry is a value the offer request carried or the Evidence bundle
    /// publishes: the credential configuration identifier, which is also the
    /// requirement identifier, the purpose, the type, the selector this
    /// deployment matches on, and the value the caller asked about. A refusal
    /// that quoted any of them would answer a question the caller was not
    /// authorized to ask.
    const OFFER_REFUSAL_MUST_NOT_REVEAL: [&str; 6] = [
        CONFIGURATION_ID,
        "urn:example:requirement:audience-scoped",
        "urn:example:purpose:demonstration",
        "urn:example:evidence-type:holder-bound",
        "identifier",
        SELECTOR_VALUE,
    ];

    /// An unauthorized offer request is refused without describing anything
    /// this deployment offers.
    ///
    /// The 401 itself is proven above. What is proven here is the other half of
    /// the property: the bytes a refused caller reads carry the two OAuth
    /// members and nothing else, so probing the offer endpoint reveals neither
    /// which requirements exist nor whether the one named does. The whole
    /// response body is scanned, and the member set is closed, so a later
    /// "unknown requirement" hint would fail this whichever way it were added,
    /// including through the `WWW-Authenticate` challenge, which is where RFC
    /// 6750 invites a resource server to elaborate.
    #[tokio::test]
    async fn an_unauthorized_offer_refusal_describes_nothing_this_deployment_offers() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let missing = server.post(OFFERS_PATH).json(&offer_body(false)).await;
        let wrong = server
            .post(OFFERS_PATH)
            .add_header("authorization", "Bearer not-the-offer-token")
            .json(&offer_body(false))
            .await;

        for (case, response) in [("missing token", &missing), ("wrong token", &wrong)] {
            assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED, "{case}");

            // The response bytes, not a struct read out of them: a leak in a
            // member this service does not model would be invisible otherwise.
            // The challenge is scanned with them, because a hint added to it
            // would be just as readable to an unauthorized caller.
            let bytes = response.as_bytes();
            let rendered = String::from_utf8_lossy(bytes);
            let challenge = response
                .headers()
                .get(WWW_AUTHENTICATE)
                .map(|value| value.as_bytes().to_vec())
                .unwrap_or_default();
            for revealing in OFFER_REFUSAL_MUST_NOT_REVEAL {
                for (part, read) in [("body", bytes.as_ref()), ("challenge", &challenge[..])] {
                    assert!(
                        !read
                            .windows(revealing.len())
                            .any(|window| window == revealing.as_bytes()),
                        "{case}: the refusal {part} revealed {revealing}: {rendered}"
                    );
                }
            }

            let body: Value = response.json();
            let members = body
                .as_object()
                .expect("a refusal is a JSON object")
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>();
            assert_eq!(
                members,
                ["error", "error_description"],
                "{case}: a refusal carries the two OAuth members and nothing else: {rendered}"
            );
            assert_eq!(body["error"], json!("invalid_token"), "{case}");
        }
    }

    #[tokio::test]
    async fn offer_endpoint_refuses_malformed_expired_and_renamed_grants() {
        use crate::authorizer::MintResourceServer;
        use registry_platform_oidc::ClaimNames;

        let directory = canonical_tempdir();
        let key = private_jwk("offer-auth");
        let public = public_jwk(&key);
        let jwks = json!({"keys": [public]});
        let key_server = TestServer::builder()
            .http_transport()
            .build(Router::new().route(
                "/jwks",
                axum::routing::get(move || {
                    let jwks = jwks.clone();
                    async move { axum::Json(jwks) }
                }),
            ));
        let issuer_url = key_server
            .server_address()
            .unwrap()
            .to_string()
            .trim_end_matches('/')
            .to_owned();
        let now = chrono::Utc::now().timestamp();
        for renamed in [false, true] {
            let mut config = load_deployment(directory.path());
            config.offers.issuers = crate::config::tests::test_issuer_set(
                &issuer_url,
                &format!("{issuer_url}/jwks"),
                "unrestricted",
            );
            config.offers.required_scopes = crate::config::Restriction::Unrestricted;
            let mut names = ClaimNames::default();
            if renamed {
                names.grant_id = "task_id".into();
                names.grant_source_issuer = "task_source".into();
                names.grant_client = "task_client".into();
                names.grant_resource = "task_resource".into();
                names.grant_exp = "task_exp".into();
                names.grant_bounds = "task_bounds".into();
                names.approver = "task_approver".into();
            }
            config.offers.claims = names.clone();
            let authorizer = MintResourceServer::from_config(&config.offers).unwrap();
            let issuer = Arc::new(RecordingIssuer::new());
            let server = TestServer::new(build_app(Arc::new(DeliveryService::with_halves(
                config,
                Arc::new(authorizer),
                issuer.clone(),
                test_audit(),
            ))));
            for state in [
                "ordinary",
                "malformed",
                "expired",
                "live",
                "reserved-default",
            ] {
                let mut claims = json!({
                    "iss":issuer_url, "aud":"https://wallet.example.org",
                    "sub":"offer-client", "client_id":"offer-client", "iat":now, "exp":now+300,
                    "registry_actor_kind": if state == "ordinary" { "service" } else { "agent" }, "registry_purpose":"delivery",
                    "scope": "oid4vci:offer",
                });
                if state == "reserved-default" {
                    claims["registry_grant_id"] = json!("grant-a");
                } else if state != "ordinary" {
                    claims[&names.grant_id] = json!("grant-a");
                    claims[&names.grant_source_issuer] = json!("https://casework.example.org");
                    claims[&names.grant_client] = json!("offer-client");
                    claims[&names.grant_resource] = json!("https://wallet.example.org");
                    claims[&names.grant_exp] =
                        json!(if state == "expired" { now } else { now + 300 });
                    claims[&names.grant_bounds] =
                        json!({"type":"evidence","requirement":CONFIGURATION_ID});
                    claims[&names.approver] = json!("approver-pseudonym");
                    if state == "malformed" {
                        claims[&names.grant_id] = json!(42);
                    }
                }
                let token = proof_jwt_with_header(
                    &key,
                    json!({"alg":"ES256","typ":"at+jwt","kid":"offer-auth"}),
                    claims,
                );
                let response = server
                    .post(OFFERS_PATH)
                    .add_header("authorization", format!("Bearer {token}"))
                    .json(&offer_body(false))
                    .await;
                assert_eq!(
                    response.status_code(),
                    if state == "ordinary" {
                        StatusCode::CREATED
                    } else {
                        StatusCode::FORBIDDEN
                    },
                    "renamed={renamed}, state={state}"
                );
                if state != "ordinary" {
                    assert!(response.maybe_header("www-authenticate").is_none());
                    assert_eq!(response.json::<Value>()["error"], "access_denied");
                }
            }
            assert!(issuer.requests().is_empty());
        }
    }

    #[tokio::test]
    async fn the_offer_boundary_shares_no_code_path_with_the_mint_client_identity() {
        // The client key on disk is not a usable identity, so the client half
        // cannot be built from it. The offer boundary is built from its own
        // document and authorizes anyway, which is only possible because
        // neither half is derived from the other.
        let directory = canonical_tempdir();
        let path = write_deployment(directory.path(), 8090, 0o600);
        fs::write(directory.path().join("delivery-client.jwk.json"), "{}")
            .expect("replace the client key with an unusable one");
        fs::set_permissions(
            directory.path().join("delivery-client.jwk.json"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("set the client key mode");
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");
        assert!(
            matches!(
                DeliveryService::load(config).await,
                Err(ServiceError::Issuer(_))
            ),
            "an unusable client key must fail the client half"
        );

        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));
        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn an_audience_scoped_requirement_cannot_be_offered_to_a_wallet() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let mut body = offer_body(false);
        body["credentialConfigurationId"] = json!("urn:example:requirement:audience-scoped");
        let response = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&body)
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<Value>()["error_description"],
            json!("the credential configuration is not offered by this deployment")
        );
    }

    #[tokio::test]
    async fn selector_values_outside_the_published_contract_create_no_exchange() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(Arc::clone(&service)));

        for (label, value) in [
            ("wrong scalar type", json!(7)),
            ("empty string", json!("")),
            ("oversized string", json!("x".repeat(65))),
        ] {
            let mut body = offer_body(false);
            body["subjects"][0]["selectorValues"]["identifier"] = value;
            let response = server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&body)
                .await;
            assert_eq!(response.status_code(), StatusCode::BAD_REQUEST, "{label}");
            assert_eq!(
                response.json::<Value>()["error"],
                json!("invalid_request"),
                "{label}"
            );
        }

        assert_eq!(
            service.store.len().await,
            0,
            "no offer secret or state was created"
        );
        assert!(
            issuer.requests().is_empty(),
            "no invalid offer reached Evidence issuance"
        );
    }

    #[tokio::test]
    async fn selector_refusal_at_offers_reports_published_bounds_and_preserves_other_offer_errors()
    {
        const SELECTOR_BOUNDS_DETAIL: &str = "the selector values do not fit the bounds this credential configuration publishes (fields, per-field bounds, maximumAggregateBytes)";

        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(Arc::clone(&service)));

        // Configuration error stays distinct and unchanged.
        let mut unknown = offer_body(false);
        unknown["credentialConfigurationId"] = json!("urn:example:requirement:audience-scoped");
        let unknown_response = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&unknown)
            .await;
        assert_eq!(unknown_response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            unknown_response.json::<Value>(),
            json!({
                "error": "invalid_request",
                "error_description": "the credential configuration is not offered by this deployment",
            })
        );

        // Subject mismatch stays distinct and unchanged.
        for (label, subjects) in [
            ("missing subject", json!([])),
            (
                "wrong role",
                json!([{"role": "other", "selectorValues": {"identifier": SELECTOR_VALUE}}]),
            ),
        ] {
            let mut body = offer_body(false);
            body["subjects"] = subjects;
            let response = server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&body)
                .await;
            assert_eq!(response.status_code(), StatusCode::BAD_REQUEST, "{label}");
            assert_eq!(
                response.json::<Value>(),
                json!({
                    "error": "invalid_request",
                    "error_description": "the offered subjects do not match the credential configuration",
                }),
                "{label}"
            );
        }

        // Every SelectorMismatch case at POST /offers reports the published bounds detail.
        let oversized = format!("oversized-selector-{}", "x".repeat(46));
        for (label, subjects, canary) in [
            ("missing selectorValues", json!([{"role": "primary"}]), None),
            (
                "unexpected field name",
                json!([{"role": "primary", "selectorValues": {"unexpected_field": "unexpected-canary"}}]),
                Some("unexpected-canary"),
            ),
            (
                "wrong scalar type",
                json!([{"role": "primary", "selectorValues": {"identifier": 7}}]),
                None,
            ),
            (
                "empty string",
                json!([{"role": "primary", "selectorValues": {"identifier": ""}}]),
                None,
            ),
            (
                "oversized string",
                json!([{"role": "primary", "selectorValues": {"identifier": oversized}}]),
                Some(oversized.as_str()),
            ),
        ] {
            let mut body = offer_body(false);
            body["subjects"] = subjects;
            let response = server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&body)
                .await;
            assert_eq!(response.status_code(), StatusCode::BAD_REQUEST, "{label}");
            let text = response.text();
            if let Some(canary) = canary {
                assert!(!text.contains(canary), "{label}: selector value leaked");
            }
            assert!(
                !text.contains("identifier") && !text.contains("unexpected_field"),
                "{label}: field name leaked"
            );
            assert_eq!(
                response.json::<Value>(),
                json!({
                    "error": "invalid_request",
                    "error_description": SELECTOR_BOUNDS_DETAIL,
                }),
                "{label}"
            );
        }

        // Supplying selectorValues for an authenticated-origin selector is also SelectorMismatch.
        let mut auth_document = crate::metadata::tests::document();
        auth_document.definitions[0].subjects[0]
            .selector
            .value_origin = registry_evidence_client::SelectorValueOrigin::AuthenticatedContext;
        let auth_issuer = Arc::new(RecordingIssuer {
            catalog: Arc::new(
                CredentialCatalog::derive(&auth_document).expect("the catalog is valid"),
            ),
            requests: Mutex::new(Vec::new()),
        });
        let auth_service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory.path()),
            Arc::new(StubAuthorizer {
                accepted: OFFER_TOKEN.to_owned(),
            }),
            Arc::clone(&auth_issuer) as Arc<dyn CredentialIssuer>,
            test_audit(),
        ));
        let auth_server = TestServer::new(build_app(Arc::clone(&auth_service)));
        let auth_response = auth_server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(auth_response.status_code(), StatusCode::BAD_REQUEST);
        assert!(
            !auth_response.text().contains(SELECTOR_VALUE),
            "authenticated-origin refusal leaked selector value"
        );
        assert_eq!(
            auth_response.json::<Value>(),
            json!({
                "error": "invalid_request",
                "error_description": SELECTOR_BOUNDS_DETAIL,
            })
        );

        assert_eq!(service.store.len().await, 0);
        assert_eq!(auth_service.store.len().await, 0);
        assert!(issuer.requests().is_empty());
        assert!(auth_issuer.requests().is_empty());
    }

    #[tokio::test]
    async fn the_offer_states_the_grant_and_the_transaction_code_shape() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(true))
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        let body: Value = created.json();
        let grant = &body["credentialOffer"]["grants"][crate::PRE_AUTHORIZED_CODE_GRANT_TYPE];
        assert!(grant["pre-authorized_code"].is_string());
        assert_eq!(grant["tx_code"]["length"], json!(6));
        assert_eq!(
            body["transactionCode"]
                .as_str()
                .expect("a requested transaction code is returned once")
                .len(),
            6
        );
        assert!(body["credentialOfferUri"]
            .as_str()
            .expect("the offer carries a URI")
            .starts_with("openid-credential-offer://"));
    }

    #[tokio::test]
    async fn the_token_response_carries_no_nonce() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        let code = offered_code(&created.json());

        let granted = server.post(TOKEN_PATH).form(&token_form(&code, None)).await;
        let body: Value = granted.json();
        assert_eq!(body["token_type"], json!("Bearer"));
        assert!(body.get("c_nonce").is_none(), "body: {body}");
        assert!(body.get("c_nonce_expires_in").is_none(), "body: {body}");
    }

    #[tokio::test]
    async fn a_pre_authorized_code_is_redeemable_once() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        let code = offered_code(&created.json());
        let request = token_form(&code, None);

        assert_eq!(
            server.post(TOKEN_PATH).form(&request).await.status_code(),
            StatusCode::OK
        );
        let replayed = server.post(TOKEN_PATH).form(&request).await;
        assert_eq!(replayed.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(replayed.json::<Value>()["error"], json!("invalid_grant"));
    }

    #[tokio::test]
    async fn a_wrong_transaction_code_is_refused_and_bounded() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(true))
            .await;
        let body: Value = created.json();
        let code = offered_code(&body);
        let transaction_code = body["transactionCode"]
            .as_str()
            .expect("the offer carries a transaction code")
            .to_owned();

        // The configured ceiling is three attempts, and exhausting it locks the
        // offer out for the rest of its life, so the correct code is refused
        // afterwards too.
        for _ in 0..3 {
            let refused = server
                .post(TOKEN_PATH)
                .form(&token_form(&code, Some("000000")))
                .await;
            assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
        }
        let locked_out = server
            .post(TOKEN_PATH)
            .form(&token_form(&code, Some(&transaction_code)))
            .await;
        assert_eq!(locked_out.status_code(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn an_unsupported_grant_is_refused() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let response = server
            .post(TOKEN_PATH)
            .form(&[
                ("grant_type", "authorization_code"),
                ("pre-authorized_code", "x"),
            ])
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.json::<Value>()["error"],
            json!("unsupported_grant_type")
        );
    }

    #[tokio::test]
    async fn the_nonce_endpoint_answers_without_authorization() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let response = server.post(NONCE_PATH).await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert!(response.json::<Value>()["c_nonce"].is_string());

        let response = server.post(NONCE_PATH).json(&json!({})).await;
        assert_eq!(response.status_code(), StatusCode::OK);

        let response = server
            .post(NONCE_PATH)
            .json(&json!({"unsupported": true}))
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(response.json::<Value>()["error"], json!("invalid_request"));
    }

    /// A wallet that follows the specification can collect its credential.
    ///
    /// OpenID4VCI 1.0 Final section 7 gives the nonce endpoint no
    /// authorization, so a conforming wallet holds a nonce that was minted for
    /// a request carrying no access token. Issuance reachable only with a nonce
    /// minted under the token would be issuance no conforming wallet could
    /// reach, so the whole flow is walked here with the one header the
    /// specification says is not sent.
    #[tokio::test]
    async fn a_wallet_that_never_authorizes_its_nonce_request_can_collect_its_credential() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let minted = server.post(NONCE_PATH).await;
        assert_eq!(minted.status_code(), StatusCode::OK);
        let nonce = minted.json::<Value>()["c_nonce"]
            .as_str()
            .expect("the nonce response carries a nonce")
            .to_owned();

        let key = private_jwk("holder");
        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
            }))
            .await;
        let status = response.status_code();
        let body: Value = response.json();
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(issuer.requests().len(), 1);
    }

    #[tokio::test]
    async fn one_credential_request_with_several_proofs_becomes_one_evidence_request() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let keys: Vec<String> = (0..3)
            .map(|index| private_jwk(&format!("k{index}")))
            .collect();
        let proofs: Vec<String> = keys
            .iter()
            .map(|key| proof_jwt(key, "https://wallet.example.org", &nonce, now()))
            .collect();

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": proofs},
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::OK);

        let requests = issuer.requests();
        assert_eq!(requests.len(), 1, "one request, whatever the proof count");
        assert_eq!(requests[0].holder_keys.len(), 3);
        assert_eq!(requests[0].requirement, CONFIGURATION_ID);
    }

    #[tokio::test]
    async fn the_credential_response_is_plural_and_is_what_evidence_signed() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("only");
        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::OK);

        let body: Value = response.json();
        // Plural even for one, and each entry is an object with one member.
        let credentials = body["credentials"]
            .as_array()
            .expect("the response carries a credentials array");
        assert_eq!(credentials.len(), 1);
        // Byte for byte what the source returned: this service signs nothing
        // and rewrites nothing.
        assert_eq!(credentials[0]["credential"], json!(signed_credential(0)));
        assert!(body.get("credential").is_none(), "body: {body}");
    }

    #[tokio::test]
    async fn the_service_holds_no_credential_signing_key_and_signs_nothing() {
        // Nothing in the configuration can give this process a credential
        // signing key: there is no member for one, and an unknown member is a
        // load failure rather than a key that is quietly ignored.
        let directory = canonical_tempdir();
        let path = write_deployment(directory.path(), 8090, 0o600);
        let document = fs::read_to_string(&path).expect("read the configuration document");
        for member in [
            "signingKey: keys/signing.jwk.json",
            "credentialSigningKey: keys/signing.jwk.json",
            "issuerKey: keys/signing.jwk.json",
        ] {
            let text =
                document.replace("credentialIssuer:", &format!("{member}\ncredentialIssuer:"));
            fs::write(&path, &text).expect("write the configuration document");
            assert!(
                DeliveryConfig::load(
                    &path,
                    registry_platform_config::DeclaredPosture {
                        posture: registry_platform_config::Posture::Development,
                        source: registry_platform_config::PostureSource::Flag
                    }
                )
                .is_err(),
                "the configuration accepted {member}"
            );
        }
        fs::write(&path, &document).expect("restore the configuration document");

        // And what a wallet receives is the source's bytes, unchanged. A
        // credential this service had signed, or re-signed, could not be.
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));
        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("holder");
        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::OK);
        assert_eq!(
            response.json::<Value>()["credentials"][0]["credential"],
            json!(signed_credential(0))
        );
    }

    /// The header a proof this service accepts carries, so a case can vary one
    /// member of it and leave every other member correct.
    fn proof_header(private_key: &str) -> Value {
        json!({
            "alg": "ES256",
            "typ": "openid4vci-proof+jwt",
            "jwk": public_jwk(private_key),
        })
    }

    /// The self-contained key-reference form used by wallets that identify a
    /// proof key with `did:jwk` instead of placing the JWK directly in the
    /// header. The encoded JWK includes the ordinary public `use: sig`
    /// metadata and no Registry-specific member.
    fn did_jwk_proof_header(private_key: &str) -> Value {
        let mut jwk = public_jwk(private_key);
        let members = jwk.as_object_mut().expect("public JWK object");
        members.remove("alg");
        members.remove("kid");
        members.insert("use".to_owned(), json!("sig"));
        let encoded = URL_SAFE_NO_PAD.encode(jwk.to_string());
        json!({
            "alg": "ES256",
            "typ": "openid4vci-proof+jwt",
            "kid": format!("did:jwk:{encoded}#0"),
        })
    }

    /// The payload a proof this service accepts carries.
    fn proof_payload(nonce: &str) -> Value {
        json!({"aud": "https://wallet.example.org", "iat": now(), "nonce": nonce})
    }

    /// Present one proof at the credential endpoint, over the whole flow a
    /// wallet walks: an authorized offer, a redeemed pre-authorized code, and a
    /// fresh nonce collected without authorization.
    ///
    /// Everything except the proof is therefore correct, which is what makes a
    /// refusal attributable to the proof. The proof is built from a freshly
    /// generated holder key and the nonce this service just minted.
    ///
    /// Answered as the three things a refusal case asserts on: the status, the
    /// response document, and how many requests reached Evidence.
    async fn credential_request_with_proof(
        build_proof: impl FnOnce(&str, &str) -> String,
    ) -> (StatusCode, Value, usize) {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("holder");
        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": [build_proof(&key, &nonce)]},
            }))
            .await;
        (
            response.status_code(),
            response.json(),
            issuer.requests().len(),
        )
    }

    /// Assert the two halves of what a closed proof shape means.
    ///
    /// The endpoint refused, and Evidence was never asked. The second half is
    /// what makes "rejected before any Evidence call" a proven claim rather
    /// than a stated one: a service that validated the proof after asking
    /// Evidence would answer the same status and fail here.
    ///
    /// The description is pinned as well, because the endpoint refuses an
    /// unreadable proof with its own wording before the validator sees one. A
    /// case that named a proof shape and was in fact refused for being
    /// unparseable would report that wording and fail here rather than pass for
    /// a reason it does not claim.
    fn assert_proof_refused_before_any_evidence_call(
        case: &str,
        (status, body, evidence_requests): (StatusCode, Value, usize),
    ) {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{case}: body {body}");
        assert_eq!(body["error"], json!("invalid_proof"), "{case}: body {body}");
        assert!(
            body["error_description"]
                .as_str()
                .is_some_and(|description| description.starts_with("the proof was not accepted: ")),
            "{case}: the refusal must come from proof validation: body {body}"
        );
        assert_eq!(
            evidence_requests, 0,
            "{case}: nothing may reach Evidence behind a refused proof"
        );
    }

    /// The proof every refusal case starts from is one this service accepts.
    ///
    /// Each case below varies exactly one thing about a proof built by these
    /// helpers. Without this, a fault in a shared helper would refuse every
    /// proof and leave each case passing for a reason it does not name. Both
    /// builders the cases use are exercised: the one that serializes a payload
    /// and the one that signs payload text.
    #[tokio::test]
    async fn the_proof_the_refusal_cases_vary_is_otherwise_accepted() {
        let serialized = credential_request_with_proof(|key, nonce| {
            proof_jwt_with_header(key, proof_header(key), proof_payload(nonce))
        })
        .await;
        assert_eq!(serialized.0, StatusCode::OK, "body: {}", serialized.1);
        assert_eq!(serialized.2, 1, "one request reaches Evidence");

        let from_text = credential_request_with_proof(|key, nonce| {
            let payload = format!(
                r#"{{"aud":"https://wallet.example.org","iat":{},"nonce":"{nonce}"}}"#,
                now()
            );
            proof_jwt_over_payload_text(key, proof_header(key), &payload)
        })
        .await;
        assert_eq!(from_text.0, StatusCode::OK, "body: {}", from_text.1);
        assert_eq!(from_text.2, 1, "one request reaches Evidence");
    }

    /// RFC 7519 section 4: a claim the profile does not use is ignored, so a
    /// wallet library that adds `jti` still gets its credential.
    #[tokio::test]
    async fn a_proof_carrying_a_claim_the_profile_does_not_use_is_accepted() {
        let accepted = credential_request_with_proof(|key, nonce| {
            let mut payload = proof_payload(nonce);
            payload["jti"] = json!("wallet-chosen");
            proof_jwt_with_header(key, proof_header(key), payload)
        })
        .await;

        assert_eq!(accepted.0, StatusCode::OK, "body: {}", accepted.1);
        assert_eq!(accepted.2, 1, "one request reaches Evidence");
    }

    /// A refusal names the rule that failed so a wallet developer knows what to
    /// change, and never repeats a value the proof carried.
    #[tokio::test]
    async fn a_refused_proof_names_the_failed_check_without_echoing_input() {
        let description = |(status, body, evidence_requests): (StatusCode, Value, usize)| {
            assert_eq!(status, StatusCode::BAD_REQUEST, "body {body}");
            assert_eq!(body["error"], json!("invalid_proof"), "body {body}");
            assert_eq!(evidence_requests, 0, "nothing reaches Evidence");
            body["error_description"]
                .as_str()
                .expect("a description")
                .to_owned()
        };

        let missing_nonce = description(
            credential_request_with_proof(|key, nonce| {
                let mut payload = proof_payload(nonce);
                payload.as_object_mut().expect("payload").remove("nonce");
                proof_jwt_with_header(key, proof_header(key), payload)
            })
            .await,
        );
        assert!(missing_nonce.contains("`nonce`"), "{missing_nonce}");

        let missing_iat = description(
            credential_request_with_proof(|key, nonce| {
                let mut payload = proof_payload(nonce);
                payload.as_object_mut().expect("payload").remove("iat");
                proof_jwt_with_header(key, proof_header(key), payload)
            })
            .await,
        );
        assert!(missing_iat.contains("`iat`"), "{missing_iat}");

        let other_audience = description(
            credential_request_with_proof(|key, nonce| {
                proof_jwt(key, "https://audience-canary.example.org", nonce, now())
            })
            .await,
        );
        assert!(other_audience.contains("`aud`"), "{other_audience}");
        assert!(
            !other_audience.contains("audience-canary"),
            "{other_audience}"
        );

        let wrong_typ = description(
            credential_request_with_proof(|key, nonce| {
                let mut header = proof_header(key);
                header["typ"] = json!("typ-canary");
                proof_jwt_with_header(key, header, proof_payload(nonce))
            })
            .await,
        );
        assert!(wrong_typ.contains("`typ`"), "{wrong_typ}");
        assert!(!wrong_typ.contains("typ-canary"), "{wrong_typ}");

        let claimed_issuer = description(
            credential_request_with_proof(|key, nonce| {
                let mut payload = proof_payload(nonce);
                payload["iss"] = json!("issuer-canary");
                proof_jwt_with_header(key, proof_header(key), payload)
            })
            .await,
        );
        assert!(claimed_issuer.contains("`iss`"), "{claimed_issuer}");
        assert!(
            !claimed_issuer.contains("issuer-canary"),
            "{claimed_issuer}"
        );
    }

    /// The failed check reaches the operator log as well, with the same fixed
    /// wording and none of the proof's contents.
    #[tokio::test]
    async fn a_scope_refusal_logs_the_declared_values_and_none_of_the_tokens() {
        let buffer = TestLogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(buffer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let directory = canonical_tempdir();
        let service = DeliveryService::with_halves(
            load_deployment(directory.path()),
            Arc::new(ScopeGateAuthorizer),
            Arc::new(RecordingIssuer::new()),
            test_audit(),
        );
        let server = TestServer::new(build_app(Arc::new(service)));
        let refused = server
            .post(OFFERS_PATH)
            .add_header("authorization", "Bearer scope-canary-held-by-the-token")
            .json(&offer_body(false))
            .await;
        assert_eq!(refused.status_code(), StatusCode::FORBIDDEN);
        assert!(refused.maybe_header("www-authenticate").is_none());
        let body: Value = refused.json();
        assert_eq!(body["error"], "access_denied");

        let rendered = String::from_utf8(buffer.0.lock().expect("log buffer lock").clone())
            .expect("logs are UTF-8");
        assert!(rendered.contains("request refused"), "logs: {rendered}");
        assert!(
            rendered.contains("failed_check=\"scope\""),
            "logs: {rendered}"
        );
        assert!(
            rendered.contains("scope_claim=\"scope\""),
            "logs: {rendered}"
        );
        assert!(
            rendered.contains("required_scope=\"offers:create\""),
            "logs: {rendered}"
        );
        assert!(!rendered.contains("scope-canary"), "logs: {rendered}");
    }

    #[tokio::test]
    async fn a_refused_proof_logs_the_failed_check_without_the_proof_or_nonce() {
        let buffer = TestLogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(buffer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let observed_nonce = std::sync::Mutex::new(String::new());
        let refusal = credential_request_with_proof(|key, nonce| {
            *observed_nonce.lock().expect("nonce lock") = nonce.to_owned();
            let mut payload = proof_payload(nonce);
            payload["aud"] = json!("https://audience-canary.example.org");
            proof_jwt_with_header(key, proof_header(key), payload)
        })
        .await;
        assert_eq!(refusal.0, StatusCode::BAD_REQUEST);

        let rendered = String::from_utf8(buffer.0.lock().expect("log buffer lock").clone())
            .expect("logs are UTF-8");
        let nonce = observed_nonce.lock().expect("nonce lock").clone();
        assert!(!nonce.is_empty());
        assert!(rendered.contains("proof refused"), "logs: {rendered}");
        assert!(rendered.contains("`aud`"), "logs: {rendered}");
        assert!(!rendered.contains(&nonce), "logs: {rendered}");
        assert!(!rendered.contains("audience-canary"), "logs: {rendered}");
        assert!(!rendered.contains("eyJ"), "logs carry no token: {rendered}");
    }

    /// A self-contained `did:jwk` proof is the same key-possession statement
    /// as an inline JWK proof. Its optional `exp` is enforced in addition to,
    /// and never instead of, the short `iat` freshness window.
    #[tokio::test]
    async fn a_local_did_jwk_proof_with_an_expiry_is_accepted() {
        let accepted = credential_request_with_proof(|key, nonce| {
            let mut payload = proof_payload(nonce);
            payload["exp"] = json!(now() + 18_000);
            proof_jwt_with_header(key, did_jwk_proof_header(key), payload)
        })
        .await;

        assert_eq!(accepted.0, StatusCode::OK, "body: {}", accepted.1);
        assert_eq!(accepted.2, 1, "one request reaches Evidence");
    }

    /// The registered media type carries an `application/` prefix and the
    /// header value does not, so the prefixed spelling is a different `typ` and
    /// not a lenient one.
    #[tokio::test]
    async fn a_proof_typed_with_the_registered_media_type_prefix_is_refused() {
        let refusal = credential_request_with_proof(|key, nonce| {
            let mut header = proof_header(key);
            header["typ"] = json!("application/openid4vci-proof+jwt");
            proof_jwt_with_header(key, header, proof_payload(nonce))
        })
        .await;

        assert_proof_refused_before_any_evidence_call("a prefixed typ", refusal);
    }

    /// A `kid` outside the self-contained `did:jwk` method nominates a key this
    /// service would have to resolve from somewhere else. There is nowhere
    /// else, so a remote nomination is refused rather than resolved.
    #[tokio::test]
    async fn a_proof_nominating_a_remote_key_by_kid_is_refused() {
        let refusal = credential_request_with_proof(|key, nonce| {
            let header = json!({
                "alg": "ES256",
                "typ": "openid4vci-proof+jwt",
                "kid": "did:web:wallet.example#holder",
            });
            proof_jwt_with_header(key, header, proof_payload(nonce))
        })
        .await;

        assert_proof_refused_before_any_evidence_call("a remote kid nomination", refusal);
    }

    /// An `x5c` nominates a key behind a certificate chain, which is the same
    /// refusal for the same reason: this service resolves no key it was not
    /// handed inside the proof.
    #[tokio::test]
    async fn a_proof_nominating_its_key_by_x5c_is_refused() {
        let refusal = credential_request_with_proof(|key, nonce| {
            let header = json!({
                "alg": "ES256",
                "typ": "openid4vci-proof+jwt",
                "x5c": ["Zm9v"],
            });
            proof_jwt_with_header(key, header, proof_payload(nonce))
        })
        .await;

        assert_proof_refused_before_any_evidence_call("an x5c nomination", refusal);
    }

    /// The JWK an inline nomination presents is read under the same closed
    /// member set as a `did:jwk` document. A member this profile never
    /// reviewed is refused rather than silently dropped from the accepted
    /// key, so nothing unreviewed rides along inside a key the service
    /// otherwise accepted.
    #[tokio::test]
    async fn a_proof_whose_inline_key_carries_an_unreviewed_member_is_refused() {
        let unreviewed_members = [
            ("key_ops", json!(["sign"])),
            ("x5t", json!("a-certificate-thumbprint")),
            ("jku", json!("https://unreviewed.example/keys")),
        ];

        for (member, value) in unreviewed_members {
            let refusal = credential_request_with_proof(|key, nonce| {
                let mut header = proof_header(key);
                header["jwk"][member] = value.clone();
                proof_jwt_with_header(key, header, proof_payload(nonce))
            })
            .await;

            assert_proof_refused_before_any_evidence_call(member, refusal);
        }
    }

    /// The pinned header algorithm and the presented key must agree, not
    /// merely be individually acceptable. This proof is genuinely signed by
    /// the Ed25519 key its header presents while the header still pins
    /// ES256, so only that agreement refusal can reject it.
    #[tokio::test]
    async fn a_proof_whose_key_disagrees_with_the_pinned_algorithm_is_refused() {
        const SYNTHETIC_ED25519_SEED: [u8; 32] = [9; 32];
        let ed25519_holder = ed25519_private_jwk(&SYNTHETIC_ED25519_SEED);
        let refusal = credential_request_with_proof(|_p256_key, nonce| {
            proof_jwt_with_header(
                &ed25519_holder,
                proof_header(&ed25519_holder),
                proof_payload(nonce),
            )
        })
        .await;

        assert_proof_refused_before_any_evidence_call(
            "an Ed25519 key under an ES256 header",
            refusal,
        );
    }

    /// `aud` is the credential issuer identifier, one string. RFC 7519 also
    /// permits the array form, and a reader that took the first member would
    /// accept an audience the proof did not unambiguously name, so the closed
    /// payload rule refuses the array rather than reading into it.
    #[tokio::test]
    async fn a_proof_naming_an_array_audience_is_refused() {
        let refusal = credential_request_with_proof(|key, nonce| {
            let mut payload = proof_payload(nonce);
            payload["aud"] = json!(["https://wallet.example.org"]);
            proof_jwt_with_header(key, proof_header(key), payload)
        })
        .await;

        assert_proof_refused_before_any_evidence_call("an array aud", refusal);
    }

    /// A proof is what makes a credential holder-bound, so a proof that
    /// declares itself unsigned is refused. The key it presents is the one it
    /// would have been bound to, which is what would make accepting it a
    /// binding to a key nobody proved possession of.
    #[tokio::test]
    async fn a_proof_carrying_no_signature_under_alg_none_is_refused() {
        let refusal = credential_request_with_proof(|key, nonce| {
            let header = json!({
                "alg": "none",
                "typ": "openid4vci-proof+jwt",
                "jwk": public_jwk(key),
            });
            unsigned_proof_jwt(header, proof_payload(nonce))
        })
        .await;

        assert_proof_refused_before_any_evidence_call("an unsigned proof", refusal);
    }

    #[test]
    fn proof_future_skew_includes_the_last_allowed_second() {
        use registry_platform_sdjwt::{Oid4vciProofCheck, Oid4vciProofClaim};

        let now = 1_700_000_000;
        let policy = Oid4vciProofPolicy {
            audience: "https://wallet.example.org".to_owned(),
            nonce: "test-nonce".to_owned(),
            max_age: PROOF_MAX_AGE,
            max_future_skew: PROOF_MAX_FUTURE_SKEW,
        };
        let key = private_jwk("holder");
        let validate = |iat: i64| {
            let payload = json!({"aud": policy.audience, "iat": iat, "nonce": policy.nonce});
            let proof = proof_jwt_with_header(&key, proof_header(&key), payload);
            validate_oid4vci_proof_jwt(&proof, &policy, now)
        };
        let last = now + i64::try_from(PROOF_MAX_FUTURE_SKEW.as_secs()).unwrap();
        validate(last).expect("the skew boundary is inclusive");
        assert!(matches!(
            validate(last + 1),
            Err(SdJwtError::Oid4vciProofInvalid(
                Oid4vciProofCheck::ClaimRefused(Oid4vciProofClaim::Iat)
            ))
        ));
    }

    /// The nonce bounds the exchange and `iat` bounds the proof itself, on both
    /// sides: a proof older than the accepted window is refused, and so is one
    /// dated further ahead of this clock than the window allows.
    #[tokio::test]
    async fn a_proof_issued_outside_the_accepted_window_is_refused() {
        let stale =
            i64::try_from(PROOF_MAX_AGE.as_secs()).expect("the window is representable") + 1;
        // Leave room for the wall clock to advance before the endpoint validates the proof.
        let ahead = i64::try_from(PROOF_MAX_FUTURE_SKEW.as_secs())
            .expect("the window is representable")
            + 60;

        for (case, offset) in [("a stale iat", -stale), ("a future iat", ahead)] {
            let refusal = credential_request_with_proof(|key, nonce| {
                let mut payload = proof_payload(nonce);
                payload["iat"] = json!(now() + offset);
                proof_jwt_with_header(key, proof_header(key), payload)
            })
            .await;

            assert_proof_refused_before_any_evidence_call(case, refusal);
        }
    }

    #[tokio::test]
    async fn a_proof_past_its_optional_expiry_is_refused() {
        let refusal = credential_request_with_proof(|key, nonce| {
            let mut payload = proof_payload(nonce);
            payload["exp"] = json!(now());
            proof_jwt_with_header(key, did_jwk_proof_header(key), payload)
        })
        .await;

        assert_proof_refused_before_any_evidence_call("an expired proof", refusal);
    }

    /// A payload naming one claim twice is refused rather than resolved.
    ///
    /// The nonce is the member duplicated, and the second copy is the one this
    /// service minted, so the reader that takes the last of two duplicates
    /// accepts the nonce and only a decoder that refuses duplicates outright
    /// can refuse this proof. A service that resolved duplicates last-wins
    /// would issue here, against a proof whose earlier reader saw a different
    /// challenge.
    #[tokio::test]
    async fn a_proof_payload_naming_a_claim_twice_is_refused_rather_than_resolved() {
        let refusal = credential_request_with_proof(|key, nonce| {
            // Written as text because `serde_json` will not emit an object
            // carrying the same member twice.
            let payload = format!(
                r#"{{"aud":"https://wallet.example.org","iat":{},"nonce":"invented","nonce":"{nonce}"}}"#,
                now()
            );
            proof_jwt_over_payload_text(key, proof_header(key), &payload)
        })
        .await;

        assert_proof_refused_before_any_evidence_call("a duplicate payload member", refusal);
    }

    #[tokio::test]
    async fn a_proof_presenting_a_private_key_member_is_refused() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("holder");
        // A correctly signed proof whose header presents the private key
        // itself, so the refusal is attributable to the key and not to a broken
        // signature. There is no path from here to a stored or forwarded
        // private member: the proof is refused, and the type a forwarded key is
        // read into declares no member one could be written to.
        let forged = proof_jwt_with_header(
            &key,
            json!({
                "alg": "ES256",
                "typ": "openid4vci-proof+jwt",
                "jwk": serde_json::from_str::<Value>(&key).expect("the key parses"),
            }),
            json!({"aud": "https://wallet.example.org", "iat": now(), "nonce": nonce}),
        );

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": [forged]},
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(response.json::<Value>()["error"], json!("invalid_proof"));
        assert!(issuer.requests().is_empty(), "nothing may be requested");
    }

    #[tokio::test]
    async fn a_nonce_this_service_did_not_mint_is_refused() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let key = private_jwk("holder");
        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {
                    "jwt": [proof_jwt(&key, "https://wallet.example.org", "invented", now())],
                },
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(response.json::<Value>()["error"], json!("invalid_nonce"));
        assert!(issuer.requests().is_empty());
    }

    /// A nonce whose expiry has been rewritten is refused.
    ///
    /// The nonce states its own expiry, so a wallet that wants a longer window
    /// has an obvious thing to edit. The tag covers the expiry, so the edit is
    /// a nonce this process did not mint rather than a longer-lived one.
    #[tokio::test]
    async fn a_nonce_whose_expiry_was_rewritten_is_refused() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let (expiry, tag) = nonce
            .split_once('.')
            .expect("the nonce carries its own expiry");
        let extended = format!(
            "{}.{tag}",
            expiry.parse::<i64>().expect("the expiry is a number") + 86_400
        );
        let key = private_jwk("holder");

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {
                    "jwt": [proof_jwt(&key, "https://wallet.example.org", &extended, now())],
                },
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(response.json::<Value>()["error"], json!("invalid_nonce"));
        assert!(issuer.requests().is_empty());
    }

    /// A wallet addresses its proof to the identifier this service publishes,
    /// which is the only identifier it has been given. The published document
    /// and the audience the proof is compared against are therefore the same
    /// string, whichever spelling of it the operator wrote.
    #[tokio::test]
    async fn a_proof_addressed_to_the_published_identifier_is_accepted() {
        let directory = canonical_tempdir();
        let path = write_deployment(directory.path(), 8090, 0o600);
        let document = fs::read_to_string(&path).expect("read the configuration document");
        fs::write(
            &path,
            document.replace(
                "credentialIssuer: https://wallet.example.org",
                "credentialIssuer: https://wallet.example.org/",
            ),
        )
        .expect("write the configuration document");
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");
        let (service, issuer) = wired_service_over(config);
        let server = TestServer::new(build_app(service));

        let published = server.get(ISSUER_METADATA_PATH).await.json::<Value>()["credential_issuer"]
            .as_str()
            .expect("the metadata publishes an identifier")
            .to_owned();

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("holder");
        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": [proof_jwt(&key, &published, &nonce, now())]},
            }))
            .await;
        let status = response.status_code();
        let body: Value = response.json();
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(issuer.requests().len(), 1);
    }

    /// A proof addressed to another credential issuer is one a wallet could
    /// have been given anywhere. Accepting it here would let a proof minted for
    /// one deployment bind a credential at this one.
    #[tokio::test]
    async fn a_proof_for_another_audience_is_refused() {
        let refusal = credential_request_with_proof(|key, nonce| {
            proof_jwt(key, "https://elsewhere.example.org", nonce, now())
        })
        .await;

        assert_proof_refused_before_any_evidence_call("another audience", refusal);
    }

    /// OpenID4VCI 1.0 sends `iss` only from a wallet that authenticated as an
    /// OAuth client. The pre-authorized code grant has no such client, so `iss`
    /// asserts an identity nothing here can check, and it is refused rather
    /// than ignored.
    #[tokio::test]
    async fn a_proof_claiming_an_issuer_is_refused() {
        let refusal = credential_request_with_proof(|key, nonce| {
            proof_jwt_with(
                key,
                json!({
                    "aud": "https://wallet.example.org",
                    "iat": now(),
                    "nonce": nonce,
                    "iss": "https://wallet.example.com",
                }),
            )
        })
        .await;

        assert_proof_refused_before_any_evidence_call("a claimed issuer", refusal);
    }

    #[tokio::test]
    async fn an_access_token_is_claimed_once() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("holder");
        let request = json!({
            "credential_configuration_id": CONFIGURATION_ID,
            "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
        });

        assert_eq!(
            server
                .post(CREDENTIAL_PATH)
                .add_header("authorization", format!("Bearer {access_token}"))
                .json(&request)
                .await
                .status_code(),
            StatusCode::OK
        );
        let replayed = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&request)
            .await;
        assert_eq!(replayed.status_code(), StatusCode::UNAUTHORIZED);
    }

    /// A replica over a store and nonce keys it shares with every other replica
    /// of the same deployment, serving under `generation`.
    fn replica_over(
        directory: &Path,
        store: &Arc<OfferStore>,
        generation: &str,
    ) -> (Arc<DeliveryService>, Arc<RecordingIssuer>) {
        let issuer = Arc::new(RecordingIssuer::new());
        let nonce_key = VersionedKey::new(1, &[0x5a; 32]).expect("a 32-byte test key");
        let service = DeliveryService::with_halves(
            load_deployment(directory),
            Arc::new(StubAuthorizer {
                accepted: OFFER_TOKEN.to_owned(),
            }),
            Arc::clone(&issuer) as Arc<dyn CredentialIssuer>,
            test_audit(),
        )
        .with_store(
            Arc::clone(store) as Arc<dyn Store>,
            CatalogGeneration::new(generation).expect("a valid catalog generation"),
        )
        .with_nonce_keys(KeyRing::single(nonce_key));
        (Arc::new(service), issuer)
    }

    fn shared_store(directory: &Path) -> Arc<OfferStore> {
        let key = VersionedKey::new(1, &[0xa5; 32]).expect("a 32-byte test key");
        Arc::new(OfferStore::with_keys(
            &load_deployment(directory).store,
            KeyRing::single(key),
        ))
    }

    /// An offer created on one replica is redeemed on another, a nonce minted
    /// on the first proves possession on the second, and the token the second
    /// handed out is spent for both.
    #[tokio::test]
    async fn replicas_sharing_a_store_and_nonce_keys_serve_one_exchange() {
        let directory = canonical_tempdir();
        let store = shared_store(directory.path());
        let (first, first_issuer) = replica_over(directory.path(), &store, "catalog-1");
        let (second, second_issuer) = replica_over(directory.path(), &store, "catalog-1");
        let first = TestServer::new(build_app(first));
        let second = TestServer::new(build_app(second));

        let created = first
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        let code = offered_code(&created.json());
        let granted = second.post(TOKEN_PATH).form(&token_form(&code, None)).await;
        assert_eq!(granted.status_code(), StatusCode::OK);
        let access_token = granted.json::<Value>()["access_token"]
            .as_str()
            .expect("the token response carries an access token")
            .to_owned();

        let nonce = minted_nonce(&first).await;
        let key = private_jwk("holder");
        let request = json!({
            "credential_configuration_id": CONFIGURATION_ID,
            "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
        });
        let delivered = second
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&request)
            .await;
        assert_eq!(delivered.status_code(), StatusCode::OK);
        assert_eq!(second_issuer.requests().len(), 1);
        assert!(first_issuer.requests().is_empty());

        let replayed = first
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&request)
            .await;
        assert_eq!(replayed.status_code(), StatusCode::UNAUTHORIZED);
        let redeemed_again = first.post(TOKEN_PATH).form(&token_form(&code, None)).await;
        assert_eq!(redeemed_again.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            redeemed_again.json::<Value>()["error"],
            json!("invalid_grant")
        );
    }

    /// A replica serving another catalog generation refuses the code as it
    /// refuses any unknown code, and the offer stays redeemable where it was
    /// created.
    #[tokio::test]
    async fn a_replica_on_another_catalog_generation_cannot_redeem_an_offer() {
        let directory = canonical_tempdir();
        let store = shared_store(directory.path());
        let (current, _) = replica_over(directory.path(), &store, "catalog-1");
        let (next, _) = replica_over(directory.path(), &store, "catalog-2");
        let current = TestServer::new(build_app(current));
        let next = TestServer::new(build_app(next));

        let created = current
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(created.status_code(), StatusCode::CREATED);
        let code = offered_code(&created.json());

        let refused = next.post(TOKEN_PATH).form(&token_form(&code, None)).await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(refused.json::<Value>()["error"], json!("invalid_grant"));
        let granted = current
            .post(TOKEN_PATH)
            .form(&token_form(&code, None))
            .await;
        assert_eq!(granted.status_code(), StatusCode::OK);
    }

    /// A store whose backend cannot be reached.
    #[derive(Debug)]
    struct UnreachableStore;

    #[async_trait]
    impl Store for UnreachableStore {
        async fn remember_offer(
            &self,
            _code: &str,
            _transaction_code: Option<&str>,
            _generation: &CatalogGeneration,
            _prepared: PreparedRequest,
            _now: i64,
        ) -> Result<(), StoreError> {
            Err(StoreError::Unavailable)
        }

        async fn redeem_offer(
            &self,
            _code: &str,
            _transaction_code: Option<&str>,
            _generation: &CatalogGeneration,
            _now: i64,
        ) -> Result<PreparedRequest, StoreError> {
            Err(StoreError::Unavailable)
        }

        async fn redeem_offer_for_access_token(
            &self,
            _code: &str,
            _transaction_code: Option<&str>,
            _access_token: &str,
            _generation: &CatalogGeneration,
            _now: i64,
        ) -> Result<(), StoreError> {
            Err(StoreError::Unavailable)
        }

        async fn bind_access_token(
            &self,
            _access_token: &str,
            _generation: &CatalogGeneration,
            _prepared: PreparedRequest,
            _now: i64,
        ) -> Result<(), StoreError> {
            Err(StoreError::Unavailable)
        }

        async fn claim_access_token(
            &self,
            _access_token: &str,
            _generation: &CatalogGeneration,
            _now: i64,
        ) -> Result<PreparedRequest, StoreError> {
            Err(StoreError::Unavailable)
        }

        async fn sweep(&self, _now: i64) -> usize {
            0
        }

        async fn len(&self) -> usize {
            0
        }

        async fn maximum_keyspace_len(&self) -> Option<usize> {
            None
        }
    }

    /// An unreachable store answers like a faulted one: retryable, counted as
    /// a store fault, and with nothing about the exchange in the body.
    #[tokio::test]
    async fn an_unreachable_store_is_a_retryable_store_fault() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let service = Arc::new(
            Arc::into_inner(service)
                .expect("the only handle on the service")
                .with_store(Arc::new(UnreachableStore), CatalogGeneration::default()),
        );
        let server = TestServer::new(build_app(Arc::clone(&service)));

        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(created.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            created.json::<Value>()["error"],
            json!("temporarily_unavailable")
        );
        let granted = server
            .post(TOKEN_PATH)
            .form(&token_form("any-code", None))
            .await;
        assert_eq!(granted.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        let claimed = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", "Bearer any-token")
            .json(&json!({"credential_configuration_id": CONFIGURATION_ID}))
            .await;
        assert_eq!(claimed.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(issuer.requests().is_empty());
        assert!(service
            .metrics
            .render()
            .contains("outcome=\"store-fault\"} 3"));
    }

    /// Where a [`LateStore`] holds its answer back.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Late {
        /// Creating an offer, which is only ever refused, never held back.
        Offer,
        Redemption,
        Claim,
        Count,
        /// The sweep that used to follow a claim.
        Sweep,
        /// The first count taken after a claim has spent a token.
        CountAfterClaim,
    }

    /// A store that does what it is asked and answers late once, at one place,
    /// as a database does when its commit lands but the reply arrives after
    /// the request has stopped waiting for it.
    #[derive(Debug)]
    struct LateStore {
        inner: Box<dyn Store>,
        late: Late,
        /// Refuse the call at this place with this fault, without spending
        /// anything.
        refuse: Option<(Late, fn() -> StoreError)>,
        answered_late: std::sync::atomic::AtomicBool,
        claimed: std::sync::atomic::AtomicBool,
    }

    /// Longer than [`LATE_STORE_TIMEOUT`], so the request always times out
    /// while the store holds its answer back.
    const LATE_BY: Duration = Duration::from_millis(800);
    const LATE_STORE_TIMEOUT: u64 = 200;

    impl LateStore {
        fn refusal(&self, at: Late) -> Option<StoreError> {
            self.refuse
                .filter(|(place, _)| *place == at)
                .map(|(_, error)| error())
        }

        async fn answer_late(&self, at: Late) {
            if self.late == at && !self.answered_late.swap(true, Ordering::SeqCst) {
                tokio::time::sleep(LATE_BY).await;
            }
        }
    }

    #[async_trait]
    impl Store for LateStore {
        async fn remember_offer(
            &self,
            code: &str,
            transaction_code: Option<&str>,
            generation: &CatalogGeneration,
            prepared: PreparedRequest,
            now: i64,
        ) -> Result<(), StoreError> {
            if let Some(error) = self.refusal(Late::Offer) {
                return Err(error);
            }
            self.answer_late(Late::Offer).await;
            self.inner
                .remember_offer(code, transaction_code, generation, prepared, now)
                .await
        }

        async fn redeem_offer(
            &self,
            code: &str,
            transaction_code: Option<&str>,
            generation: &CatalogGeneration,
            now: i64,
        ) -> Result<PreparedRequest, StoreError> {
            self.inner
                .redeem_offer(code, transaction_code, generation, now)
                .await
        }

        async fn redeem_offer_for_access_token(
            &self,
            code: &str,
            transaction_code: Option<&str>,
            access_token: &str,
            generation: &CatalogGeneration,
            now: i64,
        ) -> Result<(), StoreError> {
            if let Some(error) = self.refusal(Late::Redemption) {
                return Err(error);
            }
            let redeemed = self
                .inner
                .redeem_offer_for_access_token(
                    code,
                    transaction_code,
                    access_token,
                    generation,
                    now,
                )
                .await;
            self.answer_late(Late::Redemption).await;
            redeemed
        }

        async fn bind_access_token(
            &self,
            access_token: &str,
            generation: &CatalogGeneration,
            prepared: PreparedRequest,
            now: i64,
        ) -> Result<(), StoreError> {
            self.inner
                .bind_access_token(access_token, generation, prepared, now)
                .await
        }

        async fn claim_access_token(
            &self,
            access_token: &str,
            generation: &CatalogGeneration,
            now: i64,
        ) -> Result<PreparedRequest, StoreError> {
            let claimed = self
                .inner
                .claim_access_token(access_token, generation, now)
                .await;
            self.claimed.store(true, Ordering::SeqCst);
            self.answer_late(Late::Claim).await;
            if let Some(error) = self.refusal(Late::Claim) {
                return Err(error);
            }
            claimed
        }

        async fn sweep(&self, now: i64) -> usize {
            let swept = self.inner.sweep(now).await;
            self.answer_late(Late::Sweep).await;
            swept
        }

        async fn len(&self) -> usize {
            self.inner.len().await
        }

        async fn maximum_keyspace_len(&self) -> Option<usize> {
            let held = self.inner.maximum_keyspace_len().await;
            self.answer_late(Late::Count).await;
            if self.claimed.load(Ordering::SeqCst) {
                self.answer_late(Late::CountAfterClaim).await;
            }
            held
        }
    }

    /// A service over a [`LateStore`] whose requests time out well before the
    /// store answers.
    fn late_service(late: Late) -> (TestServer, Arc<DeliveryService>, Arc<RecordingIssuer>) {
        late_service_with_audit(late, test_audit())
    }

    fn late_service_with_audit(
        late: Late,
        audit: Arc<DeliveryAudit>,
    ) -> (TestServer, Arc<DeliveryService>, Arc<RecordingIssuer>) {
        late_service_refusing(late, None, audit)
    }

    /// A [`late_service_with_audit`] whose store also refuses one call.
    fn late_service_refusing(
        late: Late,
        refuse: Option<(Late, fn() -> StoreError)>,
        audit: Arc<DeliveryAudit>,
    ) -> (TestServer, Arc<DeliveryService>, Arc<RecordingIssuer>) {
        let directory = canonical_tempdir();
        let mut config = load_deployment(directory.path());
        config.listener.request_timeout_milliseconds = LATE_STORE_TIMEOUT;
        let store = Arc::new(LateStore {
            inner: Box::new(OfferStore::new(&config.store)),
            late,
            refuse,
            answered_late: std::sync::atomic::AtomicBool::new(false),
            claimed: std::sync::atomic::AtomicBool::new(false),
        });
        let (service, issuer) = wired_service_over_with_audit(config, audit);
        let service = Arc::new(
            Arc::into_inner(service)
                .expect("the only handle on the service")
                .with_store(store, CatalogGeneration::default()),
        );
        (
            TestServer::new(build_app(Arc::clone(&service))),
            service,
            issuer,
        )
    }

    /// Remember an offer straight in the store, past the offer endpoint.
    async fn remembered_code(service: &DeliveryService) -> &'static str {
        const CODE: &str = "remembered-pre-authorized-code";
        service
            .store
            .remember_offer(
                CODE,
                None,
                &service.generation,
                PreparedRequest::new("exchange-1", CONFIGURATION_ID, "{}", 1),
                service.now(),
            )
            .await
            .expect("remember an offer");
        CODE
    }

    fn assert_unredeemable(response: &axum_test::TestResponse) {
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        let body = response.json::<Value>();
        assert_eq!(body["error"], json!("invalid_grant"), "{body}");
        assert_eq!(
            body["error_description"],
            json!("the pre-authorized code cannot be redeemed"),
            "{body}"
        );
        assert!(body.get("access_token").is_none(), "{body}");
    }

    /// A redemption whose reply comes back after the request timed out may
    /// already have spent the code. Answering 408 would invite a retry that
    /// can only be refused, so the wallet is told what the retry would say.
    #[tokio::test]
    async fn a_redemption_answered_after_the_timeout_is_not_retryable() {
        let (server, service, _issuer) = late_service(Late::Redemption);
        let code = remembered_code(&service).await;

        let timed_out = server.post(TOKEN_PATH).form(&token_form(code, None)).await;
        assert_unredeemable(&timed_out);
        let retried = server.post(TOKEN_PATH).form(&token_form(code, None)).await;
        assert_unredeemable(&retried);
    }

    /// A claim whose reply comes back after the request timed out has spent the
    /// token. The wallet gets the terminal answer, not a 408 that its retry
    /// would turn into a 401, and nothing reaches the credential source.
    #[tokio::test]
    async fn a_claim_answered_after_the_timeout_is_terminal() {
        let (server, _service, issuer) = late_service(Late::Claim);
        let access_token = access_token(&server).await;
        let request = json!({"credential_configuration_id": CONFIGURATION_ID});

        let timed_out = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&request)
            .await;
        assert_eq!(timed_out.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            timed_out.json::<Value>()["error"],
            json!("credential_request_denied")
        );
        let retried = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&request)
            .await;
        assert_eq!(retried.status_code(), StatusCode::UNAUTHORIZED);
        assert!(issuer.requests().is_empty());
    }

    /// Store bookkeeping after a claim is not allowed to outlast the request
    /// bound before the delivery audit has begun: the wallet is told the
    /// token is spent, so the exchange must have a delivery record, whatever
    /// the outcome the request then reaches.
    #[tokio::test]
    async fn slow_bookkeeping_after_a_claim_still_leaves_a_delivery_audit_record() {
        for late in [Late::Sweep, Late::CountAfterClaim] {
            let captured = TestLogBuffer::default();
            let (server, _service, issuer) =
                late_service_with_audit(late, test_audit_with(Box::new(captured.clone())));
            let access_token = access_token(&server).await;
            let before = captured.audit_entries().len();

            let refused = server
                .post(CREDENTIAL_PATH)
                .add_header("authorization", format!("Bearer {access_token}"))
                .json(&json!({"credential_configuration_id": CONFIGURATION_ID}))
                .await;
            assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST, "{late:?}");
            assert_eq!(
                refused.json::<Value>()["error"],
                json!("invalid_credential_request"),
                "{late:?}: the request is refused for its proofs, not as a stalled claim"
            );
            assert!(issuer.requests().is_empty());

            let entries = captured.audit_entries();
            let delivery = &entries[before..];
            assert_eq!(
                delivery.len(),
                2,
                "{late:?}: one delivery audit request and its terminal outcome: {delivery:?}"
            );
            assert_eq!(delivery[0]["record"]["outcome"], "attempted", "{late:?}");
            assert_eq!(
                delivery[1]["record"]["outcome"], "proof_refused",
                "{late:?}"
            );
        }
    }

    /// Counting what the store holds is bookkeeping. A slow count must not
    /// cost the wallet the access token its redemption already bound.
    #[tokio::test]
    async fn a_slow_count_after_a_redemption_does_not_hold_the_token_back() {
        let (server, service, _issuer) = late_service(Late::Count);
        let code = remembered_code(&service).await;

        let granted = server.post(TOKEN_PATH).form(&token_form(code, None)).await;
        assert_eq!(granted.status_code(), StatusCode::OK);
        assert!(granted.json::<Value>()["access_token"].is_string());

        // The count still lands once the store answers: one ledger, one token.
        tokio::time::timeout(Duration::from_secs(5), async {
            while !service
                .metrics
                .render()
                .contains("evidence_oid4vci_store_entries 1\n")
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the store-entries gauge is refreshed after the answer");
    }

    /// Wait for the store-entries gauge to read `entries`.
    async fn gauge_lands(service: &DeliveryService, entries: usize) {
        let line = format!("evidence_oid4vci_store_entries {entries}\n");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !service.metrics.render().contains(&line) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the store-entries gauge is refreshed after the answer");
    }

    fn assert_temporarily_unavailable(response: &axum_test::TestResponse, context: &str) {
        assert_eq!(
            response.status_code(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{context}: {}",
            response.text()
        );
        assert_eq!(
            response.json::<Value>()["error"],
            json!("temporarily_unavailable"),
            "{context}"
        );
    }

    /// A store that refuses without spending anything is retryable, however
    /// slow the bookkeeping that follows the refusal is.
    #[tokio::test]
    async fn a_retryable_refusal_is_not_held_back_by_a_slow_count() {
        type Fault = fn() -> StoreError;
        let faults: [(&str, Fault); 2] = [
            ("saturated", || StoreError::Saturated),
            ("unavailable", || StoreError::Unavailable),
        ];
        for (name, fault) in faults {
            // Redemption refused, the count after it stalled.
            let (server, service, _issuer) =
                late_service_refusing(Late::Count, Some((Late::Redemption, fault)), test_audit());
            let code = remembered_code(&service).await;
            let redeemed = server.post(TOKEN_PATH).form(&token_form(code, None)).await;
            assert_temporarily_unavailable(&redeemed, &format!("{name} redemption"));
            gauge_lands(&service, 1).await;

            // Claim refused, the count after it stalled.
            let (server, service, issuer) = late_service_refusing(
                Late::CountAfterClaim,
                Some((Late::Claim, fault)),
                test_audit(),
            );
            let access_token = access_token(&server).await;
            let claimed = server
                .post(CREDENTIAL_PATH)
                .add_header("authorization", format!("Bearer {access_token}"))
                .json(&json!({"credential_configuration_id": CONFIGURATION_ID}))
                .await;
            assert_temporarily_unavailable(&claimed, &format!("{name} claim"));
            assert!(issuer.requests().is_empty());
            gauge_lands(&service, 1).await;

            // Offer refused, the count after it stalled.
            let (server, service, _issuer) =
                late_service_refusing(Late::Count, Some((Late::Offer, fault)), test_audit());
            let created = server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
                .await;
            assert_temporarily_unavailable(&created, &format!("{name} offer"));
            gauge_lands(&service, 0).await;
        }
    }

    /// Creating an offer answers as soon as the offer is remembered and
    /// audited, not when the count that follows it comes back.
    #[tokio::test]
    async fn a_slow_count_after_an_offer_does_not_hold_the_answer_back() {
        let (server, service, _issuer) = late_service(Late::Count);

        let created = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(
            created.status_code(),
            StatusCode::CREATED,
            "{}",
            created.text()
        );

        gauge_lands(&service, 1).await;
    }

    #[derive(Debug)]
    struct CountingStore {
        inner: Box<dyn Store>,
        refresh_on_request: bool,
        fail_offers: bool,
        count_calls: Arc<std::sync::atomic::AtomicUsize>,
        in_flight: Arc<std::sync::atomic::AtomicUsize>,
        max_in_flight: Arc<std::sync::atomic::AtomicUsize>,
        delay: Duration,
    }

    #[async_trait::async_trait]
    impl Store for CountingStore {
        async fn remember_offer(
            &self,
            code: &str,
            transaction_code: Option<&str>,
            generation: &CatalogGeneration,
            prepared: PreparedRequest,
            now: i64,
        ) -> Result<(), StoreError> {
            if self.fail_offers {
                return Err(StoreError::Saturated);
            }
            self.inner
                .remember_offer(code, transaction_code, generation, prepared, now)
                .await
        }

        async fn redeem_offer(
            &self,
            code: &str,
            transaction_code: Option<&str>,
            generation: &CatalogGeneration,
            now: i64,
        ) -> Result<PreparedRequest, StoreError> {
            self.inner
                .redeem_offer(code, transaction_code, generation, now)
                .await
        }

        async fn redeem_offer_for_access_token(
            &self,
            code: &str,
            transaction_code: Option<&str>,
            access_token: &str,
            generation: &CatalogGeneration,
            now: i64,
        ) -> Result<(), StoreError> {
            self.inner
                .redeem_offer_for_access_token(
                    code,
                    transaction_code,
                    access_token,
                    generation,
                    now,
                )
                .await
        }

        async fn bind_access_token(
            &self,
            access_token: &str,
            generation: &CatalogGeneration,
            prepared: PreparedRequest,
            now: i64,
        ) -> Result<(), StoreError> {
            self.inner
                .bind_access_token(access_token, generation, prepared, now)
                .await
        }

        async fn claim_access_token(
            &self,
            access_token: &str,
            generation: &CatalogGeneration,
            now: i64,
        ) -> Result<PreparedRequest, StoreError> {
            self.inner
                .claim_access_token(access_token, generation, now)
                .await
        }

        async fn sweep(&self, now: i64) -> usize {
            self.inner.sweep(now).await
        }

        async fn len(&self) -> usize {
            self.inner.len().await
        }

        async fn maximum_keyspace_len(&self) -> Option<usize> {
            self.count_calls.fetch_add(1, Ordering::SeqCst);
            let active = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(active, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let len = self.inner.maximum_keyspace_len().await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            len
        }

        fn refresh_entries_on_request(&self) -> bool {
            self.refresh_on_request
        }
    }

    /// Backends that opt out of per-request refreshes (such as PostgreSQL)
    /// must never trigger `maximum_keyspace_len` scans from HTTP requests or
    /// store refusals; only the periodic cleanup loop refreshes the gauge.
    #[tokio::test]
    async fn remote_store_never_spawns_per_request_keyspace_counts() {
        let directory = canonical_tempdir();
        let config = load_deployment(directory.path());
        let count_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let store = Arc::new(CountingStore {
            inner: Box::new(OfferStore::new(&config.store)),
            refresh_on_request: false,
            fail_offers: false,
            count_calls: Arc::clone(&count_calls),
            in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            delay: Duration::ZERO,
        });
        let (service, _issuer) = wired_service_over_with_audit(config, test_audit());
        let service = Arc::new(
            Arc::into_inner(service)
                .expect("sole handle")
                .with_store(store, CatalogGeneration::default()),
        );
        let server = TestServer::new(build_app(Arc::clone(&service)));

        // Full happy path: offer -> token -> credential claim.
        let token = access_token(&server).await;
        let refused = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {token}"))
            .json(&json!({"credential_configuration_id": CONFIGURATION_ID}))
            .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);

        // Also verify store_response refusal path does not spawn a count.
        let unknown = server
            .post(TOKEN_PATH)
            .form(&token_form("unknown-code", None))
            .await;
        assert_unredeemable(&unknown);

        tokio::task::yield_now().await;
        assert_eq!(
            count_calls.load(Ordering::SeqCst),
            0,
            "remote stores must not run COUNT(*) on requests or refusals"
        );

        // And a saturated offer refusal also triggers zero counts.
        let saturated_config = load_deployment(directory.path());
        let saturated_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let saturated_store = Arc::new(CountingStore {
            inner: Box::new(OfferStore::new(&saturated_config.store)),
            refresh_on_request: false,
            fail_offers: true,
            count_calls: Arc::clone(&saturated_calls),
            in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            delay: Duration::ZERO,
        });
        let (saturated_service, _issuer) =
            wired_service_over_with_audit(saturated_config, test_audit());
        let saturated_service = Arc::new(
            Arc::into_inner(saturated_service)
                .expect("sole handle")
                .with_store(saturated_store, CatalogGeneration::default()),
        );
        let saturated_server = TestServer::new(build_app(saturated_service));
        let refused_offer = saturated_server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
            .json(&offer_body(false))
            .await;
        assert_temporarily_unavailable(&refused_offer, "saturated remote offer");
        tokio::task::yield_now().await;
        assert_eq!(saturated_calls.load(Ordering::SeqCst), 0);
    }

    /// Even when a backend opts into per-request refreshes, concurrent
    /// requests coalesce onto one in-flight task rather than spawning
    /// unbounded background tasks.
    #[tokio::test]
    async fn in_memory_store_refresh_coalesces_concurrent_requests() {
        let directory = canonical_tempdir();
        let config = load_deployment(directory.path());
        let count_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let max_in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let store = Arc::new(CountingStore {
            inner: Box::new(OfferStore::new(&config.store)),
            refresh_on_request: true,
            fail_offers: false,
            count_calls: Arc::clone(&count_calls),
            in_flight: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            max_in_flight: Arc::clone(&max_in_flight),
            delay: Duration::from_millis(40),
        });
        let (service, _issuer) = wired_service_over_with_audit(config, test_audit());
        let service = Arc::new(
            Arc::into_inner(service)
                .expect("sole handle")
                .with_store(store, CatalogGeneration::default()),
        );
        let server = TestServer::new(build_app(Arc::clone(&service)));

        for _ in 0..5 {
            let created = server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
                .await;
            assert_eq!(created.status_code(), StatusCode::CREATED);
        }

        gauge_lands(&service, 5).await;
        assert_eq!(
            max_in_flight.load(Ordering::SeqCst),
            1,
            "at most one background refresh may run at once"
        );
        assert!(
            count_calls.load(Ordering::SeqCst) < 5,
            "burst requests should coalesce: saw {} counts for 5 offers",
            count_calls.load(Ordering::SeqCst)
        );
    }

    /// A request refused after the token was claimed does not give the token
    /// back.
    ///
    /// The token is claimed before the body is parsed and before any proof is
    /// looked at, which is what makes one authorization mean one attempt rather
    /// than one success. Without that, the credential endpoint would be a place
    /// to try proofs against a live token until one was accepted. The refusal
    /// here comes from the deepest validation step, so every step between the
    /// claim and it is covered: a service that restored the token on any of
    /// them would let the retry below succeed.
    #[tokio::test]
    async fn a_credential_request_refused_after_the_token_is_claimed_leaves_it_spent() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let key = private_jwk("holder");
        let refused = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {
                    "jwt": [proof_jwt(&key, "https://wallet.example.org", "invented", now())],
                },
            }))
            .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(refused.json::<Value>()["error"], json!("invalid_nonce"));

        // Everything wrong with the first request is corrected, and the same
        // token is presented again. It is gone.
        let nonce = minted_nonce(&server).await;
        let retried = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
            }))
            .await;
        assert_eq!(retried.status_code(), StatusCode::UNAUTHORIZED);
        assert!(
            issuer.requests().is_empty(),
            "a spent token may reach no credential"
        );
    }

    /// The batch ceiling a wallet reads is the batch ceiling it may use.
    ///
    /// The published number is taken from the served metadata and used as the
    /// proof count, so a metadata entry that overstated what the endpoint
    /// accepts would fail on the accepted case and one that understated it
    /// would fail on the refused case.
    #[tokio::test]
    async fn the_published_batch_size_is_what_the_credential_endpoint_accepts() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let published = server.get(ISSUER_METADATA_PATH).await.json::<Value>()
            ["batch_credential_issuance"]["batch_size"]
            .as_u64()
            .expect("the metadata publishes a batch size") as usize;

        let keys: Vec<String> = (0..published + 1)
            .map(|index| private_jwk(&format!("k{index}")))
            .collect();

        let nonce = minted_nonce(&server).await;
        let at_the_ceiling: Vec<String> = keys[..published]
            .iter()
            .map(|key| proof_jwt(key, "https://wallet.example.org", &nonce, now()))
            .collect();
        let accepted = server
            .post(CREDENTIAL_PATH)
            .add_header(
                "authorization",
                format!("Bearer {}", access_token(&server).await),
            )
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": at_the_ceiling},
            }))
            .await;
        let status = accepted.status_code();
        let body: Value = accepted.json();
        assert_eq!(status, StatusCode::OK, "body: {body}");
        assert_eq!(issuer.requests()[0].holder_keys.len(), published);

        let nonce = minted_nonce(&server).await;
        let over_the_ceiling: Vec<String> = keys
            .iter()
            .map(|key| proof_jwt(key, "https://wallet.example.org", &nonce, now()))
            .collect();
        let refused = server
            .post(CREDENTIAL_PATH)
            .add_header(
                "authorization",
                format!("Bearer {}", access_token(&server).await),
            )
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": over_the_ceiling},
            }))
            .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(issuer.requests().len(), 1, "one request reached Evidence");
    }

    #[tokio::test]
    async fn a_credential_request_for_another_configuration_is_refused() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("holder");
        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": "urn:example:requirement:audience-scoped",
                "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert!(issuer.requests().is_empty());
    }

    #[tokio::test]
    async fn a_credential_request_without_a_token_is_refused() {
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let response = server
            .post(CREDENTIAL_PATH)
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": ["a.b.c"]},
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn more_proofs_than_a_request_may_carry_are_refused() {
        let directory = canonical_tempdir();
        let (service, issuer) = wired_service(directory.path());
        let server = TestServer::new(build_app(service));

        let access_token = access_token(&server).await;
        let nonce = minted_nonce(&server).await;
        let key = private_jwk("holder");
        let proof = proof_jwt(&key, "https://wallet.example.org", &nonce, now());
        let proofs = vec![proof.as_str(); MAXIMUM_HOLDER_KEYS + 1];

        let response = server
            .post(CREDENTIAL_PATH)
            .add_header("authorization", format!("Bearer {access_token}"))
            .json(&json!({
                "credential_configuration_id": CONFIGURATION_ID,
                "proofs": {"jwt": proofs},
            }))
            .await;
        assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
        assert!(issuer.requests().is_empty());
    }

    /// Open a connection to a listener that is still coming up.
    async fn connect(port: u16) -> tokio::net::TcpStream {
        let mut attempts = 0;
        loop {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(stream) => break stream,
                Err(error) if attempts < 50 => {
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let _ = error;
                }
                Err(error) => panic!("the listener never accepted a connection: {error}"),
            }
        }
    }

    /// A caller that opens a request and then stalls is refused.
    ///
    /// The request head promises a body that never arrives, which is the shape
    /// a body limit cannot bound: nothing is oversized, and without the
    /// configured timeout the connection and the task behind it would be held
    /// for as long as the caller cared to hold them. The answer is read under a
    /// window far wider than the configured one, so a service that never
    /// answered would fail here rather than hang the suite.
    #[tokio::test]
    async fn a_request_that_stalls_past_the_configured_timeout_is_refused() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let directory = canonical_tempdir();
        let port = {
            let probe = StdTcpListener::bind(("127.0.0.1", 0)).expect("probe a free port");
            probe.local_addr().expect("read the probed port").port()
        };
        let path = write_deployment(directory.path(), port, 0o600);
        let document = fs::read_to_string(&path).expect("read the configuration document");
        fs::write(
            &path,
            document.replace(
                &format!("  bind: 127.0.0.1:{port}\n"),
                &format!("  bind: 127.0.0.1:{port}\n  requestTimeoutMilliseconds: 200\n"),
            ),
        )
        .expect("write the configuration document");
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");
        assert_eq!(config.listener.request_timeout_milliseconds, 200);
        let service = Arc::new(
            DeliveryService::load(config)
                .await
                .expect("the service loads"),
        );

        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(serve(service, async move {
            let _ = stopped.await;
        }));

        let mut stream = connect(port).await;
        stream
            .write_all(
                format!(
                    "POST {TOKEN_PATH} HTTP/1.1\r\n\
                     Host: 127.0.0.1\r\n\
                     Content-Type: application/x-www-form-urlencoded\r\n\
                     Content-Length: 64\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .expect("write the request head");

        let mut answer = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer))
            .await
            .expect("the stalled request must be answered rather than held open");
        read.expect("the answer is readable");
        let rendered = String::from_utf8_lossy(&answer);
        assert!(
            rendered.starts_with("HTTP/1.1 408"),
            "the stalled request was not refused: {rendered}"
        );
        drop(stream);

        stop.send(()).expect("request shutdown");
        serving
            .await
            .expect("the serving task joins")
            .expect("serving ends cleanly");
    }

    #[tokio::test]
    async fn serve_binds_the_configured_listener_and_stops_on_shutdown() {
        let directory = canonical_tempdir();
        let port = {
            let probe = StdTcpListener::bind(("127.0.0.1", 0)).expect("probe a free port");
            probe.local_addr().expect("read the probed port").port()
        };
        let path = write_deployment(directory.path(), port, 0o600);
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");
        let service = Arc::new(
            DeliveryService::load(config)
                .await
                .expect("the service loads"),
        );

        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(serve(service, async move {
            let _ = stopped.await;
        }));

        // Reaching the bound port is the proof that `serve` binds what `check`
        // deliberately does not.
        let mut attempts = 0;
        let connected = loop {
            match tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                Ok(stream) => break stream,
                Err(error) if attempts < 50 => {
                    attempts += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    let _ = error;
                }
                Err(error) => panic!("the listener never accepted a connection: {error}"),
            }
        };
        drop(connected);

        stop.send(()).expect("request shutdown");
        serving
            .await
            .expect("the serving task joins")
            .expect("serving ends cleanly");
    }

    #[tokio::test]
    async fn serve_polls_periodic_cleanup_while_the_listeners_are_running() {
        let directory = canonical_tempdir();
        let port = {
            let probe = StdTcpListener::bind(("127.0.0.1", 0)).expect("probe a free port");
            probe.local_addr().expect("read the probed port").port()
        };
        let path = write_deployment(directory.path(), port, 0o600);
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");
        let expired_at = now()
            .saturating_sub(config.store.offer_lifetime_seconds as i64)
            .saturating_sub(1);
        let (service, _) = wired_service_over(config);
        service
            .store
            .remember_offer(
                "expired-before-serving",
                None,
                &CatalogGeneration::default(),
                PreparedRequest::new("exchange-1", "urn:example:kind", "{}", 1),
                expired_at,
            )
            .await
            .expect("seed an expired offer");

        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving_service = Arc::clone(&service);
        let serving = tokio::spawn(serve(serving_service, async move {
            let _ = stopped.await;
        }));

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if service
                    .metrics
                    .render()
                    .contains("evidence_oid4vci_cleanup_expired_total 2")
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the running service polls the cleanup interval");

        stop.send(()).expect("request shutdown");
        serving
            .await
            .expect("the serving task joins")
            .expect("serving ends cleanly");
    }

    #[tokio::test]
    async fn a_configured_private_metrics_listener_serves_beside_the_delivery_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let directory = canonical_tempdir();
        // Keep both reservations alive so the OS cannot reuse the public port
        // when selecting the separate metrics port.
        let public_probe = StdTcpListener::bind(("127.0.0.1", 0)).expect("probe public port");
        let metrics_probe = StdTcpListener::bind(("127.0.0.1", 0)).expect("probe metrics port");
        let public_port = public_probe.local_addr().expect("public address").port();
        let metrics_port = metrics_probe.local_addr().expect("metrics address").port();
        let path = write_deployment(directory.path(), public_port, 0o600);
        let document = fs::read_to_string(&path).expect("read the configuration");
        fs::write(
            &path,
            document.replace(
                "evidence:\n",
                &format!("metricsListener:\n  bind: 127.0.0.1:{metrics_port}\nevidence:\n"),
            ),
        )
        .expect("configure metrics");
        let config = DeliveryConfig::load(
            &path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .expect("the configuration loads");
        let service = Arc::new(
            DeliveryService::load(config)
                .await
                .expect("the service loads"),
        );
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        drop((public_probe, metrics_probe));
        let serving = tokio::spawn(serve(service, async move {
            let _ = stopped.await;
        }));

        async fn get(port: u16, path: &str) -> String {
            let mut stream = connect(port).await;
            stream
                .write_all(
                    format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .expect("write request");
            let mut answer = Vec::new();
            stream
                .read_to_end(&mut answer)
                .await
                .expect("read response");
            String::from_utf8(answer).expect("HTTP is UTF-8")
        }

        let metrics = get(metrics_port, "/metrics").await;
        assert!(metrics.starts_with("HTTP/1.1 200"), "{metrics}");
        assert!(metrics.contains("evidence_oid4vci_outcomes_total"));
        let public = get(public_port, "/metrics").await;
        assert!(public.starts_with("HTTP/1.1 404"), "{public}");
        let wallet_route = get(metrics_port, ISSUER_METADATA_PATH).await;
        assert!(wallet_route.starts_with("HTTP/1.1 404"), "{wallet_route}");

        stop.send(()).expect("request shutdown");
        serving
            .await
            .expect("serving task joins")
            .expect("serving ends cleanly");
    }

    #[tokio::test]
    async fn serve_revalidates_the_metrics_listener_before_any_socket_is_bound() {
        for bind in ["0.0.0.0:9090", "127.0.0.1:8090"] {
            let directory = canonical_tempdir();
            let mut config = load_deployment(directory.path());
            config.metrics_listener = Some(crate::config::MetricsListenerConfig {
                bind: bind.parse().expect("a socket address"),
                network_exposure: registry_platform_config::ListenerNetworkExposure::PrivateAddress,
            });
            let (service, _) = wired_service_over(config);

            let error = serve(service, std::future::pending())
                .await
                .expect_err("a mutated unsafe metrics listener is refused");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    /// An Evidence boundary that refuses: the catalog when `catalog_refused`
    /// is set, and every issuance otherwise.
    struct RefusingIssuer {
        inner: RecordingIssuer,
        catalog_refused: bool,
    }

    #[async_trait]
    impl CredentialIssuer for RefusingIssuer {
        async fn catalog(&self) -> Result<Arc<CredentialCatalog>, IssuanceError> {
            if self.catalog_refused {
                return Err(IssuanceError::Refused);
            }
            self.inner.catalog().await
        }

        async fn issue(&self, _: HolderBoundRequestSpec) -> Result<Vec<String>, IssuanceError> {
            Err(IssuanceError::Refused)
        }
    }

    fn refusing_server(
        directory: &Path,
        catalog_refused: bool,
    ) -> (TestServer, Arc<DeliveryService>) {
        let service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory),
            Arc::new(StubAuthorizer {
                accepted: OFFER_TOKEN.to_owned(),
            }),
            Arc::new(RefusingIssuer {
                inner: RecordingIssuer::new(),
                catalog_refused,
            }),
            test_audit(),
        ));
        (TestServer::new(build_app(Arc::clone(&service))), service)
    }

    fn unreachable_key_set_server(directory: &Path) -> (TestServer, Arc<DeliveryService>) {
        let service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory),
            Arc::new(UnreachableKeySetAuthorizer),
            Arc::new(RecordingIssuer::new()),
            test_audit(),
        ));
        (TestServer::new(build_app(Arc::clone(&service))), service)
    }

    fn draft13_server(directory: &Path) -> (TestServer, Arc<DeliveryService>) {
        let mut config = load_deployment(directory);
        config.draft13_profile = true;
        let (service, _) = wired_service_over(config);
        (TestServer::new(build_app(Arc::clone(&service))), service)
    }

    fn limited_server(directory: &Path) -> (TestServer, Arc<DeliveryService>) {
        let mut config = load_deployment(directory);
        config.rate_limits = tight_limits();
        let (service, _) = wired_service_over(config);
        (TestServer::new(build_app(Arc::clone(&service))), service)
    }

    /// One refusal as the golden freezes it: status, the headers a caller or
    /// proxy acts on, and the body. A `retry-after` on a 429 is the bucket's
    /// remaining wait, which moves with the clock, so only its presence is
    /// frozen there.
    fn frozen_answer(response: &axum_test::TestResponse) -> Value {
        let status = response.status_code().as_u16();
        let mut headers = serde_json::Map::new();
        for name in [
            "content-type",
            "www-authenticate",
            "cache-control",
            "pragma",
            "retry-after",
        ] {
            if let Some(value) = response.maybe_header(name) {
                let text = if name == "retry-after" && status == 429 {
                    "<seconds>".to_owned()
                } else {
                    value.to_str().expect("ASCII header").to_owned()
                };
                headers.insert(name.to_owned(), text.into());
            }
        }
        let body: Value = serde_json::from_slice(response.as_bytes()).expect("a JSON body");
        json!({"status": status, "headers": headers, "body": body})
    }

    /// Every refusal a caller can provoke, with the name the golden files it
    /// under and the check that refuses it, or `None` where the answer
    /// carries no check.
    ///
    /// Each case also names which of the returned services answered it, so a
    /// test can read that service's counter.
    async fn refusal_cases() -> (
        Vec<(&'static str, Option<FailedCheck>, Value, usize)>,
        Vec<Arc<DeliveryService>>,
    ) {
        let mut cases = Vec::new();
        let current = std::cell::Cell::new(0_usize);
        let mut put = |name, check, response: axum_test::TestResponse| {
            cases.push((name, check, frozen_answer(&response), current.get()));
        };
        let directory = canonical_tempdir();
        let (service, _) = wired_service(directory.path());
        let mut services = vec![Arc::clone(&service)];
        let server = TestServer::new(build_app(service));
        let offer = |authorization: Option<&str>| {
            let mut request = server.post(OFFERS_PATH);
            if let Some(value) = authorization {
                request = request.add_header("authorization", value.to_owned());
            }
            request.json(&offer_body(false))
        };
        put(
            "offer-no-header",
            Some(FailedCheck::CredentialMissing),
            offer(None).await,
        );
        put(
            "offer-non-bearer-scheme",
            Some(FailedCheck::CredentialMissing),
            offer(Some("Basic dXNlcjpwYXNz")).await,
        );
        put(
            "offer-wrong-token",
            Some(FailedCheck::TokenSignature),
            offer(Some("Bearer not-the-offer-token")).await,
        );
        put(
            "token-unknown-code",
            Some(FailedCheck::OneTimeCredential),
            server
                .post(TOKEN_PATH)
                .form(&token_form("unknown-code", None))
                .await,
        );
        let created = offer(Some(&format!("Bearer {OFFER_TOKEN}"))).await;
        let code = offered_code(&created.json());
        server
            .post(TOKEN_PATH)
            .form(&token_form(&code, None))
            .await
            .assert_status_ok();
        put(
            "token-redeemed-code",
            Some(FailedCheck::OneTimeCredential),
            server.post(TOKEN_PATH).form(&token_form(&code, None)).await,
        );
        put(
            "credential-no-header",
            Some(FailedCheck::CredentialMissing),
            server.post(CREDENTIAL_PATH).json(&json!({})).await,
        );
        put(
            "credential-unknown-token",
            Some(FailedCheck::OneTimeCredential),
            server
                .post(CREDENTIAL_PATH)
                .add_header("authorization", "Bearer unknown-token")
                .json(&json!({}))
                .await,
        );

        // The draft 13 profile's own handlers.
        let (draft13, service) = draft13_server(directory.path());
        services.push(service);
        current.set(1);
        put(
            "draft13-credential-no-header",
            Some(FailedCheck::CredentialMissing),
            draft13
                .post(crate::draft13::CREDENTIAL_PATH)
                .json(&json!({}))
                .await,
        );
        put(
            "draft13-credential-unknown-token",
            Some(FailedCheck::OneTimeCredential),
            draft13
                .post(crate::draft13::CREDENTIAL_PATH)
                .add_header("authorization", "Bearer unknown-token")
                .json(&json!({}))
                .await,
        );
        put(
            "draft13-token-unknown-code",
            Some(FailedCheck::OneTimeCredential),
            draft13
                .post(crate::draft13::TOKEN_PATH)
                .form(&token_form("unknown-code", None))
                .await,
        );

        // Spent budgets.
        let (limited, service) = limited_server(directory.path());
        services.push(service);
        current.set(2);
        limited.post(NONCE_PATH).await.assert_status_ok();
        put(
            "nonce-rate-limited",
            Some(FailedCheck::RateLimit),
            limited.post(NONCE_PATH).await,
        );
        put(
            "setup-token",
            Some(FailedCheck::OneTimeCredential),
            limited.post(TOKEN_PATH).form(&token_form("x", None)).await,
        );
        put(
            "token-rate-limited",
            Some(FailedCheck::RateLimit),
            limited.post(TOKEN_PATH).form(&token_form("x", None)).await,
        );
        put(
            "setup-credential",
            Some(FailedCheck::CredentialMissing),
            limited.post(CREDENTIAL_PATH).json(&json!({})).await,
        );
        put(
            "credential-rate-limited",
            Some(FailedCheck::RateLimit),
            limited.post(CREDENTIAL_PATH).json(&json!({})).await,
        );
        let offers = || {
            limited
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
        };
        offers().await;
        put(
            "offer-rate-limited",
            Some(FailedCheck::RateLimit),
            offers().await,
        );

        // An issuer key set that cannot be reached.
        let (unreachable, service) = unreachable_key_set_server(directory.path());
        services.push(service);
        current.set(3);
        put(
            "offer-key-source-unavailable",
            Some(FailedCheck::KeySourceUnavailable),
            unreachable
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
                .await,
        );

        // Evidence refusing.
        let (refused_catalog, service) = refusing_server(directory.path(), true);
        services.push(service);
        current.set(4);
        put(
            "offer-evidence-refused",
            Some(FailedCheck::SourceAuthority),
            refused_catalog
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
                .await,
        );
        let (refused_issue, service) = refusing_server(directory.path(), false);
        services.push(service);
        current.set(5);
        let token = access_token(&refused_issue).await;
        let nonce = minted_nonce(&refused_issue).await;
        let key = private_jwk("refusal-golden");
        put(
            "credential-evidence-refused",
            Some(FailedCheck::SourceAuthority),
            refused_issue
                .post(CREDENTIAL_PATH)
                .add_header("authorization", format!("Bearer {token}"))
                .json(&json!({
                    "credential_configuration_id": CONFIGURATION_ID,
                    "proofs": {"jwt": [proof_jwt(&key, "https://wallet.example.org", &nonce, now())]},
                }))
                .await,
        );

        // Offer caller admission refused (scope/client/actor-kind): 403 access_denied.
        let admission_service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory.path()),
            Arc::new(ScopeGateAuthorizer),
            Arc::new(RecordingIssuer::new()),
            test_audit(),
        ));
        let admission_server = TestServer::new(build_app(Arc::clone(&admission_service)));
        services.push(admission_service);
        current.set(6);
        put(
            "offer-admission-refused",
            Some(FailedCheck::Scope),
            admission_server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
                .await,
        );

        struct FixedOfferRefusal(fn() -> AuthorizationError);
        #[async_trait]
        impl OfferAuthorizer for FixedOfferRefusal {
            async fn authorize(&self, _: &str) -> Result<AuthorizedOffer, AuthorizationError> {
                Err((self.0)())
            }
        }
        let actor_kind_service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory.path()),
            Arc::new(FixedOfferRefusal(|| {
                AuthorizationError::Refused(FailedCheck::ActorKind)
            })),
            Arc::new(RecordingIssuer::new()),
            test_audit(),
        ));
        let actor_kind_server = TestServer::new(build_app(Arc::clone(&actor_kind_service)));
        services.push(actor_kind_service);
        current.set(7);
        put(
            "offer-actor-kind-refused",
            Some(FailedCheck::ActorKind),
            actor_kind_server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
                .await,
        );
        let dev_assertion_service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory.path()),
            Arc::new(FixedOfferRefusal(|| {
                AuthorizationError::DevelopmentAssertion
            })),
            Arc::new(RecordingIssuer::new()),
            test_audit(),
        ));
        let dev_assertion_server = TestServer::new(build_app(Arc::clone(&dev_assertion_service)));
        services.push(dev_assertion_service);
        current.set(8);
        put(
            "offer-development-assertion",
            Some(FailedCheck::TaskGrantClaims),
            dev_assertion_server
                .post(OFFERS_PATH)
                .add_header("authorization", format!("Bearer {OFFER_TOKEN}"))
                .json(&offer_body(false))
                .await,
        );
        (cases, services)
    }

    /// The refusals as the whole router answers them, frozen in a checked-in
    /// file that was written from the tree before any recording existed. Run
    /// with `REGISTRY_OID4VCI_WRITE_GOLDEN=1` to rewrite it.
    #[tokio::test]
    async fn refusal_answers_match_the_golden() {
        let mut answers = serde_json::Map::new();
        for (name, _, answer, _) in refusal_cases().await.0 {
            // Setup requests spend a budget and are counted, but are not part
            // of the frozen set.
            if !name.starts_with("setup-") {
                answers.insert(name.to_owned(), answer);
            }
        }
        let actual = Value::Object(answers);
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/refusals.json");
        if std::env::var_os("REGISTRY_OID4VCI_WRITE_GOLDEN").is_some() {
            fs::create_dir_all(path.parent().expect("parent")).expect("golden directory");
            fs::write(
                &path,
                format!("{}\n", serde_json::to_string_pretty(&actual).expect("json")),
            )
            .expect("write golden");
        }
        let expected: Value =
            serde_json::from_slice(&fs::read(&path).expect("golden file")).expect("golden json");
        assert_eq!(actual, expected);
    }

    /// Every refusal is counted under its check in the service that answered
    /// it, nothing else is counted, and the log carries fixed lines only.
    #[tokio::test]
    async fn each_refusal_is_counted_and_logged_under_its_check() {
        // The shared capture keeps a parallel test that reaches the refusal
        // callsite with no subscriber from disabling it for this one.
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let _logging = tracing::dispatcher::set_default(&captured.subscriber());

        let (cases, services) = refusal_cases().await;
        for (index, service) in services.iter().enumerate() {
            for check in FailedCheck::shared() {
                let expected = cases
                    .iter()
                    .filter(|(_, case_check, _, case_index)| {
                        *case_index == index && *case_check == Some(check)
                    })
                    .count() as u64;
                assert_eq!(
                    service
                        .metrics
                        .refusal_recorder()
                        .counter()
                        .get(&[check.as_str()])
                        .expect("every check is declared"),
                    expected,
                    "service {index}, check {}",
                    check.as_str()
                );
            }
        }
        let rendered = captured.text();
        for (name, check, _, _) in &cases {
            let check = check.expect("every case names its check");
            assert!(
                rendered.contains(&format!("\"failed_check\":\"{}\"", check.as_str())),
                "{name}: no log line for {}: {rendered}",
                check.as_str()
            );
        }
        assert!(rendered.contains("request refused"), "{rendered}");
        for canary in [
            OFFER_TOKEN,
            "not-the-offer-token",
            "unknown-token",
            "unknown-code",
            SELECTOR_VALUE,
            "adopter-front-end",
            "Basic dXNlcjpwYXNz",
        ] {
            assert!(!rendered.contains(canary), "logs rendered {canary}");
        }
    }

    #[test]
    fn offer_refusal_response_covers_every_failed_check() {
        use registry_platform_authcommon::RefusalClass;
        for check in FailedCheck::ALL {
            let response = offer_refusal_response(check, false);
            match check.class() {
                RefusalClass::Credential => {
                    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{check:?}");
                    assert_eq!(
                        response.headers().get(WWW_AUTHENTICATE),
                        Some(&HeaderValue::from_static("Bearer")),
                        "{check:?}"
                    );
                }
                RefusalClass::Admission => {
                    assert_eq!(response.status(), StatusCode::FORBIDDEN, "{check:?}");
                    assert!(
                        response.headers().get(WWW_AUTHENTICATE).is_none(),
                        "{check:?}"
                    );
                }
                RefusalClass::Unavailable => {
                    let expected = if check == FailedCheck::RateLimit {
                        StatusCode::TOO_MANY_REQUESTS
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    };
                    assert_eq!(response.status(), expected, "{check:?}");
                    assert!(
                        response.headers().get(WWW_AUTHENTICATE).is_none(),
                        "{check:?}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn offer_admission_refusals_answer_403_access_denied_while_credential_refusals_keep_401()
    {
        let directory = canonical_tempdir();
        let issuer = registry_platform_testing::MockHttpUpstream::start().await;
        let key = private_jwk("offer-admission-test");
        issuer
            .expect("GET", "/jwks.json")
            .respond_json(200, json!({"keys": [public_jwk(&key)]}))
            .await;
        let write_config = |declared_kind: Option<&str>| {
            let path = directory.path().join(format!(
                "offer-admission-{}.yaml",
                declared_kind.unwrap_or("none")
            ));
            let mut config = registry_platform_yaml::Reader::new("runtime.yaml")
                .scan(include_bytes!(
                    "../../../products/evidence/examples/oid4vci-runtime/runtime.yaml"
                ))
                .unwrap()
                .unwrap()
                .to_json_value();
            let primary = &mut config["offers"]["issuers"]["primary"];
            assert_eq!(primary["jwksSource"]["type"], "uri");
            primary["issuer"] = json!(issuer.url());
            primary["jwksSource"]["uri"] = json!(format!("{}/jwks.json", issuer.url()));
            primary["algorithms"] = json!(["ES256"]);
            if let Some(kind) = declared_kind {
                primary["actorKind"] = json!(kind);
            }
            fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
            DeliveryConfig::load(
                &path,
                registry_platform_config::DeclaredPosture {
                    posture: registry_platform_config::Posture::Development,
                    source: registry_platform_config::PostureSource::Flag,
                },
            )
            .unwrap()
        };

        let config = write_config(None);
        let authorizer = Arc::new(
            MintResourceServer::from_config(&config.offers)
                .unwrap()
                .with_posture(registry_platform_config::Posture::Production),
        );
        let service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory.path()),
            authorizer,
            Arc::new(RecordingIssuer::new()),
            test_audit(),
        ));
        let server = TestServer::new(build_app(Arc::clone(&service)));

        let sign = |extra: Value| {
            let now = now();
            let mut claims = json!({
                "iss": issuer.url(),
                "aud": "https://wallet.example.org",
                "sub": "caller-1",
                "client_id": "adopter-front-end",
                "scope": "oid4vci:offer",
                "iat": now,
                "exp": now + 300,
            });
            for (k, v) in extra.as_object().unwrap() {
                claims[k] = v.clone();
            }
            proof_jwt_with_header(
                &key,
                json!({"alg": "ES256", "typ": "at+jwt", "kid": "offer-admission-test"}),
                claims,
            )
        };

        // Identity-only token -> 403 access_denied without WWW-Authenticate.
        let identity_only = sign(json!({"scope": "openid profile"}));
        let res = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {identity_only}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(res.status_code(), StatusCode::FORBIDDEN);
        assert!(res.maybe_header("www-authenticate").is_none());
        assert_eq!(res.json::<Value>()["error"], "access_denied");

        // Unlisted client -> 403 access_denied without WWW-Authenticate.
        let unlisted = sign(json!({"client_id": "other-client"}));
        let res = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {unlisted}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(res.status_code(), StatusCode::FORBIDDEN);
        assert!(res.maybe_header("www-authenticate").is_none());
        assert_eq!(res.json::<Value>()["error"], "access_denied");

        // Missing required scope -> 403 access_denied without WWW-Authenticate.
        let wrong_scope = sign(json!({"scope": "other:scope"}));
        let res = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {wrong_scope}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(res.status_code(), StatusCode::FORBIDDEN);
        assert!(res.maybe_header("www-authenticate").is_none());
        assert_eq!(res.json::<Value>()["error"], "access_denied");

        // Development-marked token in production -> 401 invalid_token with Bearer challenge.
        let dev_marked = sign(json!({"registry_posture": "development"}));
        let res = server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {dev_marked}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(res.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.maybe_header("www-authenticate")
                .and_then(|v| v.to_str().ok().map(str::to_owned))
                .as_deref(),
            Some("Bearer")
        );
        assert_eq!(res.json::<Value>()["error"], "invalid_token");

        // Anonymous request -> 401 invalid_token with Bearer challenge.
        let res = server.post(OFFERS_PATH).json(&offer_body(false)).await;
        assert_eq!(res.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.maybe_header("www-authenticate")
                .and_then(|v| v.to_str().ok().map(str::to_owned))
                .as_deref(),
            Some("Bearer")
        );
        assert_eq!(res.json::<Value>()["error"], "invalid_token");

        // Kind conflict against declared issuer actor kind -> 403 access_denied.
        let declared_config = write_config(Some("service"));
        let declared_authorizer =
            Arc::new(MintResourceServer::from_config(&declared_config.offers).unwrap());
        let declared_service = Arc::new(DeliveryService::with_halves(
            load_deployment(directory.path()),
            declared_authorizer,
            Arc::new(RecordingIssuer::new()),
            test_audit(),
        ));
        let declared_server = TestServer::new(build_app(declared_service));
        let kind_conflict = sign(json!({"registry_actor_kind": "human"}));
        let res = declared_server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {kind_conflict}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(res.status_code(), StatusCode::FORBIDDEN);
        assert!(res.maybe_header("www-authenticate").is_none());
        assert_eq!(res.json::<Value>()["error"], "access_denied");

        // Observability metrics record error="access_denied", not error="other".
        let metrics_text = service.metrics.render();
        assert!(
            metrics_text.contains("error=\"access_denied\""),
            "{metrics_text}"
        );

        // A development-marked token that also triggers an ActorKind conflict
        // must be refused as 401 invalid_token (`task-grant-claims`), never
        // 403 access_denied (`actor-kind`).
        let dev_kind_conflict = sign(json!({
            "registry_actor_kind": "human",
            registry_platform_oidc::POSTURE_CLAIM: "development",
        }));
        let res = declared_server
            .post(OFFERS_PATH)
            .add_header("authorization", format!("Bearer {dev_kind_conflict}"))
            .json(&offer_body(false))
            .await;
        assert_eq!(res.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            res.maybe_header("www-authenticate")
                .and_then(|v| v.to_str().ok().map(str::to_owned))
                .as_deref(),
            Some("Bearer")
        );
        assert_eq!(res.json::<Value>()["error"], "invalid_token");
    }
}

#[cfg(test)]
mod token_characterisation;

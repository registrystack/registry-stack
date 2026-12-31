//! The HTTP client: one request, one offline verification.
//!
//! Every exchange here is bounded and unretried. The only judgement the client
//! makes about a response is the one the portable verifier makes for it, against
//! the policy the caller closed before the request existed.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use registry_evidence_verifier::{
    model::{ChannelKind, Evidence, JwksDocument, PresentedCredential},
    status_list::StatusOutcome,
    verifier::ExpectedSubjectDocument,
    EVIDENCE_REQUEST_BATCH_MEDIA_TYPE, EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
};
use registry_platform_httpsec::TraceContext;
use registry_platform_httputil::{
    read_bounded, retry_after_seconds, validate_response_headers, ExchangeAuthorization,
    FetchUrlPolicy, ResponseHeaderError,
};
use reqwest::{
    header::{
        HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ETAG,
        IF_NONE_MATCH,
    },
    Method, StatusCode,
};
use serde::Deserialize;
use tokio::sync::Mutex;
use url::Url;

#[cfg(test)]
use crate::problem::TRACEPARENT_HEADER;
#[cfg(test)]
use reqwest::header::RETRY_AFTER;

use crate::{
    batch::{refusal as batch_refusal, SdJwtVcBatchResponse, MAX_SD_JWT_VC_BATCH_RESPONSE_BYTES},
    config::EvidenceClientConfig,
    definitions::{EvidenceDefinitionsDocument, EVIDENCE_DEFINITIONS_SCHEMA_V1},
    error::EvidenceClientError,
    outbound::{self, OutboundOptions},
    prepare::{
        EvidenceRequestSpec, HolderBoundRequestSpec, PreparedEvidenceRequest,
        PreparedHolderBoundRequest,
    },
    private_key_jwt::{PrivateKeyJwt, PrivateKeyJwtConfig},
    problem::{essence, map_problem},
    profile::{ContractsProfile, EvidenceClientProfile, TrustProfile},
    progressive::{
        progressive_result, select_definition, spec_from_definition, AudienceScopedRequest,
        EvidenceClientContracts, ProgressivePreparedRequest, VerifiedAudienceScopedEvidence,
    },
    request_batch::{
        EvidenceRequestBatchSpec, PreparedEvidenceRequestBatch, RawEvidenceRequestBatchResponse,
        VerifiedEvidenceRequestBatch, VerifiedEvidenceRequestBatchItem,
        MAX_EVIDENCE_REQUEST_BATCH_RESPONSE_BYTES,
    },
    response_format::EvidenceResponseFormat,
    retained::RetainedEvidenceVerification,
    status::fetch_status_list,
    token::TokenProvider,
    wire::{
        decode_definitions_response, decode_response_object, EvidenceRequestBatchResponseItemWire,
        EvidenceRequestBatchResponseWire, JwksDocumentWire,
    },
};
use registry_platform_crypto::PrivateJwk;

pub mod operations;
mod operator;

pub use operator::{
    PendingReinstatement, PendingReinstatementPage, StatusChangeReport, StatusEntryChange,
    MAXIMUM_IDEMPOTENCY_KEY_BYTES, MAXIMUM_PENDING_PAGE_SIZE,
};

/// Path of the Evidence request endpoint.
const EVIDENCE_PATH: &str = "v1/evidence";
/// Path of the ordered multi-subject Evidence request-batch endpoint.
const EVIDENCE_BATCH_PATH: &str = "v1/evidence/batch";
/// Path of the requester-scoped discovery endpoint.
const DEFINITIONS_PATH: &str = "v1/evidence-definitions";
/// Path of the published verification key set.
const JWKS_PATH: &str = ".well-known/evidence/jwks.json";

const JSON_MEDIA_TYPE: &str = "application/json";
const JWKS_MEDIA_TYPE: &str = "application/jwk-set+json";

/// The RFC 6749 grant a key-holding profile's token request names.
const CLIENT_CREDENTIALS_GRANT_TYPE: &str = "client_credentials";
/// The RFC 8693 grant an exchange-backed profile's token request names.
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// Longest `Retry-After` wait this client reports as actionable.
///
/// The problem contract permits a wait only for bounded transient failures, and
/// states no value, so the bound is the client's own. `Retry-After` is a
/// response-controlled field: a caller that honors an unbounded one would stop
/// for as long as any hop on the path chose, and a wait of zero would invite an
/// immediate retry loop. A longer wait is not reported at all, which leaves the
/// caller its own backoff rather than an instruction it did not ask for.
pub const MAXIMUM_RETRY_AFTER_SECONDS: u64 = 60;

/// Whether an exchange carries the relying party's bearer credential.
///
/// Named rather than a boolean, so a call site states which of the two it means
/// instead of leaving the reader to recover it from a bare `true`.
enum Credential {
    Required,
    None,
}

/// A relying party's connection to one Evidence deployment.
pub struct EvidenceClient {
    config: Arc<EvidenceClientConfig>,
    http: reqwest::Client,
    progressive: Option<Arc<ProgressiveClientState>>,
    trace: Option<TraceContext>,
}

impl std::fmt::Debug for EvidenceClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvidenceClient")
            .field("config", &self.config)
            .field("profile_driven", &self.progressive.is_some())
            .finish_non_exhaustive()
    }
}

struct ProgressiveClientState {
    profile: EvidenceClientProfile,
    authorization: ProgressiveAuthorization,
    cache: Mutex<Option<CachedServiceSnapshot>>,
}

enum ProgressiveAuthorization {
    PrivateKey(Box<PrivateJwk>),
    Exchange(Arc<ExchangeAuthorization>),
}

impl ProgressiveAuthorization {
    /// The OAuth grant this authorization's token request names. A service's
    /// authorization server has to advertise the grant that will be used
    /// against it, not the one the other stance would have used.
    fn required_grant_type(&self) -> &'static str {
        match self {
            Self::PrivateKey(_) => CLIENT_CREDENTIALS_GRANT_TYPE,
            Self::Exchange(_) => TOKEN_EXCHANGE_GRANT_TYPE,
        }
    }
}

struct CachedServiceSnapshot {
    value: ProgressiveServiceSnapshot,
    expires_at: Instant,
    stale_until: Instant,
}

#[derive(Clone)]
struct ProgressiveSnapshot {
    definitions: EvidenceDefinitionsDocument,
    jwks: JwksDocument,
    token_provider: Arc<dyn TokenProvider>,
}

#[derive(Clone)]
struct ProgressiveServiceSnapshot {
    protected: ProtectedResourceMetadata,
    authorization: AuthorizationServerMetadata,
    jwks: JwksDocument,
    token_provider: Arc<dyn TokenProvider>,
    protected_etag: Option<HeaderValue>,
    authorization_etag: Option<HeaderValue>,
    jwks_etag: Option<HeaderValue>,
    protected_cache_seconds: u64,
    authorization_cache_seconds: u64,
    jwks_cache_seconds: u64,
    cache_seconds: u64,
}

struct PublicDocument<T> {
    value: T,
    etag: Option<HeaderValue>,
    cache_seconds: u64,
}

trait PublicResponseDocument: Clone + Sized {
    type Wire: serde::de::DeserializeOwned;

    fn from_wire(wire: Self::Wire) -> Self;
}

#[derive(Clone, Deserialize)]
struct ProtectedResourceMetadata {
    resource: String,
    authorization_servers: Vec<String>,
    jwks_uri: String,
    bearer_methods_supported: Vec<String>,
}

impl PublicResponseDocument for ProtectedResourceMetadata {
    type Wire = Self;

    fn from_wire(wire: Self::Wire) -> Self {
        wire
    }
}

#[derive(Clone, Deserialize)]
struct AuthorizationServerMetadata {
    issuer: String,
    token_endpoint: String,
    grant_types_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Vec<String>,
}

impl PublicResponseDocument for AuthorizationServerMetadata {
    type Wire = Self;

    fn from_wire(wire: Self::Wire) -> Self {
        wire
    }
}

impl PublicResponseDocument for JwksDocument {
    type Wire = JwksDocumentWire;

    fn from_wire(wire: Self::Wire) -> Self {
        wire.into()
    }
}

#[cfg(test)]
impl PublicResponseDocument for serde_json::Value {
    type Wire = Self;

    fn from_wire(wire: Self::Wire) -> Self {
        wire
    }
}

/// A signed response, read but not yet judged.
///
/// It exists so a relying party can retain the exact bytes it verified. Nothing
/// in it has been trusted yet.
#[derive(Clone)]
pub struct RawEvidenceResponse {
    body: Vec<u8>,
    trace_id: Option<String>,
}

impl RawEvidenceResponse {
    /// The signed response bytes, exactly as received.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The validated W3C trace identifier for this exchange.
    ///
    /// It is support correlation only, not an Evidence audit operation
    /// identity.
    #[must_use]
    pub fn trace_id(&self) -> Option<&str> {
        self.trace_id.as_deref()
    }
}

impl std::fmt::Debug for RawEvidenceResponse {
    /// The body is unverified, potentially subject-identifying material, so only
    /// its length and the correlation identifier are rendered.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RawEvidenceResponse")
            .field("body_bytes", &self.body.len())
            .field("trace_id", &self.trace_id)
            .finish_non_exhaustive()
    }
}

/// A response that satisfied every expectation.
#[derive(Debug, Clone)]
pub struct VerifiedEvidence {
    pub(crate) evidence: Evidence,
    pub(crate) trace_id: Option<String>,
    pub(crate) credential_status: Option<StatusOutcome>,
}

impl VerifiedEvidence {
    /// The verified payload.
    #[must_use]
    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// How the verified facts were obtained. Only a channel the request's
    /// policy accepted can appear here; the default accepts `source` only.
    #[must_use]
    pub fn channel(&self) -> ChannelKind {
        self.evidence.channel
    }

    /// The credential a holder presented, present if and only if
    /// [`Self::channel`] is `holder-presented`.
    #[must_use]
    pub fn presented_credential(&self) -> Option<&PresentedCredential> {
        self.evidence.presented_credential.as_ref()
    }

    /// The validated W3C trace identifier for the exchange that produced this
    /// payload. It is support correlation only, not an Evidence audit operation
    /// identity.
    #[must_use]
    pub fn trace_id(&self) -> Option<&str> {
        self.trace_id.as_deref()
    }

    /// The status of a credential that carries a status reference: valid, or
    /// unavailable when the client is configured to accept an unavailable
    /// status. `None` for a credential without one. Suspended and revoked
    /// credentials never verify, so they never appear here.
    #[must_use]
    pub fn credential_status(&self) -> Option<StatusOutcome> {
        self.credential_status
    }

    /// The role-bound subject bindings this payload carries, as pinned
    /// expectations for later requests.
    ///
    /// Persist these after a first-use acceptance and pass them as
    /// [`SubjectExpectations::Pinned`] from then on. Once pinned, a response
    /// about a different subject fails verification instead of being accepted.
    #[must_use]
    pub fn pinned_subject_expectations(&self) -> Vec<ExpectedSubjectDocument> {
        self.evidence
            .subjects
            .iter()
            .map(|subject| ExpectedSubjectDocument {
                role: subject.role.clone(),
                binding: subject.binding.clone(),
            })
            .collect()
    }
}

impl EvidenceClient {
    /// Scope a client to one synchronous request. Pass the validated inbound
    /// context for correlation only, or `None` to omit it. Keep the original
    /// client for later requests. OAuth and profile metadata fetches stay untraced.
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        Self {
            config: Arc::clone(&self.config),
            http: self.http.clone(),
            progressive: self.progressive.clone(),
            trace: trace.cloned(),
        }
    }

    /// Build a client for one deployment.
    ///
    /// The configuration must pin a key set. A configuration built by
    /// [`EvidenceClientConfig::without_verification`] is refused here, because
    /// every verification method on this type reads that key set, and a client
    /// that silently did not verify would be a far worse outcome than a refusal
    /// at construction. Such a configuration builds a
    /// [`NonVerifyingEvidenceClient`] instead.
    pub fn new(config: EvidenceClientConfig) -> Result<Self, EvidenceClientError> {
        if !config.verifies() {
            return Err(EvidenceClientError::configuration(
                "this client verifies, so its configuration must pin a key set",
            ));
        }
        Self::build(config)
    }

    /// Load the client key and build from a decoded profile.
    pub fn from_profile(
        profile: EvidenceClientProfile,
        peer_policy: crate::PeerPolicy,
    ) -> Result<Self, EvidenceClientError> {
        let private_key = profile.load_private_key()?;
        Self::from_profile_with_key(profile, private_key, peer_policy)
    }

    /// Refuses development peers. Use [`Self::from_profile`] to choose the policy.
    pub fn from_profile_without_peer_policy(
        profile: EvidenceClientProfile,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile(profile, crate::PeerPolicy::RefuseDevelopmentPeer)
    }

    /// Build from a profile while supplying secret-manager key material in memory.
    pub fn from_profile_with_key(
        profile: EvidenceClientProfile,
        private_key: PrivateJwk,
        peer_policy: crate::PeerPolicy,
    ) -> Result<Self, EvidenceClientError> {
        Self::build_from_profile(
            profile,
            ProgressiveAuthorization::PrivateKey(Box::new(private_key)),
            peer_policy,
        )
    }

    /// Refuses development peers. Use [`Self::from_profile_with_key`] to choose the policy.
    pub fn from_profile_with_key_without_peer_policy(
        profile: EvidenceClientProfile,
        private_key: PrivateJwk,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile_with_key(
            profile,
            private_key,
            crate::PeerPolicy::RefuseDevelopmentPeer,
        )
    }

    /// Build a progressive client whose staff credential comes from one
    /// immutable, context-bound exchange. The profile still owns service
    /// trust, definition expectations, and the exact OAuth resource/scopes.
    /// Discovery must confirm the exchange target before any token is used.
    pub fn from_profile_with_authorization(
        profile: EvidenceClientProfile,
        authorization: ExchangeAuthorization,
        peer_policy: crate::PeerPolicy,
    ) -> Result<Self, EvidenceClientError> {
        let policy = metadata_fetch_policy(&profile.trust);
        Self::build_from_profile(
            profile,
            ProgressiveAuthorization::Exchange(Arc::new(
                authorization.with_fetch_url_policy(policy),
            )),
            peer_policy,
        )
    }

    /// Refuses development peers. Use [`Self::from_profile_with_authorization`] to choose the
    /// policy.
    pub fn from_profile_with_authorization_without_peer_policy(
        profile: EvidenceClientProfile,
        authorization: ExchangeAuthorization,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile_with_authorization(
            profile,
            authorization,
            crate::PeerPolicy::RefuseDevelopmentPeer,
        )
    }

    fn build_from_profile(
        profile: EvidenceClientProfile,
        authorization: ProgressiveAuthorization,
        peer_policy: crate::PeerPolicy,
    ) -> Result<Self, EvidenceClientError> {
        profile.validate()?;
        if matches!(&authorization, ProgressiveAuthorization::Exchange(_))
            && !(profile.oauth.resource.is_some() && profile.oauth.scopes.is_some())
        {
            return Err(EvidenceClientError::configuration(
                "an exchange-backed profile must pin OAuth resource and scopes",
            ));
        }
        let base_url = Url::parse(&profile.base_url).map_err(|_| {
            EvidenceClientError::configuration("the client profile is invalid or unavailable")
        })?;
        let config = EvidenceClientConfig::progressive(base_url, peer_policy)?;
        config.validate()?;
        let http = build_client(&config)?;
        Ok(Self {
            config: Arc::new(config),
            trace: None,
            http,
            progressive: Some(Arc::new(ProgressiveClientState {
                profile,
                authorization,
                cache: Mutex::new(None),
            })),
        })
    }

    /// Load a profile file and its referenced key.
    pub fn from_profile_path(
        path: impl AsRef<std::path::Path>,
        peer_policy: crate::PeerPolicy,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile(EvidenceClientProfile::from_file(path)?, peer_policy)
    }

    /// Refuses development peers. Use [`Self::from_profile_path`] to choose the policy.
    pub fn from_profile_path_without_peer_policy(
        path: impl AsRef<std::path::Path>,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile_path(path, crate::PeerPolicy::RefuseDevelopmentPeer)
    }

    /// Load a profile file and use the supplied key.
    pub fn from_profile_path_with_key(
        path: impl AsRef<std::path::Path>,
        private_key: PrivateJwk,
        peer_policy: crate::PeerPolicy,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile_with_key(
            EvidenceClientProfile::from_file(path)?,
            private_key,
            peer_policy,
        )
    }

    /// Refuses development peers. Use [`Self::from_profile_path_with_key`] to choose the policy.
    pub fn from_profile_path_with_key_without_peer_policy(
        path: impl AsRef<std::path::Path>,
        private_key: PrivateJwk,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile_path_with_key(
            path,
            private_key,
            crate::PeerPolicy::RefuseDevelopmentPeer,
        )
    }

    /// Load a profile file and use the supplied exchange authorization.
    pub fn from_profile_path_with_authorization(
        path: impl AsRef<std::path::Path>,
        authorization: ExchangeAuthorization,
        peer_policy: crate::PeerPolicy,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile_with_authorization(
            EvidenceClientProfile::from_file(path)?,
            authorization,
            peer_policy,
        )
    }

    /// Refuses development peers. Use [`Self::from_profile_path_with_authorization`] to choose
    /// the policy.
    pub fn from_profile_path_with_authorization_without_peer_policy(
        path: impl AsRef<std::path::Path>,
        authorization: ExchangeAuthorization,
    ) -> Result<Self, EvidenceClientError> {
        Self::from_profile_path_with_authorization(
            path,
            authorization,
            crate::PeerPolicy::RefuseDevelopmentPeer,
        )
    }

    /// Invalidate cached public metadata and acquire a fresh closed snapshot.
    pub async fn refresh_metadata(&self) -> Result<(), EvidenceClientError> {
        let state = self.progressive_state()?;
        let mut cache = state.cache.lock().await;
        let previous = cache.take();
        let snapshot = match self
            .acquire_service_snapshot(state, previous.as_ref().map(|value| &value.value))
            .await
        {
            Ok(snapshot) => snapshot,
            Err(
                error @ (EvidenceClientError::Configuration { .. }
                | EvidenceClientError::DevelopmentPeer),
            ) => return Err(error),
            Err(error) => {
                *cache = previous;
                return Err(error);
            }
        };
        let now = Instant::now();
        let (expires_at, stale_until) = cache_deadlines(
            now,
            snapshot.cache_seconds,
            state.profile.maximum_metadata_cache_seconds,
        );
        *cache = Some(CachedServiceSnapshot {
            expires_at,
            stale_until,
            value: snapshot,
        });
        Ok(())
    }

    /// Discover, prepare, send once, and verify one audience-scoped result.
    pub async fn request(
        &self,
        request: AudienceScopedRequest,
    ) -> Result<VerifiedAudienceScopedEvidence, EvidenceClientError> {
        validate_progressive_response_format(request.response_format)?;
        let state = self.progressive_state()?;
        let snapshot = self.progressive_snapshot(state).await?;
        let definition = select_definition(&snapshot.definitions, &request)?.clone();
        validate_definition_expectation(
            &state.profile,
            &snapshot.definitions,
            &definition,
            request.response_format,
        )?;
        let spec = spec_from_definition(
            &snapshot.definitions,
            &definition,
            &request,
            state
                .profile
                .verification
                .maximum_assertion_lifetime_seconds,
            state.profile.verification.clock_skew_seconds,
        )?;
        let matched = request.binding_receipt.is_some();
        let client = self.snapshot_client(&snapshot.token_provider, &snapshot.jwks)?;
        let prepared = client
            .prepare(spec)?
            .with_channel_policy(request.channel_policy.clone())?;
        let retained = client.retain_verification(&prepared);
        let raw = client.send(&prepared).await?;
        let verified = client.verify_with_status_check(&prepared, &raw).await?;
        progressive_result(
            &definition,
            request.response_format,
            raw,
            verified,
            matched,
            retained,
        )
    }

    /// Fetch the requester-scoped, client-safe catalog candidate for review.
    pub async fn contracts_candidate(
        &self,
    ) -> Result<EvidenceClientContracts, EvidenceClientError> {
        let state = self.progressive_state()?;
        let service = self.progressive_service_snapshot(state).await?;
        let definitions = self.discover_published_definitions(&service).await?;
        definitions.validate_for_request()?;
        validate_profile_expectations(&state.profile, &definitions)?;
        Ok(definitions.into())
    }

    /// Prepare owner-only artifacts for a caller that will perform the single
    /// HTTP POST itself, while retaining the same offline verification context.
    pub async fn prepare_progressive(
        &self,
        request: AudienceScopedRequest,
    ) -> Result<ProgressivePreparedRequest, EvidenceClientError> {
        validate_progressive_response_format(request.response_format)?;
        let state = self.progressive_state()?;
        let snapshot = self.progressive_snapshot(state).await?;
        let definition = select_definition(&snapshot.definitions, &request)?.clone();
        validate_definition_expectation(
            &state.profile,
            &snapshot.definitions,
            &definition,
            request.response_format,
        )?;
        let spec = spec_from_definition(
            &snapshot.definitions,
            &definition,
            &request,
            state
                .profile
                .verification
                .maximum_assertion_lifetime_seconds,
            state.profile.verification.clock_skew_seconds,
        )?;
        let client = self.snapshot_client(&snapshot.token_provider, &snapshot.jwks)?;
        let prepared = client
            .prepare(spec)?
            .with_channel_policy(request.channel_policy.clone())?;
        let token = snapshot.token_provider.bearer_token().await?;
        let authorization = token
            .authorization_header_value()
            .to_str()
            .map_err(|_| metadata_protocol_failure())?
            .to_owned();
        Ok(ProgressivePreparedRequest {
            endpoint: client.endpoint(EVIDENCE_PATH)?.to_string(),
            accept: request.response_format.media_type().to_owned(),
            authorization,
            request_json: prepared.request_json()?,
            retained_verification: serde_json::to_vec(&client.retain_verification(&prepared))
                .map_err(|_| {
                    EvidenceClientError::configuration(
                        "the retained verification context could not be serialized",
                    )
                })?,
        })
    }

    /// Refuse an operation that needs this client's own token or trusted keys
    /// on a client made from a profile. That client holds neither, only a
    /// placeholder that must never leave the process.
    fn refuse_profile_client(&self) -> Result<(), EvidenceClientError> {
        if self.progressive.is_some() {
            return Err(EvidenceClientError::configuration(
                "this client was made from a profile: use request(), or build the client with its token and trusted keys",
            ));
        }
        Ok(())
    }

    fn progressive_state(&self) -> Result<&ProgressiveClientState, EvidenceClientError> {
        self.progressive.as_deref().ok_or_else(|| {
            EvidenceClientError::configuration("this operation requires a client profile")
        })
    }

    async fn progressive_snapshot(
        &self,
        state: &ProgressiveClientState,
    ) -> Result<ProgressiveSnapshot, EvidenceClientError> {
        let service = self.progressive_service_snapshot(state).await?;
        let definitions = match &state.profile.contracts {
            ContractsProfile::Reviewed { file } => state.profile.load_reviewed_contracts(file)?,
            ContractsProfile::Published => self.discover_published_definitions(&service).await?,
        };
        definitions.validate_for_request()?;
        validate_profile_expectations(&state.profile, &definitions)?;
        Ok(ProgressiveSnapshot {
            definitions,
            jwks: service.jwks,
            token_provider: service.token_provider,
        })
    }

    async fn discover_published_definitions(
        &self,
        service: &ProgressiveServiceSnapshot,
    ) -> Result<EvidenceDefinitionsDocument, EvidenceClientError> {
        self.snapshot_client(&service.token_provider, &service.jwks)?
            .discover()
            .await
    }

    fn snapshot_client(
        &self,
        token_provider: &Arc<dyn TokenProvider>,
        jwks: &JwksDocument,
    ) -> Result<Self, EvidenceClientError> {
        let mut client = Self::new(EvidenceClientConfig::new(
            self.config.base_url.clone(),
            Arc::clone(token_provider),
            jwks.clone(),
            Vec::new(),
            self.config.peer_policy,
        ))?;
        client.trace = self.trace.clone();
        Ok(client)
    }

    async fn progressive_service_snapshot(
        &self,
        state: &ProgressiveClientState,
    ) -> Result<ProgressiveServiceSnapshot, EvidenceClientError> {
        let mut cache = state.cache.lock().await;
        if let Some(cached) = cache
            .as_ref()
            .filter(|cached| cached.expires_at > Instant::now())
        {
            return Ok(cached.value.clone());
        }
        let snapshot = match self
            .acquire_service_snapshot(state, cache.as_ref().map(|value| &value.value))
            .await
        {
            Ok(snapshot) => snapshot,
            Err(
                error @ (EvidenceClientError::Configuration { .. }
                | EvidenceClientError::DevelopmentPeer),
            ) => {
                // An explicit trust, binding, or posture refusal invalidates the old provider.
                *cache = None;
                return Err(error);
            }
            Err(error) => {
                if let Some(cached) = cache
                    .as_ref()
                    .filter(|cached| cached.stale_until > Instant::now())
                {
                    return Ok(cached.value.clone());
                }
                return Err(error);
            }
        };
        let now = Instant::now();
        let (expires_at, stale_until) = cache_deadlines(
            now,
            snapshot.cache_seconds,
            state.profile.maximum_metadata_cache_seconds,
        );
        *cache = Some(CachedServiceSnapshot {
            value: snapshot.clone(),
            expires_at,
            stale_until,
        });
        Ok(snapshot)
    }

    async fn acquire_service_snapshot(
        &self,
        state: &ProgressiveClientState,
        previous: Option<&ProgressiveServiceSnapshot>,
    ) -> Result<ProgressiveServiceSnapshot, EvidenceClientError> {
        let fetch_policy = metadata_fetch_policy(&state.profile.trust);
        let resource_url = self.endpoint(".well-known/oauth-protected-resource")?;
        let protected = self
            .public_json(
                resource_url,
                JSON_MEDIA_TYPE,
                previous.map(|value| {
                    (
                        &value.protected,
                        value.protected_etag.as_ref(),
                        value.protected_cache_seconds,
                    )
                }),
                state.profile.maximum_metadata_cache_seconds,
                &fetch_policy,
            )
            .await?;
        // A conflicting issuer invalidates cached authority even if other
        // fields in the new document are also incompatible.
        for announced_issuer in &protected.value.authorization_servers {
            check_assertion_audience(state, announced_issuer)?;
        }
        if protected.value.resource != state.profile.base_url
            || protected.value.authorization_servers.len() != 1
            || protected.value.bearer_methods_supported != ["header"]
        {
            return Err(metadata_protocol_failure());
        }
        let announced_issuer = &protected.value.authorization_servers[0];
        let issuer = Url::parse(announced_issuer).map_err(|_| metadata_protocol_failure())?;
        validate_metadata_url(&issuer, &state.profile.trust)?;
        let metadata_url = metadata_endpoint(&issuer)?;
        let previous_authorization = previous.filter(|value| {
            authorization_metadata_source_matches(&value.authorization.issuer, announced_issuer)
        });
        let authorization = self
            .public_json(
                metadata_url,
                JSON_MEDIA_TYPE,
                previous_authorization.map(|value| {
                    (
                        &value.authorization,
                        value.authorization_etag.as_ref(),
                        value.authorization_cache_seconds,
                    )
                }),
                state.profile.maximum_metadata_cache_seconds,
                &fetch_policy,
            )
            .await?;
        check_assertion_audience(state, &authorization.value.issuer)?;
        if !authorization_server_metadata_is_compatible(
            &authorization.value,
            announced_issuer,
            state.authorization.required_grant_type(),
        ) {
            return Err(metadata_protocol_failure());
        }
        let token_endpoint = Url::parse(&authorization.value.token_endpoint)
            .map_err(|_| metadata_protocol_failure())?;
        validate_metadata_url(&token_endpoint, &state.profile.trust)?;
        if let ProgressiveAuthorization::Exchange(exchange) = &state.authorization {
            let oauth = &state.profile.oauth;
            let resource = oauth.resource.as_deref().ok_or_else(|| {
                EvidenceClientError::configuration(
                    "an exchange-backed profile must pin OAuth resource and scopes",
                )
            })?;
            let scopes = oauth.scopes.as_deref().ok_or_else(|| {
                EvidenceClientError::configuration(
                    "an exchange-backed profile must pin OAuth resource and scopes",
                )
            })?;
            // The discovered token endpoint is compared as the URL it was
            // parsed into, so an issuer that publishes a default port or an
            // uppercase host still names the endpoint the profile configured.
            if !exchange.matches_discovered_binding(
                &state.profile.client_id,
                &token_endpoint,
                &authorization.value.issuer,
                &oauth.client_assertion_audience,
                resource,
                scopes,
            ) {
                return Err(EvidenceClientError::configuration(
                    "the exchange authorization does not match the client profile and discovered issuer",
                ));
            }
        }
        let expected_jwks = self.endpoint(JWKS_PATH)?;
        let jwks_url =
            Url::parse(&protected.value.jwks_uri).map_err(|_| metadata_protocol_failure())?;
        if jwks_url != expected_jwks {
            return Err(metadata_protocol_failure());
        }
        let jwks = match &state.profile.trust {
            TrustProfile::PinnedJwks { file } => PublicDocument {
                value: state.profile.load_pinned_jwks(file)?,
                etag: None,
                cache_seconds: state.profile.maximum_metadata_cache_seconds,
            },
            TrustProfile::HttpsDiscovery | TrustProfile::LocalLoopbackDiscovery => {
                self.public_json(
                    jwks_url,
                    JWKS_MEDIA_TYPE,
                    previous.map(|value| {
                        (
                            &value.jwks,
                            value.jwks_etag.as_ref(),
                            value.jwks_cache_seconds,
                        )
                    }),
                    state.profile.maximum_metadata_cache_seconds,
                    &fetch_policy,
                )
                .await?
            }
        };
        // Authorization-server metadata can legitimately require immediate
        // revalidation. That must not throw away a still-valid access token
        // when the revalidated token endpoint is byte-for-byte unchanged.
        // A changed endpoint gets a new provider before any credential is sent.
        // The profile's fixed OAuth parameters travel with that provider, so
        // the provider and the parameters cannot drift apart between requests.
        let token_provider = if let Some(snapshot) = previous.filter(|snapshot| {
            snapshot.authorization.issuer == authorization.value.issuer
                && snapshot.authorization.token_endpoint == authorization.value.token_endpoint
        }) {
            Arc::clone(&snapshot.token_provider)
        } else {
            match &state.authorization {
                ProgressiveAuthorization::PrivateKey(private_key) => {
                    // Profile-owned request parameters never come from the
                    // catalog or an untrusted caller request.
                    let oauth = &state.profile.oauth;
                    let mut config = PrivateKeyJwtConfig::new(
                        token_endpoint,
                        state.profile.client_id.clone(),
                        private_key.as_ref().clone(),
                    )
                    .with_fetch_url_policy(fetch_policy)
                    .with_audience(oauth.client_assertion_audience.clone());
                    if let Some(resource) = &oauth.resource {
                        config = config.with_resource(resource.clone());
                    }
                    if let Some(scopes) = &oauth.scopes {
                        config = config.with_scopes(scopes.iter().cloned());
                    }
                    Arc::new(PrivateKeyJwt::new(config)?) as Arc<dyn TokenProvider>
                }
                ProgressiveAuthorization::Exchange(exchange) => {
                    Arc::clone(exchange) as Arc<dyn TokenProvider>
                }
            }
        };
        let cache_seconds = protected
            .cache_seconds
            .min(authorization.cache_seconds)
            .min(jwks.cache_seconds);
        Ok(ProgressiveServiceSnapshot {
            protected: protected.value,
            authorization: authorization.value,
            jwks: jwks.value,
            token_provider,
            protected_etag: protected.etag,
            authorization_etag: authorization.etag,
            jwks_etag: jwks.etag,
            protected_cache_seconds: protected.cache_seconds,
            authorization_cache_seconds: authorization.cache_seconds,
            jwks_cache_seconds: jwks.cache_seconds,
            cache_seconds,
        })
    }

    async fn public_json<T: PublicResponseDocument>(
        &self,
        url: Url,
        media_type: &str,
        previous: Option<(&T, Option<&HeaderValue>, u64)>,
        maximum_cache_seconds: u64,
        fetch_policy: &FetchUrlPolicy,
    ) -> Result<PublicDocument<T>, EvidenceClientError> {
        let validated = fetch_policy
            .validate_dns_pinned_for_immediate_fetch_with_timeout(&url, self.config.connect_timeout)
            .await
            .map_err(|_| metadata_protocol_failure())?;
        let mut request = validated
            .immediate_get_with_timeout(self.config.attempt_timeout)
            .map_err(|_| metadata_protocol_failure())?
            .header(ACCEPT, media_type);
        if let Some(etag) = previous.and_then(|(_, etag, _)| etag) {
            request = request.header(IF_NONE_MATCH, etag);
        }
        let response = request
            .send()
            .await
            .map_err(|error| EvidenceClientError::transport(outbound::send_failure_kind(&error)))?;
        let response_status = response.status();
        if let Err(error) = validate_response_headers(response.headers(), self.config.peer_policy) {
            if error == ResponseHeaderError::DevelopmentPeer {
                return Err(EvidenceClientError::DevelopmentPeer);
            }
            return Err(metadata_protocol_failure_with_status(response_status));
        }
        let response_etag = metadata_etag(response.headers())
            .map_err(|_| metadata_protocol_failure_with_status(response_status))?;
        if response_status == StatusCode::NOT_MODIFIED {
            let (value, requested_etag, previous_cache_seconds) =
                previous.ok_or_else(|| metadata_protocol_failure_with_status(response_status))?;
            let requested_etag = requested_etag
                .ok_or_else(|| metadata_protocol_failure_with_status(response_status))?;
            if response_etag
                .as_ref()
                .is_some_and(|etag| etag != requested_etag)
            {
                return Err(metadata_protocol_failure_with_status(response_status));
            }
            let cache_seconds = metadata_cache_seconds(
                response.headers(),
                maximum_cache_seconds,
                Some(previous_cache_seconds),
            )
            .map_err(|_| metadata_protocol_failure_with_status(response_status))?;
            return Ok(PublicDocument {
                value: value.clone(),
                etag: response_etag.or_else(|| Some(requested_etag.clone())),
                cache_seconds,
            });
        }
        if !response_status.is_success()
            || response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_none_or(|value| !essence(value).eq_ignore_ascii_case(media_type))
        {
            return Err(metadata_protocol_failure_with_status(response_status));
        }
        let cache_seconds =
            metadata_cache_seconds(response.headers(), maximum_cache_seconds, None)?;
        let body = read_bounded(response, self.config.max_metadata_bytes)
            .await
            .map_err(|error| EvidenceClientError::transport(outbound::read_failure_kind(&error)))?;
        let value = decode_response_object::<T::Wire>(&body)
            .map(T::from_wire)
            .map_err(|_| metadata_protocol_failure())?;
        Ok(PublicDocument {
            value,
            etag: response_etag,
            cache_seconds,
        })
    }

    /// Validate and connect, without deciding the verification stance.
    fn build(config: EvidenceClientConfig) -> Result<Self, EvidenceClientError> {
        config.validate()?;
        let http = build_client(&config)?;
        Ok(Self {
            config: Arc::new(config),
            trace: None,
            http,
            progressive: None,
        })
    }

    #[must_use]
    pub fn config(&self) -> &EvidenceClientConfig {
        &self.config
    }

    /// Close the expectations for one request and generate its nonce.
    ///
    /// No I/O happens here. The returned request is good for exactly one
    /// exchange. A client made from a profile refuses this: its token and
    /// trusted keys exist only inside [`EvidenceClient::request`].
    pub fn prepare(
        &self,
        spec: EvidenceRequestSpec,
    ) -> Result<PreparedEvidenceRequest, EvidenceClientError> {
        self.refuse_profile_client()?;
        PreparedEvidenceRequest::new_with_revoked_key_ids(spec, self.config.revoked_key_ids.clone())
    }

    /// Close one independent policy and generate one independent nonce for
    /// every ordered item in a request batch.
    ///
    /// No I/O happens here. The returned batch is good for exactly one
    /// exchange and is deliberately not cloneable.
    pub fn prepare_batch(
        &self,
        spec: EvidenceRequestBatchSpec,
    ) -> Result<PreparedEvidenceRequestBatch, EvidenceClientError> {
        self.refuse_profile_client()?;
        PreparedEvidenceRequestBatch::new_with_revoked_key_ids(
            spec,
            self.config.revoked_key_ids.clone(),
        )
    }

    /// Close the expectations for one holder-bound request and generate its
    /// nonce.
    ///
    /// No I/O happens here, and the returned request is good for exactly one
    /// exchange, exactly as [`EvidenceClient::prepare`] is. What it does not
    /// close is a verification policy: see [`PreparedHolderBoundRequest`] for
    /// why a holder-bound credential is not verified by the party that requests
    /// it. A client made from a profile refuses this.
    pub fn prepare_holder_bound(
        &self,
        spec: HolderBoundRequestSpec,
    ) -> Result<PreparedHolderBoundRequest, EvidenceClientError> {
        self.refuse_profile_client()?;
        PreparedHolderBoundRequest::new(spec)
    }

    /// Close a self-contained offline verification context before a response
    /// exists.
    ///
    /// The retained context includes the client's pinned keys and the prepared
    /// policy, but no request selector values. Creating it performs no I/O.
    #[must_use]
    pub fn retain_verification(
        &self,
        prepared: &PreparedEvidenceRequest,
    ) -> RetainedEvidenceVerification {
        RetainedEvidenceVerification::new(prepared, self.config.trusted_jwks.clone())
    }

    /// Read the request shapes this requester is entitled to send.
    ///
    /// Discovery is authoring input, not a trust anchor. It tells a relying
    /// party what it may ask for; it never supplies verification expectations
    /// for a request already in flight.
    pub async fn discover(&self) -> Result<EvidenceDefinitionsDocument, EvidenceClientError> {
        let (document, trace_id): (EvidenceDefinitionsDocument, _) = self
            .get_json(
                DEFINITIONS_PATH,
                JSON_MEDIA_TYPE,
                Credential::Required,
                decode_definitions_response,
            )
            .await?;
        // These types would accept a later document that happened to fit them, and
        // the relying party would then author requests for a shape whose meaning
        // it guessed. The rest of the definitions contract is the deployment's to
        // apply; only the version this client reads is checked here.
        if document.schema != EVIDENCE_DEFINITIONS_SCHEMA_V1 {
            return Err(EvidenceClientError::Protocol {
                status: StatusCode::OK.as_u16(),
                code: None,
                trace_id,
                retry_after_seconds: None,
            });
        }
        Ok(document)
    }

    /// Read the deployment's published verification key set.
    ///
    /// This is for an out-of-band pinning workflow: fetch once, review the keys
    /// against what the deployment operator published elsewhere, and configure
    /// the reviewed set as the client's trusted key set. Verification never
    /// calls this. A key set fetched from the same origin as the response it
    /// would verify establishes nothing.
    pub async fn fetch_jwks(&self) -> Result<JwksDocument, EvidenceClientError> {
        // The published key set is public, and it is not a trust anchor here, so
        // there is nothing to gain by presenting the relying party's credential
        // to fetch it.
        let (document, _trace_id): (JwksDocumentWire, _) = self
            .get_json(
                JWKS_PATH,
                JWKS_MEDIA_TYPE,
                Credential::None,
                decode_response_object,
            )
            .await?;
        Ok(document.into())
    }

    /// Send one prepared request and read the signed response.
    ///
    /// There is no retry, at this layer or below it. A nonce identifies exactly
    /// one request, and a policy accepts exactly the answer to that request, so
    /// a second attempt has to be a second [`EvidenceClient::prepare`] with a
    /// fresh nonce. Retrying the same bytes would let a stale answer satisfy a
    /// policy that was closed for a different exchange.
    ///
    /// This is enforced, not merely advised: `prepared` allows exactly one send,
    /// and a second call with the same prepared request returns a configuration
    /// failure without reaching the deployment. The deployment never
    /// uniqueness-checks a nonce, so a resend would earn a second source access
    /// and a second audit entry there for one relying-party decision.
    pub async fn send(
        &self,
        prepared: &PreparedEvidenceRequest,
    ) -> Result<RawEvidenceResponse, EvidenceClientError> {
        self.refuse_profile_client()?;
        prepared.claim_single_send()?;
        self.post_evidence(prepared.response_format(), prepared.request_json()?)
            .await
    }

    /// Send one holder-bound request and read the credential response.
    ///
    /// This is [`EvidenceClient::send`] for a holder-bound request, with the
    /// same single-send rule and the same absence of retry, and it stops in the
    /// same place: the bytes are read, never judged. There is no
    /// `request_and_verify` counterpart, because the requester is not the party
    /// that verifies a holder-bound credential.
    pub async fn send_holder_bound(
        &self,
        prepared: &PreparedHolderBoundRequest,
    ) -> Result<RawEvidenceResponse, EvidenceClientError> {
        self.refuse_profile_client()?;
        prepared.claim_single_send()?;
        self.post_evidence(prepared.response_format(), prepared.request_json()?)
            .await
    }

    /// Send one holder-bound batch request and read the issuance envelope.
    ///
    /// The batch rule is the holder-bound response format's: a request that did
    /// not ask for a batch is refused here rather than sent, because the
    /// `Accept` header was decided when the request was prepared. The envelope
    /// must then answer one credential per holder key the request presented, so
    /// a body that parses but carries any other member count is the same
    /// protocol refusal as one that does not parse: the deployment answered a
    /// different exchange than the one that was sent.
    pub async fn send_holder_bound_batch(
        &self,
        prepared: &PreparedHolderBoundRequest,
    ) -> Result<SdJwtVcBatchResponse, EvidenceClientError> {
        self.refuse_profile_client()?;
        if prepared.response_format() != EvidenceResponseFormat::SdJwtVcBatch {
            return Err(EvidenceClientError::configuration(
                "this prepared request did not ask for a batch response format",
            ));
        }
        let response = self.send_holder_bound(prepared).await?;
        let parsed = SdJwtVcBatchResponse::parse(response.body())?;
        if parsed.count() != prepared.holder_key_count() {
            return Err(batch_refusal());
        }
        Ok(parsed)
    }

    /// POST one already-serialized request body and read the response under the
    /// bound its format carries.
    async fn post_evidence(
        &self,
        format: EvidenceResponseFormat,
        body: Vec<u8>,
    ) -> Result<RawEvidenceResponse, EvidenceClientError> {
        let url = self.endpoint(EVIDENCE_PATH)?;
        let response_media_type = format.media_type();
        let request = self
            .http
            .request(Method::POST, url)
            .header(ACCEPT, response_media_type)
            .header(CONTENT_TYPE, JSON_MEDIA_TYPE)
            .body(body);
        let response = self.exchange(request, Credential::Required).await?;
        self.expect_success(response, response_media_type, self.response_bound(format))
            .await
    }

    /// The byte bound one response in this format is read under.
    ///
    /// A batch answers with several credentials at once, so the contract bounds
    /// it explicitly. The relying party's own configured bound still applies,
    /// and whichever is smaller decides: neither party's limit is widened by
    /// the other's.
    fn response_bound(&self, format: EvidenceResponseFormat) -> u64 {
        match format {
            EvidenceResponseFormat::SignedJws | EvidenceResponseFormat::SdJwtVc => {
                self.config.maximum_response_bytes
            }
            EvidenceResponseFormat::SdJwtVcBatch => self
                .config
                .maximum_response_bytes
                .min(MAX_SD_JWT_VC_BATCH_RESPONSE_BYTES as u64),
        }
    }

    /// Send one ordered multi-subject request batch and read its response
    /// envelope without trusting any member.
    ///
    /// The single-send claim is taken before serialization or I/O. There is no
    /// retry, and a second call with the same prepared batch fails locally.
    pub async fn send_batch(
        &self,
        prepared: &PreparedEvidenceRequestBatch,
    ) -> Result<RawEvidenceRequestBatchResponse, EvidenceClientError> {
        self.refuse_profile_client()?;
        prepared.claim_single_send()?;
        let url = self.endpoint(EVIDENCE_BATCH_PATH)?;
        let request = self
            .http
            .request(Method::POST, url)
            .header(ACCEPT, EVIDENCE_REQUEST_BATCH_MEDIA_TYPE)
            .header(CONTENT_TYPE, JSON_MEDIA_TYPE)
            .body(prepared.request_json()?);
        let response = self.exchange(request, Credential::Required).await?;
        let response = self
            .expect_success(
                response,
                EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
                self.config
                    .maximum_response_bytes
                    .min(MAX_EVIDENCE_REQUEST_BATCH_RESPONSE_BYTES as u64),
            )
            .await?;
        Ok(RawEvidenceRequestBatchResponse {
            body: response.body,
            trace_id: response.trace_id,
        })
    }

    /// Verify every available response member against the policy at the same
    /// position, or refuse the whole envelope.
    ///
    /// Every member is a signed JWS under the request batch contract, and a
    /// signed JWS carries no credential status, so batch verification makes no
    /// status list request and every member's
    /// [`VerifiedEvidence::credential_status`] is `None`.
    pub fn verify_batch(
        &self,
        prepared: &PreparedEvidenceRequestBatch,
        response: &RawEvidenceRequestBatchResponse,
    ) -> Result<VerifiedEvidenceRequestBatch, EvidenceClientError> {
        self.verify_batch_as_of(prepared, response, Utc::now())
    }

    /// Verify a request-batch envelope at a caller-selected instant.
    ///
    /// Parsing, exact item count, and all available signatures and policies
    /// must pass before any verified batch is returned. Available member `i`
    /// is checked only against policy `i`, whose independently generated nonce
    /// makes a swapped member fail rather than change positions silently.
    pub fn verify_batch_as_of(
        &self,
        prepared: &PreparedEvidenceRequestBatch,
        response: &RawEvidenceRequestBatchResponse,
        now: DateTime<Utc>,
    ) -> Result<VerifiedEvidenceRequestBatch, EvidenceClientError> {
        let envelope: EvidenceRequestBatchResponseWire = decode_response_object(&response.body)
            .map_err(|_| batch_protocol_failure(response.trace_id.clone()))?;
        if envelope.schema != EVIDENCE_REQUEST_BATCH_SCHEMA_V1
            || envelope.response_type
                != registry_evidence_verifier::model::EvidenceRequestBatchResponseType::EvidenceRequestBatchResponse
            || envelope.items.len() != prepared.items().len()
        {
            return Err(batch_protocol_failure(response.trace_id.clone()));
        }

        let mut verified = Vec::with_capacity(envelope.items.len());
        for (prepared_item, response_item) in prepared.items().iter().zip(envelope.items) {
            match response_item {
                EvidenceRequestBatchResponseItemWire::Evidence { evidence } => {
                    let body = serde_json::to_vec(&evidence)
                        .map_err(|_| batch_protocol_failure(response.trace_id.clone()))?;
                    let raw = RawEvidenceResponse {
                        body,
                        trace_id: response.trace_id.clone(),
                    };
                    verified.push(VerifiedEvidenceRequestBatchItem::Available(
                        self.verify_as_of(prepared_item, &raw, now)?,
                    ));
                }
                EvidenceRequestBatchResponseItemWire::EvidenceNotAvailable {} => {
                    verified.push(VerifiedEvidenceRequestBatchItem::NotAvailable);
                }
            }
        }

        Ok(VerifiedEvidenceRequestBatch {
            items: verified,
            trace_id: response.trace_id.clone(),
        })
    }

    /// Send and atomically verify one prepared request batch.
    pub async fn request_and_verify_batch(
        &self,
        prepared: &PreparedEvidenceRequestBatch,
    ) -> Result<VerifiedEvidenceRequestBatch, EvidenceClientError> {
        let response = self.send_batch(prepared).await?;
        self.verify_batch(prepared, &response)
    }

    /// Verify a signed response against the policy its request closed.
    ///
    /// The trusted key set is the one pinned at construction, always.
    ///
    /// Unlike sending, verifying is unrestricted. It is offline, idempotent, and
    /// reaches no deployment, so a relying party may re-verify a retained
    /// response against its retained prepared request as often as it likes,
    /// including after the single send has been spent.
    pub fn verify(
        &self,
        prepared: &PreparedEvidenceRequest,
        response: &RawEvidenceResponse,
    ) -> Result<VerifiedEvidence, EvidenceClientError> {
        self.verify_as_of(prepared, response, Utc::now())
    }

    /// Request evidence and verify it, in one step, including the credential
    /// status check of [`EvidenceClient::verify_with_status_check`].
    ///
    /// This spends the single send `prepared` allows, exactly as
    /// [`EvidenceClient::send`] does, so calling it twice with one prepared
    /// request fails locally on the second call.
    pub async fn request_and_verify(
        &self,
        prepared: &PreparedEvidenceRequest,
    ) -> Result<VerifiedEvidence, EvidenceClientError> {
        let response = self.send(prepared).await?;
        self.verify_with_status_check(prepared, &response).await
    }

    /// Verify a response now, and check the status of a credential that
    /// carries a status reference against its live status list.
    ///
    /// Every other check runs first and offline, exactly as in
    /// [`EvidenceClient::verify`]. Only a credential that passed them all and
    /// names a status list leads to a request: one GET, over HTTPS, to the
    /// list on the origin of the credential's `iss`, refused before any
    /// connection when it is anywhere else. No redirect is followed, nothing
    /// is retried or cached, and the list token is read up to the verifier's
    /// fixed bound of 1 MiB. The list is
    /// verified against the pinned key set. Suspended and revoked refuse the
    /// credential; a list that could not be fetched or verified is
    /// unavailable, which refuses it unless the configuration accepts an
    /// unavailable status. A credential without a status reference makes no
    /// request and verifies as under [`EvidenceClient::verify`].
    ///
    /// [`EvidenceClient::verify`] and [`EvidenceClient::verify_as_of`] stay
    /// offline: for a status-bearing credential they judge an unavailable
    /// status.
    pub async fn verify_with_status_check(
        &self,
        prepared: &PreparedEvidenceRequest,
        response: &RawEvidenceResponse,
    ) -> Result<VerifiedEvidence, EvidenceClientError> {
        self.verify_with_status_check_as_of(prepared, response, Utc::now())
            .await
    }

    /// [`EvidenceClient::verify_with_status_check`] as of one instant, which
    /// judges both the assertion and the fetched list.
    pub(crate) async fn verify_with_status_check_as_of(
        &self,
        prepared: &PreparedEvidenceRequest,
        response: &RawEvidenceResponse,
        now: DateTime<Utc>,
    ) -> Result<VerifiedEvidence, EvidenceClientError> {
        let credential_status = self.config.credential_status();
        let checked = self.retain_verification(prepared).check(
            &response.body,
            now,
            Some(&self.config.revoked_key_ids),
            Some(credential_status),
        )?;
        let token = match checked.status_reference() {
            Some(reference) => {
                fetch_status_list(
                    &self.http,
                    reference,
                    checked.issuer(),
                    credential_status.maximum_list_bytes(),
                )
                .await
            }
            None => Ok(Vec::new()),
        };
        checked.finish(token, response.trace_id.clone())
    }

    /// Verify a retained response as of an explicit instant.
    ///
    /// [`EvidenceClient::verify`] judges a response against the current clock,
    /// which is right when the response has just arrived. This variant lets the
    /// relying party name the instant instead, and the two cases that need it are
    /// both about a response the relying party already holds:
    ///
    /// - Re-verifying a retained response when the decision is actually made,
    ///   rather than when the bytes arrived. The assertion's own validity
    ///   interval, plus the request's stated clock skew, then decides whether it
    ///   still answers the question.
    /// - Replaying a retained transaction record: the same bytes, the same
    ///   retained prepared request, and the instant the original decision was
    ///   taken, so an audit reaches the same verdict the relying party did.
    ///
    /// The instant only moves the clock. Every other expectation is the one the
    /// request closed, and the trusted key set is the one pinned at
    /// construction. Passing a future instant does not extend an assertion's
    /// validity; it only asks whether the assertion would have been acceptable
    /// then.
    ///
    /// A past instant is the direction that costs something. Naming the instant
    /// the bytes arrived, or any other stale instant, accepts an assertion whose
    /// validity interval has since elapsed: the question asked is whether it was
    /// acceptable then, and the answer stays yes forever. A caller deciding
    /// something now calls [`EvidenceClient::verify`], which judges the response
    /// against the current clock. This variant is for re-verifying a response
    /// already held, at an instant the caller can justify.
    ///
    /// The parameter is a [`chrono::DateTime<Utc>`], the same instant type the
    /// portable verifier's own policy takes.
    pub fn verify_as_of(
        &self,
        prepared: &PreparedEvidenceRequest,
        response: &RawEvidenceResponse,
        now: DateTime<Utc>,
    ) -> Result<VerifiedEvidence, EvidenceClientError> {
        self.retain_verification(prepared).verify_with_revocations(
            &response.body,
            now,
            Some(&self.config.revoked_key_ids),
            response.trace_id.clone(),
            Some(self.config.credential_status()),
        )
    }

    /// Read one JSON document from a GET endpoint under the base URL.
    ///
    /// The two documents this serves, discovery and the published key set, are
    /// both authoring input rather than verification input, and a body that does
    /// not parse is a protocol failure rather than a refusal: the deployment
    /// answered, and the answer was not the document it promised.
    /// The response trace identifier is returned beside the document, so a
    /// caller that refuses the parsed document still has the one value the
    /// problem contract calls safe for support correlation.
    async fn get_json<T>(
        &self,
        path: &str,
        media_type: &str,
        credential: Credential,
        decode: fn(&[u8]) -> Result<T, ()>,
    ) -> Result<(T, Option<String>), EvidenceClientError> {
        let url = self.endpoint(path)?;
        let request = self
            .http
            .request(Method::GET, url)
            .header(ACCEPT, media_type);
        let response = self.exchange(request, credential).await?;
        let body = self
            .expect_success(response, media_type, self.config.max_metadata_bytes)
            .await?;
        let document = decode(&body.body).map_err(|_| EvidenceClientError::Protocol {
            status: StatusCode::OK.as_u16(),
            code: None,
            trace_id: body.trace_id.clone(),
            retry_after_seconds: None,
        })?;
        Ok((document, body.trace_id))
    }

    /// Resolve one endpoint under the configured base URL.
    fn endpoint(&self, path: &str) -> Result<Url, EvidenceClientError> {
        // `join` on a base whose path lacks a trailing separator would discard
        // the last segment, so the deployment prefix is preserved explicitly.
        let mut url = self.config.base_url.clone();
        {
            let mut segments = url.path_segments_mut().map_err(|()| {
                EvidenceClientError::configuration("the base URL must accept path segments")
            })?;
            segments.pop_if_empty();
            for segment in path.split('/') {
                segments.push(segment);
            }
        }
        Ok(url)
    }

    /// Attach the credential when the endpoint requires one, and perform the
    /// exchange.
    async fn exchange(
        &self,
        request: reqwest::RequestBuilder,
        credential: Credential,
    ) -> Result<reqwest::Response, EvidenceClientError> {
        let mut request = match credential {
            Credential::Required => {
                self.refuse_profile_client()?;
                let token = self.config.token_provider.bearer_token().await?;
                request.header(AUTHORIZATION, token.authorization_header_value())
            }
            Credential::None => request,
        };
        // Only fixed deployment endpoints use this exchange. Metadata discovery
        // can reach an external issuer and uses a separate transport.
        if let Some(trace) = &self.trace {
            let mut headers = HeaderMap::new();
            trace.apply(&mut headers);
            request = request.headers(headers);
        }
        request
            .send()
            .await
            .map_err(|error| EvidenceClientError::transport(outbound::send_failure_kind(&error)))
    }

    /// Read a successful response of exactly one media type, or map the
    /// deployment's answer onto a client failure.
    ///
    /// `max_bytes` is the caller's, because the signed response and the
    /// deployment's metadata documents are bounded by separate configuration
    /// decisions.
    async fn expect_success(
        &self,
        response: reqwest::Response,
        expected_media_type: &str,
        max_bytes: u64,
    ) -> Result<RawEvidenceResponse, EvidenceClientError> {
        let status = response.status().as_u16();
        if let Err(error) = validate_response_headers(response.headers(), self.config.peer_policy) {
            if error == ResponseHeaderError::DevelopmentPeer {
                return Err(EvidenceClientError::DevelopmentPeer);
            }
            return Err(EvidenceClientError::Protocol {
                status,
                code: None,
                trace_id: None,
                retry_after_seconds: None,
            });
        }
        let trace_id = response_trace_id(response.headers());
        let media_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let retry_after_seconds =
            retry_after_seconds(response.headers(), MAXIMUM_RETRY_AFTER_SECONDS);

        if trace_id.is_none() {
            return Err(EvidenceClientError::Protocol {
                status,
                code: None,
                trace_id: None,
                retry_after_seconds: None,
            });
        }

        let body = match read_bounded(response, max_bytes).await {
            Ok(body) => body,
            // The status and the correlation identifier arrived before the body
            // did. A refusal keeps them, because they are the whole support
            // workflow this crate offers and the unread body would have carried
            // nothing else the caller may act on.
            Err(_) if !(200..300).contains(&status) => {
                return Err(EvidenceClientError::Protocol {
                    status,
                    code: None,
                    trace_id,
                    retry_after_seconds: None,
                })
            }
            // An answer meant as a success has no status or code worth
            // reporting, only the reason its bytes never arrived.
            Err(error) => {
                return Err(EvidenceClientError::transport(outbound::read_failure_kind(
                    &error,
                )))
            }
        };

        if !(200..300).contains(&status) {
            return Err(map_problem(
                status,
                media_type.as_deref(),
                &body,
                retry_after_seconds,
                trace_id.as_deref(),
            ));
        }
        if status != StatusCode::OK.as_u16()
            || !media_type
                .as_deref()
                .is_some_and(|value| essence(value).eq_ignore_ascii_case(expected_media_type))
        {
            return Err(EvidenceClientError::Protocol {
                status,
                code: None,
                trace_id,
                retry_after_seconds: None,
            });
        }
        Ok(RawEvidenceResponse { body, trace_id })
    }
}

/// A relying party that requests holder-bound credentials and does not verify
/// them.
///
/// The case this exists for is a credential delivery front end: it asks the
/// deployment for a holder-bound credential and hands the bytes to a wallet.
/// The wallet, or whoever the wallet later presents to, is the verifier. That
/// verification needs a key-binding JWT the holder has not created at issuance,
/// so the requester could not perform it even if it wanted to.
///
/// This type carries no verification method at all. Not a method that returns
/// an error, and not a method guarded by a flag: the path is absent, so a
/// non-verifying client cannot be mistaken for one that checked something. It
/// also carries no audience-scoped request path, because an audience-scoped
/// answer is addressed to the requester itself and there is no one else to
/// verify it.
///
/// The audience-scoped path is untouched by this type's existence.
/// [`EvidenceClient`] still requires a pinned key set, still verifies, and is
/// unreachable from a configuration that declined to verify.
#[derive(Debug)]
pub struct NonVerifyingEvidenceClient {
    inner: EvidenceClient,
}

impl NonVerifyingEvidenceClient {
    /// Scope discovery and issuance to one request as in [`EvidenceClient::with_trace_context`].
    #[must_use]
    pub fn with_trace_context(&self, trace: Option<&TraceContext>) -> Self {
        Self {
            inner: self.inner.with_trace_context(trace),
        }
    }

    /// Build a non-verifying client for one deployment.
    ///
    /// The configuration must be one built by
    /// [`EvidenceClientConfig::without_verification`]. A configuration that
    /// pinned a key set is refused, so declining to verify is always a stated
    /// decision rather than a side effect of which constructor was reached for.
    pub fn new(config: EvidenceClientConfig) -> Result<Self, EvidenceClientError> {
        if config.verifies() {
            return Err(EvidenceClientError::configuration(
                "this client does not verify, so its configuration must decline verification",
            ));
        }
        Ok(Self {
            inner: EvidenceClient::build(config)?,
        })
    }

    #[must_use]
    pub fn config(&self) -> &EvidenceClientConfig {
        self.inner.config()
    }

    /// Close the expectations for one holder-bound request and generate its
    /// nonce. See [`EvidenceClient::prepare_holder_bound`].
    pub fn prepare_holder_bound(
        &self,
        spec: HolderBoundRequestSpec,
    ) -> Result<PreparedHolderBoundRequest, EvidenceClientError> {
        self.inner.prepare_holder_bound(spec)
    }

    /// Send one holder-bound request and read the credential response. See
    /// [`EvidenceClient::send_holder_bound`].
    pub async fn send_holder_bound(
        &self,
        prepared: &PreparedHolderBoundRequest,
    ) -> Result<RawEvidenceResponse, EvidenceClientError> {
        self.inner.send_holder_bound(prepared).await
    }

    /// Send one holder-bound batch request and read the issuance envelope. See
    /// [`EvidenceClient::send_holder_bound_batch`].
    pub async fn send_holder_bound_batch(
        &self,
        prepared: &PreparedHolderBoundRequest,
    ) -> Result<SdJwtVcBatchResponse, EvidenceClientError> {
        self.inner.send_holder_bound_batch(prepared).await
    }

    /// Read the request shapes this requester is entitled to send. See
    /// [`EvidenceClient::discover`].
    pub async fn discover(&self) -> Result<EvidenceDefinitionsDocument, EvidenceClientError> {
        self.inner.discover().await
    }

    /// Read the deployment's published verification key set, for an out-of-band
    /// pinning workflow. See [`EvidenceClient::fetch_jwks`].
    ///
    /// This is not verification, and it is not a way back to it: the document is
    /// returned to the caller and this client never consults it.
    pub async fn fetch_jwks(&self) -> Result<JwksDocument, EvidenceClientError> {
        self.inner.fetch_jwks().await
    }
}

fn batch_protocol_failure(trace_id: Option<String>) -> EvidenceClientError {
    EvidenceClientError::Protocol {
        status: StatusCode::OK.as_u16(),
        code: None,
        trace_id,
        retry_after_seconds: None,
    }
}

fn metadata_protocol_failure() -> EvidenceClientError {
    metadata_protocol_failure_with_status(StatusCode::OK)
}

fn metadata_protocol_failure_with_status(status: StatusCode) -> EvidenceClientError {
    EvidenceClientError::Protocol {
        status: status.as_u16(),
        code: None,
        trace_id: None,
        retry_after_seconds: None,
    }
}

fn validate_progressive_response_format(
    format: EvidenceResponseFormat,
) -> Result<(), EvidenceClientError> {
    if !format.is_verifiable_alone() {
        return Err(EvidenceClientError::configuration(
            "an audience-scoped progressive request requires one verifiable response; use the holder-bound batch API for issuance packaging",
        ));
    }
    Ok(())
}

fn authorization_metadata_source_matches(cached_issuer: &str, announced_issuer: &str) -> bool {
    cached_issuer == announced_issuer
}

/// Pin both discovery documents to the configured client assertion audience.
fn check_assertion_audience(
    state: &ProgressiveClientState,
    issuer: &str,
) -> Result<(), EvidenceClientError> {
    if issuer == state.profile.oauth.client_assertion_audience {
        return Ok(());
    }
    Err(EvidenceClientError::configuration(
        "the discovered authorization server issuer must equal the client profile's clientAssertionAudience exactly",
    ))
}

fn cache_deadlines(
    now: Instant,
    cache_seconds: u64,
    maximum_cache_seconds: u64,
) -> (Instant, Instant) {
    let expires_at = now + Duration::from_secs(cache_seconds.min(maximum_cache_seconds));
    let stale_until = if cache_seconds == 0 {
        now
    } else {
        now + Duration::from_secs(maximum_cache_seconds)
    };
    (expires_at, stale_until)
}

fn metadata_etag(headers: &HeaderMap) -> Result<Option<HeaderValue>, EvidenceClientError> {
    let Some(value) = headers.get(ETAG) else {
        return Ok(None);
    };
    let encoded = value.to_str().map_err(|_| metadata_protocol_failure())?;
    if encoded.len() < 2
        || encoded.len() > 256
        || encoded.starts_with("W/")
        || !encoded.starts_with('"')
        || !encoded.ends_with('"')
        || encoded[1..encoded.len() - 1]
            .bytes()
            .any(|byte| byte <= 0x20 || byte == 0x7f || byte == b'"')
    {
        return Err(metadata_protocol_failure());
    }
    Ok(Some(value.clone()))
}

fn metadata_cache_seconds(
    headers: &HeaderMap,
    maximum_cache_seconds: u64,
    retained_on_absence: Option<u64>,
) -> Result<u64, EvidenceClientError> {
    let mut values = headers.get_all(CACHE_CONTROL).iter().peekable();
    if values.peek().is_none() {
        return Ok(retained_on_absence
            .unwrap_or(maximum_cache_seconds)
            .min(maximum_cache_seconds));
    }
    let mut maximum_age = None;
    for value in values {
        let value = value.to_str().map_err(|_| metadata_protocol_failure())?;
        for directive in value.split(',').map(str::trim) {
            if directive.eq_ignore_ascii_case("no-store")
                || directive.eq_ignore_ascii_case("no-cache")
                || directive.eq_ignore_ascii_case("private")
            {
                return Ok(0);
            }
            if let Some((name, seconds)) = directive.split_once('=') {
                if name.eq_ignore_ascii_case("max-age") {
                    let seconds = seconds
                        .parse::<u64>()
                        .map_err(|_| metadata_protocol_failure())?;
                    maximum_age =
                        Some(maximum_age.map_or(seconds, |current: u64| current.min(seconds)));
                }
            }
        }
    }
    Ok(maximum_age
        .unwrap_or(maximum_cache_seconds)
        .min(maximum_cache_seconds))
}

fn metadata_fetch_policy(trust: &TrustProfile) -> FetchUrlPolicy {
    match trust {
        TrustProfile::LocalLoopbackDiscovery => FetchUrlPolicy::https_or_loopback(),
        TrustProfile::HttpsDiscovery | TrustProfile::PinnedJwks { .. } => FetchUrlPolicy::strict(),
    }
}

fn authorization_server_metadata_is_compatible(
    metadata: &AuthorizationServerMetadata,
    announced_issuer: &str,
    required_grant_type: &str,
) -> bool {
    metadata.issuer == announced_issuer
        && metadata
            .grant_types_supported
            .iter()
            .any(|value| value == required_grant_type)
        && metadata
            .token_endpoint_auth_methods_supported
            .iter()
            .any(|value| value == "private_key_jwt")
}

fn validate_metadata_url(url: &Url, trust: &TrustProfile) -> Result<(), EvidenceClientError> {
    // Exactly `127.0.0.1`, the address a supervised development service binds,
    // so metadata the service publishes cannot name another local listener.
    let exact_local_loopback = url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port().is_some_and(|port| port != 0);
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(metadata_protocol_failure());
    }
    let accepted = match trust {
        TrustProfile::LocalLoopbackDiscovery => exact_local_loopback,
        TrustProfile::HttpsDiscovery | TrustProfile::PinnedJwks { .. } => url.scheme() == "https",
    };
    if accepted {
        Ok(())
    } else {
        Err(metadata_protocol_failure())
    }
}

fn metadata_endpoint(issuer: &Url) -> Result<Url, EvidenceClientError> {
    if issuer.query().is_some() || issuer.fragment().is_some() {
        return Err(metadata_protocol_failure());
    }
    let issuer_path = issuer.path().trim_matches('/');
    let metadata_path = if issuer_path.is_empty() {
        "/.well-known/oauth-authorization-server".to_owned()
    } else {
        format!("/.well-known/oauth-authorization-server/{issuer_path}")
    };
    let mut metadata = issuer.clone();
    metadata.set_path(&metadata_path);
    metadata.set_query(None);
    metadata.set_fragment(None);
    Ok(metadata)
}

fn validate_profile_expectations(
    profile: &EvidenceClientProfile,
    definitions: &EvidenceDefinitionsDocument,
) -> Result<(), EvidenceClientError> {
    if profile
        .expected
        .audience
        .as_ref()
        .is_some_and(|value| value != &definitions.audience)
        || profile
            .expected
            .issuer
            .as_ref()
            .is_some_and(|value| value != &definitions.issued_by)
        || profile
            .expected
            .provider
            .as_ref()
            .is_some_and(|value| value != &definitions.provided_by)
    {
        return Err(EvidenceClientError::configuration(
            "the discovered service does not match the profile's expected identity",
        ));
    }
    Ok(())
}

pub(crate) fn validate_definition_expectation(
    profile: &EvidenceClientProfile,
    definitions: &EvidenceDefinitionsDocument,
    definition: &crate::EvidenceDefinition,
    response_format: EvidenceResponseFormat,
) -> Result<(), EvidenceClientError> {
    if !profile.expected.definitions.is_empty()
        && !profile
            .expected
            .definitions
            .contains_key(&definition.handle)
    {
        return Err(EvidenceClientError::configuration(
            "the selected definition has no profile expectation",
        ));
    }
    if let Some(expected) = profile.expected.definitions.get(&definition.handle) {
        if expected.configuration_revision != definition.configuration_revision
            || expected.evidence_type != definition.evidence_type
            || expected.purpose != definition.purpose
            || expected.assurance_profile != definitions.assurance_profile
            || expected.response_format != response_format
        {
            return Err(EvidenceClientError::configuration(
                "the selected definition does not match the profile's expected contract",
            ));
        }
    }
    Ok(())
}

/// Read exactly one strict response trace context. Multiple field lines are an
/// ambiguous provenance claim, so they are rejected rather than first-wins.
fn response_trace_id(headers: &HeaderMap) -> Option<String> {
    registry_platform_httpsec::response_trace_id(headers)
        .ok()
        .map(|trace_id| trace_id.as_str().to_owned())
}

/// Build the outbound client from the pinned deployment options.
fn build_client(config: &EvidenceClientConfig) -> Result<reqwest::Client, EvidenceClientError> {
    outbound::build_client(OutboundOptions {
        request_timeout: config.attempt_timeout,
        connect_timeout: config.connect_timeout,
        user_agent: config.user_agent.as_deref(),
        trusted_root_certificates: config
            .trusted_root_certificates
            .as_ref()
            .map(|pem| pem.as_slice()),
    })
    .map_err(EvidenceClientError::configuration)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        batch::{EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE, SD_JWT_VC_BATCH_SCHEMA_V1},
        error::TransportKind,
        fixtures::{
            holder_key, signed_evidence, SignedEvidenceFixture, AUDIENCE, CONCEPT,
            CONFIGURATION_REVISION, EVIDENCE_TYPE, ISSUED_BY, MAXIMUM_LIFETIME_SECONDS,
            PROVIDED_BY, PURPOSE, REQUIREMENT,
        },
        outbound::read_failure_kind,
        prepare::{ChannelPolicy, EvidenceRequestSpec, SubjectExpectations, SubjectRequest},
        problem::PROBLEM_MEDIA_TYPE,
        request::SelectorValue,
        response_format::EvidenceResponseFormat,
        token::StaticToken,
    };
    use registry_evidence_verifier::status_list::{StatusUnavailable, WhenUnavailable};
    use registry_evidence_verifier::{
        model::{ChannelKind, SubjectLinkMode},
        verifier::{
            ExpectedFormDocument, ExpectedOutputDocument, ExpectedScalarFormDocument,
            VerificationError, MAXIMUM_CREDENTIAL_AGE_SECONDS,
        },
        AssuranceProfile, EVIDENCE_JWS_MEDIA_TYPE, EVIDENCE_SD_JWT_VC_MEDIA_TYPE,
    };
    use registry_platform_httputil::BoundedReadError;
    use registry_platform_testing::RefusingPort;
    use std::{sync::Arc, time::Duration};
    use wiremock::{
        matchers::{any, header, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    /// A canonical lower-case W3C trace context for HTTP fixtures.
    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ResponseBodies {
        additive: String,
        duplicate: String,
        missing_required: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct ResponseFixtures {
        definitions: ResponseBodies,
        definitions_without_modes: String,
        request_batch: ResponseBodies,
        holder_batch: ResponseBodies,
        problems: Vec<ProblemFixture>,
        wrong_shapes: Vec<WrongShapeFixture>,
    }

    #[derive(Deserialize)]
    struct WrongShapeFixture {
        target: OrdinaryResponse,
        name: String,
        body: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    enum OrdinaryResponse {
        Definitions,
        RequestBatch,
        HolderBatch,
        Jwks,
    }

    #[derive(Deserialize)]
    struct ProblemFixture {
        name: String,
        status: u16,
        body: String,
        kind: String,
        code: Option<String>,
        #[serde(rename = "problemType")]
        problem_type: Option<String>,
    }

    fn response_fixtures() -> ResponseFixtures {
        serde_json::from_str(include_str!(
            "../../../products/platform/fixtures/client-response-tolerance/evidence.json"
        ))
        .expect("the shared Evidence response fixtures are valid")
    }

    #[tokio::test]
    async fn shared_ordinary_response_fixtures_use_the_public_decoders() {
        let fixtures = response_fixtures();
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let definitions = fixtures.definitions;
        for (body, accepted) in [
            (definitions.additive, true),
            (definitions.duplicate, false),
            (definitions.missing_required, false),
        ] {
            let client = discovery_client(&server, &fixture, body).await;
            match client.discover().await {
                Ok(document) if accepted => {
                    assert_eq!(document.schema, EVIDENCE_DEFINITIONS_SCHEMA_V1);
                    assert!(document.definitions.is_empty());
                }
                Err(EvidenceClientError::Protocol { status: 200, .. }) if !accepted => {}
                other => panic!("unexpected definitions result: {other:?}"),
            }
            server.reset().await;
        }

        let client = client_for(&server.uri(), &fixture);
        let batch = fixtures.request_batch;
        for (body, accepted) in [
            (batch.additive, true),
            (batch.duplicate, false),
            (batch.missing_required, false),
        ] {
            Mock::given(method("POST"))
                .and(path("/v1/evidence/batch"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_raw(body, EVIDENCE_REQUEST_BATCH_MEDIA_TYPE),
                )
                .expect(1)
                .mount(&server)
                .await;
            let prepared = client.prepare_batch(request_batch_spec(2)).unwrap();
            match client.request_and_verify_batch(&prepared).await {
                Ok(verified) if accepted => assert!(matches!(
                    verified.items(),
                    [
                        VerifiedEvidenceRequestBatchItem::NotAvailable,
                        VerifiedEvidenceRequestBatchItem::NotAvailable
                    ]
                )),
                Err(EvidenceClientError::Protocol { status: 200, .. }) if !accepted => {}
                other => panic!("unexpected request batch result: {other:?}"),
            }
            server.verify().await;
            server.reset().await;
        }

        let holder = fixtures.holder_batch;
        let parsed = SdJwtVcBatchResponse::parse(holder.additive.as_bytes()).unwrap();
        assert_eq!(
            parsed.credentials(),
            ["credential-for-key-0", "credential-for-key-1"]
        );
        for body in [holder.duplicate, holder.missing_required] {
            assert!(matches!(
                SdJwtVcBatchResponse::parse(body.as_bytes()),
                Err(EvidenceClientError::Protocol { status: 200, .. })
            ));
        }
    }

    #[tokio::test]
    async fn shared_discovery_defaults_omitted_binding_mode_and_channel() {
        let server = MockServer::start().await;
        let fixture = signed_evidence();
        let client = discovery_client(
            &server,
            &fixture,
            response_fixtures().definitions_without_modes,
        )
        .await;
        let document = client.discover().await.unwrap();
        let [definition] = document.definitions.as_slice() else {
            panic!("expected one discovery definition");
        };
        assert_eq!(definition.subject_binding_mode, None);
        assert_eq!(definition.channel, None);
        assert_eq!(definition.own_channel(), ChannelKind::Source);
    }

    #[tokio::test]
    async fn shared_ordinary_responses_refuse_wrong_json_types() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let mut missed = Vec::new();
        for case in response_fixtures().wrong_shapes {
            let result = if matches!(case.target, OrdinaryResponse::HolderBatch) {
                SdJwtVcBatchResponse::parse(case.body.as_bytes()).map(|_| ())
            } else {
                let (verb, route, media) = match case.target {
                    OrdinaryResponse::Definitions => ("GET", DEFINITIONS_PATH, JSON_MEDIA_TYPE),
                    OrdinaryResponse::RequestBatch => (
                        "POST",
                        EVIDENCE_BATCH_PATH,
                        EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
                    ),
                    OrdinaryResponse::Jwks => ("GET", JWKS_PATH, JWKS_MEDIA_TYPE),
                    OrdinaryResponse::HolderBatch => unreachable!(),
                };
                Mock::given(method(verb))
                    .and(path(format!("/{route}")))
                    .respond_with(
                        ResponseTemplate::new(200)
                            .insert_header("traceparent", TRACEPARENT)
                            .set_body_raw(case.body, media),
                    )
                    .expect(1)
                    .mount(&server)
                    .await;
                let result = match case.target {
                    OrdinaryResponse::Definitions => client.discover().await.map(|_| ()),
                    OrdinaryResponse::RequestBatch => {
                        let prepared = client.prepare_batch(request_batch_spec(2)).unwrap();
                        client.request_and_verify_batch(&prepared).await.map(|_| ())
                    }
                    OrdinaryResponse::Jwks => client.fetch_jwks().await.map(|_| ()),
                    OrdinaryResponse::HolderBatch => unreachable!(),
                };
                server.verify().await;
                server.reset().await;
                result
            };
            if !matches!(
                result,
                Err(EvidenceClientError::Protocol { status: 200, .. })
            ) {
                missed.push(case.name);
            }
        }
        assert!(
            missed.is_empty(),
            "expected protocol refusals for {missed:?}"
        );
    }

    #[tokio::test]
    async fn shared_problem_fixtures_use_status_fallback_and_redacted_diagnostics() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        for expected in response_fixtures().problems {
            Mock::given(method("POST"))
                .and(path("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(expected.status)
                        .insert_header("traceparent", TRACEPARENT)
                        .insert_header("retry-after", "2")
                        .set_body_raw(expected.body, PROBLEM_MEDIA_TYPE),
                )
                .expect(1)
                .mount(&server)
                .await;
            let prepared = client
                .prepare(spec(SubjectExpectations::AcceptFirstUse))
                .unwrap();
            let error = client.send(&prepared).await.unwrap_err();
            assert_eq!(error.kind(), expected.kind, "{}", expected.name);
            assert_eq!(error.trace_id(), Some(TRACE_ID), "{}", expected.name);
            assert_eq!(error.status(), Some(expected.status), "{}", expected.name);
            assert_eq!(
                error.problem_code(),
                expected.code.as_deref(),
                "{}",
                expected.name
            );
            assert_eq!(
                error.problem_type(),
                expected.problem_type,
                "{}",
                expected.name
            );
            assert_eq!(
                error.retry_after_seconds(),
                (expected.status == 429).then_some(2)
            );
            let diagnostics = format!("{error} {error:?}");
            assert!(!diagnostics.contains("Example problem"));
            if let Some(uri) = expected.problem_type {
                assert!(!diagnostics.contains(&uri), "{}", expected.name);
            }
            if let Some(code) = expected.code.filter(|code| code.contains("future-")) {
                assert!(!diagnostics.contains(&code), "{}", expected.name);
            }
            server.verify().await;
            server.reset().await;
        }
    }

    #[tokio::test]
    async fn response_posture_follows_the_peer_policy() {
        use crate::PeerPolicy::{AcceptDevelopmentPeer, RefuseDevelopmentPeer};

        let server = MockServer::start().await;
        let fixture = signed_evidence();
        for posture in [None, Some("production"), Some("development")] {
            let mut response = ResponseTemplate::new(200)
                .insert_header("traceparent", TRACEPARENT)
                .set_body_json(serde_json::json!({}));
            if let Some(posture) = posture {
                response = response.insert_header("registry-posture", posture);
            }
            Mock::given(any())
                .respond_with(response)
                .mount(&server)
                .await;
            for policy in [AcceptDevelopmentPeer, RefuseDevelopmentPeer] {
                let client = EvidenceClient::new(EvidenceClientConfig::new(
                    Url::parse(&server.uri()).unwrap(),
                    Arc::new(StaticToken::new("fixture").unwrap()),
                    fixture.trusted_jwks.clone(),
                    Vec::new(),
                    policy,
                ))
                .unwrap();
                let response = client.http.get(server.uri()).send().await.unwrap();
                let result = client.expect_success(response, JSON_MEDIA_TYPE, 1024).await;
                if posture == Some("development") && policy == RefuseDevelopmentPeer {
                    assert!(matches!(result, Err(EvidenceClientError::DevelopmentPeer)));
                } else {
                    result.expect("peer response accepted");
                }
            }
            server.reset().await;
        }
    }

    fn config_for(base_url: &str, fixture: &SignedEvidenceFixture) -> EvidenceClientConfig {
        EvidenceClientConfig::new_without_peer_policy(
            Url::parse(base_url).expect("the base URL parses"),
            Arc::new(StaticToken::new("test-token").expect("the credential is accepted")),
            fixture.trusted_jwks.clone(),
            Vec::new(),
        )
    }

    fn client_for(base_url: &str, fixture: &SignedEvidenceFixture) -> EvidenceClient {
        EvidenceClient::new(config_for(base_url, fixture)).expect("the client is configured")
    }

    fn client(fixture: &SignedEvidenceFixture) -> EvidenceClient {
        client_for("https://evidence.example.org/", fixture)
    }

    #[tokio::test]
    async fn private_operations_verify_generation_on_absence_and_receipts() {
        use crate::operations::{Mode, Request, PATH};
        use serde_json::{json, Value};
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let request: Request = serde_json::from_str(include_str!(
            "../../../products/evidence/fixtures/private-operations/presentation.json"
        ))
        .unwrap();
        let pin = registry_platform_config::sha256_uri(br#""test-v1""#);
        let other = registry_platform_config::sha256_uri(br#""test-v2""#);
        let handle = crate::nonce::RequestNonce::generate().unwrap();
        let receipt = json!({"handle":handle.as_str(),"outcome":"pending","generation":pin});
        assert!(client
            .operation(Mode::Observe, &request, "test-v1")
            .await
            .is_err());
        assert!(server.received_requests().await.unwrap().is_empty());
        for (reply, accepted) in [
            (json!({"receipt":null}), false),
            (json!({"generation":other,"receipt":null}), false),
            (json!({"generation":pin,"receipt":null}), true),
            (json!({"receipt":receipt}), false),
            (json!({"generation":other,"receipt":receipt}), false),
            (
                json!({"generation":pin,"receipt":{"handle":handle.as_str(),"outcome":"pending"}}),
                false,
            ),
            (
                json!({"generation":pin,"receipt":{"handle":handle.as_str(),"outcome":"pending","generation":other}}),
                false,
            ),
            (json!({"generation":pin,"receipt":receipt,"added":1}), true),
        ] {
            Mock::given(method("POST"))
                .and(path(PATH))
                .and(wiremock::matchers::body_partial_json(json!({
                    "mode":"observe","request":request,"expectedGeneration":pin
                })))
                .respond_with(move |req: &wiremock::Request| {
                    let command = req.body_json::<Value>().unwrap();
                    let mut answer = reply.clone();
                    answer["nonce"] = command["nonce"].clone();
                    ResponseTemplate::new(200)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_json(answer)
                })
                .expect(1)
                .mount(&server)
                .await;
            let result = client.operation(Mode::Observe, &request, &pin).await;
            assert_eq!(result.is_ok(), accepted);
            if let Err(error) = result {
                let message = error.to_string();
                assert!(message.contains("upgrade"));
                assert!(!message.contains(&pin) && !message.contains(&other));
            }
            server.verify().await;
            server.reset().await;
        }
        // A gateway can add a trace to its own page, so the page alone never
        // says that the owner is of another version.
        let refusal = json!({"error":"invalid_request","error_description":"not completed"});
        let page = json!({"message":"no Route matched with those values"});
        for (status, body, owner) in [
            (400, &refusal, true),
            (404, &refusal, true),
            (400, &page, false),
            (404, &page, false),
            (200, &page, false),
        ] {
            Mock::given(method("POST"))
                .and(path(PATH))
                .respond_with(
                    ResponseTemplate::new(status)
                        .insert_header("traceparent", TRACEPARENT)
                        .set_body_json(body),
                )
                .expect(1)
                .mount(&server)
                .await;
            let error = client
                .operation(Mode::Observe, &request, &pin)
                .await
                .unwrap_err();
            assert_eq!(error.to_string().contains("upgrade"), owner, "{status}");
            if !owner {
                assert!(matches!(
                    error,
                    EvidenceClientError::Protocol { status: seen, code: None, .. } if seen == status
                ));
            }
            server.verify().await;
            server.reset().await;
        }
    }

    fn spec(subject_expectations: SubjectExpectations) -> EvidenceRequestSpec {
        EvidenceRequestSpec {
            response_format: EvidenceResponseFormat::SignedJws,
            requirement: REQUIREMENT.to_owned(),
            purpose: PURPOSE.to_owned(),
            audience: AUDIENCE.to_owned(),
            evidence_type: EVIDENCE_TYPE.to_owned(),
            issued_by: ISSUED_BY.to_owned(),
            provided_by: PROVIDED_BY.to_owned(),
            configuration_revision: CONFIGURATION_REVISION.to_owned(),
            expected_assurance_profile: AssuranceProfile::Local,
            subjects: vec![SubjectRequest {
                role: "subject".to_owned(),
                selector_profile: "record-lookup-v1".to_owned(),
                selector_values: Some(vec![(
                    "record_reference".to_owned(),
                    SelectorValue::from("synthetic-record-001"),
                )]),
            }],
            holder_keys: Vec::new(),
            expected_outputs: vec![ExpectedOutputDocument {
                handle: "status-holds".to_owned(),
                concept: CONCEPT.to_owned(),
                required: true,
                form: ExpectedFormDocument::Scalar(ExpectedScalarFormDocument::Boolean),
            }],
            maximum_assertion_lifetime_seconds: MAXIMUM_LIFETIME_SECONDS,
            clock_skew_seconds: 60,
            subject_expectations,
        }
    }

    fn raw(body: Vec<u8>) -> RawEvidenceResponse {
        RawEvidenceResponse {
            body,
            trace_id: Some(TRACE_ID.to_owned()),
        }
    }

    fn request_batch_spec(item_count: usize) -> EvidenceRequestBatchSpec {
        let singular = spec(SubjectExpectations::AcceptFirstUse);
        EvidenceRequestBatchSpec {
            requirement: singular.requirement,
            purpose: singular.purpose,
            audience: singular.audience,
            evidence_type: singular.evidence_type,
            issued_by: singular.issued_by,
            provided_by: singular.provided_by,
            configuration_revision: singular.configuration_revision,
            expected_assurance_profile: singular.expected_assurance_profile,
            expected_outputs: singular.expected_outputs,
            maximum_assertion_lifetime_seconds: singular.maximum_assertion_lifetime_seconds,
            clock_skew_seconds: singular.clock_skew_seconds,
            items: (0..item_count)
                .map(|_| crate::EvidenceRequestBatchItemSpec {
                    subjects: singular.subjects.clone(),
                    subject_expectations: SubjectExpectations::AcceptFirstUse,
                })
                .collect(),
        }
    }

    fn available_batch_item(jws: Vec<u8>) -> serde_json::Value {
        serde_json::json!({
            "result": "evidence",
            "evidence": serde_json::from_slice::<serde_json::Value>(&jws)
                .expect("the fixture creates a flattened JWS")
        })
    }

    fn request_batch_envelope(items: Vec<serde_json::Value>) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schema": EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
            "type": "EvidenceRequestBatchResponse",
            "items": items,
        }))
        .expect("the response envelope serializes")
    }

    fn raw_request_batch(items: Vec<serde_json::Value>) -> RawEvidenceRequestBatchResponse {
        RawEvidenceRequestBatchResponse {
            body: request_batch_envelope(items),
            trace_id: Some(TRACE_ID.to_owned()),
        }
    }

    #[test]
    fn a_response_traceparent_must_appear_exactly_once() {
        let mut headers = HeaderMap::new();
        headers.append(TRACEPARENT_HEADER, HeaderValue::from_static(TRACEPARENT));
        assert_eq!(response_trace_id(&headers), Some(TRACE_ID.to_owned()));
        headers.append(TRACEPARENT_HEADER, HeaderValue::from_static(TRACEPARENT));
        assert_eq!(response_trace_id(&headers), None);
    }

    #[test]
    fn every_endpoint_hangs_off_the_configured_base_url_including_its_prefix() {
        let fixture = signed_evidence();
        for (base, evidence, definitions, jwks) in [
            (
                "https://evidence.example.org",
                "https://evidence.example.org/v1/evidence",
                "https://evidence.example.org/v1/evidence-definitions",
                "https://evidence.example.org/.well-known/evidence/jwks.json",
            ),
            (
                "https://evidence.example.org/registry/",
                "https://evidence.example.org/registry/v1/evidence",
                "https://evidence.example.org/registry/v1/evidence-definitions",
                "https://evidence.example.org/registry/.well-known/evidence/jwks.json",
            ),
            (
                "https://evidence.example.org/registry",
                "https://evidence.example.org/registry/v1/evidence",
                "https://evidence.example.org/registry/v1/evidence-definitions",
                "https://evidence.example.org/registry/.well-known/evidence/jwks.json",
            ),
        ] {
            let client = client_for(base, &fixture);
            for (path, expected) in [
                (EVIDENCE_PATH, evidence),
                (DEFINITIONS_PATH, definitions),
                (JWKS_PATH, jwks),
            ] {
                assert_eq!(
                    client.endpoint(path).expect("the path resolves").as_str(),
                    expected
                );
            }
        }
    }

    #[test]
    fn a_pinned_subject_set_verifies_the_response_it_was_pinned_for() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::Pinned(vec![
                ExpectedSubjectDocument {
                    role: "subject".to_owned(),
                    binding: fixture.subject_binding.clone(),
                },
            ])))
            .expect("the specification is accepted");
        let response = raw(fixture.sign(prepared.request_nonce()));

        let verified = client
            .verify_as_of(&prepared, &response, fixture.now)
            .expect("the response verifies");
        assert_eq!(verified.trace_id(), Some(TRACE_ID));
        assert_eq!(
            verified.evidence().request_nonce,
            Some(prepared.request_nonce().to_owned())
        );
        assert_eq!(
            serde_json::to_value(verified.pinned_subject_expectations())
                .expect("the expectations serialize"),
            serde_json::json!([{"role": "subject", "binding": fixture.subject_binding}])
        );
    }

    const PRESENTED_CREDENTIAL_ISSUED_AT: &str = "2026-08-01T00:00:00Z";

    #[test]
    fn a_source_assertion_exposes_its_channel_and_no_presented_credential() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        let response = raw(fixture.sign(prepared.request_nonce()));

        let verified = client
            .verify_as_of(&prepared, &response, fixture.now)
            .expect("the response verifies");
        assert_eq!(verified.channel(), ChannelKind::Source);
        assert!(verified.presented_credential().is_none());
    }

    #[test]
    fn the_default_policy_refuses_a_holder_presented_assertion() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        let response =
            raw(fixture
                .sign_holder_presented(prepared.request_nonce(), PRESENTED_CREDENTIAL_ISSUED_AT));

        let failure = client
            .verify_as_of(&prepared, &response, fixture.now)
            .expect_err("source is the only channel accepted by default");
        assert!(
            matches!(
                failure,
                EvidenceClientError::Verification(VerificationError::Policy)
            ),
            "{failure:?}"
        );
    }

    #[test]
    fn a_policy_accepting_holder_presented_exposes_the_presented_credential() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted")
            .with_channel_policy(ChannelPolicy {
                accepted_channels: vec![ChannelKind::Source, ChannelKind::HolderPresented],
                maximum_credential_age_seconds: None,
            })
            .expect("the channel policy is in bounds");
        let response =
            raw(fixture
                .sign_holder_presented(prepared.request_nonce(), PRESENTED_CREDENTIAL_ISSUED_AT));

        let verified = client
            .verify_as_of(&prepared, &response, fixture.now)
            .expect("the accepted channel verifies");
        assert_eq!(verified.channel(), ChannelKind::HolderPresented);
        let credential = verified
            .presented_credential()
            .expect("a holder-presented assertion carries its credential");
        assert_eq!(credential.trust_entry, "national-id");
        assert_eq!(credential.issuer, "https://issuer.example");
        assert_eq!(
            credential.credential_type,
            "https://credentials.example/identity"
        );
        assert_eq!(credential.issued_at, PRESENTED_CREDENTIAL_ISSUED_AT);
        assert_eq!(credential.subject_link, SubjectLinkMode::AttributeMatch);
    }

    #[test]
    fn the_accepted_channels_survive_a_retained_context() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted")
            .with_channel_policy(ChannelPolicy {
                accepted_channels: vec![ChannelKind::HolderPresented],
                maximum_credential_age_seconds: Some(30 * 24 * 60 * 60),
            })
            .expect("the channel policy is in bounds");
        let retained = RetainedEvidenceVerification::from_slice(
            &serde_json::to_vec(&client.retain_verification(&prepared))
                .expect("the context serializes"),
        )
        .expect("the retained context parses");
        let response =
            fixture.sign_holder_presented(prepared.request_nonce(), PRESENTED_CREDENTIAL_ISSUED_AT);

        let verified = retained
            .verify_as_of(&response, fixture.now)
            .expect("the retained policy accepts the channel");
        assert_eq!(verified.channel(), ChannelKind::HolderPresented);
    }

    #[test]
    fn the_maximum_credential_age_refuses_an_older_presented_credential() {
        const DAY: u64 = 24 * 60 * 60;
        let fixture = signed_evidence();
        let client = client(&fixture);
        // The observation is at 2026-08-05T11:59:00Z, 4 days 11:59 after issue.
        let prepare = |age: u64| {
            client
                .prepare(spec(SubjectExpectations::AcceptFirstUse))
                .expect("the specification is accepted")
                .with_channel_policy(ChannelPolicy {
                    accepted_channels: vec![ChannelKind::HolderPresented],
                    maximum_credential_age_seconds: Some(age),
                })
                .expect("the channel policy is in bounds")
        };
        let too_tight = prepare(4 * DAY);
        let response = raw(fixture
            .sign_holder_presented(too_tight.request_nonce(), PRESENTED_CREDENTIAL_ISSUED_AT));
        let failure = client
            .verify_as_of(&too_tight, &response, fixture.now)
            .expect_err("the credential is older than the policy allows");
        assert!(
            matches!(
                failure,
                EvidenceClientError::Verification(VerificationError::Policy)
            ),
            "{failure:?}"
        );

        let roomy = prepare(5 * DAY);
        let response =
            raw(fixture
                .sign_holder_presented(roomy.request_nonce(), PRESENTED_CREDENTIAL_ISSUED_AT));
        client
            .verify_as_of(&roomy, &response, fixture.now)
            .expect("the credential is within the allowed age");
    }

    #[test]
    fn a_channel_policy_the_verifier_would_refuse_is_refused_at_preparation() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        for (accepted_channels, maximum_credential_age_seconds) in [
            (Vec::new(), None),
            (vec![ChannelKind::Source, ChannelKind::Source], None),
            (vec![ChannelKind::Source], Some(0)),
            (
                vec![ChannelKind::Source],
                Some(MAXIMUM_CREDENTIAL_AGE_SECONDS + 1),
            ),
        ] {
            let prepared = client
                .prepare(spec(SubjectExpectations::AcceptFirstUse))
                .expect("the specification is accepted");
            let failure = prepared
                .with_channel_policy(ChannelPolicy {
                    accepted_channels,
                    maximum_credential_age_seconds,
                })
                .expect_err("an out-of-bounds channel policy is refused");
            assert!(
                matches!(failure, EvidenceClientError::Configuration { .. }),
                "{failure:?}"
            );
        }
    }

    #[test]
    fn a_batch_channel_policy_applies_to_every_item() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let batch = client
            .prepare_batch(request_batch_spec(2))
            .expect("the batch is accepted")
            .with_channel_policy(ChannelPolicy {
                accepted_channels: vec![ChannelKind::HolderPresented],
                maximum_credential_age_seconds: None,
            })
            .expect("the channel policy is in bounds");
        for index in 0..batch.count() {
            let policy = batch.policy_document(index).expect("the item exists");
            assert_eq!(policy.accepted_channels, vec![ChannelKind::HolderPresented]);
        }
    }

    /// The whole point of pinning: once the relying party holds the binding, a
    /// response about someone else is a verification failure, not an answer.
    #[test]
    fn a_pinned_subject_set_refuses_a_response_about_another_subject() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::Pinned(vec![
                ExpectedSubjectDocument {
                    role: "subject".to_owned(),
                    binding: fixture.subject_binding.clone(),
                },
            ])))
            .expect("the specification is accepted");
        let other_subject = "urn:evidence:subject:v1_WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo";
        let response =
            raw(fixture.sign_with_subject_binding(prepared.request_nonce(), other_subject));

        assert_eq!(
            client
                .verify_as_of(&prepared, &response, fixture.now)
                .expect_err("the response is refused"),
            EvidenceClientError::Verification(VerificationError::Policy)
        );
    }

    #[tokio::test]
    async fn an_unknown_response_key_never_triggers_metadata_refresh() {
        let server = MockServer::start().await;
        let trusted = signed_evidence();
        let untrusted = signed_evidence();
        let client = client_for(&server.uri(), &trusted);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the request policy closes");
        let response = raw(untrusted.sign(prepared.request_nonce()));

        assert!(matches!(
            client.verify_as_of(&prepared, &response, untrusted.now),
            Err(EvidenceClientError::Verification(VerificationError::Key))
        ));
        assert!(
            server
                .received_requests()
                .await
                .expect("the server records requests")
                .is_empty(),
            "an unknown response key must not fetch or refresh metadata"
        );
    }

    #[test]
    fn first_use_acceptance_adopts_the_subject_set_and_exposes_it_for_pinning() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        let response = raw(fixture.sign(prepared.request_nonce()));

        let verified = client
            .verify_as_of(&prepared, &response, fixture.now)
            .expect("the response verifies");
        let pinned = verified.pinned_subject_expectations();
        assert_eq!(pinned.len(), 1);
        assert_eq!(pinned[0].binding, fixture.subject_binding);

        // The adopted bindings are exactly what a later pinned request needs.
        let next = client
            .prepare(spec(SubjectExpectations::Pinned(pinned)))
            .expect("the specification is accepted");
        let next_response = raw(fixture.sign(next.request_nonce()));
        assert!(client
            .verify_as_of(&next, &next_response, fixture.now)
            .is_ok());
    }

    /// A retained response is judged again at the instant the decision is made,
    /// against the same closed policy. The assertion's own validity interval is
    /// what decides whether it still answers the question.
    #[test]
    fn a_retained_response_is_verifiable_at_a_chosen_decision_instant() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        let response = raw(fixture.sign(prepared.request_nonce()));
        let seconds = |count: i64| {
            fixture.now + chrono::TimeDelta::try_seconds(count).expect("the offset is valid")
        };
        let lifetime = i64::try_from(MAXIMUM_LIFETIME_SECONDS).expect("the lifetime fits");

        client
            .verify_as_of(&prepared, &response, seconds(lifetime / 2))
            .expect("the assertion is still within its validity interval");
        assert_eq!(
            client
                .verify_as_of(&prepared, &response, seconds(lifetime * 2))
                .expect_err("the assertion has expired"),
            EvidenceClientError::Verification(VerificationError::Time)
        );
    }

    /// First-use acceptance defers the subject question and nothing else.
    #[test]
    fn first_use_acceptance_still_enforces_every_other_expectation() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");

        // An answer to a different request, so a different nonce.
        let other = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        assert_eq!(
            client
                .verify_as_of(
                    &prepared,
                    &raw(fixture.sign(other.request_nonce())),
                    fixture.now
                )
                .expect_err("the response is refused"),
            EvidenceClientError::Verification(VerificationError::Policy)
        );

        // An answer signed by a key the relying party did not pin.
        let untrusted = signed_evidence();
        assert_eq!(
            client
                .verify_as_of(
                    &prepared,
                    &raw(untrusted.sign(prepared.request_nonce())),
                    fixture.now
                )
                .expect_err("the response is refused"),
            EvidenceClientError::Verification(VerificationError::Key)
        );

        // An answer whose stated purpose is not the one asked for.
        assert_eq!(
            client
                .verify_as_of(
                    &prepared,
                    &raw(fixture.sign_with_purpose(prepared.request_nonce(), "other-decision")),
                    fixture.now
                )
                .expect_err("the response is refused"),
            EvidenceClientError::Verification(VerificationError::Policy)
        );

        // An answer outside its own validity interval.
        assert_eq!(
            client
                .verify_as_of(
                    &prepared,
                    &raw(fixture.sign(prepared.request_nonce())),
                    fixture.now + chrono::TimeDelta::try_days(2).expect("the offset is valid")
                )
                .expect_err("the response is refused"),
            EvidenceClientError::Verification(VerificationError::Time)
        );
    }

    #[test]
    fn a_revoked_identifier_overrides_the_still_pinned_key() {
        let fixture = signed_evidence();
        let key_id = fixture.trusted_jwks.keys[0]["kid"]
            .as_str()
            .expect("the fixture key has an identifier")
            .to_owned();
        let client = EvidenceClient::new(EvidenceClientConfig::new_without_peer_policy(
            Url::parse("https://evidence.example.org").expect("the base URL parses"),
            Arc::new(StaticToken::new("test-token").expect("the credential is accepted")),
            fixture.trusted_jwks.clone(),
            vec![key_id.clone()],
        ))
        .expect("the denylisted cached key is valid configuration");
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the request is prepared");
        assert_eq!(prepared.policy_document().revoked_key_ids, [key_id]);
        let response = raw(fixture.sign(prepared.request_nonce()));
        assert_eq!(
            client
                .verify_as_of(&prepared, &response, fixture.now)
                .expect_err("the revoked key is refused before cached selection"),
            EvidenceClientError::Verification(VerificationError::Key)
        );
    }

    /// First-use acceptance defers which subject an assertion is about. It does
    /// not defer which roles were asked about, so a response that renames a role,
    /// adds one, or drops one is refused rather than adopted.
    #[test]
    fn first_use_acceptance_adopts_only_the_roles_the_request_asked_about() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let other = "urn:evidence:subject:v1_WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo";
        for (subjects, expected) in [
            // A role the request never named.
            (
                serde_json::json!([{"role": "other-role", "binding": fixture.subject_binding}]),
                VerificationError::Policy,
            ),
            // The requested role plus one the request never named.
            (
                serde_json::json!([
                    {"role": "subject", "binding": fixture.subject_binding},
                    {"role": "other-role", "binding": other},
                ]),
                VerificationError::Policy,
            ),
            // The requested role twice.
            (
                serde_json::json!([
                    {"role": "subject", "binding": fixture.subject_binding},
                    {"role": "subject", "binding": other},
                ]),
                VerificationError::Policy,
            ),
            // No subject at all. The payload contract requires one, so the
            // verifier refuses this before any policy comparison.
            (serde_json::json!([]), VerificationError::Payload),
        ] {
            let prepared = client
                .prepare(spec(SubjectExpectations::AcceptFirstUse))
                .expect("the specification is accepted");
            let response = raw(fixture.sign_with_subjects(prepared.request_nonce(), subjects));
            assert_eq!(
                client
                    .verify_as_of(&prepared, &response, fixture.now)
                    .expect_err("the response is refused"),
                EvidenceClientError::Verification(expected)
            );
        }
    }

    /// Under first-use acceptance an unreadable response yields no adopted
    /// subject, so the verifier refuses it instead of the client guessing.
    #[test]
    fn first_use_acceptance_refuses_a_response_it_cannot_read() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");

        for body in [
            b"not json".to_vec(),
            br#"{"protected":"","payload":"","signature":""}"#.to_vec(),
            br#"{"protected":"AA","payload":"!!!","signature":"AA"}"#.to_vec(),
        ] {
            assert!(client
                .verify_as_of(&prepared, &raw(body), fixture.now)
                .is_err());
        }
    }

    /// A prepared request is a single-use capability. The second send is refused
    /// locally, so a deployment never sees one nonce twice and never repeats the
    /// source access and audit entries a single request earns.
    #[tokio::test]
    async fn a_prepared_request_reaches_the_deployment_at_most_once() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        fixture.sign(prepared.request_nonce()),
                        EVIDENCE_JWS_MEDIA_TYPE,
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        client
            .send(&prepared)
            .await
            .expect("the first send happens");
        assert_eq!(
            client
                .send(&prepared)
                .await
                .expect_err("the second send is refused"),
            EvidenceClientError::configuration(
                "a prepared request may be sent once; prepare again for a fresh nonce"
            )
        );
        assert_eq!(
            server
                .received_requests()
                .await
                .expect("the stub records what it received")
                .len(),
            1,
            "the refused send must not reach the deployment"
        );
    }

    #[tokio::test]
    async fn a_prepared_request_batch_has_the_exact_exchange_and_reaches_it_once() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(2))
            .expect("the request batch is prepared");
        let expected_body: serde_json::Value = serde_json::from_slice(
            &prepared
                .request_json()
                .expect("the request batch serializes"),
        )
        .expect("the request batch is JSON");
        Mock::given(method("POST"))
            .and(path("/v1/evidence/batch"))
            .and(header("accept", EVIDENCE_REQUEST_BATCH_MEDIA_TYPE))
            .and(header("content-type", JSON_MEDIA_TYPE))
            .and(wiremock::matchers::body_json(expected_body))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        request_batch_envelope(vec![
                            serde_json::json!({"result": "evidence-not-available"}),
                            serde_json::json!({"result": "evidence-not-available"}),
                        ]),
                        EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        client
            .send_batch(&prepared)
            .await
            .expect("the first send reaches the batch endpoint");
        assert_eq!(
            client
                .send_batch(&prepared)
                .await
                .expect_err("the second send is refused locally"),
            EvidenceClientError::configuration(
                "a prepared request batch may be sent once; prepare again for fresh nonces"
            )
        );
    }

    #[tokio::test]
    async fn request_and_verify_batch_composes_one_exchange_and_atomic_verification() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(1))
            .expect("the request batch is prepared");
        Mock::given(method("POST"))
            .and(path("/v1/evidence/batch"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        request_batch_envelope(vec![
                            serde_json::json!({"result": "evidence-not-available"}),
                        ]),
                        EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        let verified = client
            .request_and_verify_batch(&prepared)
            .await
            .expect("the unavailable positional result is a verified batch outcome");
        assert!(matches!(
            verified.item(0),
            Some(VerifiedEvidenceRequestBatchItem::NotAvailable)
        ));
    }

    #[test]
    fn request_batch_verification_accepts_mixed_ordered_results() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(2))
            .expect("the request batch is prepared");
        let response = raw_request_batch(vec![
            available_batch_item(fixture.sign(prepared.request_nonce(0).expect("the first nonce"))),
            serde_json::json!({"result": "evidence-not-available"}),
        ]);

        let verified = client
            .verify_batch_as_of(&prepared, &response, fixture.now)
            .expect("every available member verifies");
        assert_eq!(verified.count(), 2);
        let Some(VerifiedEvidenceRequestBatchItem::Available(first)) = verified.item(0) else {
            panic!("the first item should be available")
        };
        assert_eq!(
            first.evidence().request_nonce.as_deref(),
            prepared.request_nonce(0)
        );
        assert!(matches!(
            verified.item(1),
            Some(VerifiedEvidenceRequestBatchItem::NotAvailable)
        ));
        assert_eq!(verified.trace_id(), Some(TRACE_ID));
    }

    /// A request batch member is a signed JWS, which carries no credential
    /// status, so batch verification needs no status list. An SD-JWT VC that
    /// names a status list cannot enter as a member: the envelope is refused
    /// before anything is verified or fetched.
    #[tokio::test]
    async fn request_batch_members_carry_no_credential_status() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(1))
            .expect("the request batch is prepared");
        let verified = client
            .verify_batch_as_of(
                &prepared,
                &raw_request_batch(vec![available_batch_item(
                    fixture.sign(prepared.request_nonce(0).expect("the first nonce")),
                )]),
                fixture.now,
            )
            .expect("the signed JWS member verifies");
        let Some(VerifiedEvidenceRequestBatchItem::Available(member)) = verified.item(0) else {
            panic!("the member should be available")
        };
        assert_eq!(member.credential_status(), None);

        let provider = "https://evidence.example";
        let status_bearing = fixture
            .sign_sd_jwt_vc_with_status(
                prepared.request_nonce(0).expect("the first nonce"),
                provider,
                serde_json::json!({
                    "status_list": {"idx": 0, "uri": format!("{provider}{STATUS_LIST_PATH}")}
                }),
            )
            .await;
        let refused = client.verify_batch_as_of(
            &prepared,
            &raw_request_batch(vec![serde_json::json!({
                "result": "evidence",
                "evidence": String::from_utf8(status_bearing).expect("the SD-JWT VC is text"),
            })]),
            fixture.now,
        );
        assert!(
            matches!(refused, Err(EvidenceClientError::Protocol { .. })),
            "{refused:?}"
        );
    }

    #[test]
    fn request_batch_verification_ignores_additive_envelope_and_item_members() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(2))
            .expect("the request batch is prepared");
        let response = RawEvidenceRequestBatchResponse {
            body: serde_json::to_vec(&serde_json::json!({
                "schema": EVIDENCE_REQUEST_BATCH_SCHEMA_V1,
                "type": "EvidenceRequestBatchResponse",
                "items": [
                    available_batch_item(fixture.sign(
                        prepared.request_nonce(0).expect("the first nonce")
                    )),
                    {"result": "evidence-not-available", "futureMember": true},
                ],
                "futureEnvelopeMember": {"safeToIgnore": true},
            }))
            .expect("the response envelope serializes"),
            trace_id: Some(TRACE_ID.to_owned()),
        };

        let verified = client
            .verify_batch_as_of(&prepared, &response, fixture.now)
            .expect("additive response members are ignored");
        assert!(matches!(
            verified.item(0),
            Some(VerifiedEvidenceRequestBatchItem::Available(_))
        ));
        assert!(matches!(
            verified.item(1),
            Some(VerifiedEvidenceRequestBatchItem::NotAvailable)
        ));
    }

    #[test]
    fn request_batch_verification_keeps_the_signed_jws_shape_closed() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(1))
            .expect("the request batch is prepared");
        let mut item = available_batch_item(
            fixture.sign(prepared.request_nonce(0).expect("the request nonce")),
        );
        item["evidence"]["futureMember"] = serde_json::json!(true);

        assert!(matches!(
            client.verify_batch_as_of(&prepared, &raw_request_batch(vec![item]), fixture.now),
            Err(EvidenceClientError::Protocol { status: 200, .. })
        ));
    }

    #[test]
    fn request_batch_verification_refuses_swapped_nonces() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(2))
            .expect("the request batch is prepared");
        let response = raw_request_batch(vec![
            available_batch_item(
                fixture.sign(prepared.request_nonce(1).expect("the second nonce")),
            ),
            available_batch_item(fixture.sign(prepared.request_nonce(0).expect("the first nonce"))),
        ]);

        assert_eq!(
            client
                .verify_batch_as_of(&prepared, &response, fixture.now)
                .expect_err("a member cannot move to another policy position"),
            EvidenceClientError::Verification(VerificationError::Policy)
        );
    }

    #[test]
    fn request_batch_verification_is_atomic_when_one_signature_is_bad() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(2))
            .expect("the request batch is prepared");
        let first =
            available_batch_item(fixture.sign(prepared.request_nonce(0).expect("the first nonce")));
        let mut second = available_batch_item(
            fixture.sign(prepared.request_nonce(1).expect("the second nonce")),
        );
        second["evidence"]["signature"] = serde_json::Value::String("AA".to_owned());

        let failure = client
            .verify_batch_as_of(
                &prepared,
                &raw_request_batch(vec![first, second]),
                fixture.now,
            )
            .expect_err("one bad available member refuses the whole batch");
        assert!(matches!(failure, EvidenceClientError::Verification(_)));
    }

    #[test]
    fn request_batch_verification_refuses_malformed_missing_and_extra_members() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let prepared = client
            .prepare_batch(request_batch_spec(2))
            .expect("the request batch is prepared");
        let unavailable = || serde_json::json!({"result": "evidence-not-available"});
        let responses = [
            RawEvidenceRequestBatchResponse {
                body: b"not json".to_vec(),
                trace_id: Some(TRACE_ID.to_owned()),
            },
            raw_request_batch(vec![unavailable()]),
            raw_request_batch(vec![unavailable(), unavailable(), unavailable()]),
            raw_request_batch(vec![
                unavailable(),
                serde_json::json!({"result": "evidence_not_available"}),
            ]),
            RawEvidenceRequestBatchResponse {
                body: serde_json::to_vec(&serde_json::json!({
                    "schema": "registry.other/v1",
                    "type": "EvidenceRequestBatchResponse",
                    "items": [unavailable(), unavailable()],
                }))
                .expect("the wrong-schema response serializes"),
                trace_id: Some(TRACE_ID.to_owned()),
            },
        ];

        for response in responses {
            assert!(matches!(
                client.verify_batch_as_of(&prepared, &response, fixture.now),
                Err(EvidenceClientError::Protocol { status: 200, .. })
            ));
        }
    }

    #[tokio::test]
    async fn request_batch_response_enforces_its_independent_one_mib_ceiling() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = EvidenceClient::new(
            config_for(&server.uri(), &fixture).with_maximum_response_bytes(
                (MAX_EVIDENCE_REQUEST_BATCH_RESPONSE_BYTES * 2) as u64,
            ),
        )
        .expect("the client is configured");
        let prepared = client
            .prepare_batch(request_batch_spec(1))
            .expect("the request batch is prepared");
        Mock::given(method("POST"))
            .and(path("/v1/evidence/batch"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        vec![b'x'; MAX_EVIDENCE_REQUEST_BATCH_RESPONSE_BYTES + 1],
                        EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        assert_eq!(
            client
                .send_batch(&prepared)
                .await
                .expect_err("the protocol ceiling is independent of a looser client bound"),
            EvidenceClientError::transport(TransportKind::ResponseTooLarge)
        );
    }

    /// The media-type grammar makes the type itself case-insensitive and a
    /// parameter no part of it. The problem contract is compared that way, and so
    /// is the success path, which shares the comparison: a deployment or an
    /// intermediary that spells the type differently or appends a charset is
    /// still answering with the contract's media type.
    #[tokio::test]
    async fn the_response_media_type_is_compared_without_its_case_or_parameters() {
        let fixture = signed_evidence();
        for media_type in [
            EVIDENCE_JWS_MEDIA_TYPE,
            "Application/JOSE+JSON",
            "application/jose+json; charset=utf-8",
        ] {
            let server = MockServer::start().await;
            let client = client_for(&server.uri(), &fixture);
            let prepared = client
                .prepare(spec(SubjectExpectations::AcceptFirstUse))
                .expect("the specification is accepted");
            Mock::given(method("POST"))
                .and(path("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                        .set_body_raw(fixture.sign(prepared.request_nonce()), media_type),
                )
                .mount(&server)
                .await;

            client
                .send(&prepared)
                .await
                .unwrap_or_else(|error| panic!("{media_type} was refused: {error}"));
        }
    }

    #[tokio::test]
    async fn the_prepared_format_selects_the_exact_sd_jwt_vc_exchange_and_verifier() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let mut request_spec = spec(SubjectExpectations::AcceptFirstUse);
        request_spec.response_format = EvidenceResponseFormat::SdJwtVc;
        let prepared = client
            .prepare(request_spec)
            .expect("the SD-JWT VC request is prepared");
        let response = fixture.sign_sd_jwt_vc(prepared.request_nonce()).await;
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .and(header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(response, EVIDENCE_SD_JWT_VC_MEDIA_TYPE),
            )
            .expect(1)
            .mount(&server)
            .await;

        let response = client
            .send(&prepared)
            .await
            .expect("the SD-JWT VC response is read");
        client
            .verify_as_of(&prepared, &response, fixture.now)
            .expect("the SD-JWT VC response verifies");
    }

    /// Holder-key batch issuance keeps its own explicitly named API and media
    /// type alongside the independently verified request-batch API.
    #[tokio::test]
    async fn a_holder_bound_batch_request_reads_the_issuance_envelope() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let mut request_spec = holder_bound_spec(EvidenceResponseFormat::SdJwtVcBatch);
        request_spec.holder_keys = vec![holder_key(), holder_key()];
        let prepared = client
            .prepare_holder_bound(request_spec)
            .expect("the batch request is prepared");
        let envelope = serde_json::json!({
            "schema": SD_JWT_VC_BATCH_SCHEMA_V1,
            "type": "SdJwtVcBatchEnvelope",
            "credentials": ["first-credential~", "second-credential~"],
        })
        .to_string();
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .and(header("accept", EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(envelope, EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE),
            )
            .expect(1)
            .mount(&server)
            .await;

        let batch = client
            .send_holder_bound_batch(&prepared)
            .await
            .expect("the batch envelope is read");

        assert_eq!(batch.count(), 2);
        assert_eq!(
            batch.credential_for_holder_key(0),
            Some("first-credential~")
        );
        assert_eq!(
            batch.credential_for_holder_key(1),
            Some("second-credential~")
        );
    }

    /// The envelope answers one credential per holder key. A body that parses
    /// but carries any other member count answered a different exchange than
    /// the one that was sent, and is refused rather than handed back for a
    /// caller to match positionally against keys it knows are missing or
    /// supernumerary.
    #[tokio::test]
    async fn a_batch_answer_must_carry_one_credential_per_holder_key() {
        let fixture = signed_evidence();

        for credentials in [
            vec!["first-credential~"],
            vec![
                "first-credential~",
                "second-credential~",
                "third-credential~",
            ],
        ] {
            let server = MockServer::start().await;
            let client = client_for(&server.uri(), &fixture);
            let mut request_spec = holder_bound_spec(EvidenceResponseFormat::SdJwtVcBatch);
            request_spec.holder_keys = vec![holder_key(), holder_key()];
            let prepared = client
                .prepare_holder_bound(request_spec)
                .expect("the two-key batch request is prepared");

            let envelope = serde_json::json!({
                "schema": SD_JWT_VC_BATCH_SCHEMA_V1,
                "type": "SdJwtVcBatchEnvelope",
                "credentials": credentials,
            })
            .to_string();
            Mock::given(method("POST"))
                .and(path("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                        .set_body_raw(envelope, EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE),
                )
                .expect(1)
                .mount(&server)
                .await;

            let failure = client
                .send_holder_bound_batch(&prepared)
                .await
                .expect_err("the envelope must answer one credential per holder key");
            assert!(
                matches!(failure, EvidenceClientError::Protocol { status: 200, .. }),
                "{failure:?}"
            );
        }
    }

    /// Asking the client to verify a batch as one response is a category error,
    /// and the caller is told exactly that rather than shown a parse failure
    /// against an envelope nothing was ever going to verify.
    #[tokio::test]
    async fn verifying_a_batch_as_one_response_is_refused_legibly() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let mut request_spec = spec(SubjectExpectations::AcceptFirstUse);
        request_spec.response_format = EvidenceResponseFormat::SdJwtVcBatch;
        request_spec.holder_keys = vec![holder_key()];
        let prepared = client
            .prepare(request_spec)
            .expect("the batch request is prepared");

        let failure = client
            .verify_as_of(&prepared, &raw(b"anything at all".to_vec()), fixture.now)
            .expect_err("an envelope is not one verifiable response");

        let EvidenceClientError::Configuration { reason } = &failure else {
            panic!("{failure:?}");
        };
        assert!(reason.contains("issuance packaging"), "{reason}");
        assert!(reason.contains("verify each credential"), "{reason}");
    }

    /// A body the problem contract does not cover leaves the client with nothing
    /// to say about the failure, which is exactly when the deployment's own
    /// identifier for the exchange matters. A header value outside the rule is
    /// still dropped rather than copied into the relying party's records.
    #[tokio::test]
    async fn a_failure_carries_the_correlation_identifier_even_with_an_unreadable_body() {
        let fixture = signed_evidence();
        for (sent, expected) in [
            (TRACEPARENT, Some(TRACE_ID.to_owned())),
            ("01AB role=subject", None),
        ] {
            let server = MockServer::start().await;
            let client = client_for(&server.uri(), &fixture);
            let prepared = client
                .prepare(spec(SubjectExpectations::AcceptFirstUse))
                .expect("the specification is accepted");
            Mock::given(method("POST"))
                .and(path("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(400)
                        .insert_header(TRACEPARENT_HEADER, sent)
                        .set_body_raw(b"<html>a gateway wrote this</html>".to_vec(), "text/html"),
                )
                .mount(&server)
                .await;

            assert_eq!(
                client
                    .send(&prepared)
                    .await
                    .expect_err("a body outside the contract is a protocol failure"),
                EvidenceClientError::Protocol {
                    status: 400,
                    code: None,
                    trace_id: expected,
                    retry_after_seconds: None,
                },
                "the header carried {sent:?}"
            );
        }
    }

    /// The four ways a bounded read can fail are four different things to tell an
    /// adopter. A timeout while the body streams is the likely one, because the
    /// attempt timeout runs until the body finishes, and reporting it as an
    /// oversized response would send the adopter to the wrong place.
    #[tokio::test]
    async fn a_failed_body_read_reports_its_own_cause() {
        for error in [
            BoundedReadError::ContentLengthExceeded {
                content_length: 2,
                max_bytes: 1,
            },
            BoundedReadError::BodyTooLarge { max_bytes: 1 },
            BoundedReadError::LengthOverflow,
        ] {
            assert_eq!(
                read_failure_kind(&error),
                TransportKind::ResponseTooLarge,
                "{error}"
            );
        }

        let fixture = signed_evidence();
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_delay(Duration::from_secs(60)),
            )
            .mount(&server)
            .await;
        let http = build_client(
            &config_for(&server.uri(), &fixture).with_attempt_timeout(Duration::from_millis(100)),
        )
        .expect("the outbound client builds");
        let timeout = http
            .get(server.uri())
            .send()
            .await
            .expect_err("the attempt timeout elapses");
        assert!(timeout.is_timeout(), "{timeout:?}");
        assert_eq!(
            read_failure_kind(&BoundedReadError::Transport(timeout)),
            TransportKind::Timeout
        );

        let closed = RefusingPort::new();
        let refused = http
            .get(closed.origin())
            .send()
            .await
            .expect_err("nothing is listening");
        assert!(!refused.is_timeout(), "{refused:?}");
        assert_eq!(
            read_failure_kind(&BoundedReadError::Transport(refused)),
            TransportKind::Exchange
        );
    }

    /// One discovery document, minimal but complete: the schema discriminator is
    /// what these two tests vary, and an empty entitlement list is a shape the
    /// definitions contract permits.
    fn definitions_json(schema: &str) -> String {
        format!(
            r#"{{"schema":"{schema}","assuranceProfile":"local","audience":"urn:example:client:audience:relying-party","issuedBy":"urn:example:client:issuer","providedBy":"urn:example:client:provider","definitions":[]}}"#
        )
    }

    fn definitions_json_with_batch_maximum(value: u16) -> String {
        definitions_json(EVIDENCE_DEFINITIONS_SCHEMA_V1).replace(
            r#","definitions"#,
            &format!(r#", "maximumHolderBoundBatchSize":{value},"definitions"#),
        )
    }

    async fn discovery_client(
        server: &MockServer,
        fixture: &SignedEvidenceFixture,
        body: String,
    ) -> EvidenceClient {
        discovery_client_with(server, fixture, body, |config| config).await
    }

    async fn discovery_client_with(
        server: &MockServer,
        fixture: &SignedEvidenceFixture,
        body: String,
        bounds: impl FnOnce(EvidenceClientConfig) -> EvidenceClientConfig,
    ) -> EvidenceClient {
        Mock::given(method("GET"))
            .and(path("/v1/evidence-definitions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(body.into_bytes(), JSON_MEDIA_TYPE),
            )
            .mount(server)
            .await;
        EvidenceClient::new(bounds(config_for(&server.uri(), fixture)))
            .expect("the client is configured")
    }

    /// The signed response bound is derived from what the verifier will accept as
    /// a signed response, and discovery is neither signed nor verified. A relying
    /// party that tightens the response bound to what its own assertions need must
    /// keep being able to read discovery, and one that raises the discovery bound
    /// for a deployment publishing many definitions must not thereby accept a
    /// larger signed body than it decided to.
    #[tokio::test]
    async fn the_metadata_bound_is_not_the_signed_response_bound() {
        let fixture = signed_evidence();
        let document = definitions_json(EVIDENCE_DEFINITIONS_SCHEMA_V1);
        let document_bytes = document.len() as u64;

        let server = MockServer::start().await;
        let client = discovery_client_with(&server, &fixture, document.clone(), |config| {
            config.with_maximum_response_bytes(1)
        })
        .await;
        let read = client
            .discover()
            .await
            .expect("the signed response bound does not reach discovery");
        assert_eq!(read.schema, EVIDENCE_DEFINITIONS_SCHEMA_V1);

        let server = MockServer::start().await;
        let client = discovery_client_with(&server, &fixture, document, |config| {
            config.with_max_metadata_bytes(document_bytes - 1)
        })
        .await;
        assert_eq!(
            client
                .discover()
                .await
                .expect_err("a document past the metadata bound is not read"),
            EvidenceClientError::transport(TransportKind::ResponseTooLarge)
        );
    }

    /// Discovery is authoring input, so a document announcing a schema version
    /// this client does not understand must not become authoring input anyway.
    /// These Rust types would accept a later document that happens to fit them,
    /// and the relying party would then author requests for a shape whose meaning
    /// it guessed.
    #[tokio::test]
    async fn a_discovery_document_announcing_another_schema_is_a_protocol_failure() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = discovery_client(
            &server,
            &fixture,
            definitions_json("registry.evidence-definitions/v2"),
        )
        .await;

        assert_eq!(
            client
                .discover()
                .await
                .expect_err("the announced schema is not the one this client reads"),
            EvidenceClientError::Protocol {
                status: 200,
                code: None,
                // The response trace identifier survives, so an adopter has
                // something to quote when the versions disagree.
                trace_id: Some(TRACE_ID.to_owned()),
                retry_after_seconds: None,
            }
        );
    }

    #[tokio::test]
    async fn a_discovery_document_announcing_the_read_schema_is_accepted() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = discovery_client(
            &server,
            &fixture,
            definitions_json(EVIDENCE_DEFINITIONS_SCHEMA_V1),
        )
        .await;

        let document = client
            .discover()
            .await
            .expect("the document is the v1 shape");
        assert_eq!(document.schema, EVIDENCE_DEFINITIONS_SCHEMA_V1);
        assert!(document.definitions.is_empty());
    }

    #[tokio::test]
    async fn discovery_ignores_additive_response_members() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let body = definitions_json(EVIDENCE_DEFINITIONS_SCHEMA_V1).replace(
            r#","definitions":[]"#,
            r#", "futureMember":{"safeToIgnore":true},"definitions":[]"#,
        );
        let client = discovery_client(&server, &fixture, body).await;

        let document = client
            .discover()
            .await
            .expect("additive response members are ignored");
        assert_eq!(document.schema, EVIDENCE_DEFINITIONS_SCHEMA_V1);
    }

    #[tokio::test]
    async fn a_discovered_holder_bound_batch_maximum_outside_the_contract_is_a_protocol_failure() {
        let fixture = signed_evidence();
        for value in [0, 17, u16::MAX] {
            let server = MockServer::start().await;
            let client = discovery_client(
                &server,
                &fixture,
                definitions_json_with_batch_maximum(value),
            )
            .await;

            assert_eq!(
                client
                    .discover()
                    .await
                    .expect_err("an invalid batch maximum is not authoring input"),
                EvidenceClientError::Protocol {
                    status: 200,
                    code: None,
                    trace_id: Some(TRACE_ID.to_owned()),
                    retry_after_seconds: None,
                },
                "a ceiling of {value} must be refused"
            );
        }
    }

    /// `Retry-After` is a response-controlled value, and the client documents the
    /// wait it reports as actionable. A hostile or misconfigured hop answering with
    /// a day would have a caller that honors it stop for a day, and a zero would
    /// invite an immediate retry loop, so only a wait a relying party would
    /// plausibly honor is reported at all.
    #[tokio::test]
    async fn a_wait_the_transient_contract_does_not_bound_is_not_reported_as_actionable() {
        let bound = MAXIMUM_RETRY_AFTER_SECONDS.to_string();
        for (header, expected_wait) in [
            ("1", Some(1)),
            (bound.as_str(), Some(MAXIMUM_RETRY_AFTER_SECONDS)),
            ("0", None),
            ("86400", None),
            // The field grammar also permits an HTTP date, which this client has
            // never read and must not read as a count of seconds.
            ("Fri, 31 Dec 1999 23:59:59 GMT", None),
        ] {
            let fixture = signed_evidence();
            let server = MockServer::start().await;
            let client = client_for(&server.uri(), &fixture);
            let prepared = client
                .prepare(spec(SubjectExpectations::AcceptFirstUse))
                .expect("the specification is accepted");
            Mock::given(method("POST"))
                .and(path("/v1/evidence"))
                .respond_with(
                    ResponseTemplate::new(429)
                        .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                        .insert_header(RETRY_AFTER.as_str(), header)
                        .set_body_raw(
                            format!(
                                r#"{{"type":"https://id.registrystack.org/problems/registry-evidence/evidence/rate-limited","title":"Evidence request rate is exhausted","status":429,"detail":"the Evidence request rate is exhausted","code":"evidence.rate-limited","traceId":"{TRACE_ID}"}}"#
                            )
                            .into_bytes(),
                            "application/problem+json",
                        ),
                )
                .mount(&server)
                .await;

            assert_eq!(
                client
                    .send(&prepared)
                    .await
                    .expect_err("the deployment refused the request"),
                EvidenceClientError::Denied {
                    status: 429,
                    code: "evidence.rate-limited".to_owned(),
                    trace_id: Some(TRACE_ID.to_owned()),
                    retry_after_seconds: expected_wait,
                },
                "the wait reported for a `Retry-After` of {header}"
            );
        }
    }

    /// A gateway can answer a refusal with a body far larger than the contract's,
    /// and the read then fails. The status and the deployment's identifier were
    /// already in hand, so the failure still carries the support workflow this
    /// crate advertises.
    #[tokio::test]
    async fn a_refusal_whose_body_cannot_be_read_keeps_its_status_and_identifier() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = EvidenceClient::new(
            config_for(&server.uri(), &fixture).with_maximum_response_bytes(32),
        )
        .expect("the client is configured");
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .respond_with(
                ResponseTemplate::new(502)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(vec![b'a'; 4096], "text/html"),
            )
            .mount(&server)
            .await;

        assert_eq!(
            client
                .send(&prepared)
                .await
                .expect_err("the body is beyond the bound"),
            EvidenceClientError::Protocol {
                status: 502,
                code: None,
                trace_id: Some(TRACE_ID.to_owned()),
                retry_after_seconds: None,
            }
        );
    }

    /// An answer the deployment meant as a success, whose body cannot be read, is
    /// a transport failure: there is no status or code worth reporting, only the
    /// reason the bytes never arrived.
    #[tokio::test]
    async fn a_successful_answer_whose_body_cannot_be_read_is_a_transport_failure() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = EvidenceClient::new(
            config_for(&server.uri(), &fixture).with_maximum_response_bytes(32),
        )
        .expect("the client is configured");
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(vec![b'a'; 4096], EVIDENCE_JWS_MEDIA_TYPE),
            )
            .mount(&server)
            .await;

        assert_eq!(
            client
                .send(&prepared)
                .await
                .expect_err("the body is beyond the bound"),
            EvidenceClientError::transport(TransportKind::ResponseTooLarge)
        );
    }

    /// A deployment that is not listening is a connection failure, not a refusal
    /// and not a protocol fault.
    #[tokio::test]
    async fn an_unreachable_deployment_reports_a_connection_failure() {
        let fixture = signed_evidence();
        let closed = RefusingPort::new();
        let client = client_for(&closed.origin(), &fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");

        assert_eq!(
            client
                .send(&prepared)
                .await
                .expect_err("nothing is listening"),
            EvidenceClientError::transport(TransportKind::Connect)
        );
    }

    /// The configured total timeout is the relying party's own bound on how long
    /// a decision may wait.
    #[tokio::test]
    async fn an_elapsed_attempt_timeout_reports_a_timeout() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_delay(Duration::from_secs(60)),
            )
            .mount(&server)
            .await;
        let client = EvidenceClient::new(
            config_for(&server.uri(), &fixture).with_attempt_timeout(Duration::from_millis(100)),
        )
        .expect("the client is configured");
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");

        assert_eq!(
            client
                .send(&prepared)
                .await
                .expect_err("the deployment answers too late"),
            EvidenceClientError::transport(TransportKind::Timeout)
        );
    }

    /// Pinning the certificate authorities replaces the platform store, so
    /// material the client cannot use has to fail at construction. Falling back to
    /// the platform store would quietly widen who may vouch for the deployment.
    #[tokio::test]
    async fn unusable_pinned_certificate_material_is_refused_at_construction() {
        let fixture = signed_evidence();
        for (bundle, reasons) in [
            (
                b"".to_vec(),
                Some(&["the pinned certificate authority bundle carries no certificate"][..]),
            ),
            (
                b"not a certificate".to_vec(),
                Some(&["the pinned certificate authority bundle carries no certificate"][..]),
            ),
            // PEM framing over base64 that decodes to nothing a certificate parser
            // accepts. Which layer refuses it depends on the TLS backend the
            // build's feature resolution left enabled: one rejects the content
            // while the bundle is read, another while the outbound client is
            // built. Either way it is refused at construction, which is the
            // property that keeps the platform store from quietly taking over.
            // The reason is left unpinned for this one row: it is Cargo's
            // feature unification across the workspace that picks the layer,
            // not anything this crate controls, so only the variant is
            // asserted.
            (
                b"-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----\n"
                    .to_vec(),
                None,
            ),
            // A framed block whose body is outside the base64 alphabet fails
            // while the bundle is being read, which is the one refusal that
            // names the PEM itself.
            (
                b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".to_vec(),
                Some(&["the pinned certificate authority bundle is not readable PEM"][..]),
            ),
        ] {
            let error = EvidenceClient::new(
                config_for("https://evidence.example.org", &fixture)
                    .with_trusted_root_certificates(bundle.clone()),
            )
            .map(|_| ())
            .expect_err("unusable trust material is refused");
            let EvidenceClientError::Configuration { reason } = error else {
                panic!("unusable trust material is a configuration failure: {error}");
            };
            if let Some(reasons) = reasons {
                assert!(
                    reasons.contains(&reason),
                    "{:?} was refused as {reason}",
                    String::from_utf8_lossy(&bundle)
                );
            }
        }
    }

    /// A redirect is not part of the response contract. Following one would carry
    /// the credential to a host the relying party never configured, so the client
    /// reports the answer as it stands and sends nothing onward.
    #[tokio::test]
    async fn a_redirect_is_refused_and_the_credential_never_follows_it() {
        let fixture = signed_evidence();
        let elsewhere = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).insert_header(TRACEPARENT_HEADER, TRACEPARENT))
            .mount(&elsewhere)
            .await;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                format!("{}/v1/evidence", elsewhere.uri()).as_str(),
            ))
            .mount(&server)
            .await;
        let client = client_for(&server.uri(), &fixture);
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");

        assert_eq!(
            client
                .send(&prepared)
                .await
                .expect_err("a redirect is not an Evidence response"),
            EvidenceClientError::Protocol {
                status: 302,
                code: None,
                trace_id: None,
                retry_after_seconds: None,
            }
        );
        assert!(
            elsewhere
                .received_requests()
                .await
                .expect("the stub records what it received")
                .is_empty(),
            "the credential must not follow a redirect"
        );
    }

    /// A status list path on the provider's origin, as the runtime serves it.
    const STATUS_LIST_PATH: &str = "/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA";

    /// An SD-JWT VC request whose provider is `provider`, and the response to
    /// it carrying a status reference to index `idx` of a list on that origin.
    async fn status_bearing_exchange(
        client: &EvidenceClient,
        fixture: &SignedEvidenceFixture,
        provider: &str,
        idx: u64,
    ) -> (PreparedEvidenceRequest, RawEvidenceResponse) {
        let mut request_spec = spec(SubjectExpectations::AcceptFirstUse);
        request_spec.response_format = EvidenceResponseFormat::SdJwtVc;
        request_spec.provided_by = provider.to_owned();
        let prepared = client
            .prepare(request_spec)
            .expect("the SD-JWT VC request is prepared");
        let body = fixture
            .sign_sd_jwt_vc_with_status(
                prepared.request_nonce(),
                provider,
                serde_json::json!({
                    "status_list": {"idx": idx, "uri": format!("{provider}{STATUS_LIST_PATH}")}
                }),
            )
            .await;
        (prepared, raw(body))
    }

    fn accepting_unavailable(base_url: &str, fixture: &SignedEvidenceFixture) -> EvidenceClient {
        EvidenceClient::new(
            config_for(base_url, fixture).with_status_when_unavailable(WhenUnavailable::Accept),
        )
        .expect("the client is configured")
    }

    /// A credential without a status reference verifies exactly as before:
    /// the status check makes no request and reports no status.
    #[tokio::test]
    async fn a_credential_without_status_is_verified_without_a_status_request() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = client_for(&server.uri(), &fixture);
        let mut request_spec = spec(SubjectExpectations::AcceptFirstUse);
        request_spec.response_format = EvidenceResponseFormat::SdJwtVc;
        let prepared = client
            .prepare(request_spec)
            .expect("the request is prepared");
        let response = raw(fixture.sign_sd_jwt_vc(prepared.request_nonce()).await);

        let verified = client
            .verify_with_status_check_as_of(&prepared, &response, fixture.now)
            .await
            .expect("a credential without status verifies");
        assert_eq!(verified.credential_status(), None);
        assert_eq!(
            client
                .verify_as_of(&prepared, &response, fixture.now)
                .expect("offline verification is unchanged")
                .credential_status(),
            None
        );
        assert!(server
            .received_requests()
            .await
            .expect("the stub records requests")
            .is_empty());
    }

    /// The list is judged after every other check, against the pinned key set:
    /// valid releases the evidence and reports valid, and suspended and revoked
    /// refuse it under every policy.
    #[tokio::test]
    async fn a_fetched_list_releases_a_valid_credential_and_refuses_a_suspended_or_revoked_one() {
        let fixture = signed_evidence();
        let provider = "https://evidence.example";
        let list =
            fixture.sign_status_list(&format!("{provider}{STATUS_LIST_PATH}"), &[0, 1, 2, 0]);
        for client in [
            client(&fixture),
            accepting_unavailable("https://evidence.example.org/", &fixture),
        ] {
            for (idx, expected) in [
                (0, Ok(Some(StatusOutcome::Valid))),
                (
                    1,
                    Err(EvidenceClientError::Verification(VerificationError::Status)),
                ),
                (
                    2,
                    Err(EvidenceClientError::Verification(VerificationError::Status)),
                ),
            ] {
                let (prepared, response) =
                    status_bearing_exchange(&client, &fixture, provider, idx).await;
                let checked = client
                    .retain_verification(&prepared)
                    .check(
                        &response.body,
                        fixture.now,
                        Some(&[]),
                        Some(client.config.credential_status()),
                    )
                    .expect("every check but status passes");
                assert_eq!(
                    checked.status_reference().map(|reference| reference.idx()),
                    Some(idx)
                );
                assert_eq!(
                    checked
                        .finish(Ok(list.clone()), None)
                        .map(|verified| verified.credential_status()),
                    expected,
                    "index {idx}"
                );
            }
        }
    }

    /// A list that cannot be obtained is unavailable: refused under the default
    /// configuration, and accepted as unavailable, never valid, only when the
    /// client is configured to accept it. Both lists here are on the origin of
    /// `iss` over HTTPS; one has nothing listening, and the other is a plain
    /// HTTP stub, so the TLS handshake fails and no request is ever read.
    #[tokio::test]
    async fn an_unobtainable_list_is_refused_by_default_and_accepted_only_as_unavailable() {
        let fixture = signed_evidence();
        let stub = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                fixture.sign_status_list("https://unused.example/", &[0]),
                "application/statuslist+jwt",
            ))
            .mount(&stub)
            .await;
        let refusing_port = RefusingPort::new();
        let closed = format!("https://{}", refusing_port.address());
        let plain_http = format!("https://{}", stub.address());
        for provider in [closed, plain_http] {
            let refusing = client(&fixture);
            let (prepared, response) =
                status_bearing_exchange(&refusing, &fixture, &provider, 0).await;
            assert_eq!(
                refusing
                    .verify_with_status_check_as_of(&prepared, &response, fixture.now)
                    .await
                    .map(|verified| verified.credential_status()),
                Err(EvidenceClientError::Verification(VerificationError::Status)),
                "{provider}"
            );

            let accepting = accepting_unavailable("https://evidence.example.org/", &fixture);
            let (prepared, response) =
                status_bearing_exchange(&accepting, &fixture, &provider, 0).await;
            let verified = accepting
                .verify_with_status_check_as_of(&prepared, &response, fixture.now)
                .await
                .expect("an unavailable status is accepted when configured");
            assert_eq!(
                verified.credential_status(),
                Some(StatusOutcome::Unavailable(StatusUnavailable::NotFetched)),
                "{provider}"
            );
        }
        assert!(
            stub.received_requests()
                .await
                .expect("the stub records requests")
                .is_empty(),
            "a status list was read over plain HTTP"
        );
    }

    /// A progressive result carries the credential status its verification
    /// decided, exactly as `VerifiedEvidence` reports it: the status word of a
    /// status-bearing credential, and none for one without a reference.
    #[tokio::test]
    async fn a_progressive_result_reports_the_credential_status_it_was_verified_with() {
        let fixture = signed_evidence();
        let provider = "https://evidence.example";
        let list =
            fixture.sign_status_list(&format!("{provider}{STATUS_LIST_PATH}"), &[0, 1, 2, 0]);
        let client = accepting_unavailable("https://evidence.example.org/", &fixture);
        let definition: crate::EvidenceDefinition = serde_json::from_value(serde_json::json!({
            "handle": "status-holds",
            "requirement": REQUIREMENT,
            "configurationRevision": CONFIGURATION_REVISION,
            "kind": "criterion",
            "evidenceType": EVIDENCE_TYPE,
            "purpose": PURPOSE,
            "responseFormats": ["sd-jwt-vc"],
            "referenceFrameworks": ["urn:example:framework"],
            "subjects": [{
                "role": "subject",
                "cardinality": "one",
                "selector": {
                    "profile": "national-id",
                    "valueOrigin": "request",
                    "maximumAggregateBytes": 64,
                    "fields": [{"type": "string", "name": "id", "minimumBytes": 1, "maximumBytes": 64}]
                }
            }],
            "concepts": [{"handle": "holds", "concept": CONCEPT, "required": true, "form": {"type": "boolean"}}]
        }))
        .expect("the definition parses");
        for (token, expected) in [
            (Ok(list), Some(StatusOutcome::Valid)),
            (
                Err(StatusUnavailable::NotFetched),
                Some(StatusOutcome::Unavailable(StatusUnavailable::NotFetched)),
            ),
        ] {
            let (prepared, response) =
                status_bearing_exchange(&client, &fixture, provider, 0).await;
            let verified = client
                .retain_verification(&prepared)
                .check(
                    &response.body,
                    fixture.now,
                    Some(&[]),
                    Some(client.config.credential_status()),
                )
                .expect("every check but status passes")
                .finish(token, None)
                .expect("the status is accepted");
            let result = progressive_result(
                &definition,
                EvidenceResponseFormat::SdJwtVc,
                response,
                verified,
                false,
                client.retain_verification(&prepared),
            )
            .expect("the result builds");
            let VerifiedAudienceScopedEvidence::Credential(credential) = result else {
                panic!("an SD-JWT VC request yields a credential result")
            };
            assert_eq!(credential.credential_status(), expected);
        }

        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the signed JWS request is prepared");
        let response = raw(fixture.sign(prepared.request_nonce()));
        let verified = client
            .verify_as_of(&prepared, &response, fixture.now)
            .expect("a credential without status verifies");
        let result = progressive_result(
            &definition,
            EvidenceResponseFormat::SignedJws,
            response,
            verified,
            false,
            client.retain_verification(&prepared),
        )
        .expect("the result builds");
        let VerifiedAudienceScopedEvidence::Assertion(assertion) = result else {
            panic!("a signed JWS request yields an assertion result")
        };
        assert_eq!(assertion.credential_status(), None);
    }

    /// `verify` and `verify_as_of` stay offline and synchronous: a status
    /// reference is judged with no list, so it is unavailable.
    #[tokio::test]
    async fn offline_verification_judges_a_status_reference_unavailable() {
        let fixture = signed_evidence();
        let provider = "https://evidence.example";
        let refusing = client(&fixture);
        let (prepared, response) = status_bearing_exchange(&refusing, &fixture, provider, 0).await;
        assert_eq!(
            refusing
                .verify_as_of(&prepared, &response, fixture.now)
                .map(|verified| verified.credential_status()),
            Err(EvidenceClientError::Verification(VerificationError::Status))
        );
        let accepting = accepting_unavailable("https://evidence.example.org/", &fixture);
        let (prepared, response) = status_bearing_exchange(&accepting, &fixture, provider, 0).await;
        assert_eq!(
            accepting
                .verify_as_of(&prepared, &response, fixture.now)
                .map(|verified| verified.credential_status()),
            Ok(Some(StatusOutcome::Unavailable(
                StatusUnavailable::NotFetched
            )))
        );
    }

    /// A retained verification fetches no list either: a status reference is
    /// unavailable, decided under the retained policy's rule. The version 1
    /// policy a prepared request retains states none, so the default refuses
    /// it under the status class; a version 2 policy that accepts an
    /// unavailable status releases it as unavailable.
    #[tokio::test]
    async fn retained_verification_judges_a_status_reference_unavailable() {
        let fixture = signed_evidence();
        let provider = "https://evidence.example";
        let client = client(&fixture);
        let (prepared, response) = status_bearing_exchange(&client, &fixture, provider, 0).await;
        let retained = client.retain_verification(&prepared);
        assert_eq!(
            retained
                .verify_as_of(&response.body, fixture.now)
                .map(|verified| verified.credential_status()),
            Err(EvidenceClientError::Verification(VerificationError::Status))
        );

        let mut document = serde_json::to_value(&retained).expect("the context serializes");
        document["verificationPolicy"]["apiVersion"] = serde_json::json!(
            registry_evidence_verifier::verifier::VERIFICATION_POLICY_API_VERSION_V2
        );
        document["verificationPolicy"]["credentialStatus"] =
            serde_json::json!({"whenUnavailable": "accept"});
        let accepting = RetainedEvidenceVerification::from_slice(
            &serde_json::to_vec(&document).expect("the context serializes"),
        )
        .expect("the version 2 context reads");
        assert_eq!(
            accepting
                .verify_as_of(&response.body, fixture.now)
                .map(|verified| verified.credential_status()),
            Ok(Some(StatusOutcome::Unavailable(
                StatusUnavailable::NotFetched
            )))
        );
    }

    /// An adopter's own user agent is how a deployment operator recognizes the
    /// relying party in its logs, so it has to reach the wire.
    #[tokio::test]
    async fn the_configured_user_agent_reaches_the_deployment() {
        let fixture = signed_evidence();
        let server = MockServer::start().await;
        let client = EvidenceClient::new(
            config_for(&server.uri(), &fixture).with_user_agent("relying-party/1.0"),
        )
        .expect("the client is configured");
        let prepared = client
            .prepare(spec(SubjectExpectations::AcceptFirstUse))
            .expect("the specification is accepted");
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .and(header("user-agent", "relying-party/1.0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        fixture.sign(prepared.request_nonce()),
                        EVIDENCE_JWS_MEDIA_TYPE,
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        client
            .send(&prepared)
            .await
            .expect("the deployment recognized the user agent");
    }

    #[test]
    fn debug_output_never_carries_a_response_body_or_a_credential() {
        let fixture = signed_evidence();
        let client = client(&fixture);
        let rendered = format!("{client:?}");
        assert!(!rendered.contains("test-token"), "{rendered}");

        let response = raw(b"a-signed-response-canary".to_vec());
        let rendered = format!("{response:?}");
        assert!(!rendered.contains("canary"), "{rendered}");
        assert!(rendered.contains("body_bytes"), "{rendered}");
    }

    fn inbound_trace(value: &'static str) -> registry_platform_httpsec::TraceContext {
        let mut headers = HeaderMap::new();
        headers.insert(TRACEPARENT_HEADER, HeaderValue::from_static(value));
        headers.insert("tracestate", HeaderValue::from_static("vendor=fixture"));
        registry_platform_httpsec::TraceContext::from_inbound(&headers).expect("valid fixture")
    }

    fn assert_forwarded(request: &wiremock::Request, expected: Option<&str>) {
        let mut values = request.headers.get_all(TRACEPARENT_HEADER).iter();
        assert!(values.next().map(HeaderValue::as_bytes) == expected.map(str::as_bytes));
        assert!(values.next().is_none());
        assert!(!request.headers.contains_key("tracestate"));
    }

    async fn mount_definitions(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/v1/evidence-definitions"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        definitions_json(EVIDENCE_DEFINITIONS_SCHEMA_V1),
                        JSON_MEDIA_TYPE,
                    ),
            )
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn trace_forwarding_is_isolated_across_concurrent_discovery_and_issuance() {
        const OTHER: &str = "00-11111111111111111111111111111111-2222222222222222-00";
        let server = MockServer::start().await;
        mount_definitions(&server).await;
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        serde_json::json!({
                            "schema": SD_JWT_VC_BATCH_SCHEMA_V1,
                            "type": "SdJwtVcBatchEnvelope",
                            "credentials": ["fixture~"],
                        })
                        .to_string(),
                        EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE,
                    ),
            )
            .mount(&server)
            .await;
        let client = non_verifying_client(&server.uri());
        let prepared = client
            .prepare_holder_bound(holder_bound_spec(EvidenceResponseFormat::SdJwtVcBatch))
            .unwrap();
        let catalog = client.with_trace_context(Some(&inbound_trace(TRACEPARENT)));
        let issuance = client.with_trace_context(Some(&inbound_trace(OTHER)));
        let (definitions, batch) = tokio::join!(
            catalog.discover(),
            issuance.send_holder_bound_batch(&prepared)
        );
        definitions.expect("discovery succeeds");
        assert_eq!(batch.expect("issuance succeeds").count(), 1);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in &requests {
            assert_forwarded(
                request,
                Some(if request.method == Method::GET {
                    TRACEPARENT
                } else {
                    OTHER
                }),
            );
        }
        client
            .discover()
            .await
            .expect("unscoped discovery succeeds");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 3);
        assert_forwarded(&requests[2], None);
    }

    #[tokio::test]
    async fn trace_forwarding_reaches_profile_discovery_but_skips_oauth_and_metadata() {
        let server = MockServer::start().await;
        mount_progressive_discovery(&server, "").await;
        mount_definitions(&server).await;
        let client = key_holding_progressive_client(&server)
            .with_trace_context(Some(&inbound_trace(TRACEPARENT)));
        let mut service = client
            .progressive_service_snapshot(client.progressive_state().unwrap())
            .await
            .unwrap();
        // The metadata fixture publishes an empty set. Pin usable synthetic keys
        // before constructing the verifying client for definitions.
        service.jwks = signed_evidence().trusted_jwks;
        client
            .discover_published_definitions(&service)
            .await
            .expect("discovery succeeds");
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 5);
        for request in &requests {
            let product = request.url.path() == "/v1/evidence-definitions";
            assert_forwarded(request, product.then_some(TRACEPARENT));
        }
    }

    fn holder_bound_spec(response_format: EvidenceResponseFormat) -> HolderBoundRequestSpec {
        let spec = spec(SubjectExpectations::AcceptFirstUse);
        HolderBoundRequestSpec {
            response_format,
            requirement: spec.requirement,
            purpose: spec.purpose,
            evidence_type: spec.evidence_type,
            issued_by: spec.issued_by,
            provided_by: spec.provided_by,
            configuration_revision: spec.configuration_revision,
            expected_assurance_profile: spec.expected_assurance_profile,
            subjects: spec.subjects,
            holder_keys: vec![holder_key()],
            expected_outputs: spec.expected_outputs,
            maximum_assertion_lifetime_seconds: spec.maximum_assertion_lifetime_seconds,
            clock_skew_seconds: spec.clock_skew_seconds,
            subject_expectations: spec.subject_expectations,
        }
    }

    fn non_verifying_client(base_url: &str) -> NonVerifyingEvidenceClient {
        NonVerifyingEvidenceClient::new(
            EvidenceClientConfig::without_verification_without_peer_policy(
                Url::parse(base_url).expect("the base URL parses"),
                Arc::new(StaticToken::new("test-token").expect("the credential is accepted")),
            ),
        )
        .expect("the non-verifying client is configured")
    }

    /// A holder-bound request negotiates the same media type a holder-bound
    /// credential is returned in, and what comes back is read rather than
    /// judged. There is no verification step to reach here, at this client or
    /// any other.
    #[tokio::test]
    async fn a_holder_bound_request_reaches_the_deployment_and_the_answer_is_read_unjudged() {
        let server = MockServer::start().await;
        let client = non_verifying_client(&server.uri());
        let prepared = client
            .prepare_holder_bound(holder_bound_spec(EvidenceResponseFormat::SdJwtVc))
            .expect("the holder-bound request is prepared");
        Mock::given(method("POST"))
            .and(path("/v1/evidence"))
            .and(header("accept", EVIDENCE_SD_JWT_VC_MEDIA_TYPE))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        b"a-holder-bound-credential~".to_vec(),
                        EVIDENCE_SD_JWT_VC_MEDIA_TYPE,
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        let response = client
            .send_holder_bound(&prepared)
            .await
            .expect("the credential is read");
        assert_eq!(response.body(), b"a-holder-bound-credential~");
    }

    /// The single-send rule is the audience-scoped rule, and it holds through
    /// the client rather than only inside the prepared request.
    #[tokio::test]
    async fn a_prepared_holder_bound_request_reaches_the_deployment_at_most_once() {
        let server = MockServer::start().await;
        let client = non_verifying_client(&server.uri());
        let prepared = client
            .prepare_holder_bound(holder_bound_spec(EvidenceResponseFormat::SdJwtVc))
            .expect("the holder-bound request is prepared");
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(TRACEPARENT_HEADER, TRACEPARENT)
                    .set_body_raw(
                        b"a-holder-bound-credential~".to_vec(),
                        EVIDENCE_SD_JWT_VC_MEDIA_TYPE,
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        client
            .send_holder_bound(&prepared)
            .await
            .expect("the first send reaches the deployment");
        let failure = client
            .send_holder_bound(&prepared)
            .await
            .expect_err("the second send is refused");
        assert!(
            matches!(
                failure,
                EvidenceClientError::Configuration {
                    reason: "a prepared request may be sent once; prepare again for a fresh nonce"
                }
            ),
            "{failure:?}"
        );
    }

    /// The batch rule reads one format and one only, on this path exactly as on
    /// the audience-scoped one, so the single send is not spent on an answer
    /// this method could not read.
    #[tokio::test]
    async fn send_holder_bound_batch_refuses_a_request_that_did_not_ask_for_a_batch() {
        let server = MockServer::start().await;
        let client = non_verifying_client(&server.uri());
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200).insert_header(TRACEPARENT_HEADER, TRACEPARENT))
            .expect(0)
            .mount(&server)
            .await;
        let prepared = client
            .prepare_holder_bound(holder_bound_spec(EvidenceResponseFormat::SdJwtVc))
            .expect("the singular request is prepared");

        let failure = client
            .send_holder_bound_batch(&prepared)
            .await
            .expect_err("a singular request is not a batch");
        assert!(
            matches!(
                failure,
                EvidenceClientError::Configuration {
                    reason: "this prepared request did not ask for a batch response format"
                }
            ),
            "{failure:?}"
        );
    }

    #[tokio::test]
    async fn progressive_batch_format_refuses_before_metadata_or_token_exchange() {
        const PRIVATE_KEY: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"did:web:issuer.test#p256-key-1"}"#;

        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let profile = EvidenceClientProfile::from_slice(
            serde_json::json!({
                "apiVersion": crate::EVIDENCE_CLIENT_PROFILE_API_VERSION,
                "kind": crate::EVIDENCE_CLIENT_PROFILE_KIND,
                "baseUrl": server.uri(),
                "clientId": "progressive-test-client",
                "privateKey": {
                    "type": "environment",
                    "variable": "UNUSED_PROGRESSIVE_TEST_KEY"
                },
                "trust": {"type": "local-loopback-discovery"},
                "oauth": {"clientAssertionAudience": server.uri()}
            })
            .to_string()
            .as_bytes(),
        )
        .expect("the local progressive profile parses");
        let client = EvidenceClient::from_profile_with_key(
            profile,
            PrivateJwk::parse(PRIVATE_KEY).expect("the test key parses"),
            crate::PeerPolicy::RefuseDevelopmentPeer,
        )
        .expect("the progressive client builds");
        let request = || {
            AudienceScopedRequest::new("status-check", std::collections::BTreeMap::new())
                .with_response_format(EvidenceResponseFormat::SdJwtVcBatch)
        };

        let request_failure = match client.request(request()).await {
            Ok(_) => panic!("request accepted batch issuance"),
            Err(failure) => failure,
        };
        let prepare_failure = match client.prepare_progressive(request()).await {
            Ok(_) => panic!("prepare accepted batch issuance"),
            Err(failure) => failure,
        };
        for failure in [request_failure, prepare_failure] {
            assert!(
                matches!(
                    failure,
                    EvidenceClientError::Configuration {
                        reason: "an audience-scoped progressive request requires one verifiable response; use the holder-bound batch API for issuance packaging"
                    }
                ),
                "{failure:?}"
            );
        }
        assert!(
            server
                .received_requests()
                .await
                .expect("the server records requests")
                .is_empty(),
            "unsupported local input must not trigger discovery or token exchange"
        );
    }

    /// The P-256 key a key-holding progressive test profile signs its client
    /// assertions with.
    const PROGRESSIVE_CLIENT_KEY: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"did:web:issuer.test#p256-key-1"}"#;

    /// The refusal a progressive acquisition gives when the discovered issuer
    /// is not the profile's client assertion audience.
    const ISSUER_IS_NOT_THE_ASSERTION_AUDIENCE: &str =
        "the discovered authorization server issuer must equal the client profile's clientAssertionAudience exactly";

    /// A key-holding progressive client for `server`, whose profile names the
    /// server's origin as the client assertion audience.
    fn key_holding_progressive_client(server: &MockServer) -> EvidenceClient {
        let profile = EvidenceClientProfile::from_slice(
            serde_json::json!({
                "apiVersion": crate::EVIDENCE_CLIENT_PROFILE_API_VERSION,
                "kind": crate::EVIDENCE_CLIENT_PROFILE_KIND,
                "baseUrl": server.uri(),
                "clientId": "progressive-test-client",
                "privateKey": {
                    "type": "environment",
                    "variable": "UNUSED_PROGRESSIVE_TEST_KEY"
                },
                "trust": {"type": "local-loopback-discovery"},
                "oauth": {"clientAssertionAudience": server.uri()}
            })
            .to_string()
            .as_bytes(),
        )
        .expect("the local progressive profile parses");
        EvidenceClient::from_profile_with_key(
            profile,
            PrivateJwk::parse(PROGRESSIVE_CLIENT_KEY).expect("the test key parses"),
            crate::PeerPolicy::RefuseDevelopmentPeer,
        )
        .expect("the progressive client builds")
    }

    /// The placeholder a profile client holds in place of a token never goes
    /// out: every operation that would carry it refuses before any request.
    #[tokio::test]
    async fn a_profile_client_refuses_the_operations_that_need_its_own_token() {
        let server = MockServer::start().await;
        let client = key_holding_progressive_client(&server);
        let prepared = || {
            PreparedEvidenceRequest::new_with_revoked_key_ids(
                spec(SubjectExpectations::AcceptFirstUse),
                Vec::new(),
            )
            .expect("the request prepares elsewhere")
        };
        // One prepared request serves every refused send: a refusal comes
        // before the single-send claim, or the second one would name that.
        let holder_bound =
            PreparedHolderBoundRequest::new(holder_bound_spec(EvidenceResponseFormat::SdJwtVc))
                .expect("the holder-bound request prepares elsewhere");
        let batch =
            PreparedEvidenceRequestBatch::new_with_revoked_key_ids(request_batch_spec(2), vec![])
                .expect("the batch prepares elsewhere");
        let failures = [
            client
                .prepare(spec(SubjectExpectations::AcceptFirstUse))
                .err(),
            client.prepare_batch(request_batch_spec(2)).err(),
            client
                .prepare_holder_bound(holder_bound_spec(EvidenceResponseFormat::SdJwtVc))
                .err(),
            client.send(&prepared()).await.err(),
            client.send_holder_bound(&holder_bound).await.err(),
            client.send_holder_bound(&holder_bound).await.err(),
            client.send_holder_bound_batch(&holder_bound).await.err(),
            client.send_batch(&batch).await.err(),
            client.send_batch(&batch).await.err(),
            client.request_and_verify(&prepared()).await.err(),
            client.discover().await.err(),
        ];
        for failure in failures {
            assert!(
                matches!(
                    failure,
                    Some(EvidenceClientError::Configuration { reason })
                        if reason.contains("made from a profile: use request()")
                ),
                "{failure:?}"
            );
        }
        assert!(server
            .received_requests()
            .await
            .expect("the server records requests")
            .is_empty());
    }

    #[tokio::test]
    async fn decoded_profile_follows_the_peer_policy() {
        use crate::PeerPolicy::{AcceptDevelopmentPeer, RefuseDevelopmentPeer};
        let server = MockServer::start().await;
        mount_progressive_discovery(&server, "").await;
        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-protected-resource"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("registry-posture", "development")
                    .set_body_json(serde_json::json!({
                        "resource": server.uri(),
                        "authorization_servers": [server.uri()],
                        "jwks_uri": format!("{}/{JWKS_PATH}", server.uri()),
                        "bearer_methods_supported": ["header"],
                    })),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        let key = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(key.path(), PROGRESSIVE_CLIENT_KEY).unwrap();
        let profile = EvidenceClientProfile::from_slice(
            serde_json::json!({
                "apiVersion": crate::EVIDENCE_CLIENT_PROFILE_API_VERSION,
                "kind": crate::EVIDENCE_CLIENT_PROFILE_KIND,
                "baseUrl": server.uri(),
                "clientId": "progressive-test-client",
                "privateKey": {"type": "file", "path": key.path()},
                "trust": {"type": "local-loopback-discovery"},
                "oauth": {"clientAssertionAudience": server.uri()}
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let accepting =
            EvidenceClient::from_profile(profile.clone(), AcceptDevelopmentPeer).unwrap();
        accepting.refresh_metadata().await.unwrap();
        let refusing = EvidenceClient::from_profile(profile, RefuseDevelopmentPeer).unwrap();
        assert!(matches!(
            refusing.refresh_metadata().await,
            Err(EvidenceClientError::DevelopmentPeer)
        ));
    }

    /// Serve progressive discovery on `server` for one authorization server.
    /// Its issuer identifier is the server's origin followed by `issuer_path`,
    /// and its token endpoint is that issuer followed by `/token`. Every
    /// metadata document asks to be revalidated on each use, so the next
    /// acquisition reads it again and no retained copy answers instead.
    async fn mount_progressive_discovery(server: &MockServer, issuer_path: &str) {
        let origin = server.uri();
        let issuer = format!("{origin}{issuer_path}");
        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-protected-resource"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "max-age=0")
                    .set_body_json(serde_json::json!({
                        "resource": origin,
                        "authorization_servers": [issuer],
                        "jwks_uri": format!("{origin}/{JWKS_PATH}"),
                        "bearer_methods_supported": ["header"],
                    })),
            )
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/.well-known/oauth-authorization-server{issuer_path}"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "max-age=0")
                    .set_body_json(serde_json::json!({
                        "issuer": issuer,
                        "token_endpoint": format!("{issuer}/token"),
                        "grant_types_supported": [CLIENT_CREDENTIALS_GRANT_TYPE],
                        "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                    })),
            )
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/{JWKS_PATH}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("cache-control", "max-age=0")
                    .set_body_raw(br#"{"keys":[]}"#.to_vec(), JWKS_MEDIA_TYPE),
            )
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("{issuer_path}/token")))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "progressive-test-credential",
                "token_type": "Bearer",
                "expires_in": 300,
            })))
            .mount(server)
            .await;
    }

    /// Requests `server` recorded, since it started or was last reset, whose
    /// path satisfies `selected`.
    async fn recorded_requests(server: &MockServer, selected: impl Fn(&str) -> bool) -> usize {
        server
            .received_requests()
            .await
            .expect("the server records requests")
            .iter()
            .filter(|request| selected(request.url.path()))
            .count()
    }

    async fn token_requests(server: &MockServer) -> usize {
        recorded_requests(server, |request_path| request_path.ends_with("/token")).await
    }

    /// The issuer identifier is the only audience a client assertion names, and
    /// the profile states that audience before any discovery. An announced
    /// authorization server whose issuer is another identifier receives no
    /// client assertion, whichever progressive operation asked.
    #[tokio::test]
    async fn a_first_load_refuses_an_issuer_that_is_not_the_assertion_audience() {
        let server = MockServer::start().await;
        mount_progressive_discovery(&server, "/tenant-b").await;
        let client = key_holding_progressive_client(&server);
        let request =
            || AudienceScopedRequest::new("status-check", std::collections::BTreeMap::new());

        let request_failure = match client.request(request()).await {
            Ok(_) => panic!("request accepted an issuer other than the assertion audience"),
            Err(failure) => failure,
        };
        let prepare_failure = match client.prepare_progressive(request()).await {
            Ok(_) => panic!("prepare accepted an issuer other than the assertion audience"),
            Err(failure) => failure,
        };
        for failure in [request_failure, prepare_failure] {
            assert!(
                matches!(
                    failure,
                    EvidenceClientError::Configuration {
                        reason: ISSUER_IS_NOT_THE_ASSERTION_AUDIENCE
                    }
                ),
                "{failure:?}"
            );
        }
        assert_eq!(
            token_requests(&server).await,
            0,
            "no client assertion is sent to the announced issuer's token endpoint"
        );
        assert_eq!(
            recorded_requests(&server, |request_path| request_path.starts_with("/v1/")).await,
            0,
            "the refused issuer leads to no Evidence request"
        );
    }

    #[tokio::test]
    async fn development_refresh_refuses_an_expired_but_usable_snapshot() {
        let server = MockServer::start().await;
        mount_progressive_discovery(&server, "").await;
        let client = key_holding_progressive_client(&server);
        let state = client.progressive_state().unwrap();
        let first = client.progressive_service_snapshot(state).await.unwrap();
        let now = Instant::now();
        *state.cache.lock().await = Some(CachedServiceSnapshot {
            value: first,
            expires_at: now - Duration::from_secs(1),
            stale_until: now + Duration::from_secs(60),
        });
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-protected-resource"))
            .respond_with(
                ResponseTemplate::new(304).insert_header("registry-posture", "development"),
            )
            .expect(1)
            .mount(&server)
            .await;
        assert!(matches!(
            client.progressive_service_snapshot(state).await,
            Err(EvidenceClientError::DevelopmentPeer)
        ));
        assert!(state.cache.lock().await.is_none());
    }

    #[tokio::test]
    async fn development_metadata_refresh_refuses_and_drops_the_cached_snapshot() {
        let server = MockServer::start().await;
        mount_progressive_discovery(&server, "").await;
        let client = key_holding_progressive_client(&server);
        let state = client.progressive_state().unwrap();
        client.progressive_service_snapshot(state).await.unwrap();
        assert!(state.cache.lock().await.is_some());
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-protected-resource"))
            .respond_with(
                ResponseTemplate::new(304).insert_header("registry-posture", "development"),
            )
            .expect(1)
            .mount(&server)
            .await;
        assert!(matches!(
            client.refresh_metadata().await,
            Err(EvidenceClientError::DevelopmentPeer)
        ));
        assert!(state.cache.lock().await.is_none());
    }

    /// Revalidated metadata that moves the service to another issuer is
    /// refused as a first load would be. The provider built for the earlier
    /// issuer, and the access token it holds, are not carried to the moved one.
    #[tokio::test]
    async fn a_refresh_that_moves_the_issuer_away_from_the_assertion_audience_is_refused() {
        let server = MockServer::start().await;
        mount_progressive_discovery(&server, "").await;
        let client = key_holding_progressive_client(&server);
        let state = client
            .progressive_state()
            .expect("the client holds a profile");
        let first = client
            .progressive_service_snapshot(state)
            .await
            .unwrap_or_else(|error| panic!("the profile's own issuer is accepted: {error:?}"));
        first
            .token_provider
            .bearer_token()
            .await
            .expect("the accepted issuer issues an access token");
        assert_eq!(token_requests(&server).await, 1);

        let cached = |expires_at, stale_until| CachedServiceSnapshot {
            value: first.clone(),
            expires_at,
            stale_until,
        };
        let now = Instant::now();
        let (expires_at, stale_until) = cache_deadlines(now - Duration::from_secs(2), 1, 600);
        *state.cache.lock().await = Some(cached(expires_at, stale_until));

        server.reset().await;
        let origin = server.uri();
        Mock::given(method("GET"))
            .and(path("/.well-known/oauth-protected-resource"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "resource": origin,
                "authorization_servers": [format!("{origin}/tenant-b")],
                "jwks_uri": format!("{origin}/{JWKS_PATH}"),
                "bearer_methods_supported": ["body"],
            })))
            .mount(&server)
            .await;

        let Err(refreshed) = client.progressive_service_snapshot(state).await else {
            panic!("a refresh accepted an issuer other than the assertion audience");
        };
        assert!(state.cache.lock().await.is_none());

        let (expires_at, stale_until) = cache_deadlines(now, 60, 600);
        *state.cache.lock().await = Some(cached(expires_at, stale_until));
        let explicit = client
            .refresh_metadata()
            .await
            .expect_err("an explicit refresh must reject the issuer change");
        assert!(state.cache.lock().await.is_none());
        let Err(reacquired) = client.acquire_service_snapshot(state, Some(&first)).await else {
            panic!("the earlier snapshot's provider was carried to the moved issuer");
        };
        let prepare_failure = match client
            .prepare_progressive(AudienceScopedRequest::new(
                "status-check",
                std::collections::BTreeMap::new(),
            ))
            .await
        {
            Ok(_) => panic!("prepare presented a credential after the issuer moved"),
            Err(failure) => failure,
        };
        for failure in [refreshed, explicit, reacquired, prepare_failure] {
            assert!(
                matches!(
                    failure,
                    EvidenceClientError::Configuration {
                        reason: ISSUER_IS_NOT_THE_ASSERTION_AUDIENCE
                    }
                ),
                "{failure:?}"
            );
        }
        assert_eq!(
            token_requests(&server).await,
            0,
            "no client assertion is sent to any token endpoint after the issuer moved"
        );
        assert_eq!(
            recorded_requests(&server, |request_path| request_path.starts_with("/v1/")).await,
            0,
            "the moved issuer leads to no Evidence request"
        );
    }

    /// Metadata that asks for immediate revalidation and comes back naming the
    /// same issuer and token endpoint keeps the provider, and the access token
    /// it already holds, instead of asking the authorization server again.
    #[tokio::test]
    async fn a_same_issuer_refresh_keeps_the_provider_and_its_token() {
        let server = MockServer::start().await;
        mount_progressive_discovery(&server, "").await;
        let client = key_holding_progressive_client(&server);
        let state = client
            .progressive_state()
            .expect("the client holds a profile");
        let first = client
            .progressive_service_snapshot(state)
            .await
            .unwrap_or_else(|error| panic!("the profile's own issuer is accepted: {error:?}"));
        first
            .token_provider
            .bearer_token()
            .await
            .expect("the accepted issuer issues an access token");

        let second = client
            .progressive_service_snapshot(state)
            .await
            .unwrap_or_else(|error| panic!("a same-issuer refresh is accepted: {error:?}"));
        assert_eq!(
            recorded_requests(&server, |request_path| {
                request_path == "/.well-known/oauth-protected-resource"
            })
            .await,
            2,
            "the refresh revalidated the metadata"
        );
        assert!(
            Arc::ptr_eq(&first.token_provider, &second.token_provider),
            "a same-issuer refresh keeps the provider"
        );
        second
            .token_provider
            .bearer_token()
            .await
            .expect("the kept provider presents its access token");
        assert_eq!(
            token_requests(&server).await,
            1,
            "the kept provider did not ask the authorization server again"
        );
    }

    /// The two constructors decide the two stances, and neither accepts the
    /// other's configuration. A client that verifies always has the key set its
    /// verification methods read, and a client that does not verify never
    /// reaches a method that would pretend to.
    #[test]
    fn a_client_that_verifies_and_one_that_does_not_are_not_interchangeable() {
        let fixture = signed_evidence();
        let failure = EvidenceClient::new(
            EvidenceClientConfig::without_verification_without_peer_policy(
                Url::parse("https://evidence.example.org/").expect("the base URL parses"),
                Arc::new(StaticToken::new("test-token").expect("the credential is accepted")),
            ),
        )
        .expect_err("a verifying client refuses a declined configuration");
        assert!(
            matches!(
                failure,
                EvidenceClientError::Configuration {
                    reason: "this client verifies, so its configuration must pin a key set"
                }
            ),
            "{failure:?}"
        );

        let failure =
            NonVerifyingEvidenceClient::new(config_for("https://evidence.example.org/", &fixture))
                .expect_err("a non-verifying client refuses a pinned configuration");
        assert!(
            matches!(
                failure,
                EvidenceClientError::Configuration {
                    reason:
                        "this client does not verify, so its configuration must decline verification"
                }
            ),
            "{failure:?}"
        );
    }

    /// The non-verifying client carries no key material at all, so there is
    /// nothing for a verification path to have been built on even if one were
    /// added by accident. The compiler enforces the absence of the path; this
    /// records the absence of what it would need.
    #[test]
    fn a_non_verifying_client_holds_nothing_to_verify_with() {
        let client = non_verifying_client("https://evidence.example.org/");
        assert!(!client.config().verifies());
        assert!(client.config().trusted_jwks().keys.is_empty());
        assert!(client.config().revoked_key_ids().is_empty());
    }

    #[test]
    fn metadata_cache_policy_honors_no_store_and_the_profile_ceiling() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            metadata_cache_seconds(&headers, 600, None).expect("default"),
            600
        );
        assert_eq!(
            metadata_cache_seconds(&headers, 600, Some(17)).expect("retained default"),
            17
        );

        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=90"),
        );
        assert_eq!(
            metadata_cache_seconds(&headers, 600, None).expect("lower max"),
            90
        );

        headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=900"),
        );
        assert_eq!(
            metadata_cache_seconds(&headers, 600, None).expect("bounded max"),
            600
        );

        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        assert_eq!(
            metadata_cache_seconds(&headers, 600, None).expect("no store"),
            0
        );

        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        assert_eq!(
            metadata_cache_seconds(&headers, 600, Some(90)).expect("no cache"),
            0
        );
    }

    #[test]
    fn stale_metadata_never_outlives_the_profile_cache_ceiling() {
        let now = Instant::now();
        let (expires_at, stale_until) = cache_deadlines(now, 60, 600);
        assert_eq!(expires_at.duration_since(now), Duration::from_secs(60));
        assert_eq!(stale_until.duration_since(now), Duration::from_secs(600));

        let (expires_at, stale_until) = cache_deadlines(now, 900, 600);
        assert_eq!(expires_at.duration_since(now), Duration::from_secs(600));
        assert_eq!(stale_until.duration_since(now), Duration::from_secs(600));

        let (expires_at, stale_until) = cache_deadlines(now, 0, 600);
        assert_eq!(expires_at, now);
        assert_eq!(stale_until, now);
    }

    #[test]
    fn metadata_etags_are_strong_bounded_and_unambiguous() {
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"revision-1\""));
        assert_eq!(
            metadata_etag(&headers)
                .expect("strong ETag")
                .expect("present ETag"),
            HeaderValue::from_static("\"revision-1\"")
        );
        for invalid in ["W/\"weak\"", "unquoted"] {
            headers.insert(ETAG, HeaderValue::from_str(invalid).expect("header value"));
            assert!(metadata_etag(&headers).is_err(), "{invalid} was accepted");
        }
    }

    #[test]
    fn strict_discovery_refuses_metadata_hosts_that_resolve_locally() {
        let policy = FetchUrlPolicy::strict();
        for target in [
            "https://127.0.0.1/token",
            "https://10.0.0.1/token",
            "https://[::1]/token",
            "https://localhost/token",
        ] {
            assert!(
                policy
                    .validate_dns_pinned_for_immediate_fetch(&Url::parse(target).expect("test URL"))
                    .is_err(),
                "{target} was accepted"
            );
        }
    }

    #[test]
    fn local_discovery_accepts_only_exact_numeric_http_loopback_authorization_urls() {
        for target in ["http://127.0.0.1:8081", "http://127.0.0.1:8081/token"] {
            let url = Url::parse(target).expect("numeric loopback URL");
            assert!(
                validate_metadata_url(&url, &TrustProfile::LocalLoopbackDiscovery).is_ok(),
                "{target} was rejected"
            );
            assert!(FetchUrlPolicy::https_or_loopback()
                .validate_dns_pinned_for_immediate_fetch(&url)
                .is_ok());
        }

        // These values come from protected-resource and authorization-server
        // metadata before a token provider exists. Refusing them here prevents
        // an unauthenticated tutorial endpoint from obtaining a real remote
        // access token and receiving it as the Evidence bearer credential.
        for target in [
            "https://issuer.example.org",
            "https://tokens.example.net/oauth/token",
            "https://127.0.0.1:8081/token",
            "http://localhost:8081/token",
            "http://[::1]:8081/token",
            "http://10.0.0.1:8081/token",
            "http://127.0.0.1/token",
            "http://127.0.0.1:0/token",
        ] {
            assert!(
                validate_metadata_url(
                    &Url::parse(target).expect("rejected authorization URL parses"),
                    &TrustProfile::LocalLoopbackDiscovery,
                )
                .is_err(),
                "{target} was accepted before token acquisition"
            );
        }
    }

    fn authorization_server_metadata(grant_types: &[&str]) -> AuthorizationServerMetadata {
        AuthorizationServerMetadata {
            issuer: "https://issuer.example.org/tenant".to_owned(),
            token_endpoint: "https://tokens.example.net/oauth/token".to_owned(),
            grant_types_supported: grant_types
                .iter()
                .map(|value| (*value).to_owned())
                .collect(),
            token_endpoint_auth_methods_supported: vec!["private_key_jwt".to_owned()],
        }
    }

    #[test]
    fn authorization_server_issuer_must_match_the_announced_string_exactly() {
        let metadata = authorization_server_metadata(&[CLIENT_CREDENTIALS_GRANT_TYPE]);
        assert!(authorization_server_metadata_is_compatible(
            &metadata,
            "https://issuer.example.org/tenant",
            CLIENT_CREDENTIALS_GRANT_TYPE,
        ));
        for mismatch in [
            "https://issuer.example.org/tenant/",
            "https://ISSUER.example.org/tenant",
            "https://issuer.example.org:443/tenant",
        ] {
            assert!(
                !authorization_server_metadata_is_compatible(
                    &metadata,
                    mismatch,
                    CLIENT_CREDENTIALS_GRANT_TYPE,
                ),
                "{mismatch} was treated as the exact issuer"
            );
        }
    }

    /// A key-holding profile asks for `client_credentials` and an
    /// exchange-backed one asks for the RFC 8693 token exchange. An
    /// authorization server states which grants it offers, and either grant
    /// may be the only one it offers, so the grant a profile is about to use
    /// is the only one worth finding in that statement.
    #[test]
    fn authorization_server_must_advertise_the_grant_the_profile_will_use() {
        const ISSUER: &str = "https://issuer.example.org/tenant";
        for (advertised, required, compatible) in [
            (
                CLIENT_CREDENTIALS_GRANT_TYPE,
                CLIENT_CREDENTIALS_GRANT_TYPE,
                true,
            ),
            (
                CLIENT_CREDENTIALS_GRANT_TYPE,
                TOKEN_EXCHANGE_GRANT_TYPE,
                false,
            ),
            (TOKEN_EXCHANGE_GRANT_TYPE, TOKEN_EXCHANGE_GRANT_TYPE, true),
            (
                TOKEN_EXCHANGE_GRANT_TYPE,
                CLIENT_CREDENTIALS_GRANT_TYPE,
                false,
            ),
        ] {
            assert_eq!(
                authorization_server_metadata_is_compatible(
                    &authorization_server_metadata(&[advertised]),
                    ISSUER,
                    required,
                ),
                compatible,
                "an issuer offering only {advertised} was misjudged for {required}"
            );
        }
        assert!(authorization_server_metadata_is_compatible(
            &authorization_server_metadata(&[
                CLIENT_CREDENTIALS_GRANT_TYPE,
                TOKEN_EXCHANGE_GRANT_TYPE
            ]),
            ISSUER,
            TOKEN_EXCHANGE_GRANT_TYPE,
        ));
    }

    #[test]
    fn authorization_metadata_etags_are_scoped_to_the_exact_announced_issuer() {
        assert!(authorization_metadata_source_matches(
            "https://issuer.example.org/tenant",
            "https://issuer.example.org/tenant"
        ));
        for changed in [
            "https://issuer.example.org/tenant/",
            "https://other.example.org/tenant",
        ] {
            assert!(!authorization_metadata_source_matches(
                "https://issuer.example.org/tenant",
                changed
            ));
        }
    }

    #[test]
    fn authorization_server_metadata_uses_the_rfc_8414_path_construction() {
        assert_eq!(
            metadata_endpoint(&Url::parse("https://issuer.example.org").expect("root issuer URL"))
                .expect("root metadata URL")
                .as_str(),
            "https://issuer.example.org/.well-known/oauth-authorization-server"
        );
        assert_eq!(
            metadata_endpoint(
                &Url::parse("https://issuer.example.org/tenant/one").expect("path issuer URL")
            )
            .expect("path metadata URL")
            .as_str(),
            "https://issuer.example.org/.well-known/oauth-authorization-server/tenant/one"
        );
    }

    #[tokio::test]
    async fn cached_public_metadata_revalidates_with_the_exact_strong_etag() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/metadata"))
            .and(header("if-none-match", "\"revision-1\""))
            .respond_with(ResponseTemplate::new(304).insert_header("etag", "\"revision-1\""))
            .with_priority(1)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/metadata"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "Application/JSON; Charset=UTF-8")
                    .insert_header("cache-control", "public, max-age=60")
                    .insert_header("etag", "\"revision-1\"")
                    .set_body_json(serde_json::json!({"value": "retained"})),
            )
            .with_priority(10)
            .expect(1)
            .mount(&server)
            .await;
        let fixture = signed_evidence();
        let client = client_for(&server.uri(), &fixture);
        let url = Url::parse(&format!("{}/metadata", server.uri())).expect("metadata URL");
        let first: PublicDocument<serde_json::Value> = client
            .public_json(
                url.clone(),
                JSON_MEDIA_TYPE,
                None,
                600,
                &FetchUrlPolicy::https_or_loopback(),
            )
            .await
            .expect("first metadata response");
        let second = client
            .public_json(
                url,
                JSON_MEDIA_TYPE,
                Some((&first.value, first.etag.as_ref(), first.cache_seconds)),
                600,
                &FetchUrlPolicy::https_or_loopback(),
            )
            .await
            .expect("conditional metadata response");
        assert_eq!(first.value, second.value);
        assert_eq!(second.cache_seconds, 60);
    }

    #[tokio::test]
    async fn public_metadata_refusals_preserve_the_http_status_without_values() {
        for status in [404_u16, 429, 503] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/metadata"))
                .respond_with(ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
            let fixture = signed_evidence();
            let client = client_for(&server.uri(), &fixture);
            let url = Url::parse(&format!("{}/metadata", server.uri())).expect("metadata URL");

            let result = client
                .public_json::<serde_json::Value>(
                    url,
                    JSON_MEDIA_TYPE,
                    None,
                    600,
                    &FetchUrlPolicy::https_or_loopback(),
                )
                .await;
            let Err(error) = result else {
                panic!("a metadata refusal was accepted as a document");
            };

            assert!(
                matches!(
                    error,
                    EvidenceClientError::Protocol {
                        status: observed,
                        code: None,
                        trace_id: None,
                        retry_after_seconds: None,
                    } if observed == status
                ),
                "metadata status {status} was not preserved value-free"
            );
        }
    }

    #[tokio::test]
    async fn public_metadata_redirects_are_not_followed() {
        let elsewhere = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", JSON_MEDIA_TYPE)
                    .set_body_json(serde_json::json!({"value": "attacker-selected"})),
            )
            .mount(&elsewhere)
            .await;
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/metadata"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/metadata", elsewhere.uri()).as_str()),
            )
            .mount(&server)
            .await;
        let fixture = signed_evidence();
        let client = client_for(&server.uri(), &fixture);
        let url = Url::parse(&format!("{}/metadata", server.uri())).expect("metadata URL");

        assert!(client
            .public_json::<serde_json::Value>(
                url,
                JSON_MEDIA_TYPE,
                None,
                600,
                &FetchUrlPolicy::https_or_loopback(),
            )
            .await
            .is_err());
        assert!(
            elsewhere
                .received_requests()
                .await
                .expect("the redirect target records requests")
                .is_empty(),
            "metadata fetch must not follow a redirect"
        );
    }
}

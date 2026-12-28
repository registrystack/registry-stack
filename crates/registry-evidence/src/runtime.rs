//! Complete authenticated Evidence evaluation and fail-closed release pipeline.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    path::Path,
    str,
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use chrono::{SubsecRound as _, Utc};
use http::HeaderMap;
use registry_adapter_engine::host_protocol::acceptable_attribution_value;
use registry_adapter_engine::route::EvidenceHttpDiagnostic;
use registry_platform_audit::{AuditDestination, AuditError, AuditProfile};
use registry_platform_authcommon::{DeclaredScope, FailedCheck, RefusalNote};
use registry_platform_crypto::{
    delivery_signature::DeliveryKeys, LocalJwkSigner, PrivateJwk, SigningProvider,
    TransitInitializationError, TransitSigner, TransitSignerConfig,
};
use registry_platform_httpsec::TraceId;
use registry_platform_oidc::{
    call_context::{
        refuse_unsupported_acting_for, CallContextVerificationError, CallContextVerifier,
        CallContextVerifierConfigError, VerifiedCallContext, TXN_TOKEN_HEADER,
    },
    ActorKind,
};
use registry_platform_sdjwt::SdJwtIssuanceInput;
use serde_json::{json, Map as JsonMap, Value};
use thiserror::Error;

use crate::{
    audit::{
        AuditAuthority, AuditDecision, AuditPhase, AuditSubject,
        AuthorityKind as AuditAuthorityKind, EvidenceAuditError, EvidenceAuditEvent,
        EvidenceAuditLog, EvidenceAuthorizationRefusalAuditEvent, EvidenceExecutionBounds,
        EvidencePublicCheckAuditEvent, EvidenceRequestBatchAuditDecision,
        EvidenceRequestBatchAuditEvent, EvidenceRequestBatchAuditItemGroup,
        EvidenceRequestBatchAuditOutcome, EvidenceRequestBatchAuditOutcomeKind,
        EvidenceRequestBatchAuditPhase, PublicCheckAuditDecision, ResponseProtection,
    },
    auth::{AuthenticatedContext, AuthenticationError, Authenticator},
    bundle::{observation_retention_floor, Bundle, DeploymentInputs, RuntimeDocument},
    config::{
        subject_binding_permits_response_format, AcquisitionConfig, AssuranceProfile,
        AuthorityKind, ConceptForm, RequirementConfig, RequirementKind, ResponseFormat,
        RuntimeConfig, RuntimeSignerConfig, SelectorField, SelectorInput, SubjectBindingMode,
        SubjectCardinality, ValueOrigin, MAXIMUM_HOLDER_BOUND_BATCH_SIZE,
    },
    contracts::definitions_contract_accepts,
    kernel::{EvidenceConstruction, EvidenceScope, KernelError, OfflineKernel, ValueProjection},
    model::{
        request_nonce_is_canonical, ChannelKind, EvidenceDefinition, EvidenceDefinitionAlternative,
        EvidenceDefinitionConcept, EvidenceDefinitionForm, EvidenceDefinitionListItemForm,
        EvidenceDefinitionSelector, EvidenceDefinitionSubject, EvidenceDefinitions,
        EvidenceRequest, EvidenceRequestBatch, EvidenceSelectorField, FlattenedJws, JwksDocument,
        LookupResult, RequestedSelector, RequestedSubject, SdJwtVcBatchEnvelope,
        SdJwtVcBatchEnvelopeType, SelectorValue, SubjectBinding, UnsignedEnvelopeType,
        UnsignedEnvelopeWarning, UnsignedEvidenceEnvelope, UnsignedIntegrityProtection,
        EVIDENCE_REQUEST_BATCH_MAX_ITEMS,
    },
    observability::SourceDiagnostics,
    pack_source::{PackSourceError, PackSourceExecutor, PackSourceFailure, SubjectInputsError},
    presented::{construction_channel, PresentedFacts},
    problem::{FailureProblem, PlainCode, ProblemCode, RefusalCode},
    public_check::{stored_code_matches, PublicCheckAnswer, PublicCheckRequest},
    rate_limit::{EvidenceRateLimiter, RateLimitConfig, RateLimitError},
    sdjwt_vc,
    secrets::{ProtectedSecret, SecretResolver},
    selector::{
        match_entitlement, resolve_public_check_subject, resolve_selectors,
        validate_entitlement_context, validate_subject_binding_key, AuthorizationError,
        MatchedEntitlement, ResolvedAuthorization, ResolvedSelectorValue, ResolvedSubject,
        ResolvedSubjectScope,
    },
    signing::{EvidenceSigner, EvidenceSigningError},
    status::{
        AllocationFields, CredentialMembers, CredentialStatus, EntryStatus, HolderDigestKeyRing,
        HolderKeyThumbprint, MappingRegistration, PseudonymKeyRing, PublicationReport, SourceRead,
        StatusError, StatusListPublisher, StatusSubject,
    },
    status_source_changes::SourceChangeIntake,
    EVIDENCE_DEFINITIONS_SCHEMA_V1, EVIDENCE_JWS_MEDIA_TYPE, EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
    EVIDENCE_REQUEST_BATCH_SCHEMA_V1, EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE,
    EVIDENCE_SD_JWT_VC_MEDIA_TYPE, EVIDENCE_UNSIGNED_ENVELOPE_SCHEMA_V1,
    EVIDENCE_UNSIGNED_MEDIA_TYPE, MAX_SD_JWT_VC_BATCH_RESPONSE_BYTES, SD_JWT_VC_BATCH_SCHEMA_V1,
};
use registry_evidence_verifier::model::{
    EvidenceRequestBatchResponse, EvidenceRequestBatchResponseItem,
    EvidenceRequestBatchResponseType,
};
use zeroize::Zeroizing;

const MAX_OPERATION_BYTES: usize = 128;
/// The requester a Source that requires access attribution is told about for
/// a public check: the route has no caller to name.
const PUBLIC_CHECK_REQUESTER: &str = "public-check";
const MAX_EVIDENCE_REQUEST_BATCH_RESPONSE_BYTES: usize = 1_048_576;

#[derive(Debug, Error)]
pub enum RuntimeInitializationError {
    #[error("the immutable Evidence bundle could not be loaded")]
    Bundle,
    #[error("the Evidence secret resolver could not initialize")]
    Secrets,
    #[error("the Evidence audit boundary could not initialize: {0}")]
    Audit(AuditInitializationFault),
    #[error("the Evidence signing boundary could not initialize: {0}")]
    Signing(SigningInitializationFault),
    #[error("an Evidence source plan could not initialize: {0}")]
    Source(crate::pack_source::SourceBindingError),
    /// A Source is on the wrong acquisition channel. The pointer names the
    /// definition member to repair and the cause is a closed text; neither
    /// carries a configured value.
    #[error("an Evidence source is on the wrong acquisition channel at {pointer}: {cause}")]
    ChannelSource {
        pointer: String,
        cause: &'static str,
    },
    #[error("the Evidence rate limiter could not initialize")]
    RateLimit,
    #[error("the Evidence access-token issuer TLS trust profile could not initialize")]
    IssuerTrust,
    /// The credential status configuration is refused at startup. The fault
    /// names the runtime-file member or the requirement, and a closed cause.
    #[error("the Evidence credential status configuration is refused: {0}")]
    CredentialStatus(crate::config::CredentialStatusStartupFault),
    /// The credential status database could not be reached or failed while
    /// the ledger opened. The cause is a closed text with no URL or host.
    #[error("the credential status database is unavailable: {0}")]
    CredentialStatusUnavailable(&'static str),
    #[error(transparent)]
    CallContext(#[from] CallContextInitializationFault),
    #[error(transparent)]
    Authentication(#[from] crate::auth::AuthenticationConfigurationError),
}

/// Keep document values, including key identifiers, out of startup diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum CallContextInitializationFault {
    #[error("cannot read the public key set referenced by runtime authentication.callContext.jwksSource.documentRef. Check the mount and file permissions")]
    Unavailable,
    #[error("invalid public key set at runtime authentication.callContext.jwksSource.documentRef. Supply Session's ES256 public keys as a JWKS document")]
    Invalid,
}

/// Why the audit boundary refused to initialize.
///
/// A mode an operator fixes with `chmod` and a second writer already holding
/// the destination lock are unrelated faults with unrelated remedies, so a
/// refusal of the audit file carries the writer's own rule and recovery step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditInitializationFault {
    /// The `audit` destination settings or the audit key version are out of
    /// range.
    Configuration,
    /// The audit hash key is missing, unreadable, or too weak.
    Secret,
    /// The audit boundary is unavailable for a reason other than the file.
    Storage,
    /// The writer refused the audit file, a companion, or its directory. The
    /// text is the writer's own rule and recovery step, or the operating
    /// system's error, and never the audit path, a record, or a secret.
    File(String),
}

impl fmt::Display for AuditInitializationFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration => {
                formatter.write_str("the audit destination configuration is out of range")
            }
            Self::Secret => formatter.write_str("the audit hash key is unusable"),
            Self::Storage => formatter.write_str("the audit destination is unavailable"),
            Self::File(description) => formatter.write_str(description),
        }
    }
}

impl From<&EvidenceAuditError> for AuditInitializationFault {
    fn from(error: &EvidenceAuditError) -> Self {
        match error {
            EvidenceAuditError::Configuration => Self::Configuration,
            // Only stopped local inspection reports `NoOperation`; startup
            // never does, so it joins the storage class.
            EvidenceAuditError::InvalidEvent
            | EvidenceAuditError::Unavailable(_)
            | EvidenceAuditError::NoOperation
            | EvidenceAuditError::RequestBatchOperation => Self::Storage,
            EvidenceAuditError::Audit(audit) => match audit {
                AuditError::EmptyEnvVarName
                | AuditError::EnvVarUnavailable { .. }
                | AuditError::EnvVarNotUnicode { .. }
                | AuditError::EmptySecret { .. }
                | AuditError::WeakSecret { .. } => Self::Secret,
                _ => Self::File(audit.operator_description()),
            },
        }
    }
}

/// Why the signing boundary refused to initialize.
///
/// A socket that is not there, a key version Transit has retired, and a key
/// that is not the one the bundle governs are unrelated faults with unrelated
/// remedies: a proxy to restart, a `keyVersion` to change, or a bundle to
/// publish. They are reported separately so the operator does not have to
/// guess. No cause carries a path, a provider response, or key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningInitializationFault {
    /// The `local-jwk` signing secret is missing, unreadable, or not a usable
    /// private JWK.
    LocalKey,
    /// The runtime `transit` signer binding is out of range.
    TransitConfiguration,
    /// The Transit provider refused, for the reason it named.
    Transit(TransitInitializationError),
    /// The signing key is not the bundle's governed active public JWK.
    GovernedKey,
    /// The signing key did not produce a verifying signature.
    SelfTest,
    /// The published key set could not be assembled from the bundle's keys.
    KeySet,
    /// The signing certificate chain could not be bound to the signer.
    CertificateChain,
    /// The leaf of the signing certificate chain certifies a different key.
    CertificateKey,
    /// A certificate in the signing chain is expired or not yet valid.
    CertificateNotValid,
    /// The signing certificate chain is longer than the chain policy allows.
    CertificateChainTooLong,
}

impl SigningInitializationFault {
    /// The value-free cause, for the operator message this fault appears in.
    pub fn cause(self) -> &'static str {
        match self {
            Self::LocalKey => {
                "the local-jwk signing secret is missing, unreadable, or not a private JWK"
            }
            Self::TransitConfiguration => "the transit signer configuration is invalid",
            Self::Transit(fault) => match fault {
                TransitInitializationError::Client => {
                    "the Transit client could not be built for unixSocketPath"
                }
                TransitInitializationError::Unavailable => {
                    "the Transit provider did not answer on the configured Unix socket (missing socket, refused connection, or timeout)"
                }
                TransitInitializationError::Refused => {
                    "the Transit provider refused the key metadata read (check the proxy token policy, mount, and keyName)"
                }
                TransitInitializationError::ProviderFailed => {
                    "the Transit provider failed the key metadata read with a server error (for example, sealed or without an active backend)"
                }
                TransitInitializationError::InvalidResponse => {
                    "the Transit provider response is malformed or too large"
                }
                TransitInitializationError::Custody => {
                    "the Transit key is not a non-derived, non-exportable ecdsa-p256 signing key without plaintext backup"
                }
                TransitInitializationError::KeyVersionNotCreated => {
                    "the runtime keyVersion is above the Transit key's latest_version"
                }
                TransitInitializationError::KeyVersionRetired => {
                    "the runtime keyVersion is below the Transit key's min_encryption_version and can no longer sign"
                }
                TransitInitializationError::PublicKeyMismatch => {
                    "the Transit public key for the runtime keyVersion is missing or is not the bundle's governed active public JWK"
                }
                TransitInitializationError::SelfTest => {
                    "the Transit sign-and-verify self-test failed"
                }
                _ => "the Transit provider refused initialization",
            },
            Self::GovernedKey => "the signing key is not the bundle's governed active public JWK",
            Self::SelfTest => "the signing key failed its sign-and-verify self-test",
            Self::KeySet => {
                "the published signing key set could not be assembled from the bundle's keys"
            }
            Self::CertificateChain => "the signing certificate chain could not be parsed",
            Self::CertificateKey => {
                "the signing certificate leaf does not certify the active signing key"
            }
            Self::CertificateNotValid => {
                "a certificate in the signing certificate chain is not valid at startup"
            }
            Self::CertificateChainTooLong => {
                "the signing certificate chain is longer than the chain policy allows"
            }
        }
    }
}

impl fmt::Display for SigningInitializationFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.cause())
    }
}

impl From<&EvidenceSigningError> for SigningInitializationFault {
    fn from(error: &EvidenceSigningError) -> Self {
        match error {
            EvidenceSigningError::Provider(_) | EvidenceSigningError::SelfTest => Self::SelfTest,
            EvidenceSigningError::CertificateChain => Self::CertificateChain,
            EvidenceSigningError::CertificateKey => Self::CertificateKey,
            EvidenceSigningError::CertificateNotValid => Self::CertificateNotValid,
            EvidenceSigningError::CertificateChainTooLong => Self::CertificateChainTooLong,
            _ => Self::GovernedKey,
        }
    }
}

/// Deployment secret material, resolved and validated exactly as service
/// startup validates it.
pub struct ValidatedSecretMaterial {
    pub audit_secret: ProtectedSecret,
    pub subject_binding_secret: ProtectedSecret,
    pub signer: EvidenceSigner,
    pub jwks: JwksDocument,
    /// The resolved credential status key rings, when the runtime file has
    /// a `credentialStatus` block.
    pub status_keys: Option<(PseudonymKeyRing, HolderDigestKeyRing)>,
    /// The resolved Standard Webhooks keys of each credential status hook
    /// source, by publisher. Empty when none is configured.
    pub hook_keys: Vec<(registry_platform_yaml::ExternalId, DeliveryKeys)>,
}

/// Secret-derived material needed to prepare an independent verification
/// context. Unlike complete startup validation, this boundary never resolves
/// the audit key or opens audit storage.
pub struct ValidatedVerificationMaterial {
    pub subject_binding_secret: ProtectedSecret,
    pub signer: EvidenceSigner,
    pub jwks: JwksDocument,
}

/// Resolve and validate the audit, subject-binding, and signing secret
/// material a bundle names, with no side effects: nothing is written and no
/// audit destination is opened. Startup builds its runtime state from the returned
/// material, and `check --require-runtime-dependencies` runs the same
/// validation on the target host so a deployment whose mounted secrets the
/// server would refuse fails that check instead of first start. The offline
/// `check` reads no secret material. Source credentials are deliberately not
/// resolved here: readiness owns them.
pub async fn validate_secret_material(
    bundle: &Bundle,
    runtime: &RuntimeConfig,
    secrets: &SecretResolver,
) -> Result<ValidatedSecretMaterial, RuntimeInitializationError> {
    let audit_secret = secrets
        .resolve(bundle.config.audit.key.hash_key_ref.as_str())
        .map_err(|_| RuntimeInitializationError::Audit(AuditInitializationFault::Secret))?;
    AuditProfile::production_from_secret_bytes(Zeroizing::new(
        audit_secret.expose_secret().to_vec(),
    ))
    .map_err(|_| RuntimeInitializationError::Audit(AuditInitializationFault::Secret))?;

    let verification = validate_verification_material(bundle, &runtime.signer, secrets).await?;
    if audit_secret.expose_secret() == verification.subject_binding_secret.expose_secret() {
        return Err(RuntimeInitializationError::Secrets);
    }
    let status_keys = runtime
        .credential_status
        .as_ref()
        .map(|status| {
            status.resolve_key_rings(
                secrets,
                audit_secret.expose_secret(),
                verification.subject_binding_secret.expose_secret(),
            )
        })
        .transpose()
        .map_err(RuntimeInitializationError::CredentialStatus)?;
    let hook_keys = runtime
        .credential_status
        .as_ref()
        .map(|status| status.resolve_hook_keys(secrets))
        .transpose()
        .map_err(RuntimeInitializationError::CredentialStatus)?
        .unwrap_or_default();

    Ok(ValidatedSecretMaterial {
        audit_secret,
        subject_binding_secret: verification.subject_binding_secret,
        signer: verification.signer,
        jwks: verification.jwks,
        status_keys,
        hook_keys,
    })
}

/// Resolve and validate only the binding and signing material required to
/// create a pre-response verification context. This deliberately excludes
/// source credentials and the audit boundary.
pub async fn validate_verification_material(
    bundle: &Bundle,
    signer_config: &RuntimeSignerConfig,
    secrets: &SecretResolver,
) -> Result<ValidatedVerificationMaterial, RuntimeInitializationError> {
    let subject_binding_secret = secrets
        .resolve(bundle.config.subject_binding.secret_ref.as_str())
        .map_err(|_| RuntimeInitializationError::Secrets)?;
    validate_subject_binding_key(
        subject_binding_secret.expose_secret(),
        bundle.config.subject_binding.key_version.get(),
        &bundle.config.service.trust_domain,
    )
    .map_err(|_| RuntimeInitializationError::Secrets)?;

    let provider: Arc<dyn SigningProvider> = match signer_config {
        RuntimeSignerConfig::LocalJwk { private_key_ref } => {
            let local_key =
                || RuntimeInitializationError::Signing(SigningInitializationFault::LocalKey);
            let signing_secret = secrets
                .resolve(private_key_ref.as_str())
                .map_err(|_| local_key())?;
            let signing_json =
                str::from_utf8(signing_secret.expose_secret()).map_err(|_| local_key())?;
            let private_jwk = PrivateJwk::parse(signing_json).map_err(|_| local_key())?;
            Arc::new(LocalJwkSigner::new(private_jwk).map_err(|_| local_key())?)
        }
        RuntimeSignerConfig::Transit {
            unix_socket_path,
            mount,
            key_name,
            key_version,
            attempt_timeout_milliseconds,
        } => {
            let config = TransitSignerConfig::new(
                unix_socket_path,
                mount,
                key_name,
                key_version.get(),
                bundle.active_public_jwk.clone(),
                Duration::from_millis(attempt_timeout_milliseconds.get()),
            )
            .map_err(|_| {
                RuntimeInitializationError::Signing(
                    SigningInitializationFault::TransitConfiguration,
                )
            })?;
            Arc::new(TransitSigner::initialize(config).await.map_err(|fault| {
                RuntimeInitializationError::Signing(SigningInitializationFault::Transit(fault))
            })?)
        }
    };
    let signer = EvidenceSigner::initialize_governed(provider, &bundle.active_public_jwk)
        .await
        .map_err(|error| RuntimeInitializationError::Signing((&error).into()))?;
    // The certificate identity belongs to the active key the bundle governs.
    // Its chain is bound only after the signer proved it holds that key.
    let signer = match &bundle.certificate_chain {
        Some(chain) => signer
            .with_certificate_chain(chain.clone(), Utc::now().timestamp())
            .map_err(|error| RuntimeInitializationError::Signing((&error).into()))?,
        None => signer,
    };
    let jwks = crate::signing::jwks_document_with_certificate_chain(
        signer.public_jwk(),
        signer.certificate_chain(),
        bundle.published_public_jwks.values().cloned(),
        bundle.config.signing.revoked_key_ids.clone(),
    )
    .map_err(|_| RuntimeInitializationError::Signing(SigningInitializationFault::KeySet))?;

    Ok(ValidatedVerificationMaterial {
        subject_binding_secret,
        signer,
        jwks,
    })
}

/// One safe failure classification for the public HTTP boundary.
#[derive(Clone, PartialEq, Eq)]
pub struct RuntimeFailure {
    pub(crate) kind: FailureProblem,
    category: &'static str,
    pub(crate) declared_scope: Option<DeclaredScope>,
}

impl RuntimeFailure {
    pub fn problem(&self) -> ProblemCode {
        self.kind.code()
    }

    pub fn category(&self) -> &'static str {
        self.category
    }

    /// The check a refusal failed, for the operator's count and log line. It is
    /// written to no response.
    pub fn check(&self) -> Option<FailedCheck> {
        self.kind.note().map(|note| note.check)
    }
}

impl std::fmt::Debug for RuntimeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuntimeFailure")
            .field("problem", &self.problem())
            .field("category", &self.category)
            .field("check", &self.check().map(FailedCheck::as_str))
            .finish()
    }
}

impl std::fmt::Display for RuntimeFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the Evidence operation did not complete")
    }
}

impl std::error::Error for RuntimeFailure {}

/// One released response: the exact final immutable bytes that were serialized
/// before the durable disclosure-release audit event, plus their exact media
/// type. The HTTP boundary returns these bytes unchanged.
pub struct ReleasedEvidence {
    format: ResponseFormat,
    media_type: &'static str,
    bytes: Vec<u8>,
}

impl ReleasedEvidence {
    pub fn format(&self) -> ResponseFormat {
        self.format
    }

    pub fn media_type(&self) -> &'static str {
        self.media_type
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl std::fmt::Debug for ReleasedEvidence {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReleasedEvidence")
            .field("format", &self.format)
            .field("media_type", &self.media_type)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

/// A value-free operator diagnosis over a captured extract's publication metadata.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SourceFreshnessIssue {
    Stale,
    Future,
    Unavailable,
}

impl SourceFreshnessIssue {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Stale => "the mounted extract is older than this source allows",
            Self::Future => "the mounted extract is dated after the evaluation time beyond the allowed clock skew",
            Self::Unavailable => "the mounted extract metadata or reviewed statement is unavailable",
        }
    }
}

/// All runtime state is derived from one captured immutable package.
pub struct EvidenceRuntime {
    posture: registry_platform_config::PostureReport,
    kernel: OfflineKernel,
    runtime_config: RuntimeConfig,
    authenticator: Arc<dyn RuntimeAuthenticator>,
    call_context: Option<CallContextVerifier>,
    sources: BTreeMap<String, PackSourceExecutor>,
    audit: Arc<EvidenceAuditLog>,
    signer: EvidenceSigner,
    jwks: JwksDocument,
    subject_binding_secret: ProtectedSecret,
    rate_limiter: Arc<EvidenceRateLimiter>,
    source_diagnostics: Arc<SourceDiagnostics>,
    /// The status list publisher, attached by the startup that opens the
    /// status ledger. The public list route and the credential status
    /// readiness member exist only when it is attached.
    status_lists: Option<Arc<StatusListPublisher>>,
    /// The open credential status ledger, present when the runtime file has
    /// a `credentialStatus` block and a requirement declares status.
    credential_status: Option<Arc<CredentialStatus>>,
    /// How long the status ledger keeps a source observation, present when
    /// the runtime file has a `credentialStatus` block.
    observation_retention: Option<Duration>,
    /// The source-change intake, present when the ledger is open and the
    /// runtime file names a hook source. The intake route exists only then.
    source_changes: Option<Arc<SourceChangeIntake>>,
}

#[async_trait]
pub(crate) trait RuntimeAuthenticator: Send + Sync {
    async fn authenticate(
        &self,
        access_token: &str,
    ) -> Result<AuthenticatedContext, AuthenticationError>;

    async fn probe_key_source(&self);

    async fn announce_key_source(&self);

    async fn key_source_ready(&self) -> bool;

    /// What a scope refusal may say about the deployment, when it has a scope
    /// gate.
    fn declared_scope(&self) -> Option<DeclaredScope> {
        None
    }
}

#[async_trait]
impl RuntimeAuthenticator for Authenticator {
    async fn authenticate(
        &self,
        access_token: &str,
    ) -> Result<AuthenticatedContext, AuthenticationError> {
        Authenticator::authenticate(self, access_token).await
    }

    async fn probe_key_source(&self) {
        Authenticator::probe_key_source(self).await;
    }

    async fn announce_key_source(&self) {
        Authenticator::announce_key_source(self).await;
    }

    fn declared_scope(&self) -> Option<DeclaredScope> {
        Authenticator::declared_scope(self)
    }

    async fn key_source_ready(&self) -> bool {
        Authenticator::key_source_ready(self).await
    }
}

impl std::fmt::Debug for EvidenceRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EvidenceRuntime")
            .field("package_digest", &self.kernel.bundle().package_digest())
            .field("source_count", &self.sources.len())
            .field("signing_key_id", &self.signer.key_id())
            .finish_non_exhaustive()
    }
}

/// Refuse a Source on the wrong acquisition channel, naming the definition
/// member to repair.
pub(crate) fn refuse_misassigned_channel_sources(
    bundle: &Bundle,
) -> Result<(), RuntimeInitializationError> {
    match crate::pack_source::channel_source_refusals(bundle)
        .into_iter()
        .next()
    {
        Some(refusal) => Err(RuntimeInitializationError::ChannelSource {
            pointer: refusal.pointer,
            cause: refusal.cause,
        }),
        None => Ok(()),
    }
}

/// Compile every governed source against the runtime document that binds it.
fn build_sources(
    bundle: &Bundle,
    runtime_document: &RuntimeDocument,
    secrets: &Arc<SecretResolver>,
    diagnostics: &Arc<SourceDiagnostics>,
) -> Result<BTreeMap<String, PackSourceExecutor>, RuntimeInitializationError> {
    refuse_misassigned_channel_sources(bundle)?;
    let mut sources = crate::pack_source::build_sources(bundle, runtime_document, secrets)
        .map_err(RuntimeInitializationError::Source)?;
    for (id, source) in &mut sources {
        source.observe(diagnostics.observer(id));
    }
    Ok(sources)
}

/// The private certificate authorities the runtime binds to the access-token
/// issuer's `tlsTrustProfile`, empty when the bundle names none. A named
/// profile that does not resolve, whether unbound, bound to no captured
/// certificate bundle, or bound where system roots are off, refuses, so the
/// issuer is never silently left on the system roots alone.
fn issuer_trust_roots(
    bundle: &Bundle,
    runtime_document: &RuntimeDocument,
) -> Result<BTreeMap<String, Vec<reqwest::Certificate>>, RuntimeInitializationError> {
    bundle
        .config
        .authentication
        .oidc
        .issuers
        .iter()
        .filter_map(|(id, entry)| {
            entry
                .tls_trust_profile
                .as_deref()
                .map(|profile| (id, profile))
        })
        .map(|(id, profile)| {
            let roots = crate::source::trust_profile_roots(
                profile,
                &runtime_document.config.outbound_tls,
                &runtime_document.ca_bundles,
            )
            .ok_or(RuntimeInitializationError::IssuerTrust)?;
            Ok((id.as_str().to_owned(), roots))
        })
        .collect()
}

/// Build the per-principal rate limiter the bundle declares.
fn rate_limiter(bundle: &Bundle) -> Result<EvidenceRateLimiter, RuntimeInitializationError> {
    let configured_limits = &bundle.config.rate_limits;
    EvidenceRateLimiter::new(RateLimitConfig {
        requests_per_principal_per_minute: configured_limits
            .requests_per_principal_per_minute
            .get(),
        burst_per_principal: configured_limits.burst_per_principal.get(),
        failed_selector_attempts_per_principal_authority_per_minute: configured_limits
            .failed_selector_attempts_per_principal_authority_per_minute
            .get(),
    })
    .map_err(|_| RuntimeInitializationError::RateLimit)
}

pub(crate) fn runtime_authenticator(
    config: &crate::config::AuthenticationConfig,
    issuer_roots: BTreeMap<String, Vec<reqwest::Certificate>>,
    posture: registry_platform_config::Posture,
) -> Result<Authenticator, RuntimeInitializationError> {
    let peer_policy = match posture {
        registry_platform_config::Posture::Production => {
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer
        }
        registry_platform_config::Posture::Development => {
            registry_platform_httputil::PeerPolicy::AcceptDevelopmentPeer
        }
    };
    Ok(Authenticator::from_config(config, issuer_roots)?.with_peer_policy(peer_policy))
}

/// Everything startup builds from one captured deployment, with whatever its
/// audit step produced.
struct Startup<A> {
    kernel: OfflineKernel,
    runtime_config: RuntimeConfig,
    authenticator: Arc<dyn RuntimeAuthenticator>,
    call_context: Option<CallContextVerifier>,
    sources: BTreeMap<String, PackSourceExecutor>,
    audit: A,
    material: ValidatedSecretMaterial,
    rate_limiter: EvidenceRateLimiter,
    source_diagnostics: Arc<SourceDiagnostics>,
    secrets: Arc<SecretResolver>,
    development: Option<registry_platform_config::DevelopmentWitness>,
}

/// The one startup sequence, shared by `serve` and by the dependency check
/// beside a running writer, so the two cannot drift apart. They differ only in
/// `audit_step`: `serve` opens the destination as its single writer, the lock-free
/// check proves it without the writer lock. The step receives the configured
/// destination, validated hash key, and hash key version.
async fn assemble<A>(
    deployment: DeploymentInputs,
    authenticator_override: Option<Arc<dyn RuntimeAuthenticator>>,
    audit_step: impl AsyncFnOnce(
        AuditDestination,
        Vec<u8>,
        u32,
    ) -> Result<A, RuntimeInitializationError>,
) -> Result<Startup<A>, RuntimeInitializationError> {
    let (bundle, runtime_document) = deployment.into_parts();
    let runtime_config = runtime_document.config.clone();
    let bundle = Arc::new(bundle);
    let kernel = OfflineKernel::compile(Arc::clone(&bundle))
        .map_err(|_| RuntimeInitializationError::Bundle)?;

    let secrets = Arc::new(
        runtime_config
            .secret_providers
            .resolver(runtime_document.development.as_ref())
            .map_err(|_| RuntimeInitializationError::Secrets)?,
    );

    let mut material = validate_secret_material(&bundle, &runtime_config, &secrets).await?;
    let call_context = runtime_config
        .authentication
        .as_ref()
        .map(|auth| CallContextVerifier::from_config(&auth.call_context, &secrets))
        .transpose()
        .map_err(|error| match error {
            CallContextVerifierConfigError::DocumentUnavailable => {
                CallContextInitializationFault::Unavailable
            }
            _ => CallContextInitializationFault::Invalid,
        })?;
    let destination = runtime_config
        .audit
        .destination()
        .map_err(|_| RuntimeInitializationError::Audit(AuditInitializationFault::Configuration))?;
    let audit = audit_step(
        destination,
        material.audit_secret.expose_secret().to_vec(),
        bundle.config.audit.hash_key_version.get(),
    )
    .await?;

    let source_diagnostics = Arc::new(
        SourceDiagnostics::new(bundle.config.sources.iter().map(|(source_id, _)| source_id))
            .with_build(bundle.package_digest(), bundle.authority_revision()),
    );
    material.signer.observe(source_diagnostics.signer());
    let sources = build_sources(&bundle, &runtime_document, &secrets, &source_diagnostics)?;

    let rate_limiter = rate_limiter(&bundle)?;

    let authenticator = match authenticator_override {
        Some(authenticator) => authenticator,
        None => Arc::new(runtime_authenticator(
            &bundle.config.authentication,
            issuer_trust_roots(&bundle, &runtime_document)?,
            runtime_document.posture.posture(),
        )?),
    };

    Ok(Startup {
        kernel,
        runtime_config,
        authenticator,
        call_context,
        sources,
        audit,
        material,
        rate_limiter,
        source_diagnostics,
        secrets,
        development: runtime_document.development,
    })
}

/// Open the credential status ledger when the runtime file has a
/// `credentialStatus` block and a requirement declares status. A block with
/// no declaring requirement opens nothing, and no deployment without the
/// block touches a database.
async fn open_credential_status<A>(
    startup: &mut Startup<A>,
) -> Result<Option<Arc<CredentialStatus>>, RuntimeInitializationError> {
    let Some(config) = &startup.runtime_config.credential_status else {
        return Ok(None);
    };
    let bundle = startup.kernel.bundle();
    if !bundle
        .config
        .requirements
        .iter()
        .any(|requirement| requirement.credential_status.is_some())
    {
        return Ok(None);
    }
    let (pseudonym_keys, holder_digest_keys) = startup
        .material
        .status_keys
        .take()
        .ok_or(RuntimeInitializationError::Secrets)?;
    CredentialStatus::open(
        config,
        &bundle.config.service.provider_id,
        pseudonym_keys,
        holder_digest_keys,
        &startup.secrets,
        startup.development.as_ref(),
    )
    .await
    .map(|status| {
        if let Some(warning) = status.unheld_pseudonym_keys_warning() {
            tracing::warn!("{warning}");
        }
        Some(Arc::new(status))
    })
    .map_err(|error| {
        if error.is_dependency() {
            RuntimeInitializationError::CredentialStatusUnavailable(error.unavailable_cause())
        } else {
            RuntimeInitializationError::CredentialStatus(status_refusal(&error))
        }
    })
}

/// Register the bundle's source-change mapping version with the ledger when
/// the ledger is open and any requirement maps source changes, which also
/// starts each such requirement's staleness clock, so a deployment whose
/// reconciliation never runs goes stale. Then build the source-change intake
/// when the runtime file names a hook source. A superseded registration
/// still starts: the ledger refuses every hook this process presents until
/// it restarts on the current bundle.
async fn open_source_changes<A>(
    startup: &mut Startup<A>,
    credential_status: Option<&Arc<CredentialStatus>>,
) -> Result<Option<Arc<SourceChangeIntake>>, RuntimeInitializationError> {
    let hook_keys = std::mem::take(&mut startup.material.hook_keys);
    let Some(status) = credential_status else {
        return Ok(None);
    };
    let bundle = &startup.kernel.bundle().config;
    let mapped = crate::status_source_changes::mapped_requirements(bundle);
    if let Some(version) = crate::status_source_changes::bundle_mapping_version(bundle) {
        let registration = status
            .ledger()
            .register_mapping_version(status.reserved(), version, &mapped)
            .await
            .map_err(|error| {
                RuntimeInitializationError::CredentialStatusUnavailable(error.unavailable_cause())
            })?;
        if let MappingRegistration::Superseded { highest } = registration {
            tracing::warn!(
                mapping_version = version.get(),
                highest_mapping_version = highest.get(),
                "a newer source-change mapping version is registered; this process applies no source change until it restarts on the current bundle"
            );
        }
    }
    if hook_keys.is_empty() {
        return Ok(None);
    }
    Ok(Some(Arc::new(SourceChangeIntake::new(bundle, hook_keys))))
}

/// A status ledger refusal that lies with the configuration: the member it
/// concerns and its closed cause.
fn status_refusal(error: &StatusError) -> crate::config::CredentialStatusStartupFault {
    use crate::config::CredentialStatusStartupFault as Fault;
    match error {
        StatusError::Configuration(cause) => Fault::database(cause),
        StatusError::SchemaVersion => {
            Fault::database("the status ledger schema has migrations this build does not know")
        }
        StatusError::PseudonymKeyNotCurrent { .. } => Fault::key(
            "/credentialStatus/pseudonymKeys/current/version",
            "the status ledger was already used with a pseudonym key of a higher version",
        ),
        _ => Fault::database("the status ledger could not be opened"),
    }
}

/// The first dependency an explicit deployment check found unavailable. It
/// names the part and the source identifier, never an address, a secret
/// reference or a provider answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnavailableDependency {
    /// The key set of an access-token issuer.
    TokenIssuerKeys,
    /// The audit destination.
    Audit,
    /// The subject-binding secret.
    SubjectBindingKey,
    /// The signing key.
    Signer,
    /// The credential, or the token exchange, of one source connection.
    SourceCredential(String),
    /// The data extract of one source.
    SourceExtract(String),
    /// Any other part of one source's connection.
    SourceConnection(String),
}

/// The readiness proof both readiness and the lock-free dependency check make
/// beyond the audit sink: the subject-binding key, the signer, and every
/// source's credentials.
async fn check_dependencies(
    bundle: &Bundle,
    subject_binding_secret: &ProtectedSecret,
    signer: &EvidenceSigner,
    sources: &BTreeMap<String, PackSourceExecutor>,
) -> Result<(), UnavailableDependency> {
    validate_subject_binding_key(
        subject_binding_secret.expose_secret(),
        bundle.config.subject_binding.key_version.get(),
        &bundle.config.service.trust_domain,
    )
    // new-code: allow(discarded-cause): the variant names the key, and the cause is about a secret
    .map_err(|_| UnavailableDependency::SubjectBindingKey)?;
    if !signer.ensure_ready().await {
        return Err(UnavailableDependency::Signer);
    }
    for (id, source) in sources {
        source
            .credentials_ready()
            .await
            .map_err(|error| match error {
                PackSourceError::Credential => UnavailableDependency::SourceCredential(id.clone()),
                PackSourceError::ExtractUnavailable | PackSourceError::ExtractStale => {
                    UnavailableDependency::SourceExtract(id.clone())
                }
                _ => UnavailableDependency::SourceConnection(id.clone()),
            })?;
    }
    Ok(())
}

impl EvidenceRuntime {
    /// Capture and initialize the complete Version 1 deployment at one revision.
    pub async fn initialize(
        runtime_path: &Path,
        declared: registry_platform_config::DeclaredPosture,
    ) -> Result<Self, RuntimeInitializationError> {
        let deployment = DeploymentInputs::load(runtime_path, declared)
            .map_err(|_| RuntimeInitializationError::Bundle)?;
        Self::initialize_internal(deployment, None).await
    }

    /// Initialize the deployment a caller has already captured. Nothing is
    /// read from the runtime pathname again, so a proof the caller made about
    /// these inputs holds for the runtime this constructs.
    pub async fn initialize_from(
        deployment: DeploymentInputs,
    ) -> Result<Self, RuntimeInitializationError> {
        Self::initialize_internal(deployment, None).await
    }

    #[cfg(test)]
    pub(crate) async fn authenticate_test_caller(
        &self,
        token: &str,
    ) -> Result<AuthenticatedContext, AuthenticationError> {
        self.authenticator.authenticate(token).await
    }

    #[cfg(test)]
    pub(crate) async fn initialize_with_authenticator(
        runtime_path: &Path,
        authenticator: Authenticator,
    ) -> Result<Self, RuntimeInitializationError> {
        let deployment = DeploymentInputs::load(
            runtime_path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .map_err(|_| RuntimeInitializationError::Bundle)?;
        Self::initialize_from_with_authenticator(deployment, authenticator).await
    }

    #[cfg(test)]
    pub(crate) async fn initialize_from_with_authenticator(
        deployment: DeploymentInputs,
        authenticator: Authenticator,
    ) -> Result<Self, RuntimeInitializationError> {
        Self::initialize_internal(deployment, Some(Arc::new(authenticator))).await
    }

    #[cfg(test)]
    pub(crate) async fn initialize_with_runtime_authenticator(
        runtime_path: &Path,
        authenticator: Arc<dyn RuntimeAuthenticator>,
    ) -> Result<Self, RuntimeInitializationError> {
        let deployment = DeploymentInputs::load(
            runtime_path,
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Development,
                source: registry_platform_config::PostureSource::Flag,
            },
        )
        .map_err(|_| RuntimeInitializationError::Bundle)?;
        Self::initialize_internal(deployment, Some(authenticator)).await
    }

    async fn initialize_internal(
        deployment: DeploymentInputs,
        authenticator_override: Option<Arc<dyn RuntimeAuthenticator>>,
    ) -> Result<Self, RuntimeInitializationError> {
        let posture = deployment.runtime().posture.clone();
        let value = posture.posture();
        let mut startup = assemble(
            deployment,
            authenticator_override,
            async move |destination, secret, key_version| {
                EvidenceAuditLog::initialize(destination, secret, key_version, value)
                    .await
                    .map_err(|error| RuntimeInitializationError::Audit((&error).into()))
            },
        )
        .await?;
        // Loading the deployment already refused a retention below the floor.
        let observation_retention = startup
            .runtime_config
            .credential_status
            .as_ref()
            .map(|status| {
                status.observation_retention(observation_retention_floor(startup.kernel.bundle()))
            })
            .transpose()
            .map_err(|_| RuntimeInitializationError::Bundle)?;
        let credential_status = open_credential_status(&mut startup).await?;
        let source_changes = open_source_changes(&mut startup, credential_status.as_ref()).await?;
        let status_lists = credential_status
            .as_ref()
            .map(|status| Arc::clone(status.publisher()));
        Ok(Self {
            posture,
            kernel: startup.kernel,
            runtime_config: startup.runtime_config,
            authenticator: startup.authenticator,
            call_context: startup.call_context,
            sources: startup.sources,
            audit: Arc::new(startup.audit),
            signer: startup.material.signer,
            jwks: startup.material.jwks,
            subject_binding_secret: startup.material.subject_binding_secret,
            rate_limiter: Arc::new(startup.rate_limiter),
            source_diagnostics: startup.source_diagnostics,
            status_lists,
            credential_status,
            observation_retention,
            source_changes,
        })
    }

    /// The open credential status ledger, if this deployment issues status.
    pub fn credential_status(&self) -> Option<&Arc<CredentialStatus>> {
        self.credential_status.as_ref()
    }

    /// The source-change intake, if this deployment accepts signed source
    /// changes.
    pub fn source_change_intake(&self) -> Option<&Arc<SourceChangeIntake>> {
        self.source_changes.as_ref()
    }

    /// Attach a status list publisher with no ledger behind this runtime.
    /// Startup sets the publisher of the ledger it opens itself.
    pub fn attach_status_lists(&mut self, publisher: Arc<StatusListPublisher>) {
        self.status_lists = Some(publisher);
    }

    /// The audit log every record of this runtime is written through.
    pub(crate) fn audit(&self) -> &EvidenceAuditLog {
        &self.audit
    }

    /// The attached status list publisher, if any.
    pub fn status_lists(&self) -> Option<&Arc<StatusListPublisher>> {
        self.status_lists.as_ref()
    }

    /// Publish every status list once, signed with this runtime's active
    /// key. `None` when no publisher is attached.
    pub async fn publish_status_lists(
        &self,
        now: chrono::DateTime<Utc>,
    ) -> Option<Result<PublicationReport, StatusError>> {
        let publisher = self.status_lists.as_ref()?;
        Some(publisher.publish_all(&self.signer, now).await)
    }

    /// Run the status list publication task until `shutdown` completes.
    /// Returns at once when no publisher is attached.
    pub async fn run_status_list_publication<F>(&self, shutdown: F)
    where
        F: std::future::Future<Output = ()>,
    {
        if let Some(publisher) = &self.status_lists {
            publisher.run(&self.signer, shutdown).await;
        }
    }

    /// Run the status ledger's retention task until `shutdown` completes.
    /// Returns at once when this deployment opened no ledger.
    pub async fn run_status_retention<F>(&self, shutdown: F)
    where
        F: std::future::Future<Output = ()>,
    {
        if let (Some(status), Some(retention)) =
            (&self.credential_status, self.observation_retention)
        {
            status.run_retention(retention, shutdown).await;
        }
    }

    pub fn bundle(&self) -> &Bundle {
        self.kernel.bundle()
    }

    pub fn posture(&self) -> &registry_platform_config::PostureReport {
        &self.posture
    }

    pub fn runtime_config(&self) -> &RuntimeConfig {
        &self.runtime_config
    }

    fn source_execution_bounds(&self) -> EvidenceExecutionBounds {
        let bounds = self.runtime_config.source_acquisition;
        EvidenceExecutionBounds {
            maximum_data_operations: bounds.maximum_data_operations,
            deadline_milliseconds: bounds.deadline_milliseconds,
            maximum_response_bytes: bounds.maximum_response_bytes,
        }
    }

    /// Test-only, value-free diagnosis of each compiled source credential.
    /// Production readiness remains the aggregate boolean contract.
    #[cfg(test)]
    pub(crate) async fn source_credential_readiness(
        &self,
    ) -> BTreeMap<String, Result<(), PackSourceError>> {
        let mut readiness = BTreeMap::new();
        for (source_id, source) in &self.sources {
            readiness.insert(source_id.clone(), source.credentials_ready().await);
        }
        readiness
    }

    pub fn jwks(&self) -> &JwksDocument {
        &self.jwks
    }

    /// The rate limiter whose tracked-key count backs the
    /// `evidence_rate_limiter_tracked_keys` gauge on the metrics listener.
    ///
    /// Returned as a shared handle, independent of this runtime's own
    /// lifetime, so the metrics listener can hold it and sample it fresh on
    /// every scrape.
    pub(crate) fn rate_limiter(&self) -> Arc<EvidenceRateLimiter> {
        Arc::clone(&self.rate_limiter)
    }

    /// The per-source diagnostics whose counters back the
    /// `evidence_source_shape_drift_total` series on the metrics listener.
    /// The configured values a scope refusal's log line may name.
    pub(crate) fn declared_scope(&self) -> Option<DeclaredScope> {
        self.authenticator.declared_scope()
    }

    pub(crate) fn source_diagnostics(&self) -> Arc<SourceDiagnostics> {
        Arc::clone(&self.source_diagnostics)
    }

    #[cfg(test)]
    pub(crate) fn replace_signer_for_test(&mut self, mut signer: EvidenceSigner) {
        signer.observe(self.source_diagnostics.signer());
        self.signer = signer;
    }

    #[cfg(test)]
    pub(crate) fn replace_audit_for_test(&mut self, audit: EvidenceAuditLog) {
        self.audit = Arc::new(audit);
    }

    /// Readiness proves all locally required material and source credentials.
    /// It never performs an evidence-data request.
    ///
    /// It also asks the access-token issuer for its key set, but only so an
    /// issuer that has gone quiet is named in the log while requests still
    /// work. The answer does not decide readiness: the verifier keeps serving
    /// a key set it cannot recheck for a bounded while, and an issuer outage
    /// that pulled every replica out of rotation at once would be a cascading
    /// failure, not a diagnosis.
    pub async fn ready(&self) -> bool {
        self.authenticator.probe_key_source().await;
        self.audit.ready().await
            && check_dependencies(
                self.bundle(),
                &self.subject_binding_secret,
                &self.signer,
                &self.sources,
            )
            .await
            .is_ok()
    }

    /// Prove what [`Self::key_source_ready`] and [`Self::ready`] prove, and
    /// name the first dependency that is unavailable. For the operator's own
    /// deployment check only: the readiness route answers no cause.
    pub async fn check_dependencies(&self) -> Result<(), UnavailableDependency> {
        if !self.authenticator.key_source_ready().await {
            return Err(UnavailableDependency::TokenIssuerKeys);
        }
        if !self.audit.ready().await {
            return Err(UnavailableDependency::Audit);
        }
        check_dependencies(
            self.bundle(),
            &self.subject_binding_secret,
            &self.signer,
            &self.sources,
        )
        .await
    }

    /// Prove the runtime dependencies of a candidate staged beside the running
    /// instance it will replace, without taking the audit writer lock that
    /// instance holds.
    ///
    /// Everything [`Self::initialize_from`] followed by [`Self::key_source_ready`]
    /// and [`Self::ready`] proves is proved here, in the same order, except
    /// that the audit destination is checked by [`EvidenceAuditLog::preflight`]
    /// rather than opened. An inner error names the first unavailable dependency, as
    /// [`Self::check_dependencies`] does. No listener is bound and no audit event is appended.
    pub async fn check_dependencies_without_audit_lock(
        deployment: DeploymentInputs,
    ) -> Result<Result<(), UnavailableDependency>, RuntimeInitializationError> {
        let startup = assemble(
            deployment,
            None,
            async |destination, secret, key_version| {
                EvidenceAuditLog::preflight(&destination, secret, key_version)
                    .map_err(|error| RuntimeInitializationError::Audit((&error).into()))
            },
        )
        .await?;
        if !startup.authenticator.key_source_ready().await {
            return Ok(Err(UnavailableDependency::TokenIssuerKeys));
        }
        Ok(check_dependencies(
            startup.kernel.bundle(),
            &startup.material.subject_binding_secret,
            &startup.material.signer,
            &startup.sources,
        )
        .await)
    }

    /// Fail-closed key-source check used only by an explicit deployment
    /// preflight. Normal serving readiness retains its bounded outage policy.
    pub async fn key_source_ready(&self) -> bool {
        self.authenticator.key_source_ready().await
    }

    /// Attempt the access-token issuer's key set once, so a `jwksSource.uri` this
    /// deployment cannot use is named at startup rather than discovered one
    /// rejected request at a time. It reports; it does not refuse to start.
    pub async fn announce_key_source(&self) {
        self.authenticator.announce_key_source().await;
    }

    /// Operator-only extract diagnostics. Freshness does not decide readiness;
    /// a stale snapshot is refused by the acquisition that reads it. Probe
    /// failures remain visible and never become a false current result.
    pub fn source_freshness_issues(&self) -> Vec<(String, SourceFreshnessIssue)> {
        let instant = Utc::now();
        self.sources
            .iter()
            .flat_map(|(id, source)| {
                source
                    .extract_freshness_failures(instant)
                    .map(move |failure| {
                        let issue = if failure.future_extract_profile().is_some() {
                            SourceFreshnessIssue::Future
                        } else if failure.category() == PackSourceError::ExtractStale {
                            SourceFreshnessIssue::Stale
                        } else {
                            SourceFreshnessIssue::Unavailable
                        };
                        let artifact = failure
                            .artifact_fault()
                            .map_or(id.as_str(), |fault| fault.artifact());
                        (artifact.to_owned(), issue)
                    })
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Only the bearer supplies authority. Keep Session's verified facts
    /// separate from the claims used for grants and selector resolution.
    async fn authenticate_request(
        &self,
        access_token: &str,
        headers: Option<HeaderMap>,
    ) -> Result<(AuthenticatedContext, Option<VerifiedCallContext>), RuntimeFailure> {
        let context = self
            .authenticator
            .authenticate(access_token)
            .await
            .map_err(|error| authentication_refusal(&error))?;
        let Some(headers) = headers else {
            return Ok((context, None));
        };
        let call_context = match (&self.call_context, context.accepted_resource()) {
            (Some(verifier), Some(resource)) => verifier
                .verify_optional_header(&headers, resource, access_token)
                .map_err(call_context_refusal)?,
            (Some(_), None) if headers.contains_key(TXN_TOKEN_HEADER) => {
                return Err(call_context_refusal(
                    CallContextVerificationError::TargetAudienceMismatch,
                ));
            }
            _ => None,
        };
        refuse_unsupported_acting_for(&headers).map_err(|error| {
            refusal(
                RefusalCode::ActingForUnsupported,
                error.code(),
                RefusalNote::new(error.failed_check()),
            )
        })?;
        if call_context
            .as_ref()
            .is_some_and(|verified| verified.acting_for.is_some())
        {
            return Err(call_context_refusal(
                CallContextVerificationError::MissingActingForHeader,
            ));
        }
        Ok((context, call_context))
    }

    /// Admit a caller to the credential status operator routes and return the
    /// subject the ledger and audit record name. A caller `admission` does not
    /// admit is refused with `evidence.denied` after one authorization refusal
    /// record, so a refused attempt is on the journal.
    pub(crate) async fn admit_operator(
        &self,
        access_token: &str,
        admission: &crate::status_operator_routes::OperatorAdmission,
        operation: &str,
    ) -> Result<String, RuntimeFailure> {
        let started = Instant::now();
        let (context, _) = self.authenticate_request(access_token, None).await?;
        if admission.admits(&context) {
            return Ok(context.principal().to_owned());
        }
        let scope = authorization_refusal_audit_scope(
            &self.bundle().config.service.trust_domain,
            OPERATOR_AUDIT_PURPOSE,
            context.evidence_audience(),
        );
        let pseudonym = |role: &str, value: &str| {
            self.audit
                .pseudonym(role, &scope, value.as_bytes())
                .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))
        };
        let caller = AuditCaller {
            requester_pseudonym: pseudonym("requester", context.principal())?,
            actor_pseudonym: context
                .audit_actor()
                .map(|actor| pseudonym("actor", &actor))
                .transpose()?,
            actor_kind: context.actor_kind(),
            client_pseudonym: context
                .audit_client()
                .map(|client| pseudonym("client", &client))
                .transpose()?,
        };
        self.append_authorization_refusal(operation, caller, None, started)
            .await?;
        Err(refusal(
            RefusalCode::NotAuthorized,
            "authorization",
            RefusalNote::new(FailedCheck::TokenClient),
        ))
    }

    /// List only the complete request shapes that the authenticated caller can
    /// currently invoke. Discovery performs no source access, credential
    /// resolution, signing, or evidence-data audit.
    pub async fn discover(
        &self,
        access_token: &str,
    ) -> Result<EvidenceDefinitions, RuntimeFailure> {
        self.discover_with_headers(access_token, None).await
    }

    pub(crate) async fn discover_with_headers(
        &self,
        access_token: &str,
        headers: Option<HeaderMap>,
    ) -> Result<EvidenceDefinitions, RuntimeFailure> {
        let (context, _) = self.authenticate_request(access_token, headers).await?;
        let rate_scope = rate_limit_scope(&self.bundle().config.service.trust_domain);
        let request_limit_key = self
            .audit
            .pseudonym("request-rate", &rate_scope, context.principal().as_bytes())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        self.rate_limiter
            .check_request(&request_limit_key)
            .await
            .map_err(map_request_limit)?;

        let mut candidates = BTreeSet::new();
        for (_, authority) in self.bundle().config.authority_profiles.iter() {
            for grant in &authority.grants {
                let mut subjects = grant
                    .subjects
                    .iter()
                    .map(|subject| (subject.role.clone(), subject.selector_profile.clone()))
                    .collect::<Vec<_>>();
                subjects.sort();
                candidates.insert((grant.requirement.clone(), grant.purpose.clone(), subjects));
            }
        }

        let mut definitions = Vec::new();
        for (requirement, purpose, subjects) in candidates {
            // Discovery only probes the authorization boundary; this internal
            // request shape is never evaluated or released, so it carries the
            // fixed non-random placeholder nonce.
            let request = EvidenceRequest {
                request_nonce: crate::model::OFFLINE_EVALUATION_REQUEST_NONCE.to_owned(),
                requirement,
                expected_configuration_revision: None,
                purpose,
                subjects: subjects
                    .into_iter()
                    .map(|(role, profile)| RequestedSubject {
                        role,
                        selector: RequestedSelector {
                            profile,
                            values: None,
                        },
                    })
                    .collect(),
                holder_keys: Vec::new(),
            };
            let Ok(matched) = match_entitlement(self.bundle(), &request, &context) else {
                continue;
            };
            if validate_entitlement_context(self.bundle(), &context, &matched).is_err() {
                continue;
            }
            let acquisition = &self
                .kernel
                .requirement(&request.requirement)
                .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-requirement"))?
                .acquisition;
            // A grant whose subjects select no single channel is one the
            // runtime would deny, so it is not published.
            let Some(channel) = matched_channel(acquisition, &matched) else {
                continue;
            };
            definitions.push(self.discovery_definition(&request, &matched, channel)?);
        }
        let definitions = merge_channel_alternatives(definitions)?;
        let response = EvidenceDefinitions {
            schema: EVIDENCE_DEFINITIONS_SCHEMA_V1.to_owned(),
            assurance_profile: self.bundle().config.assurance_profile,
            audience: context.evidence_audience().to_owned(),
            issued_by: self.bundle().config.issuer.id.clone(),
            provided_by: self.bundle().config.service.provider_id.clone(),
            issuer_display: self.bundle().config.issuer.display.clone(),
            maximum_holder_bound_batch_size: self.bundle().config.holder_bound_batch_ceiling(),
            definitions,
        };
        let contract_value = serde_json::to_value(&response)
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "discovery-contract"))?;
        if !definitions_contract_accepts(&contract_value)
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "discovery-contract"))?
        {
            return Err(failure(PlainCode::ServiceUnavailable, "discovery-contract"));
        }
        Ok(response)
    }

    fn discovery_definition(
        &self,
        request: &EvidenceRequest,
        matched: &MatchedEntitlement,
        channel: ChannelKind,
    ) -> Result<EvidenceDefinition, RuntimeFailure> {
        let requirement = self
            .kernel
            .requirement(&request.requirement)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-requirement"))?;
        let subjects = requirement
            .subject_roles
            .iter()
            .map(|role| {
                let granted = matched
                    .subjects()
                    .iter()
                    .find(|subject| subject.role == role.role)
                    .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-subject"))?;
                let profile = self
                    .bundle()
                    .config
                    .selector_profiles
                    .get(&granted.selector_profile)
                    .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-selector"))?;
                let fields = profile
                    .fields
                    .iter()
                    .map(|(name, field)| self.discovery_selector_field(name, field))
                    .collect::<Result<Vec<_>, RuntimeFailure>>()?;
                Ok(EvidenceDefinitionSubject {
                    role: role.role.clone(),
                    cardinality: subject_cardinality_name(role.cardinality).to_owned(),
                    selector: EvidenceDefinitionSelector {
                        profile: granted.selector_profile.clone(),
                        value_origin: value_origin_name(granted.value_origin).to_owned(),
                        maximum_aggregate_bytes: profile.maximum_aggregate_bytes.get(),
                        fields,
                    },
                })
            })
            .collect::<Result<Vec<_>, RuntimeFailure>>()?;
        let concepts = requirement
            .concepts
            .iter()
            .map(Self::discovery_concept)
            .collect::<Result<Vec<_>, RuntimeFailure>>()?;

        let configuration_revision = self
            .bundle()
            .configuration_revision(&requirement.id)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-requirement"))?
            .to_owned();

        // The vocabulary carries no default: absence means audience-scoped, so
        // only the holder-bound mode is ever stated here.
        let subject_binding_mode = match requirement.subject_binding_mode() {
            SubjectBindingMode::AudienceScoped => None,
            SubjectBindingMode::HolderBound => Some(SubjectBindingMode::HolderBound),
        };

        Ok(EvidenceDefinition {
            handle: requirement.handle.clone(),
            label: requirement.label.clone(),
            display: requirement.display.clone(),
            requirement: requirement.id.clone(),
            configuration_revision,
            kind: requirement_kind_name(requirement.kind).to_owned(),
            subject_binding_mode,
            evidence_type: requirement.evidence_type.clone(),
            purpose: request.purpose.clone(),
            response_formats: self
                .bundle()
                .config
                .response_formats
                .iter()
                .copied()
                .filter(|format| {
                    matched.response_formats().contains(format)
                        && self.definition_permits_response_format(&request.requirement, *format)
                        && subject_binding_permits_response_format(
                            requirement.subject_binding_mode(),
                            *format,
                        )
                })
                .collect(),
            reference_frameworks: requirement.reference_frameworks.clone().into_vec(),
            subjects,
            concepts,
            // The channel is stated only where a second one is declared.
            channel: requirement
                .acquisition
                .holder_presented
                .as_ref()
                .map(|_| channel),
            alternatives: Vec::new(),
        })
    }

    fn discovery_concept(
        concept: &crate::config::ConceptConfig,
    ) -> Result<EvidenceDefinitionConcept, RuntimeFailure> {
        let form = match concept.form {
            ConceptForm::Boolean => EvidenceDefinitionForm::Boolean {},
            ConceptForm::BoundedInteger => EvidenceDefinitionForm::Integer {},
            ConceptForm::ControlledCode
            | ConceptForm::ControlledCategory
            | ConceptForm::BoundedIdentifier => EvidenceDefinitionForm::String {},
            ConceptForm::BoundedDecimal => EvidenceDefinitionForm::String {},
            ConceptForm::DateBucket => EvidenceDefinitionForm::DateBucket {},
            ConceptForm::TimeBucket => EvidenceDefinitionForm::TimeBucket {},
            ConceptForm::AudienceScopedEntityReference => {
                EvidenceDefinitionForm::EntityReference {}
            }
            ConceptForm::ReviewedStructuredValue => EvidenceDefinitionForm::Structured {},
            ConceptForm::ControlledCodeList | ConceptForm::EntityReferenceList => {
                let minimum_items = concept
                    .constraints
                    .get("minimumItems")
                    .and_then(serde_norway::Value::as_u64)
                    .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-concept"))?;
                let maximum_items = concept
                    .constraints
                    .get("maximumItems")
                    .and_then(serde_norway::Value::as_u64)
                    .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-concept"))?;
                let unique = concept
                    .constraints
                    .get("unique")
                    .and_then(serde_norway::Value::as_bool)
                    .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-concept"))?;
                let items = if concept.form == ConceptForm::ControlledCodeList {
                    EvidenceDefinitionListItemForm::String
                } else {
                    EvidenceDefinitionListItemForm::EntityReference
                };
                EvidenceDefinitionForm::List {
                    items,
                    minimum_items,
                    maximum_items,
                    unique,
                }
            }
        };
        Ok(EvidenceDefinitionConcept {
            handle: concept.handle.clone(),
            label: concept.label.clone(),
            concept: concept.id.clone(),
            sd_jwt_vc_claim: concept
                .sd_jwt_vc
                .as_ref()
                .map(|projection| projection.claim.clone()),
            required: concept.required,
            form,
        })
    }

    fn discovery_selector_field(
        &self,
        name: &str,
        field: &SelectorField,
    ) -> Result<EvidenceSelectorField, RuntimeFailure> {
        Ok(match field {
            SelectorField::String {
                minimum_bytes,
                maximum_bytes,
            } => EvidenceSelectorField::String {
                name: name.to_owned(),
                minimum_bytes: minimum_bytes.get(),
                maximum_bytes: maximum_bytes.get(),
            },
            SelectorField::Uuid {} => EvidenceSelectorField::Uuid {
                name: name.to_owned(),
            },
            SelectorField::Date {} => EvidenceSelectorField::Date {
                name: name.to_owned(),
            },
            SelectorField::Integer { minimum, maximum } => EvidenceSelectorField::Integer {
                name: name.to_owned(),
                minimum: *minimum,
                maximum: *maximum,
            },
            SelectorField::Boolean {} => EvidenceSelectorField::Boolean {
                name: name.to_owned(),
            },
            SelectorField::ControlledCode {
                codelist,
                codelist_version,
                maximum_bytes,
            } => {
                let list = self
                    .bundle()
                    .codelist(codelist)
                    .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "discovery-codelist"))?;
                EvidenceSelectorField::ControlledCode {
                    name: name.to_owned(),
                    scheme: list.id().to_owned(),
                    version: codelist_version.clone(),
                    maximum_bytes: maximum_bytes.get(),
                }
            }
        })
    }

    /// Evaluate one ordered multi-subject request batch through one
    /// authentication, atomic N-item rate admission, complete pre-authorization,
    /// sequential source fallback, and one exact-byte release gate.
    pub async fn evaluate_request_batch(
        &self,
        operation: &str,
        access_token: &str,
        batch: &EvidenceRequestBatch,
    ) -> Result<ReleasedEvidence, RuntimeFailure> {
        self.evaluate_request_batch_at(operation, access_token, None, batch, None)
            .await
    }

    fn definition_permits_response_format(
        &self,
        requirement: &str,
        format: ResponseFormat,
    ) -> bool {
        self.kernel
            .requirement(requirement)
            .is_some_and(|definition| {
                definition
                    .representations
                    .as_ref()
                    .is_none_or(|formats| formats.contains(&format))
            })
    }

    /// Check the independent caller pin before authority matching or effects.
    fn validate_expected_configuration_revision(
        &self,
        requirement: &str,
        expected: Option<&str>,
    ) -> Result<(), RuntimeFailure> {
        let Some(expected) = expected else {
            return Ok(());
        };
        if expected.len() != 71
            || !expected.starts_with("sha256:")
            || !expected.as_bytes()[7..]
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(failure(
                PlainCode::MalformedRequest,
                "configuration-revision",
            ));
        }
        if self.bundle().configuration_revision(requirement) != Some(expected) {
            return Err(refusal(
                RefusalCode::NotAuthorized,
                "configuration-revision",
                RefusalNote::new(FailedCheck::RevisionPin),
            ));
        }
        Ok(())
    }

    pub(crate) async fn evaluate_request_batch_at(
        &self,
        operation: &str,
        access_token: &str,
        http: Option<(HeaderMap, TraceId)>,
        batch: &EvidenceRequestBatch,
        evaluation_time: Option<chrono::DateTime<Utc>>,
    ) -> Result<ReleasedEvidence, RuntimeFailure> {
        if operation.len() < 16
            || operation.len() > MAX_OPERATION_BYTES
            || operation.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return Err(failure(PlainCode::ServiceUnavailable, "operation-id"));
        }
        if !(1..=EVIDENCE_REQUEST_BATCH_MAX_ITEMS).contains(&batch.items.len()) {
            return Err(failure(PlainCode::MalformedRequest, "request-batch-size"));
        }
        let mut nonces = BTreeSet::new();
        if batch.items.iter().any(|item| {
            !request_nonce_is_canonical(&item.request_nonce)
                || !nonces.insert(item.request_nonce.as_str())
        }) {
            return Err(failure(PlainCode::InvalidRequestNonce, "request-nonce"));
        }

        self.validate_expected_configuration_revision(
            &batch.requirement,
            batch.expected_configuration_revision.as_deref(),
        )?;

        let started = Instant::now();
        // Every logical item, physical source call, and signed assertion in
        // this outer request observes this one instant.
        let observed_at = evaluation_time.unwrap_or_else(Utc::now).trunc_subsecs(0);
        let (headers, trace_id) = http.unzip();
        let (context, call_context) = self.authenticate_request(access_token, headers).await?;
        let grant_deadline = grant_release_deadline(&context);
        let rate_scope = rate_limit_scope(&self.bundle().config.service.trust_domain);
        let request_limit_key = self
            .audit
            .pseudonym("request-rate", &rate_scope, context.principal().as_bytes())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let request_cost = u32::try_from(batch.items.len())
            .map_err(|_| failure(PlainCode::MalformedRequest, "request-batch-size"))?;
        self.rate_limiter
            .check_request_cost(&request_limit_key, request_cost)
            .await
            .map_err(map_request_limit)?;

        let refusal_scope = authorization_refusal_audit_scope(
            &self.bundle().config.service.trust_domain,
            &batch.purpose,
            context.evidence_audience(),
        );
        let refusal_requester_pseudonym = self
            .audit
            .pseudonym("requester", &refusal_scope, context.principal().as_bytes())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let refusal_actor_pseudonym = context
            .audit_actor()
            .map(|actor| {
                self.audit
                    .pseudonym("actor", &refusal_scope, actor.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let refusal_client_pseudonym = context
            .audit_client()
            .map(|client| {
                self.audit
                    .pseudonym("client", &refusal_scope, client.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let refusal_grant_pseudonym = context
            .audit_grant_id()
            .map(|grant| {
                self.audit
                    .pseudonym("grant", &refusal_scope, grant.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;

        let binding_mode = self
            .bundle()
            .config
            .requirements
            .iter()
            .find(|requirement| requirement.id == batch.requirement)
            .map_or(SubjectBindingMode::AudienceScoped, |requirement| {
                requirement.subject_binding_mode()
            });
        let issuance_scope = audit_scope(
            &self.bundle().config.service.trust_domain,
            &batch.purpose,
            context.evidence_audience(),
        );
        let requester_pseudonym = self
            .audit
            .pseudonym("requester", &issuance_scope, context.principal().as_bytes())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let actor_pseudonym = context
            .audit_actor()
            .map(|actor| {
                self.audit
                    .pseudonym("actor", &issuance_scope, actor.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let client_pseudonym = context
            .audit_client()
            .map(|client| {
                self.audit
                    .pseudonym("client", &issuance_scope, client.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;

        // Resolve every authorization and selector set before constructing the
        // first source future. A refused later item therefore cannot make an
        // earlier item acquire a credential or touch a source.
        let mut authorized = Vec::with_capacity(batch.items.len());
        for item in &batch.items {
            let request = EvidenceRequest {
                request_nonce: item.request_nonce.clone(),
                requirement: batch.requirement.clone(),
                expected_configuration_revision: batch.expected_configuration_revision.clone(),
                purpose: batch.purpose.clone(),
                subjects: item.subjects.clone(),
                holder_keys: Vec::new(),
            };
            let matched = match match_entitlement(self.bundle(), &request, &context) {
                Ok(matched) => matched,
                Err(
                    error @ (AuthorizationError::Unauthorized(_)
                    | AuthorizationError::AmbiguousAuthority),
                ) => {
                    self.append_authorization_refusal(
                        operation,
                        AuditCaller {
                            requester_pseudonym: refusal_requester_pseudonym,
                            actor_pseudonym: refusal_actor_pseudonym,
                            actor_kind: context.actor_kind(),
                            client_pseudonym: refusal_client_pseudonym,
                        },
                        refusal_grant_pseudonym,
                        started,
                    )
                    .await?;
                    return Err(map_authority(error));
                }
                Err(error) => return Err(map_authority(error)),
            };
            if !self
                .bundle()
                .config
                .response_formats
                .contains(&ResponseFormat::SignedJws)
                || !self.definition_permits_response_format(
                    &batch.requirement,
                    ResponseFormat::SignedJws,
                )
                || !matched.permits_response_format(ResponseFormat::SignedJws)
                || !matched.permits_subject_binding(binding_mode)
                || !subject_binding_permits_response_format(binding_mode, ResponseFormat::SignedJws)
            {
                self.append_authorization_refusal(
                    operation,
                    AuditCaller {
                        requester_pseudonym: refusal_requester_pseudonym,
                        actor_pseudonym: refusal_actor_pseudonym,
                        actor_kind: context.actor_kind(),
                        client_pseudonym: refusal_client_pseudonym,
                    },
                    refusal_grant_pseudonym,
                    started,
                )
                .await?;
                return Err(refusal(
                    RefusalCode::NotAuthorized,
                    "response-format",
                    RefusalNote::new(FailedCheck::Disclosure),
                ));
            }

            let selector_limit_input = canonical_pair(
                context.principal().as_bytes(),
                matched.authority_profile().as_bytes(),
            )
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "selector-rate-key"))?;
            let selector_limit_key = self
                .audit
                .pseudonym("selector-failure-rate", &rate_scope, &selector_limit_input)
                .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
            self.rate_limiter
                .check_selector_failure_budget(&selector_limit_key)
                .await
                .map_err(map_selector_limit)?;
            let resolved = match resolve_selectors(self.bundle(), &request, &context, &matched) {
                Ok(resolved) => resolved,
                Err(
                    error @ (AuthorizationError::Unauthorized(_)
                    | AuthorizationError::AmbiguousAuthority),
                ) => {
                    self.append_authorization_refusal(
                        operation,
                        AuditCaller {
                            requester_pseudonym: refusal_requester_pseudonym,
                            actor_pseudonym: refusal_actor_pseudonym,
                            actor_kind: context.actor_kind(),
                            client_pseudonym: refusal_client_pseudonym,
                        },
                        refusal_grant_pseudonym,
                        started,
                    )
                    .await?;
                    return Err(map_authority(error));
                }
                Err(error) => {
                    if error == AuthorizationError::Selector {
                        self.rate_limiter
                            .record_selector_failure(&selector_limit_key)
                            .await
                            .map_err(map_selector_limit)?;
                    }
                    return Err(map_authority(error));
                }
            };
            self.refuse_selector_the_source_inputs_reject(&resolved, &selector_limit_key)
                .await?;
            let audit = self.request_batch_item_audit_material(
                &issuance_scope,
                &resolved,
                context
                    .grant()
                    .ok()
                    .flatten()
                    .map(registry_platform_oidc::GrantClaims::approver),
            )?;
            authorized.push(AuthorizedRequestBatchItem {
                request,
                resolved,
                audit,
            });
        }

        let audit_material = RequestBatchAuditMaterial {
            trace_id,
            call_context,
            assurance_profile: self.bundle().config.assurance_profile,
            requirement: batch.requirement.clone(),
            bundle_revision: self.bundle().package_digest().to_owned(),
            authority_revision: self.bundle().authority_revision().map(str::to_owned),
            effective_grant_digest: self.bundle().effective_grant_digest().map(str::to_owned),
            purpose: batch.purpose.clone(),
            requester_pseudonym,
            actor_pseudonym,
            actor_kind: context.actor_kind(),
            client_pseudonym,
            items: authorized.iter().map(|item| item.audit.clone()).collect(),
        };
        let issued_at = observed_at;
        let mut response_items = Vec::with_capacity(authorized.len());
        let mut audit_outcomes = Vec::with_capacity(authorized.len());
        let mut disclosed_concepts = BTreeSet::new();
        let mut release_deadline: Option<tokio::time::Instant> = None;
        // Each logical lookup has one complete, bounded pack acquisition.
        // Authorization of every item completes before any source is called.
        for (index, item) in authorized.iter().enumerate() {
            let item_index = u8::try_from(index)
                .map_err(|_| failure(PlainCode::ServiceUnavailable, "request-batch-size"))?;
            let evaluated = self
                .evaluate_request_batch_item(
                    &audit_material,
                    item_index,
                    item,
                    context.source_requester(),
                    operation,
                    started,
                    observed_at,
                    issued_at,
                )
                .await;
            match evaluated {
                Ok(RequestBatchItemEvaluation::Evidence {
                    evidence,
                    evidence_id,
                    concepts,
                    acquisition_deadline,
                }) => {
                    release_deadline =
                        Some(release_deadline.map_or(acquisition_deadline, |current| {
                            current.min(acquisition_deadline)
                        }));
                    disclosed_concepts.extend(concepts);
                    response_items.push(EvidenceRequestBatchResponseItem::Evidence { evidence });
                    audit_outcomes.push(EvidenceRequestBatchAuditOutcome {
                        item_index,
                        outcome: EvidenceRequestBatchAuditOutcomeKind::Evidence,
                        evidence_id: Some(evidence_id),
                    });
                }
                Ok(RequestBatchItemEvaluation::EvidenceNotAvailable {
                    acquisition_deadline,
                }) => {
                    release_deadline =
                        Some(release_deadline.map_or(acquisition_deadline, |current| {
                            current.min(acquisition_deadline)
                        }));
                    response_items.push(EvidenceRequestBatchResponseItem::EvidenceNotAvailable);
                    audit_outcomes.push(EvidenceRequestBatchAuditOutcome {
                        item_index,
                        outcome: EvidenceRequestBatchAuditOutcomeKind::EvidenceNotAvailable,
                        evidence_id: None,
                    });
                }
                Err(error) => {
                    return self
                        .abort_request_batch(&audit_material, operation, started, error)
                        .await;
                }
            }
        }

        let response = EvidenceRequestBatchResponse {
            schema: EVIDENCE_REQUEST_BATCH_SCHEMA_V1.to_owned(),
            response_type: EvidenceRequestBatchResponseType::EvidenceRequestBatchResponse,
            items: response_items,
        };
        let bytes = match serde_json::to_vec(&response) {
            Ok(bytes) if bytes.len() <= MAX_EVIDENCE_REQUEST_BATCH_RESPONSE_BYTES => bytes,
            _ => {
                return self
                    .abort_request_batch(
                        &audit_material,
                        operation,
                        started,
                        failure(PlainCode::ServiceUnavailable, "release-serialization"),
                    )
                    .await;
            }
        };

        let release_deadline = release_deadline.ok_or_else(|| {
            failure(
                PlainCode::ServiceUnavailable,
                "request-batch-acquisition-deadline",
            )
        })?;
        let mut release = audit_material.event(
            operation,
            EvidenceRequestBatchAuditPhase::DisclosureRelease,
            EvidenceRequestBatchAuditDecision::Released,
            elapsed_millis(started),
        );
        release.item_groups = Some(match audit_material.item_groups() {
            Ok(groups) => groups,
            Err(error) => {
                return self
                    .abort_request_batch(&audit_material, operation, started, error)
                    .await;
            }
        });
        release.disclosed_concepts = Some(disclosed_concepts.into_iter().collect());
        if audit_outcomes
            .iter()
            .any(|outcome| outcome.outcome == EvidenceRequestBatchAuditOutcomeKind::Evidence)
        {
            release.signing_key_id = Some(self.signer.key_id().to_owned());
        }
        release.outcomes = Some(audit_outcomes);
        // Admission to the terminal release append is the disclosure-begin
        // boundary. Once admitted, the append remains deliberately outside
        // the acquisition timeout: durability cannot be cancelled halfway,
        // and the audited bytes may return after expiry.
        if let Err(error) = release_admission(release_deadline, grant_deadline) {
            return self
                .abort_request_batch(&audit_material, operation, started, error)
                .await;
        }

        if self.audit.append_request_batch(release).await.is_err() {
            return self
                .abort_request_batch(
                    &audit_material,
                    operation,
                    started,
                    failure(PlainCode::ServiceUnavailable, "release-audit"),
                )
                .await;
        }

        Ok(ReleasedEvidence {
            format: ResponseFormat::SignedJws,
            media_type: EVIDENCE_REQUEST_BATCH_MEDIA_TYPE,
            bytes,
        })
    }

    /// Run the fixed authenticated signed-default path and return the JWS.
    ///
    /// This convenience wrapper deserializes the exact released bytes; the
    /// HTTP boundary uses the serialized evaluation result so the
    /// bytes serialized before release audit are the bytes returned.
    pub async fn evaluate(
        &self,
        operation: &str,
        access_token: &str,
        request: &EvidenceRequest,
    ) -> Result<FlattenedJws, RuntimeFailure> {
        let released = self
            .evaluate_with_format(operation, access_token, request, ResponseFormat::SignedJws)
            .await?;
        serde_json::from_slice(released.bytes())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "release-serialization"))
    }

    /// Run the fixed authenticated path for one explicitly resolved response
    /// format through serialization and durable release audit.
    pub async fn evaluate_with_format(
        &self,
        operation: &str,
        access_token: &str,
        request: &EvidenceRequest,
        format: ResponseFormat,
    ) -> Result<ReleasedEvidence, RuntimeFailure> {
        self.evaluate_at(operation, access_token, None, request, format, None)
            .await
    }

    pub(crate) async fn evaluate_at(
        &self,
        operation: &str,
        access_token: &str,
        http: Option<(HeaderMap, TraceId)>,
        request: &EvidenceRequest,
        format: ResponseFormat,
        evaluation_time: Option<chrono::DateTime<Utc>>,
    ) -> Result<ReleasedEvidence, RuntimeFailure> {
        if operation.len() < 16
            || operation.len() > MAX_OPERATION_BYTES
            || operation.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return Err(failure(PlainCode::ServiceUnavailable, "operation-id"));
        }
        // The nonce is validated before authentication and never used again
        // until evidence construction echoes it.
        if !request_nonce_is_canonical(&request.request_nonce) {
            return Err(failure(PlainCode::InvalidRequestNonce, "request-nonce"));
        }
        self.validate_expected_configuration_revision(
            &request.requirement,
            request.expected_configuration_revision.as_deref(),
        )?;
        // An unacceptable or repeated holder key fails before any credential
        // acquisition or source access. Keys are distinct by RFC 7638
        // thumbprint, so the same coordinates under a second key identifier or
        // a declared algorithm are one key wearing two names, and admitting
        // them would silently collapse a batch to fewer holders than the
        // caller asked for. Under a holder-bound requirement a thumbprint
        // scopes the subject binding of its own credential, which is what
        // carries it into authorization and selector resolution. Neither the
        // keys nor their thumbprints reach Rhai, sources, or audit.
        if request.holder_keys.len() > usize::from(MAXIMUM_HOLDER_BOUND_BATCH_SIZE) {
            return Err(failure(PlainCode::MalformedRequest, "holder-keys"));
        }
        let mut presented_thumbprints = Vec::with_capacity(request.holder_keys.len());
        for key in &request.holder_keys {
            if !key.is_acceptable() {
                return Err(failure(PlainCode::MalformedRequest, "holder-keys"));
            }
            let thumbprint = sdjwt_vc::holder_thumbprint(key)
                .map_err(|_| failure(PlainCode::MalformedRequest, "holder-keys"))?;
            if presented_thumbprints.contains(&thumbprint) {
                return Err(failure(PlainCode::MalformedRequest, "holder-keys"));
            }
            presented_thumbprints.push(thumbprint);
        }
        let started = Instant::now();
        // One evaluation reads one clock, once, here. Every later question that
        // needs the wall clock is answered from this instant: what a statement
        // source sees as the current time, whether an extract is too old to
        // answer from, and the instant the assertion says it was observed at.
        // Reading the clock again anywhere below would let those three disagree
        // by however long acquisition took.
        //
        // Truncated to the second here rather than where each answer is
        // rendered, because the assertion reports whole seconds and a statement
        // comparing the bound instant against stored text has to see the same
        // characters. Truncating once, at the single read, is what keeps the
        // three answers one instant rather than three roundings of it.
        let observed_at = evaluation_time.unwrap_or_else(Utc::now).trunc_subsecs(0);
        let (headers, trace_id) = http.unzip();
        let (context, call_context) = self.authenticate_request(access_token, headers).await?;
        let grant_deadline = grant_release_deadline(&context);
        let rate_scope = rate_limit_scope(&self.bundle().config.service.trust_domain);
        let request_limit_key = self
            .audit
            .pseudonym("request-rate", &rate_scope, context.principal().as_bytes())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        // A batch release costs what the single-credential requests it replaces
        // would have cost, so one request for many keys buys no rate advantage
        // over many requests for one key each.
        let request_cost = u32::try_from(request.holder_keys.len().max(1))
            .map_err(|_| failure(PlainCode::MalformedRequest, "holder-keys"))?;
        self.rate_limiter
            .check_request_cost(&request_limit_key, request_cost)
            .await
            .map_err(map_request_limit)?;

        // The configured binding mode of the named requirement, read from the
        // immutable bundle. An unknown requirement resolves to the mode every
        // requirement already had, and authorization below is what answers it.
        let binding_mode = self
            .bundle()
            .config
            .requirements
            .iter()
            .find(|requirement| requirement.id == request.requirement)
            .map_or(SubjectBindingMode::AudienceScoped, |requirement| {
                requirement.subject_binding_mode()
            });
        // A refusal is scoped to the relying party that asked, in both binding
        // modes. It can be written before any requirement has been matched, so
        // no declared mode is in scope when one is recorded, and an
        // audience-free refusal pseudonym would be a durable cross-audience
        // name for one denied principal: every relying party that refused it
        // would hold the same identifier.
        let refusal_scope = authorization_refusal_audit_scope(
            &self.bundle().config.service.trust_domain,
            &request.purpose,
            context.evidence_audience(),
        );
        let refusal_requester_pseudonym = self
            .audit
            .pseudonym("requester", &refusal_scope, context.principal().as_bytes())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let refusal_actor_pseudonym = context
            .audit_actor()
            .map(|actor| {
                self.audit
                    .pseudonym("actor", &refusal_scope, actor.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let refusal_client_pseudonym = context
            .audit_client()
            .map(|client| {
                self.audit
                    .pseudonym("client", &refusal_scope, client.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let refusal_grant_pseudonym = context
            .audit_grant_id()
            .map(|grant| {
                self.audit
                    .pseudonym("grant", &refusal_scope, grant.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;

        let matched = match match_entitlement(self.bundle(), request, &context) {
            Ok(matched) => matched,
            Err(
                error @ (AuthorizationError::Unauthorized(_)
                | AuthorizationError::AmbiguousAuthority),
            ) => {
                self.append_authorization_refusal(
                    operation,
                    AuditCaller {
                        requester_pseudonym: refusal_requester_pseudonym,
                        actor_pseudonym: refusal_actor_pseudonym,
                        actor_kind: context.actor_kind(),
                        client_pseudonym: refusal_client_pseudonym,
                    },
                    refusal_grant_pseudonym,
                    started,
                )
                .await?;
                return Err(map_authority(error));
            }
            Err(error) => return Err(map_authority(error)),
        };
        // The immutable bundle and the one complete matched grant must both
        // permit the requested format, that same grant must permit the
        // requirement's binding mode, and the mode must permit the format. API
        // selection creates no permission, and the one denial does not reveal
        // which of the four layers withheld it.
        if !self.bundle().config.response_formats.contains(&format)
            || !self.definition_permits_response_format(&request.requirement, format)
            || !matched.permits_response_format(format)
            || !matched.permits_subject_binding(binding_mode)
            || !subject_binding_permits_response_format(binding_mode, format)
        {
            self.append_authorization_refusal(
                operation,
                AuditCaller {
                    requester_pseudonym: refusal_requester_pseudonym,
                    actor_pseudonym: refusal_actor_pseudonym,
                    actor_kind: context.actor_kind(),
                    client_pseudonym: refusal_client_pseudonym,
                },
                refusal_grant_pseudonym,
                started,
            )
            .await?;
            return Err(refusal(
                RefusalCode::NotAuthorized,
                "response-format",
                RefusalNote::new(FailedCheck::Disclosure),
            ));
        }
        // Only the batch container carries more than one credential, so every
        // other media type answers at most one presented key, in either binding
        // mode. Audience-scoped issuance still takes its key as optional, and
        // that key only reaches the confirmation claim, but a request naming
        // several keys asks for several credentials: serving the first and
        // dropping the rest would answer for one holder a question asked for
        // many, without saying so.
        //
        // A holder-bound requirement additionally derives every subject binding
        // under a presented key, so a request carrying none cannot be served,
        // and the batch it does serve stays under the ceiling the immutable
        // bundle declares.
        //
        // The checks sit after authorization and after the format gate on
        // purpose: answered earlier they would turn the endpoint into an
        // unauthenticated oracle for which requirements exist, which binding
        // mode each one carries, and how large a batch the deployment serves.
        let presented = request.holder_keys.len();
        if format != ResponseFormat::SdJwtVcBatch && presented > 1 {
            return Err(failure(PlainCode::MalformedRequest, "holder-keys"));
        }
        if binding_mode == SubjectBindingMode::HolderBound
            && (presented == 0
                || presented > usize::from(self.bundle().config.holder_bound_batch_ceiling()))
        {
            return Err(failure(PlainCode::MalformedRequest, "holder-keys"));
        }
        let selector_limit_input = canonical_pair(
            context.principal().as_bytes(),
            matched.authority_profile().as_bytes(),
        )
        .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "selector-rate-key"))?;
        let selector_limit_key = self
            .audit
            .pseudonym("selector-failure-rate", &rate_scope, &selector_limit_input)
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        self.rate_limiter
            .check_selector_failure_budget(&selector_limit_key)
            .await
            .map_err(map_selector_limit)?;
        let resolved = match resolve_selectors(self.bundle(), request, &context, &matched) {
            Ok(resolved) => resolved,
            Err(
                error @ (AuthorizationError::Unauthorized(_)
                | AuthorizationError::AmbiguousAuthority),
            ) => {
                self.append_authorization_refusal(
                    operation,
                    AuditCaller {
                        requester_pseudonym: refusal_requester_pseudonym,
                        actor_pseudonym: refusal_actor_pseudonym,
                        actor_kind: context.actor_kind(),
                        client_pseudonym: refusal_client_pseudonym,
                    },
                    refusal_grant_pseudonym,
                    started,
                )
                .await?;
                return Err(map_authority(error));
            }
            Err(error) => {
                if error == AuthorizationError::Selector {
                    self.rate_limiter
                        .record_selector_failure(&selector_limit_key)
                        .await
                        .map_err(map_selector_limit)?;
                }
                return Err(map_authority(error));
            }
        };
        self.refuse_selector_the_source_inputs_reject(&resolved, &selector_limit_key)
            .await?;

        // A holder-bound operation is scoped to no relying party, so the audit
        // pseudonyms of what it releases cannot be derived under one. Its scope
        // names the trust domain and the purpose only, and never the holder
        // key. Under the audience-scoped mode this derivation repeats the
        // refusal one exactly, because a pseudonym is a keyed function of its
        // label, its scope, and its input.
        let issuance_scope = match binding_mode {
            SubjectBindingMode::AudienceScoped => audit_scope(
                &self.bundle().config.service.trust_domain,
                &request.purpose,
                context.evidence_audience(),
            ),
            SubjectBindingMode::HolderBound => audit_scope_holder_bound(
                &self.bundle().config.service.trust_domain,
                &request.purpose,
            ),
        };
        let requester_pseudonym = self
            .audit
            .pseudonym("requester", &issuance_scope, context.principal().as_bytes())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let actor_pseudonym = context
            .audit_actor()
            .map(|actor| {
                self.audit
                    .pseudonym("actor", &issuance_scope, actor.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let client_pseudonym = context
            .audit_client()
            .map(|client| {
                self.audit
                    .pseudonym("client", &issuance_scope, client.as_bytes())
            })
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let material = self.audit_material(
            &issuance_scope,
            AuditCaller {
                requester_pseudonym,
                actor_pseudonym,
                actor_kind: context.actor_kind(),
                client_pseudonym,
            },
            &resolved,
            context
                .grant()
                .ok()
                .flatten()
                .map(registry_platform_oidc::GrantClaims::approver),
            format,
        )?;
        let requirement = self
            .kernel
            .requirement(&request.requirement)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "requirement"))?;
        let stage = self
            .execute_source_stage(
                SourceStageRequest {
                    requirement,
                    purpose: &resolved.purpose,
                    subjects: &resolved.subjects,
                    requester: context.source_requester(),
                },
                SourceStageAudit::Relying(&material, call_context.as_ref(), trace_id.as_ref()),
                operation,
                started,
                observed_at,
            )
            .await?;
        let (source_id, adapter_id, source_valid_until, acquisition_deadline) = (
            stage.source_id,
            stage.adapter_id,
            stage.valid_until,
            stage.acquisition_deadline,
        );
        let source_read = status_source_read(stage.extract_published_at, observed_at);
        let (channel, valid_until_cap) =
            construction_channel(stage.presented.as_deref(), source_valid_until);
        let facts = match stage.lookup {
            LookupResult::Match(facts) => facts,
            LookupResult::NoMatch | LookupResult::Ambiguous | LookupResult::Unresolved => {
                let (decision, category) = match stage.lookup {
                    // The wallet withheld presented facts and the route
                    // claimed a match anyway: a denial, named apart from an
                    // ordinary no match so the audit shows the route drift.
                    LookupResult::NoMatch if stage.channel_mismatch => {
                        (AuditDecision::NoMatch, "channel-mismatch")
                    }
                    LookupResult::NoMatch => (AuditDecision::NoMatch, "no-match"),
                    LookupResult::Unresolved => (AuditDecision::Unresolved, "unresolved"),
                    _ => (AuditDecision::Ambiguous, "ambiguous"),
                };
                self.append_failure(
                    &material,
                    operation,
                    decision,
                    category,
                    &source_id,
                    &adapter_id,
                    started,
                )
                .await?;
                return Err(evidence_unavailable_failure());
            }
        };
        let derivation_selectors =
            selector_input_value(&resolved.subjects, &requirement.derivation.selector_inputs)?;
        let values = match self.kernel.derive_and_validate_with_selectors(
            &request.requirement,
            &facts,
            &derivation_selectors,
            observed_at,
            ValueProjection {
                scope: evidence_scope(&resolved.subject_scope, &request.request_nonce),
                binding_key: self.subject_binding_secret.expose_secret(),
                binding_key_version: self.bundle().config.subject_binding.key_version.get(),
            },
        ) {
            Ok(values) => values,
            Err(error) => {
                let category = kernel_failure_category(&error);
                let problem = kernel_failure_problem(&error);
                let decision = match error {
                    KernelError::Extraction | KernelError::DerivationInput => {
                        AuditDecision::FactMissing
                    }
                    KernelError::SourceProtocol => AuditDecision::DependencyFailure,
                    _ => AuditDecision::EvaluationFailure,
                };
                self.append_failure(
                    &material,
                    operation,
                    decision,
                    category,
                    &source_id,
                    &adapter_id,
                    started,
                )
                .await?;
                return Err(failure(problem, category));
            }
        };

        // One authorization decision, one acquisition, and one derivation feed
        // every released member. A holder-bound release constructs one member
        // per presented key, each scoped to that key alone, so no member can
        // carry another member's subject binding. Every other release is a
        // single member under the resolution's own scope.
        let member_scopes = match binding_mode {
            SubjectBindingMode::HolderBound => presented_thumbprints
                .into_iter()
                .map(ResolvedSubjectScope::HolderKeyThumbprint)
                .collect::<Vec<_>>(),
            SubjectBindingMode::AudienceScoped => vec![resolved.subject_scope.clone()],
        };
        // `issued_at` is read after the source round-trip, so a backward wall-clock
        // adjustment between it and `observed_at` could otherwise make `issued_at`
        // precede `observed_at` and fail evidence construction. Clamp the wall-clock
        // read so issuance never predates observation; an injected evaluation time
        // keeps both stamps equal.
        let issued_at = evaluation_time.unwrap_or_else(|| Utc::now().max(observed_at));
        let mut evidence_ids = Vec::with_capacity(member_scopes.len());
        let mut members = Vec::with_capacity(member_scopes.len());
        for member_scope in &member_scopes {
            let subjects = match self.subject_bindings(&resolved, member_scope) {
                Ok(subjects) => subjects,
                Err(error) => {
                    self.append_failure(
                        &material,
                        operation,
                        AuditDecision::EvaluationFailure,
                        "subject-binding",
                        &source_id,
                        &adapter_id,
                        started,
                    )
                    .await?;
                    return Err(error);
                }
            };
            let evidence_id = format!("urn:ulid:{}", ulid::Ulid::generate());
            let evidence = match self.kernel.construct_evidence(
                &request.requirement,
                values.clone(),
                EvidenceConstruction {
                    evidence_id: &evidence_id,
                    purpose: &request.purpose,
                    scope: evidence_scope(member_scope, &request.request_nonce),
                    issued_at,
                    observed_at,
                    source_valid_until: valid_until_cap,
                    channel: channel.clone(),
                    subjects,
                },
            ) {
                Ok(evidence) => evidence,
                Err(_) => {
                    self.append_failure(
                        &material,
                        operation,
                        AuditDecision::EvaluationFailure,
                        "evidence-construction",
                        &source_id,
                        &adapter_id,
                        started,
                    )
                    .await?;
                    return Err(failure(
                        PlainCode::ServiceUnavailable,
                        "evidence-construction",
                    ));
                }
            };
            evidence_ids.push(evidence_id);
            members.push(evidence);
        }
        // Only the batch container transports more than one member. Reaching
        // here with any other count means the cardinality gate above did not
        // hold, so release nothing rather than serve a member the caller's
        // chosen serialization cannot describe.
        if members.is_empty()
            || (format != ResponseFormat::SdJwtVcBatch && members.len() != 1)
            || members.len() > usize::from(MAXIMUM_HOLDER_BOUND_BATCH_SIZE)
        {
            self.append_failure(
                &material,
                operation,
                AuditDecision::EvaluationFailure,
                "release-cardinality",
                &source_id,
                &adapter_id,
                started,
            )
            .await?;
            return Err(failure(
                PlainCode::ServiceUnavailable,
                "release-cardinality",
            ));
        }
        // Every member of one release carries the same derivation, so the
        // disclosed concept list is a property of the release and not of a
        // member.
        let disclosed_concepts = members[0]
            .supported_values
            .iter()
            .map(|value| value.provides_value_for.clone())
            .collect::<Vec<_>>();

        // Serialize the final immutable response bytes before the durable
        // disclosure-release audit; the released bytes are exactly these. A
        // signed-path failure never downgrades to unsigned output.
        let (bytes, media_type, signing_key_id) = match format {
            ResponseFormat::SignedJws => {
                let signed = match self.signer.sign_json(&members[0]).await {
                    Ok(signed) => signed,
                    Err(_) => {
                        self.append_failure(
                            &material,
                            operation,
                            AuditDecision::SigningFailure,
                            "signing",
                            &source_id,
                            &adapter_id,
                            started,
                        )
                        .await?;
                        return Err(failure(PlainCode::ServiceUnavailable, "signing"));
                    }
                };
                let bytes = serde_json::to_vec(&signed)
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "release-serialization"));
                let bytes = match bytes {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        // Serialization of the already-signed artifact failed;
                        // record it with the same decision as the unsigned path
                        // so the audit taxonomy for release-serialization is one
                        // class regardless of format.
                        self.append_failure(
                            &material,
                            operation,
                            AuditDecision::EvaluationFailure,
                            "release-serialization",
                            &source_id,
                            &adapter_id,
                            started,
                        )
                        .await?;
                        return Err(error);
                    }
                };
                (
                    bytes,
                    EVIDENCE_JWS_MEDIA_TYPE,
                    Some(self.signer.key_id().to_owned()),
                )
            }
            ResponseFormat::SdJwtVc => {
                // The projection re-encodes the constructed payload and
                // re-derives nothing.
                let structured_projections = self.structured_projections(&request.requirement)?;
                let input = match sdjwt_vc::issuance_input(
                    &members[0],
                    request.holder_keys.first(),
                    &structured_projections,
                ) {
                    Ok(input) => input,
                    Err(_) => {
                        self.append_failure(
                            &material,
                            operation,
                            AuditDecision::EvaluationFailure,
                            "sd-jwt-vc-mapping",
                            &source_id,
                            &adapter_id,
                            started,
                        )
                        .await?;
                        return Err(failure(PlainCode::ServiceUnavailable, "sd-jwt-vc-mapping"));
                    }
                };
                // A signing or credential status failure is a safe 503. It
                // never falls back to the signed-JWS or unsigned format.
                let status = StatusIssuance::for_release(
                    requirement,
                    &resolved.subjects,
                    &member_scopes,
                    source_read,
                );
                let serialized = match self.sign_sd_jwt_members(vec![input], status).await {
                    Ok(mut serialized) => serialized.swap_remove(0),
                    Err(category) => {
                        self.append_failure(
                            &material,
                            operation,
                            AuditDecision::SigningFailure,
                            category,
                            &source_id,
                            &adapter_id,
                            started,
                        )
                        .await?;
                        return Err(failure(PlainCode::ServiceUnavailable, category));
                    }
                };
                (
                    serialized.into_bytes(),
                    EVIDENCE_SD_JWT_VC_MEDIA_TYPE,
                    Some(self.signer.key_id().to_owned()),
                )
            }
            ResponseFormat::SdJwtVcBatch => {
                let structured_projections = self.structured_projections(&request.requirement)?;
                // Each member maps and signs on its own, so each carries its own
                // confirmation, its own identifier, and independent disclosure
                // salts. A failure on any member releases nothing: the container
                // is assembled in full before the durable release, and there is
                // no partial batch and no per-member fallback.
                let mut inputs = Vec::with_capacity(members.len());
                for (member, holder_key) in members.iter().zip(request.holder_keys.iter()) {
                    let input = match sdjwt_vc::issuance_input(
                        member,
                        Some(holder_key),
                        &structured_projections,
                    ) {
                        Ok(input) => input,
                        Err(_) => {
                            self.append_failure(
                                &material,
                                operation,
                                AuditDecision::EvaluationFailure,
                                "sd-jwt-vc-mapping",
                                &source_id,
                                &adapter_id,
                                started,
                            )
                            .await?;
                            return Err(failure(
                                PlainCode::ServiceUnavailable,
                                "sd-jwt-vc-mapping",
                            ));
                        }
                    };
                    inputs.push(input);
                }
                let status = StatusIssuance::for_release(
                    requirement,
                    &resolved.subjects,
                    &member_scopes,
                    source_read,
                );
                let credentials = match self.sign_sd_jwt_members(inputs, status).await {
                    Ok(credentials) => credentials,
                    Err(category) => {
                        self.append_failure(
                            &material,
                            operation,
                            AuditDecision::SigningFailure,
                            category,
                            &source_id,
                            &adapter_id,
                            started,
                        )
                        .await?;
                        return Err(failure(PlainCode::ServiceUnavailable, category));
                    }
                };
                let envelope = SdJwtVcBatchEnvelope {
                    schema: SD_JWT_VC_BATCH_SCHEMA_V1.to_owned(),
                    envelope_type: SdJwtVcBatchEnvelopeType::SdJwtVcBatchEnvelope,
                    credentials,
                };
                // A batch multiplies one assertion by its member count, so the
                // response carries its own size bound. An oversized release is
                // refused rather than truncated.
                let bytes = serde_json::to_vec(&envelope)
                    .ok()
                    .filter(|bytes| bytes.len() <= MAX_SD_JWT_VC_BATCH_RESPONSE_BYTES);
                let Some(bytes) = bytes else {
                    self.append_failure(
                        &material,
                        operation,
                        AuditDecision::EvaluationFailure,
                        "release-serialization",
                        &source_id,
                        &adapter_id,
                        started,
                    )
                    .await?;
                    return Err(failure(
                        PlainCode::ServiceUnavailable,
                        "release-serialization",
                    ));
                };
                (
                    bytes,
                    EVIDENCE_SD_JWT_VC_BATCH_MEDIA_TYPE,
                    Some(self.signer.key_id().to_owned()),
                )
            }
            ResponseFormat::UnsignedJson => {
                // Unsigned output is never a recovery or fallback path for a
                // failed signer. Signed requests still attempt the provider,
                // which lets a recovered Transit dependency return to Ready.
                if !self.signer.ready() {
                    self.append_failure(
                        &material,
                        operation,
                        AuditDecision::SigningFailure,
                        "signing",
                        &source_id,
                        &adapter_id,
                        started,
                    )
                    .await?;
                    return Err(failure(PlainCode::ServiceUnavailable, "signing"));
                }
                let envelope = UnsignedEvidenceEnvelope {
                    schema: EVIDENCE_UNSIGNED_ENVELOPE_SCHEMA_V1.to_owned(),
                    envelope_type: UnsignedEnvelopeType::UnsignedEvidenceEnvelope,
                    integrity_protection: UnsignedIntegrityProtection::None,
                    warning: UnsignedEnvelopeWarning::NotCryptographicallyVerifiable,
                    evidence: members.swap_remove(0),
                };
                let bytes = serde_json::to_vec(&envelope)
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "release-serialization"));
                let bytes = match bytes {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        self.append_failure(
                            &material,
                            operation,
                            AuditDecision::EvaluationFailure,
                            "release-serialization",
                            &source_id,
                            &adapter_id,
                            started,
                        )
                        .await?;
                        return Err(error);
                    }
                };
                (bytes, EVIDENCE_UNSIGNED_MEDIA_TYPE, None)
            }
        };

        let mut release = material.event(
            operation,
            AuditPhase::DisclosureRelease,
            AuditDecision::Released,
            elapsed_millis(started),
        );
        release.source_id = Some(source_id.clone());
        release.adapter_id = Some(adapter_id.clone());
        release.disclosed_concepts = Some(disclosed_concepts);
        // Exactly one terminal release event names the complete released set.
        // A release of one assertion keeps the singular member every release
        // already carried, so a reader never counts one release twice. Per
        // member events are not emitted: a failed append after an earlier one
        // would leave a durable record describing a credential that was never
        // released.
        if evidence_ids.len() == 1 {
            release.evidence_id = evidence_ids.pop();
        } else {
            release.evidence_ids = Some(evidence_ids);
        }
        release.signing_key_id = signing_key_id;
        // Admission to the terminal release append is the disclosure-begin
        // boundary. This final guard prevents admission after expiry. The
        // append itself is not wrapped in the acquisition timeout: once
        // admitted it must complete, and its exact audited bytes may return
        // after expiry.
        // The release record has no closed decision for a refused grant, so
        // the failure is a `DependencyFailure` and its `safeErrorCategory`
        // (`grant-expired` or `acquisition-budget`) is the distinguishing field.
        if let Err(error) = release_admission(acquisition_deadline, grant_deadline) {
            self.append_failure(
                &material,
                operation,
                AuditDecision::DependencyFailure,
                error.category(),
                &source_id,
                &adapter_id,
                started,
            )
            .await?;
            return Err(error);
        }

        self.audit
            .append(release)
            .await
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "release-audit"))?;
        Ok(ReleasedEvidence {
            format,
            media_type,
            bytes,
        })
    }

    /// Answer one public certificate check, on a route that takes no
    /// credential and reads registry data.
    ///
    /// The active authority's `publicCheck` activation is the only admission.
    /// The presented document number resolves the activated subject, the
    /// Source is read with Evidence's own credentials, and the stored check
    /// code is compared in constant time and removed before anything else sees
    /// the facts. Every miss answers one identical not-found problem and is
    /// audited with its own decision. The answer bytes are serialized before
    /// the durable release record and returned unchanged after it.
    pub async fn evaluate_public_check(
        &self,
        operation: &str,
        request: &PublicCheckRequest,
    ) -> Result<Vec<u8>, RuntimeFailure> {
        self.evaluate_public_check_at(operation, None, request, None)
            .await
    }

    pub(crate) async fn evaluate_public_check_at(
        &self,
        operation: &str,
        trace_id: Option<TraceId>,
        request: &PublicCheckRequest,
        evaluation_time: Option<chrono::DateTime<Utc>>,
    ) -> Result<Vec<u8>, RuntimeFailure> {
        if operation.len() < 16
            || operation.len() > MAX_OPERATION_BYTES
            || operation.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return Err(failure(PlainCode::ServiceUnavailable, "operation-id"));
        }
        // The server registers the route only for an activated check, so a
        // runtime without one answers exactly as an unknown route would.
        let activation = self
            .bundle()
            .public_check_activation()
            .ok_or_else(|| failure(PlainCode::ResourceNotFound, "unknown-route"))?;
        let requirement = self
            .kernel
            .requirement(&activation.requirement)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "requirement"))?;
        // The definition declares its purposes; a public check has no caller
        // to choose one, so it is attributed to the first.
        let purpose = requirement
            .purposes
            .first()
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "requirement"))?;
        let subject = self.public_check_subject(requirement, &request.document_number)?;
        let started = Instant::now();
        // One clock read, as on the relying path: the Source, the derivation
        // and the answer all see this one instant.
        let observed_at = evaluation_time.unwrap_or_else(Utc::now).trunc_subsecs(0);
        let material = self.public_check_audit_material(requirement, purpose, &subject)?;
        let subjects = std::slice::from_ref(&subject);
        let stage = self
            .execute_source_stage(
                SourceStageRequest {
                    requirement,
                    purpose,
                    subjects,
                    requester: PUBLIC_CHECK_REQUESTER,
                },
                SourceStageAudit::PublicCheck(&material, trace_id.as_ref()),
                operation,
                started,
                observed_at,
            )
            .await?;
        let (source_id, adapter_id, acquisition_deadline) = (
            stage.source_id,
            stage.adapter_id,
            stage.acquisition_deadline,
        );
        let terminal = |decision: PublicCheckAuditDecision, category: &'static str| {
            self.append_public_check_failure(
                &material,
                operation,
                decision,
                category,
                &source_id,
                &adapter_id,
                started,
            )
        };

        let mut facts = match stage.lookup {
            LookupResult::Match(facts) => facts,
            LookupResult::NoMatch => {
                terminal(PublicCheckAuditDecision::NoMatch, "no-match").await?;
                return Err(public_check_miss());
            }
            LookupResult::Ambiguous => {
                terminal(PublicCheckAuditDecision::Ambiguous, "ambiguous").await?;
                return Err(public_check_miss());
            }
            LookupResult::Unresolved => {
                terminal(PublicCheckAuditDecision::Unresolved, "unresolved").await?;
                return Err(public_check_miss());
            }
        };
        // The code is compared once, here, and leaves the fact set before
        // derivation. An absent or malformed stored code costs the same
        // comparison and is the same miss.
        let code_matches =
            stored_code_matches(&request.check_code, facts.get(&activation.check_code_fact));
        facts.remove(&activation.check_code_fact);
        if !code_matches {
            terminal(PublicCheckAuditDecision::CodeMismatch, "code-mismatch").await?;
            return Err(public_check_miss());
        }

        let selectors =
            match selector_input_value(subjects, &requirement.derivation.selector_inputs) {
                Ok(selectors) => selectors,
                Err(error) => {
                    terminal(
                        PublicCheckAuditDecision::EvaluationFailure,
                        error.category(),
                    )
                    .await?;
                    return Err(error);
                }
            };
        // No relying party and no holder key exist here, so values project
        // under the scope-free holder-bound form.
        let values = match self.kernel.derive_and_validate_with_selectors(
            &activation.requirement,
            &facts,
            &selectors,
            observed_at,
            ValueProjection {
                scope: EvidenceScope::HolderBound,
                binding_key: self.subject_binding_secret.expose_secret(),
                binding_key_version: self.bundle().config.subject_binding.key_version.get(),
            },
        ) {
            Ok(values) => values,
            Err(error) => {
                let category = kernel_failure_category(&error);
                let (decision, outcome) = match error {
                    KernelError::Extraction | KernelError::DerivationInput => {
                        (PublicCheckAuditDecision::FactMissing, public_check_miss())
                    }
                    KernelError::SourceProtocol => (
                        PublicCheckAuditDecision::DependencyFailure,
                        failure(kernel_failure_problem(&error), category),
                    ),
                    _ => (
                        PublicCheckAuditDecision::EvaluationFailure,
                        failure(kernel_failure_problem(&error), category),
                    ),
                };
                terminal(decision, category).await?;
                return Err(outcome);
            }
        };

        let concept_uri = |handle: &str| {
            requirement
                .concepts
                .iter()
                .find(|concept| concept.handle == handle)
                .map(|concept| concept.id.clone())
        };
        let answer = concept_uri(&activation.status_output)
            .zip(concept_uri(&activation.fields_output))
            .and_then(|(status, fields)| {
                PublicCheckAnswer::from_values(values.as_slice(), &status, &fields, observed_at)
                    .ok()
                    .map(|answer| (answer, vec![status, fields]))
            })
            .and_then(|(answer, concepts)| {
                serde_json::to_vec(&answer)
                    .ok()
                    .map(|bytes| (bytes, concepts))
            });
        let Some((bytes, disclosed_concepts)) = answer else {
            terminal(
                PublicCheckAuditDecision::EvaluationFailure,
                "public-check-answer",
            )
            .await?;
            return Err(failure(
                PlainCode::ServiceUnavailable,
                "public-check-answer",
            ));
        };

        // Admission to the release append is the disclosure-begin boundary,
        // exactly as on the relying path.
        if tokio::time::Instant::now() >= acquisition_deadline {
            terminal(
                PublicCheckAuditDecision::DependencyFailure,
                "acquisition-budget",
            )
            .await?;
            return Err(failure(
                PlainCode::DependencyUnavailable,
                "acquisition-budget",
            ));
        }
        let mut release = material.event(
            operation,
            AuditPhase::DisclosureRelease,
            PublicCheckAuditDecision::Released,
            &source_id,
            &adapter_id,
            elapsed_millis(started),
        );
        release.disclosed_concepts = Some(disclosed_concepts);
        self.audit
            .append_public_check(release)
            .await
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "release-audit"))?;
        Ok(bytes)
    }

    /// The one subject of the activated definition, resolved from the
    /// presented document number. Validation proved the definition has one
    /// role with one single-field profile, so anything else is a package
    /// fault, not a caller error.
    fn public_check_subject(
        &self,
        requirement: &RequirementConfig,
        document_number: &str,
    ) -> Result<ResolvedSubject, RuntimeFailure> {
        let package_fault = || failure(PlainCode::ServiceUnavailable, "public-check-subject");
        let role = requirement
            .subject_roles
            .first()
            .ok_or_else(package_fault)?;
        let profile_name = role.selector_profiles.first().ok_or_else(package_fault)?;
        let profile = self
            .bundle()
            .config
            .selector_profiles
            .get(profile_name)
            .ok_or_else(package_fault)?;
        let mut fields = profile.fields.keys();
        let (Some(field), None) = (fields.next(), fields.next()) else {
            return Err(package_fault());
        };
        let values = BTreeMap::from([(
            field.to_owned(),
            SelectorValue::String(document_number.to_owned()),
        )]);
        resolve_public_check_subject(self.bundle(), &role.role, profile_name, profile, &values)
            .map_err(|_| failure(PlainCode::InvalidSelector, "selector"))
    }

    fn public_check_audit_material(
        &self,
        requirement: &RequirementConfig,
        purpose: &str,
        subject: &ResolvedSubject,
    ) -> Result<PublicCheckAuditMaterial, RuntimeFailure> {
        let bundle = self.bundle();
        let scope = audit_scope_public_check(&bundle.config.service.trust_domain, purpose);
        let protected = subject
            .public_check_audit_pseudonym_input(purpose)
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "subject-pseudonym"))?;
        let pseudonym = self
            .audit
            .pseudonym("subject-selector-bundle", &scope, &protected)
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        // A public check exists only under an activated authority, so both
        // authority members are always present.
        let (Some(authority_revision), Some(effective_grant_digest)) =
            (bundle.authority_revision(), bundle.effective_grant_digest())
        else {
            return Err(failure(PlainCode::ServiceUnavailable, "authority-revision"));
        };
        Ok(PublicCheckAuditMaterial {
            assurance_profile: bundle.config.assurance_profile,
            requirement: requirement.id.clone(),
            bundle_revision: bundle.package_digest().to_owned(),
            authority_revision: authority_revision.to_owned(),
            effective_grant_digest: effective_grant_digest.to_owned(),
            purpose: purpose.to_owned(),
            subject: AuditSubject {
                role: subject.role.clone(),
                selector_profile: subject.selector_profile.clone(),
                selector_bundle_pseudonym: Some(pseudonym),
            },
        })
    }

    fn request_batch_item_audit_material(
        &self,
        scope: &str,
        resolved: &ResolvedAuthorization,
        approver: Option<&str>,
    ) -> Result<RequestBatchItemAuditMaterial, RuntimeFailure> {
        let grant_pseudonym = resolved
            .grant_id
            .as_deref()
            .map(|grant| self.audit.pseudonym("grant", scope, grant.as_bytes()))
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let approver_pseudonym = self.approver_audit_pseudonym(scope, resolved, approver)?;
        let subjects = resolved
            .subjects
            .iter()
            .map(|subject| {
                let protected = subject
                    .audit_pseudonym_input(&resolved.subject_scope, &resolved.purpose)
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "subject-pseudonym"))?;
                let pseudonym = self
                    .audit
                    .pseudonym("subject-selector-bundle", scope, &protected)
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
                Ok(AuditSubject {
                    role: subject.role.clone(),
                    selector_profile: subject.selector_profile.clone(),
                    selector_bundle_pseudonym: Some(pseudonym),
                })
            })
            .collect::<Result<Vec<_>, RuntimeFailure>>()?;
        Ok(RequestBatchItemAuditMaterial {
            authority: AuditAuthority {
                kind: map_authority_kind(resolved.authority_kind),
                grant_pseudonym,
                approver_pseudonym,
            },
            subjects,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn evaluate_request_batch_item(
        &self,
        audit_material: &RequestBatchAuditMaterial,
        item_index: u8,
        item: &AuthorizedRequestBatchItem,
        requester: &str,
        operation: &str,
        started: Instant,
        observed_at: chrono::DateTime<Utc>,
        issued_at: chrono::DateTime<Utc>,
    ) -> Result<RequestBatchItemEvaluation, RuntimeFailure> {
        let (facts, acquisition_deadline) = self
            .acquire_request_batch_item(
                audit_material,
                item_index,
                &item.resolved,
                requester,
                operation,
                started,
                observed_at,
            )
            .await?;
        let Some(facts) = facts else {
            return Ok(RequestBatchItemEvaluation::EvidenceNotAvailable {
                acquisition_deadline,
            });
        };
        self.complete_request_batch_item(item, &facts, observed_at, issued_at, acquisition_deadline)
            .await
    }

    async fn complete_request_batch_item(
        &self,
        item: &AuthorizedRequestBatchItem,
        facts: &AcquiredFacts,
        observed_at: chrono::DateTime<Utc>,
        issued_at: chrono::DateTime<Utc>,
        acquisition_deadline: tokio::time::Instant,
    ) -> Result<RequestBatchItemEvaluation, RuntimeFailure> {
        let requirement = self
            .kernel
            .requirement(&item.request.requirement)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "requirement"))?;
        let derivation_selectors = selector_input_value(
            &item.resolved.subjects,
            &requirement.derivation.selector_inputs,
        )?;
        let values = match self.kernel.derive_and_validate_with_selectors(
            &item.request.requirement,
            &facts.values,
            &derivation_selectors,
            observed_at,
            ValueProjection {
                scope: evidence_scope(&item.resolved.subject_scope, &item.request.request_nonce),
                binding_key: self.subject_binding_secret.expose_secret(),
                binding_key_version: self.bundle().config.subject_binding.key_version.get(),
            },
        ) {
            Ok(values) => values,
            Err(error) if kernel_failure_problem(&error) == PlainCode::EvidenceNotAvailable => {
                return Ok(RequestBatchItemEvaluation::EvidenceNotAvailable {
                    acquisition_deadline,
                });
            }
            Err(error) => {
                return Err(failure(
                    kernel_failure_problem(&error),
                    kernel_failure_category(&error),
                ));
            }
        };
        let subjects = self.subject_bindings(&item.resolved, &item.resolved.subject_scope)?;
        let evidence_id = format!("urn:ulid:{}", ulid::Ulid::generate());
        let (channel, valid_until_cap) =
            construction_channel(facts.presented.as_deref(), facts.valid_until);
        let evidence = self
            .kernel
            .construct_evidence(
                &item.request.requirement,
                values,
                EvidenceConstruction {
                    evidence_id: &evidence_id,
                    purpose: &item.request.purpose,
                    scope: evidence_scope(
                        &item.resolved.subject_scope,
                        &item.request.request_nonce,
                    ),
                    issued_at,
                    observed_at,
                    source_valid_until: valid_until_cap,
                    channel,
                    subjects,
                },
            )
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "evidence-construction"))?;
        let concepts = evidence
            .supported_values
            .iter()
            .map(|value| value.provides_value_for.clone())
            .collect();
        let evidence = self
            .signer
            .sign_json(&evidence)
            .await
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "signing"))?;
        Ok(RequestBatchItemEvaluation::Evidence {
            evidence,
            evidence_id,
            concepts,
            acquisition_deadline,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn acquire_request_batch_item(
        &self,
        audit_material: &RequestBatchAuditMaterial,
        item_index: u8,
        resolved: &ResolvedAuthorization,
        requester: &str,
        operation: &str,
        started: Instant,
        observed_at: chrono::DateTime<Utc>,
    ) -> Result<(Option<AcquiredFacts>, tokio::time::Instant), RuntimeFailure> {
        let requirement = self
            .kernel
            .requirement(&resolved.requirement)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "requirement"))?;
        let source_id = acquisition_source(&requirement.acquisition, resolved)?;
        let stage = self
            .execute_request_batch_source_stage(
                audit_material,
                item_index,
                operation,
                source_id,
                &requirement.acquisition,
                resolved,
                requester,
                started,
                observed_at,
            )
            .await?;
        match stage.lookup {
            LookupResult::Match(values) => Ok((
                Some(AcquiredFacts {
                    values,
                    valid_until: stage.valid_until,
                    presented: stage.presented,
                }),
                stage.acquisition_deadline,
            )),
            LookupResult::NoMatch | LookupResult::Ambiguous | LookupResult::Unresolved => {
                Ok((None, stage.acquisition_deadline))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_request_batch_source_stage(
        &self,
        audit_material: &RequestBatchAuditMaterial,
        item_index: u8,
        operation: &str,
        source_id: &str,
        acquisition: &AcquisitionConfig,
        resolved: &ResolvedAuthorization,
        requester: &str,
        started: Instant,
        observed_at: chrono::DateTime<Utc>,
    ) -> Result<SourceStageOutcome, RuntimeFailure> {
        let (source_id, adapter_id) = self.source_identity(source_id)?;
        let executor = self
            .sources
            .get(&source_id)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "source-plan"))?;
        // Selector resolution already refused every item whose values the
        // inputs schema refuses, so a failure here is not the caller's.
        let inputs = executor.inputs(resolved).map_err(pack_source_failure)?;
        let comparison = comparison_operand(executor, acquisition, &resolved.subjects)?;
        let attribution = source_attribution(executor, requester, &resolved.purpose, comparison)?;
        let mut access = audit_material.event(
            operation,
            EvidenceRequestBatchAuditPhase::AccessAttempt,
            EvidenceRequestBatchAuditDecision::Authorized,
            elapsed_millis(started),
        );
        access.source_id = Some(source_id.clone());
        access.adapter_id = Some(adapter_id.clone());
        access.execution_bounds = Some(self.source_execution_bounds());
        access.item_indices = Some(vec![item_index]);
        access.item_groups = Some(vec![audit_material.item_group(item_index)?]);
        access.call_context = audit_material
            .call_context
            .as_ref()
            .map(|context| self.audit.call_context(context))
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let hooks = Arc::new(SourceAccessIntent::new(
            Arc::clone(&self.audit),
            SourceAccessEvent::Batch(access, audit_material.trace_id.clone()),
            executor.intent(),
        ));
        let lookup = executor
            .execute_with_attribution(inputs, observed_at, hooks, attribution)
            .await
            .map_err(pack_source_diagnosed_failure)?;
        Ok(SourceStageOutcome {
            lookup: lookup.lookup,
            source_id,
            adapter_id,
            valid_until: lookup.valid_until,
            presented: lookup.presented,
            acquisition_deadline: lookup.acquisition_deadline,
            channel_mismatch: lookup.channel_mismatch,
            extract_published_at: lookup.extract_published_at,
        })
    }

    async fn abort_request_batch<T>(
        &self,
        audit_material: &RequestBatchAuditMaterial,
        operation: &str,
        started: Instant,
        error: RuntimeFailure,
    ) -> Result<T, RuntimeFailure> {
        let mut aborted = audit_material.event(
            operation,
            EvidenceRequestBatchAuditPhase::TerminalFailure,
            EvidenceRequestBatchAuditDecision::Aborted,
            elapsed_millis(started),
        );
        aborted.safe_error_category = Some(error.category().to_owned());
        self.audit
            .append_request_batch(aborted)
            .await
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "failure-audit"))?;
        Err(error)
    }

    /// Read the one Source a requirement acquires through for the presented
    /// subjects. The stage sees the requirement, the purpose, the subjects and
    /// the requester the Source is told about, never a grant: the relying path
    /// reaches it after authorization, and a public check reaches it with the
    /// active authority's `publicCheck` activation as its only admission.
    async fn execute_source_stage(
        &self,
        request: SourceStageRequest<'_>,
        audit: SourceStageAudit<'_>,
        operation: &str,
        started: Instant,
        observed_at: chrono::DateTime<Utc>,
    ) -> Result<SourceStageOutcome, RuntimeFailure> {
        let source_id =
            acquisition_source_for_subjects(&request.requirement.acquisition, request.subjects)?;
        let (source_id, adapter_id) = self.source_identity(source_id)?;
        let executor = self
            .sources
            .get(&source_id)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "source-plan"))?;
        // A value the Source's inputs schema refuses is the caller's malformed
        // selector. The relying routes refuse it during selector resolution; a
        // public check, which has no selector resolution behind the presented
        // number, refuses it here. It answers exactly as a selector-profile
        // refusal does, before any audit line or Source request.
        let inputs =
            executor
                .inputs_for_subjects(request.subjects)
                .map_err(|error| match error {
                    SubjectInputsError::Schema => failure(PlainCode::InvalidSelector, "selector"),
                    error => pack_source_failure(error.into()),
                })?;
        let comparison =
            comparison_operand(executor, &request.requirement.acquisition, request.subjects)?;
        let attribution =
            source_attribution(executor, request.requester, request.purpose, comparison)?;
        let access = match audit {
            SourceStageAudit::Relying(material, call_context, trace_id) => {
                let mut access = material.event(
                    operation,
                    AuditPhase::AccessAttempt,
                    AuditDecision::Authorized,
                    elapsed_millis(started),
                );
                access.source_id = Some(source_id.clone());
                access.adapter_id = Some(adapter_id.clone());
                access.execution_bounds = Some(self.source_execution_bounds());
                access.trace_id = trace_id.cloned();
                access.call_context = call_context
                    .map(|context| self.audit.call_context(context))
                    .transpose()
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
                SourceAccessEvent::Single(access)
            }
            SourceStageAudit::PublicCheck(material, trace_id) => {
                let mut access = material.event(
                    operation,
                    AuditPhase::AccessAttempt,
                    PublicCheckAuditDecision::Authorized,
                    &source_id,
                    &adapter_id,
                    elapsed_millis(started),
                );
                access.execution_bounds = Some(self.source_execution_bounds());
                SourceAccessEvent::PublicCheck(access, trace_id.cloned())
            }
        };
        let hooks = Arc::new(SourceAccessIntent::new(
            Arc::clone(&self.audit),
            access,
            executor.intent(),
        ));
        let lookup = match executor
            .execute_with_attribution(inputs, observed_at, hooks, attribution)
            .await
        {
            Ok(lookup) => lookup,
            Err(error) => {
                let category = error.category();
                let failure = pack_source_diagnosed_failure(error);
                if category != PackSourceError::Audit {
                    match audit {
                        SourceStageAudit::Relying(material, ..) => {
                            self.append_failure(
                                material,
                                operation,
                                AuditDecision::DependencyFailure,
                                failure.category(),
                                &source_id,
                                &adapter_id,
                                started,
                            )
                            .await?;
                        }
                        SourceStageAudit::PublicCheck(material, _) => {
                            self.append_public_check_failure(
                                material,
                                operation,
                                PublicCheckAuditDecision::DependencyFailure,
                                failure.category(),
                                &source_id,
                                &adapter_id,
                                started,
                            )
                            .await?;
                        }
                    }
                }
                return Err(failure);
            }
        };
        Ok(SourceStageOutcome {
            lookup: lookup.lookup,
            source_id,
            adapter_id,
            valid_until: lookup.valid_until,
            presented: lookup.presented,
            acquisition_deadline: lookup.acquisition_deadline,
            channel_mismatch: lookup.channel_mismatch,
            extract_published_at: lookup.extract_published_at,
        })
    }

    /// Refuse, during selector resolution, a selector value that passes its
    /// profile but that the inputs schema of the acquiring Source refuses, or
    /// that is the holder-presented comparison operand and the host access
    /// attribution refuses. Such a value can never be sent, so it is the
    /// caller's malformed selector: it answers as a profile refusal does, is
    /// charged to the selector-failure budget, and leaves no audit entry or
    /// source effect. A batch item refused here refuses the whole batch before
    /// any item reaches a Source. Any other failure to place the subjects (no
    /// acquisition channel, no executor, a projection failure, a comparison
    /// operand that cannot be read) is not a selector fault and is left to the
    /// source stage, which meets it again and refuses it there.
    async fn refuse_selector_the_source_inputs_reject(
        &self,
        resolved: &ResolvedAuthorization,
        selector_limit_key: &str,
    ) -> Result<(), RuntimeFailure> {
        let Some((acquisition, executor)) = self
            .kernel
            .requirement(&resolved.requirement)
            .and_then(|requirement| {
                let source_id = acquisition_source(&requirement.acquisition, resolved).ok()?;
                Some((&requirement.acquisition, self.sources.get(source_id)?))
            })
        else {
            return Ok(());
        };
        let schema_refused = matches!(
            executor.inputs_for_subjects(&resolved.subjects),
            Err(SubjectInputsError::Schema)
        );
        // The comparison operand is the caller's selector value too. One the
        // host access attribution refuses (blank, a control character, over
        // its byte bound) can never be compared, so it is refused here like a
        // schema-refused value rather than failing the acquisition later.
        let comparison_refused = matches!(
            comparison_operand(executor, acquisition, &resolved.subjects),
            Ok(Some(operand)) if !acceptable_attribution_value(operand.value)
        );
        if !schema_refused && !comparison_refused {
            return Ok(());
        }
        self.rate_limiter
            .record_selector_failure(selector_limit_key)
            .await
            .map_err(map_selector_limit)?;
        Err(failure(PlainCode::InvalidSelector, "selector"))
    }

    fn source_identity(&self, source_id: &str) -> Result<(String, String), RuntimeFailure> {
        let source = self
            .bundle()
            .config
            .sources
            .get(source_id)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "source-plan"))?;
        Ok((source_id.to_owned(), source.pack.id.as_str().to_owned()))
    }

    fn audit_material(
        &self,
        scope: &str,
        caller: AuditCaller,
        resolved: &ResolvedAuthorization,
        approver: Option<&str>,
        format: ResponseFormat,
    ) -> Result<AuditMaterial, RuntimeFailure> {
        let AuditCaller {
            requester_pseudonym,
            actor_pseudonym,
            actor_kind,
            client_pseudonym,
        } = caller;
        let grant_pseudonym = resolved
            .grant_id
            .as_deref()
            .map(|grant| self.audit.pseudonym("grant", scope, grant.as_bytes()))
            .transpose()
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        let approver_pseudonym = self.approver_audit_pseudonym(scope, resolved, approver)?;
        let subjects = resolved
            .subjects
            .iter()
            .map(|subject| {
                let protected = subject
                    .audit_pseudonym_input(&resolved.subject_scope, &resolved.purpose)
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "subject-pseudonym"))?;
                let pseudonym = self
                    .audit
                    .pseudonym("subject-selector-bundle", scope, &protected)
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
                Ok(AuditSubject {
                    role: subject.role.clone(),
                    selector_profile: subject.selector_profile.clone(),
                    selector_bundle_pseudonym: Some(pseudonym),
                })
            })
            .collect::<Result<Vec<_>, RuntimeFailure>>()?;
        Ok(AuditMaterial {
            assurance_profile: self.bundle().config.assurance_profile,
            requirement: resolved.requirement.clone(),
            bundle_revision: self.bundle().package_digest().to_owned(),
            authority_revision: self.bundle().authority_revision().map(str::to_owned),
            effective_grant_digest: self.bundle().effective_grant_digest().map(str::to_owned),
            purpose: resolved.purpose.clone(),
            requester_pseudonym,
            actor_pseudonym,
            actor_kind,
            client_pseudonym,
            authority: AuditAuthority {
                kind: map_authority_kind(resolved.authority_kind),
                grant_pseudonym,
                approver_pseudonym,
            },
            subjects,
            response_protection: map_response_protection(format),
        })
    }

    fn approver_audit_pseudonym(
        &self,
        scope: &str,
        resolved: &ResolvedAuthorization,
        approver: Option<&str>,
    ) -> Result<Option<String>, RuntimeFailure> {
        if resolved.grant_id.is_none() {
            return Ok(None);
        }
        let approver =
            approver.ok_or_else(|| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))?;
        self.audit
            .pseudonym("approver", scope, approver.as_bytes())
            .map(Some)
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "audit-pseudonym"))
    }

    async fn append_authorization_refusal(
        &self,
        operation: &str,
        caller: AuditCaller,
        grant_pseudonym: Option<String>,
        started: Instant,
    ) -> Result<(), RuntimeFailure> {
        let AuditCaller {
            requester_pseudonym,
            actor_pseudonym,
            actor_kind,
            client_pseudonym,
        } = caller;
        let mut event = EvidenceAuthorizationRefusalAuditEvent::new(
            self.bundle().config.assurance_profile,
            operation.to_owned(),
            self.bundle().package_digest().to_owned(),
            requester_pseudonym,
            elapsed_millis(started),
        );
        event.actor_pseudonym = actor_pseudonym;
        event.actor_kind = actor_kind;
        event.client_pseudonym = client_pseudonym;
        event.grant_pseudonym = grant_pseudonym;
        self.audit
            .append_authorization_refusal(event)
            .await
            .map(|_| ())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "authorization-refusal-audit"))
    }

    /// The claim each concept of one requirement projects into an SD-JWT VC.
    ///
    /// The projection re-encodes the constructed payload and re-derives
    /// nothing, so every member of one release shares it.
    fn structured_projections(
        &self,
        requirement_id: &str,
    ) -> Result<BTreeMap<String, String>, RuntimeFailure> {
        Ok(self
            .kernel
            .requirement(requirement_id)
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "sd-jwt-vc-mapping"))?
            .concepts
            .iter()
            .filter_map(|concept| {
                concept
                    .sd_jwt_vc
                    .as_ref()
                    .map(|projection| (concept.id.clone(), projection.claim.clone()))
            })
            .collect())
    }

    /// The subject bindings one released member carries, under the one scope
    /// that member is issued to.
    fn subject_bindings(
        &self,
        resolved: &ResolvedAuthorization,
        subject_scope: &ResolvedSubjectScope,
    ) -> Result<Vec<SubjectBinding>, RuntimeFailure> {
        resolved
            .subjects
            .iter()
            .map(|subject| {
                subject
                    .binding(
                        self.subject_binding_secret.expose_secret(),
                        self.bundle().config.subject_binding.key_version.get(),
                        &self.bundle().config.service.trust_domain,
                        subject_scope.as_binding_scope(),
                        &resolved.purpose,
                    )
                    .map(|binding| SubjectBinding {
                        role: subject.role.clone(),
                        binding,
                    })
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "subject-binding"))
            })
            .collect()
    }

    /// Sign the mapped SD-JWT VC members of one release. For a requirement
    /// that declares `credentialStatus`, one issuance transaction allocates
    /// an entry per member, every member is signed with its `status_list`
    /// reference while the transaction is open, and the transaction commits
    /// before any credential is returned. Any ledger, deadline or commit
    /// failure returns no credential. The error is the safe category the
    /// caller audits and answers with.
    async fn sign_sd_jwt_members(
        &self,
        inputs: Vec<SdJwtIssuanceInput>,
        status: Option<StatusIssuance<'_>>,
    ) -> Result<Vec<String>, &'static str> {
        const SIGNING: &str = "signing";
        let Some(status) = status else {
            let mut signed = Vec::with_capacity(inputs.len());
            for input in inputs {
                signed.push(
                    self.signer
                        .sign_sd_jwt_vc(input)
                        .await
                        .map_err(|_| SIGNING)?,
                );
            }
            return Ok(signed);
        };
        let refused = |error: StatusError| {
            tracing::warn!(
                error = %error,
                "credential status allocation failed; no credential is released"
            );
            CREDENTIAL_STATUS_CATEGORY
        };
        let ledger = self
            .credential_status
            .as_ref()
            .ok_or(CREDENTIAL_STATUS_CATEGORY)?;
        let subject = status
            .subject
            .map(StatusSubject::from_resolved)
            .ok_or(CREDENTIAL_STATUS_CATEGORY)?;
        let holders = status
            .scopes
            .iter()
            .filter_map(|scope| match scope {
                ResolvedSubjectScope::HolderKeyThumbprint(thumbprint) => {
                    Some(HolderKeyThumbprint::from_base64url(thumbprint))
                }
                ResolvedSubjectScope::Audience(_) => None,
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| CREDENTIAL_STATUS_CATEGORY)?;
        let members = if holders.is_empty() {
            CredentialMembers::Unbound {
                count: inputs.len(),
            }
        } else if holders.len() == inputs.len() {
            CredentialMembers::HolderBound(&holders)
        } else {
            return Err(CREDENTIAL_STATUS_CATEGORY);
        };
        // The ledger stores the instants the credentials carry.
        let first = inputs.first().ok_or(CREDENTIAL_STATUS_CATEGORY)?;
        let issued_at =
            chrono::DateTime::from_timestamp(first.iat, 0).ok_or(CREDENTIAL_STATUS_CATEGORY)?;
        let not_after =
            chrono::DateTime::from_timestamp(first.exp, 0).ok_or(CREDENTIAL_STATUS_CATEGORY)?;
        let mut transaction = ledger
            .ledger()
            .begin(ledger.issuance(), ledger.signing_deadline())
            .await
            .map_err(refused)?;
        let references = transaction
            .allocate(
                &AllocationFields {
                    requirement_id: status.requirement_id,
                    subject: &subject,
                    issued_at,
                    not_after,
                    source_read: status.source_read,
                },
                members,
            )
            .await
            .map_err(refused)?;
        let mut signed = Vec::with_capacity(inputs.len());
        for (mut input, reference) in inputs.into_iter().zip(&references) {
            input.status = Some(json!({
                "status_list": {"idx": reference.idx(), "uri": reference.uri()}
            }));
            // Dropping the open transaction on a signing failure rolls the
            // allocation back.
            signed.push(
                self.signer
                    .sign_sd_jwt_vc(input)
                    .await
                    .map_err(|_| SIGNING)?,
            );
        }
        // A fresh list is unserved until it is published, so its first
        // credentials would not verify until the next interval.
        let opened_list = transaction.opened_list();
        let committed = transaction.commit().await.map_err(refused)?;
        if committed != EntryStatus::Valid || opened_list {
            ledger.publisher().notify_changed();
        }
        Ok(signed)
    }

    #[allow(clippy::too_many_arguments)]
    async fn append_failure(
        &self,
        material: &AuditMaterial,
        operation: &str,
        decision: AuditDecision,
        category: &'static str,
        source_id: &str,
        adapter_id: &str,
        started: Instant,
    ) -> Result<(), RuntimeFailure> {
        let phase = match decision {
            AuditDecision::NoMatch
            | AuditDecision::Ambiguous
            | AuditDecision::Unresolved
            | AuditDecision::FactMissing => AuditPhase::Denial,
            _ => AuditPhase::TransientFailure,
        };
        let mut event = material.event(operation, phase, decision, elapsed_millis(started));
        event.source_id = Some(source_id.to_owned());
        event.adapter_id = Some(adapter_id.to_owned());
        event.safe_error_category = Some(category.to_owned());
        self.audit
            .append(event)
            .await
            .map(|_| ())
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "failure-audit"))
    }

    /// Record how a public check that reached its Source ended without a
    /// release. Every miss is a denial and every failure is transient, each
    /// with its own decision, though the caller sees one not-found problem for
    /// every miss.
    #[allow(clippy::too_many_arguments)]
    async fn append_public_check_failure(
        &self,
        material: &PublicCheckAuditMaterial,
        operation: &str,
        decision: PublicCheckAuditDecision,
        category: &'static str,
        source_id: &str,
        adapter_id: &str,
        started: Instant,
    ) -> Result<(), RuntimeFailure> {
        let phase = match decision {
            PublicCheckAuditDecision::DependencyFailure
            | PublicCheckAuditDecision::EvaluationFailure => AuditPhase::TransientFailure,
            _ => AuditPhase::Denial,
        };
        let mut event = material.event(
            operation,
            phase,
            decision,
            source_id,
            adapter_id,
            elapsed_millis(started),
        );
        event.safe_error_category = Some(category.to_owned());
        self.audit
            .append_public_check(event)
            .await
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "failure-audit"))
    }
}

/// The host-owned attribute-match comparison one acquisition sends: the
/// reviewed claim and normalisation profile, and the expected value read from
/// the authorized subject selector.
struct ComparisonOperand<'a> {
    claim: &'a str,
    value: &'a str,
    normalisation_profile: Option<&'a str>,
}

/// The comparison operand for `subjects`, when `executor` acquires through
/// the holder-presented channel and the requirement declares a comparison.
/// The channel is the executor's, so a request a dual-channel requirement
/// routes to its source channel has none.
fn comparison_operand<'a>(
    executor: &PackSourceExecutor,
    acquisition: &'a AcquisitionConfig,
    subjects: &'a [ResolvedSubject],
) -> Result<Option<ComparisonOperand<'a>>, RuntimeFailure> {
    if executor.channel() != ChannelKind::HolderPresented {
        return Ok(None);
    }
    let Some(holder_presented) = acquisition.holder_presented.as_ref() else {
        return Ok(None);
    };
    let (Some(claim), Some(selector)) = (
        &holder_presented.compared_claim,
        &holder_presented.compared_selector,
    ) else {
        return Ok(None);
    };
    let value = subjects
        .iter()
        .find(|s| s.role == selector.role && s.selector_profile == selector.profile)
        .and_then(|s| s.value(&selector.field))
        .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "source-attribution-selector"))?;
    let value = match value {
        ResolvedSelectorValue::String(v) | ResolvedSelectorValue::ControlledCode(v) => v.as_str(),
        _ => {
            return Err(failure(
                PlainCode::ServiceUnavailable,
                "source-attribution-selector-type",
            ))
        }
    };
    Ok(Some(ComparisonOperand {
        claim,
        value,
        normalisation_profile: holder_presented.normalisation_profile.as_deref(),
    }))
}

fn source_attribution(
    executor: &PackSourceExecutor,
    requester: &str,
    purpose: &str,
    comparison: Option<ComparisonOperand<'_>>,
) -> Result<
    Option<Arc<registry_adapter_engine::host_protocol::HostAccessAttribution>>,
    RuntimeFailure,
> {
    if !executor.requires_access_attribution() {
        return Ok(None);
    }
    let mut attr =
        registry_adapter_engine::host_protocol::HostAccessAttribution::try_new(requester, purpose)
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "source-attribution"))?;
    if let Some(comparison) = comparison {
        attr = attr
            .with_comparison(
                comparison.claim,
                comparison.value,
                comparison.normalisation_profile,
            )
            .map_err(|_| failure(PlainCode::ServiceUnavailable, "source-attribution"))?;
    }
    Ok(Some(Arc::new(attr)))
}

struct AuthorizedRequestBatchItem {
    request: EvidenceRequest,
    resolved: ResolvedAuthorization,
    audit: RequestBatchItemAuditMaterial,
}

enum RequestBatchItemEvaluation {
    Evidence {
        evidence: FlattenedJws,
        evidence_id: String,
        concepts: Vec<String>,
        acquisition_deadline: tokio::time::Instant,
    },
    EvidenceNotAvailable {
        acquisition_deadline: tokio::time::Instant,
    },
}

#[derive(Clone)]
struct RequestBatchItemAuditMaterial {
    authority: AuditAuthority,
    subjects: Vec<AuditSubject>,
}

struct RequestBatchAuditMaterial {
    trace_id: Option<TraceId>,
    call_context: Option<VerifiedCallContext>,
    assurance_profile: AssuranceProfile,
    requirement: String,
    bundle_revision: String,
    authority_revision: Option<String>,
    effective_grant_digest: Option<String>,
    purpose: String,
    requester_pseudonym: String,
    actor_pseudonym: Option<String>,
    actor_kind: Option<ActorKind>,
    client_pseudonym: Option<String>,
    items: Vec<RequestBatchItemAuditMaterial>,
}

impl RequestBatchAuditMaterial {
    fn event(
        &self,
        operation: &str,
        phase: EvidenceRequestBatchAuditPhase,
        decision: EvidenceRequestBatchAuditDecision,
        duration_milliseconds: u64,
    ) -> EvidenceRequestBatchAuditEvent {
        let mut event = EvidenceRequestBatchAuditEvent::new(
            self.assurance_profile,
            operation.to_owned(),
            phase,
            self.requirement.clone(),
            self.bundle_revision.clone(),
            self.purpose.clone(),
            self.requester_pseudonym.clone(),
            decision,
            duration_milliseconds,
        );
        event = event.with_authority_revision(
            self.authority_revision.clone(),
            self.effective_grant_digest.clone(),
        );
        event.actor_pseudonym = self.actor_pseudonym.clone();
        event.actor_kind = self.actor_kind;
        event.client_pseudonym = self.client_pseudonym.clone();
        event
    }

    fn item_group(
        &self,
        item_index: u8,
    ) -> Result<EvidenceRequestBatchAuditItemGroup, RuntimeFailure> {
        let item = self
            .items
            .get(usize::from(item_index))
            .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "request-batch-audit"))?;
        Ok(EvidenceRequestBatchAuditItemGroup {
            item_indices: vec![item_index],
            authority: item.authority.clone(),
            subjects: item.subjects.clone(),
        })
    }

    fn item_groups(&self) -> Result<Vec<EvidenceRequestBatchAuditItemGroup>, RuntimeFailure> {
        let indices = (0..self.items.len())
            .map(|index| {
                u8::try_from(index)
                    .map_err(|_| failure(PlainCode::ServiceUnavailable, "request-batch-audit"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.item_groups_for_indices(&indices)
    }

    fn item_groups_for_indices(
        &self,
        indices: &[u8],
    ) -> Result<Vec<EvidenceRequestBatchAuditItemGroup>, RuntimeFailure> {
        let mut groups: Vec<EvidenceRequestBatchAuditItemGroup> = Vec::new();
        for item_index in indices {
            let item = self
                .items
                .get(usize::from(*item_index))
                .ok_or_else(|| failure(PlainCode::ServiceUnavailable, "request-batch-audit"))?;
            if let Some(group) = groups
                .iter_mut()
                .find(|group| group.authority == item.authority && group.subjects == item.subjects)
            {
                group.item_indices.push(*item_index);
            } else {
                groups.push(EvidenceRequestBatchAuditItemGroup {
                    item_indices: vec![*item_index],
                    authority: item.authority.clone(),
                    subjects: item.subjects.clone(),
                });
            }
        }
        Ok(groups)
    }
}

enum SourceAccessEvent {
    Single(EvidenceAuditEvent),
    Batch(EvidenceRequestBatchAuditEvent, Option<TraceId>),
    PublicCheck(EvidencePublicCheckAuditEvent, Option<TraceId>),
}

/// One complete authorization's durable acquisition intent. Taking the event
/// once prevents the same audit entry being reused for another acquisition.
struct SourceAccessIntent {
    audit: Arc<EvidenceAuditLog>,
    event: tokio::sync::Mutex<Option<SourceAccessEvent>>,
    expected: registry_adapter_engine::evidence::EvidenceAcquisitionIntent,
}

impl SourceAccessIntent {
    fn new(
        audit: Arc<EvidenceAuditLog>,
        event: SourceAccessEvent,
        expected: registry_adapter_engine::evidence::EvidenceAcquisitionIntent,
    ) -> Self {
        Self {
            audit,
            event: tokio::sync::Mutex::new(Some(event)),
            expected,
        }
    }
}

impl registry_adapter_engine::evidence::EvidenceHostHooks for SourceAccessIntent {
    fn before_acquisition<'a>(
        &'a self,
        intent: registry_adapter_engine::evidence::EvidenceAcquisitionIntent,
    ) -> registry_adapter_engine::evidence::EvidenceHookFuture<'a> {
        Box::pin(async move {
            use registry_adapter_engine::evidence::EvidenceHookError;
            if intent != self.expected {
                return Err(EvidenceHookError::Authority);
            }
            let event = self
                .event
                .lock()
                .await
                .take()
                .ok_or(EvidenceHookError::Authority)?;
            match event {
                SourceAccessEvent::Single(event) => self.audit.append(event).await,
                SourceAccessEvent::Batch(event, trace_id) => {
                    self.audit
                        .append_request_batch_access(event, trace_id)
                        .await
                }
                SourceAccessEvent::PublicCheck(event, trace_id) => {
                    self.audit.append_public_check_access(event, trace_id).await
                }
            }
            .map_err(|_| EvidenceHookError::Audit)
        })
    }
}

/// The one channel the subjects of a matched grant select, or `None` when the
/// profiles select none or different ones (the runtime denies such a request).
fn matched_channel(
    acquisition: &AcquisitionConfig,
    matched: &MatchedEntitlement,
) -> Option<ChannelKind> {
    let mut selected = None;
    for subject in matched.subjects() {
        let channel = acquisition.channel_for_profile(&subject.selector_profile)?;
        if selected.is_some_and(|previous| previous != channel) {
            return None;
        }
        selected = Some(channel);
    }
    selected
}

/// Fold the entries that share a handle into one. The only collision that
/// folds is one definition granted on both of its channels for one purpose:
/// the source channel's entry stays the entry and the holder-presented
/// channel's shape becomes its alternative. Any other collision (two shapes on
/// one channel, different purposes under one handle) refuses the complete
/// document instead of publishing an arbitrary winner: a handle selects a
/// complete definition, not merely a requirement URI, and one authenticated
/// document must never make the public handle ambiguous. A channel is never
/// added beyond the entries the caller's own grants produced.
pub(crate) fn merge_channel_alternatives(
    entries: Vec<EvidenceDefinition>,
) -> Result<Vec<EvidenceDefinition>, RuntimeFailure> {
    let mut order = Vec::with_capacity(entries.len());
    let mut groups: BTreeMap<String, Vec<EvidenceDefinition>> = BTreeMap::new();
    for entry in entries {
        let group = groups.entry(entry.handle.clone()).or_default();
        if group.is_empty() {
            order.push(entry.handle.clone());
        }
        group.push(entry);
    }
    order
        .into_iter()
        .map(|handle| merge_handle_group(groups.remove(&handle).unwrap_or_default()))
        .collect()
}

fn merge_handle_group(
    mut group: Vec<EvidenceDefinition>,
) -> Result<EvidenceDefinition, RuntimeFailure> {
    let ambiguous = || failure(PlainCode::ServiceUnavailable, "discovery-ambiguous-handle");
    let Some(last) = group.pop() else {
        return Err(ambiguous());
    };
    let Some(other) = group.pop() else {
        // A source entry with no alternative states no channel, so a caller
        // holding only the source grant of a two-channel definition receives
        // exactly what a source-only definition produces.
        return Ok(unalternated_source(last));
    };
    if !group.is_empty() || other.requirement != last.requirement || other.purpose != last.purpose {
        return Err(ambiguous());
    }
    // The source channel's shape is the entry's own, so a client that ignores
    // `alternatives` requests exactly as it always did.
    let (mut source, presented) = match (other.channel, last.channel) {
        (Some(ChannelKind::Source), Some(ChannelKind::HolderPresented)) => (other, last),
        (Some(ChannelKind::HolderPresented), Some(ChannelKind::Source)) => (last, other),
        _ => return Err(ambiguous()),
    };
    source.alternatives.push(EvidenceDefinitionAlternative {
        channel: ChannelKind::HolderPresented,
        response_formats: presented.response_formats,
        subjects: presented.subjects,
    });
    Ok(source)
}

fn unalternated_source(mut entry: EvidenceDefinition) -> EvidenceDefinition {
    if entry.channel == Some(ChannelKind::Source) {
        entry.channel = None;
    }
    entry
}

/// The one Source a request may acquire through. Each subject's selector
/// profile selects a channel, and the request's profiles must all select the
/// same one: a request on a source profile never reaches the holder-presented
/// Source, and a request on a holder-presented profile never reaches the
/// source channel's. A profile that selects no channel, or subjects that
/// select different channels, are refused before any source effect.
pub(crate) fn acquisition_source<'a>(
    acquisition: &'a AcquisitionConfig,
    resolved: &ResolvedAuthorization,
) -> Result<&'a str, RuntimeFailure> {
    acquisition_source_for_subjects(acquisition, &resolved.subjects)
}

/// The one Source the presented subjects acquire through, under the rules of
/// [`acquisition_source`].
fn acquisition_source_for_subjects<'a>(
    acquisition: &'a AcquisitionConfig,
    subjects: &[ResolvedSubject],
) -> Result<&'a str, RuntimeFailure> {
    let mut selected = None;
    for subject in subjects {
        let source = acquisition
            .source_for_profile(&subject.selector_profile)
            .ok_or_else(acquisition_channel_refusal)?;
        if selected.is_some_and(|previous| previous != source) {
            return Err(acquisition_channel_refusal());
        }
        selected = Some(source);
    }
    selected.ok_or_else(acquisition_channel_refusal)
}

fn acquisition_channel_refusal() -> RuntimeFailure {
    refusal(
        RefusalCode::NotAuthorized,
        "acquisition-channel",
        RefusalNote::new(FailedCheck::AcquisitionChannel),
    )
}

/// The shared value-free source failure classification used by serving and offline tooling.
pub fn pack_source_failure(error: PackSourceError) -> RuntimeFailure {
    let (problem, category) = match error {
        PackSourceError::Plan => (PlainCode::ServiceUnavailable, "source-plan"),
        PackSourceError::Inputs => (PlainCode::ServiceUnavailable, "source-inputs"),
        PackSourceError::Authority => {
            return refusal(
                RefusalCode::NotAuthorized,
                "source-authority",
                RefusalNote::new(FailedCheck::SourceAuthority),
            )
        }
        PackSourceError::Audit => (PlainCode::ServiceUnavailable, "access-audit"),
        PackSourceError::Budget => (PlainCode::DependencyUnavailable, "acquisition-budget"),
        PackSourceError::Protocol => (PlainCode::DependencyUnavailable, "source-protocol"),
        PackSourceError::Dependency => (PlainCode::DependencyUnavailable, "source-unavailable"),
        // The executor closes a channel mismatch to a flagged no match, so a
        // served acquisition never fails with it; it stays a 422 if it does.
        PackSourceError::ChannelMismatch => {
            (PlainCode::EvidenceNotAvailable, "evidence-unavailable")
        }
        PackSourceError::ExtractUnavailable => (
            PlainCode::DependencyUnavailable,
            "source-extract-unavailable",
        ),
        PackSourceError::ExtractStale => (PlainCode::DependencyUnavailable, "source-extract-stale"),
        PackSourceError::StatementRefused => {
            (PlainCode::DependencyUnavailable, "source-statement-refused")
        }
        PackSourceError::StatementParameter => (
            PlainCode::DependencyUnavailable,
            "source-statement-parameter",
        ),
        PackSourceError::StatementBudget => {
            (PlainCode::DependencyUnavailable, "source-statement-budget")
        }
        PackSourceError::StatementResult => {
            (PlainCode::DependencyUnavailable, "source-statement-result")
        }
        PackSourceError::StatementUnavailable => (
            PlainCode::DependencyUnavailable,
            "source-statement-unavailable",
        ),
        PackSourceError::ResponseTooLarge => {
            (PlainCode::DependencyUnavailable, "source-response-size")
        }
        PackSourceError::Concurrency => (PlainCode::DependencyUnavailable, "source-concurrency"),
        PackSourceError::Credential => (PlainCode::DependencyUnavailable, "source-credential"),
        PackSourceError::Timeout => (PlainCode::DependencyUnavailable, "source-timeout"),
    };
    failure(problem, category)
}

fn pack_source_diagnosed_failure(error: PackSourceFailure) -> RuntimeFailure {
    match error.http_diagnostic() {
        Some(
            EvidenceHttpDiagnostic::Unauthorized
            | EvidenceHttpDiagnostic::Forbidden
            | EvidenceHttpDiagnostic::RateLimited
            | EvidenceHttpDiagnostic::ServerError
            | EvidenceHttpDiagnostic::UndeclaredNotFound
            | EvidenceHttpDiagnostic::OtherClientStatus,
        ) => failure(PlainCode::DependencyUnavailable, "source-status"),
        Some(
            EvidenceHttpDiagnostic::Verification | EvidenceHttpDiagnostic::DeclaredNotFoundMismatch,
        ) => failure(PlainCode::DependencyUnavailable, "source-protocol"),
        None => pack_source_failure(error.category()),
    }
}

/// What one source stage reads for. It carries no grant: the relying path's
/// authorization and a public check's activation are both decided before it.
struct SourceStageRequest<'a> {
    requirement: &'a RequirementConfig,
    purpose: &'a str,
    subjects: &'a [ResolvedSubject],
    requester: &'a str,
}

/// The audit family one source stage records its access and failure in.
#[derive(Clone, Copy)]
enum SourceStageAudit<'a> {
    Relying(
        &'a AuditMaterial,
        Option<&'a VerifiedCallContext>,
        Option<&'a TraceId>,
    ),
    PublicCheck(&'a PublicCheckAuditMaterial, Option<&'a TraceId>),
}

/// The safe category a credential status failure is audited and answered
/// under.
const CREDENTIAL_STATUS_CATEGORY: &str = "credential-status";

/// What a status-required release allocates under: the requirement, the
/// subject its status pseudonym keys, the member scopes that name its holder
/// keys, and when its source was read.
struct StatusIssuance<'a> {
    requirement_id: &'a str,
    /// The request's first subject. A status-required requirement keys its
    /// entries by one subject; the first is the requirement's first declared
    /// subject role.
    subject: Option<&'a ResolvedSubject>,
    scopes: &'a [ResolvedSubjectScope],
    source_read: SourceRead,
}

impl<'a> StatusIssuance<'a> {
    /// The allocation for a release of `requirement`, or `None` when the
    /// requirement declares no `credentialStatus`.
    fn for_release(
        requirement: &'a RequirementConfig,
        subjects: &'a [ResolvedSubject],
        scopes: &'a [ResolvedSubjectScope],
        source_read: SourceRead,
    ) -> Option<Self> {
        requirement.credential_status.as_ref()?;
        Some(Self {
            requirement_id: &requirement.id,
            subject: subjects.first(),
            scopes,
            source_read,
        })
    }
}

/// When the evaluation behind a release read its source: the extract's
/// `publishedAt` for a route that read a captured extract, and the request
/// time for any other route.
fn status_source_read(
    extract_published_at: Option<chrono::DateTime<Utc>>,
    observed_at: chrono::DateTime<Utc>,
) -> SourceRead {
    match extract_published_at {
        Some(published_at) => SourceRead::Extract {
            published_at,
            evaluation_instant: observed_at,
        },
        None => SourceRead::Http {
            request_time: observed_at,
        },
    }
}

struct SourceStageOutcome {
    lookup: LookupResult,
    source_id: String,
    adapter_id: String,
    valid_until: Option<chrono::DateTime<Utc>>,
    presented: Option<Arc<PresentedFacts>>,
    acquisition_deadline: tokio::time::Instant,
    /// `lookup` is a no match closed from a holder-presented match the wallet
    /// protocol did not back with presented facts.
    channel_mismatch: bool,
    /// The earliest `publishedAt` of the extracts the source route held.
    extract_published_at: Option<chrono::DateTime<Utc>>,
}

struct AcquiredFacts {
    values: BTreeMap<String, Value>,
    valid_until: Option<chrono::DateTime<Utc>>,
    presented: Option<Arc<PresentedFacts>>,
}

struct AuditCaller {
    requester_pseudonym: String,
    actor_pseudonym: Option<String>,
    actor_kind: Option<ActorKind>,
    client_pseudonym: Option<String>,
}

struct AuditMaterial {
    assurance_profile: AssuranceProfile,
    requirement: String,
    bundle_revision: String,
    authority_revision: Option<String>,
    effective_grant_digest: Option<String>,
    purpose: String,
    requester_pseudonym: String,
    actor_pseudonym: Option<String>,
    actor_kind: Option<ActorKind>,
    client_pseudonym: Option<String>,
    authority: AuditAuthority,
    subjects: Vec<AuditSubject>,
    response_protection: ResponseProtection,
}

impl AuditMaterial {
    fn event(
        &self,
        operation: &str,
        phase: AuditPhase,
        decision: AuditDecision,
        duration_milliseconds: u64,
    ) -> EvidenceAuditEvent {
        let mut event = EvidenceAuditEvent::new(
            self.assurance_profile,
            operation.to_owned(),
            phase,
            self.requirement.clone(),
            self.bundle_revision.clone(),
            self.purpose.clone(),
            self.requester_pseudonym.clone(),
            self.authority.clone(),
            self.subjects.clone(),
            self.response_protection,
            decision,
            duration_milliseconds,
        );
        event = event.with_authority_revision(
            self.authority_revision.clone(),
            self.effective_grant_digest.clone(),
        );
        event.actor_pseudonym = self.actor_pseudonym.clone();
        event.actor_kind = self.actor_kind;
        event.client_pseudonym = self.client_pseudonym.clone();
        event
    }
}

/// The fixed members of every audit record of one public check. Nothing here
/// names a caller: the route has none.
struct PublicCheckAuditMaterial {
    assurance_profile: AssuranceProfile,
    requirement: String,
    bundle_revision: String,
    authority_revision: String,
    effective_grant_digest: String,
    purpose: String,
    subject: AuditSubject,
}

impl PublicCheckAuditMaterial {
    fn event(
        &self,
        operation: &str,
        phase: AuditPhase,
        decision: PublicCheckAuditDecision,
        source_id: &str,
        adapter_id: &str,
        duration_milliseconds: u64,
    ) -> EvidencePublicCheckAuditEvent {
        EvidencePublicCheckAuditEvent::new(
            self.assurance_profile,
            operation.to_owned(),
            phase,
            self.requirement.clone(),
            self.bundle_revision.clone(),
            self.authority_revision.clone(),
            self.effective_grant_digest.clone(),
            self.purpose.clone(),
            self.subject.clone(),
            source_id.to_owned(),
            adapter_id.to_owned(),
            decision,
            duration_milliseconds,
        )
    }
}

/// The assertion scope a resolved authorization issues under.
///
/// A holder-bound resolution names no relying party, so its assertion carries
/// neither an audience nor a request nonce: there is no verifier to echo the
/// nonce to, and freshness at presentation is the relying party's own
/// key-binding challenge. Deriving this from the resolved subject scope rather
/// than from the authenticated context is what keeps the declared binding mode
/// in agreement with the bindings the subjects actually carry.
fn evidence_scope<'a>(
    subject_scope: &'a ResolvedSubjectScope,
    request_nonce: &'a str,
) -> EvidenceScope<'a> {
    match subject_scope.audience() {
        Some(audience) => EvidenceScope::AudienceScoped {
            audience,
            request_nonce,
        },
        None => EvidenceScope::HolderBound,
    }
}

fn map_response_protection(format: ResponseFormat) -> ResponseProtection {
    match format {
        ResponseFormat::SignedJws => ResponseProtection::Signed,
        ResponseFormat::UnsignedJson => ResponseProtection::Unsigned,
        ResponseFormat::SdJwtVc | ResponseFormat::SdJwtVcBatch => ResponseProtection::SdJwtVc,
    }
}

fn selector_input_value(
    subjects: &[ResolvedSubject],
    inputs: &[SelectorInput],
) -> Result<Value, RuntimeFailure> {
    let mut selectors = JsonMap::new();
    for input in inputs {
        let (subject, alternative) = selector_input_subject(subjects, input)?;
        let mut values = JsonMap::new();
        for name in &alternative.fields {
            let field = subject
                .fields
                .iter()
                .find(|field| &field.name == name)
                .ok_or_else(selector_contract_failure)?;
            values.insert(name.clone(), field.value.as_json());
        }
        let mut selector = JsonMap::new();
        selector.insert(
            "profile".to_owned(),
            Value::String(alternative.profile.clone()),
        );
        selector.insert("values".to_owned(), Value::Object(values));
        if selectors
            .insert(input.role.clone(), Value::Object(selector))
            .is_some()
        {
            return Err(selector_contract_failure());
        }
    }
    Ok(Value::Object(selectors))
}

fn selector_input_subject<'a>(
    subjects: &'a [ResolvedSubject],
    input: &'a SelectorInput,
) -> Result<
    (
        &'a ResolvedSubject,
        &'a crate::config::SelectorInputAlternative,
    ),
    RuntimeFailure,
> {
    let subject = subjects
        .iter()
        .find(|subject| subject.role == input.role)
        .ok_or_else(selector_contract_failure)?;
    let alternative = input
        .alternatives
        .iter()
        .find(|alternative| alternative.profile == subject.selector_profile)
        .ok_or_else(selector_contract_failure)?;
    Ok((subject, alternative))
}

fn selector_contract_failure() -> RuntimeFailure {
    failure(PlainCode::ServiceUnavailable, "selector-contract")
}

/// A signed wall-clock grant expiry and its projection onto the request clock.
/// Either clock can end authority. A wall-clock adjustment may never extend it.
pub(crate) struct GrantReleaseDeadline {
    expires_at_millis: i128,
    monotonic: Option<tokio::time::Instant>,
}

impl GrantReleaseDeadline {
    pub(crate) fn new(
        expires_at: u64,
        wall_now_millis: i64,
        monotonic_now: tokio::time::Instant,
    ) -> Self {
        let expires_at_millis = i128::from(expires_at) * 1_000;
        let remaining_millis = (expires_at_millis - i128::from(wall_now_millis)).max(0);
        let monotonic = u64::try_from(remaining_millis)
            .ok()
            .and_then(|remaining| monotonic_now.checked_add(Duration::from_millis(remaining)));
        Self {
            expires_at_millis,
            monotonic,
        }
    }

    pub(crate) fn is_expired_at(
        &self,
        wall_now_millis: i64,
        monotonic_now: tokio::time::Instant,
    ) -> bool {
        i128::from(wall_now_millis) >= self.expires_at_millis
            || self
                .monotonic
                .is_some_and(|deadline| monotonic_now >= deadline)
    }
}

fn grant_release_deadline(context: &AuthenticatedContext) -> Option<GrantReleaseDeadline> {
    let expires_at = context.grant().ok().flatten()?.exp();
    Some(GrantReleaseDeadline::new(
        expires_at,
        Utc::now().timestamp_millis(),
        tokio::time::Instant::now(),
    ))
}

/// Admission to a release: the acquisition deadline and any task-grant expiry
/// must both lie ahead. An expired grant is refused as an expired grant is at
/// authentication, even when the acquisition deadline has not yet passed.
pub(crate) fn release_admission(
    acquisition_deadline: tokio::time::Instant,
    grant_deadline: Option<GrantReleaseDeadline>,
) -> Result<(), RuntimeFailure> {
    let now = tokio::time::Instant::now();
    if grant_deadline
        .is_some_and(|deadline| deadline.is_expired_at(Utc::now().timestamp_millis(), now))
    {
        return Err(refusal(
            RefusalCode::NotAuthorized,
            "grant-expired",
            RefusalNote::new(FailedCheck::TaskGrantExpired),
        ));
    }
    if now >= acquisition_deadline {
        return Err(failure(
            PlainCode::DependencyUnavailable,
            "acquisition-budget",
        ));
    }
    Ok(())
}

/// A failure that needs no caller check. Refusal codes use [`refusal`].
fn failure(code: PlainCode, category: &'static str) -> RuntimeFailure {
    RuntimeFailure {
        kind: FailureProblem::Plain(code),
        category,
        declared_scope: None,
    }
}

/// An authentication, authorization or rate-limit refusal, with the check that
/// failed.
fn refusal(code: RefusalCode, category: &'static str, note: RefusalNote) -> RuntimeFailure {
    RuntimeFailure {
        kind: FailureProblem::Refused { code, note },
        category,
        declared_scope: None,
    }
}

fn call_context_refusal(error: CallContextVerificationError) -> RuntimeFailure {
    refusal(
        RefusalCode::CallContextInvalid,
        error.reason(),
        RefusalNote::new(error.failed_check()),
    )
}

/// Map a bearer check to its HTTP refusal problem through the shared
/// [`RefusalClass`], so a new check cannot get a status without a class.
#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
pub(crate) const fn refusal_code_for_check(check: FailedCheck) -> RefusalCode {
    use registry_platform_authcommon::RefusalClass;
    match check.class() {
        RefusalClass::Credential => RefusalCode::AuthenticationFailed,
        RefusalClass::Admission => RefusalCode::NotAuthorized,
        RefusalClass::Unavailable => {
            if matches!(check, FailedCheck::RateLimit) {
                RefusalCode::RateLimited
            } else {
                RefusalCode::KeySourceUnavailable
            }
        }
    }
}

#[deny(clippy::wildcard_enum_match_arm, unreachable_patterns)]
fn authentication_refusal(error: &AuthenticationError) -> RuntimeFailure {
    let check = error.failed_check();
    let code = match error {
        AuthenticationError::DevelopmentAssertion => RefusalCode::DevelopmentAssertion,
        AuthenticationError::Malformed
        | AuthenticationError::Verification(_)
        | AuthenticationError::Context(_)
        | AuthenticationError::CallerRefusal(_)
        | AuthenticationError::Scope(_)
        | AuthenticationError::SenderConstrained => refusal_code_for_check(check),
    };
    let (note, declared_scope) = match error {
        AuthenticationError::CallerRefusal(note) => (*note, None),
        AuthenticationError::Scope(scope) => (RefusalNote::new(check), Some(scope.clone())),
        AuthenticationError::Malformed
        | AuthenticationError::Verification(_)
        | AuthenticationError::Context(_)
        | AuthenticationError::SenderConstrained
        | AuthenticationError::DevelopmentAssertion => (RefusalNote::new(check), None),
    };
    RuntimeFailure {
        declared_scope,
        ..refusal(code, "authentication", note)
    }
}

fn evidence_unavailable_failure() -> RuntimeFailure {
    failure(PlainCode::EvidenceNotAvailable, "evidence-unavailable")
}

/// The one failure every public-check miss returns. The audit keeps each
/// class apart; the caller and the operational log see one.
fn public_check_miss() -> RuntimeFailure {
    failure(PlainCode::ResourceNotFound, "public-check-miss")
}

fn map_authority(error: AuthorizationError) -> RuntimeFailure {
    match error {
        AuthorizationError::Selector => failure(PlainCode::InvalidSelector, "selector"),
        AuthorizationError::Unauthorized(check) => refusal(
            RefusalCode::NotAuthorized,
            "authorization",
            RefusalNote::new(check),
        ),
        AuthorizationError::AmbiguousAuthority => refusal(
            RefusalCode::NotAuthorized,
            "authorization",
            RefusalNote::new(FailedCheck::AccessProfile),
        ),
        AuthorizationError::Binding => failure(PlainCode::ServiceUnavailable, "subject-binding"),
    }
}

fn map_request_limit(error: RateLimitError) -> RuntimeFailure {
    match error {
        RateLimitError::RequestExceeded => refusal(
            RefusalCode::RateLimited,
            "request-rate",
            RefusalNote::new(FailedCheck::RateLimit),
        ),
        // No wait admits a cost the burst cannot hold, so this is a request
        // the deployment will never accept, not a retryable rate limit: it
        // carries no Retry-After and charges nothing.
        RateLimitError::CostExceedsBurst => failure(PlainCode::MalformedRequest, "request-cost"),
        _ => failure(PlainCode::ServiceUnavailable, "request-rate"),
    }
}

fn map_selector_limit(error: RateLimitError) -> RuntimeFailure {
    match error {
        RateLimitError::FailedSelectorExceeded => refusal(
            RefusalCode::RateLimited,
            "selector-rate",
            RefusalNote::new(FailedCheck::RateLimit),
        ),
        _ => failure(PlainCode::ServiceUnavailable, "selector-rate"),
    }
}

fn kernel_failure_category(error: &KernelError) -> &'static str {
    match error {
        KernelError::Preparation => "request-preparation",
        KernelError::Extraction => "fact-unavailable",
        KernelError::DerivationInput => "derivation-input",
        KernelError::SourceProtocol => "source-protocol",
        KernelError::FactsBound => "acquisition-fact-size",
        KernelError::Script => "script-failure",
        KernelError::Output | KernelError::UndeclaredOutputProperty(_) => "output-gate",
        KernelError::Bundle
        | KernelError::Artifact(_)
        | KernelError::Requirement
        | KernelError::Evidence => "kernel",
    }
}

/// Map a closed kernel failure to its public problem class. The unresolved
/// classes, including derivation-input inconsistency over a uniquely found
/// record, collapse to one public shape so status codes cannot become an
/// existence oracle. Native audit keeps only a value-free category.
fn kernel_failure_problem(error: &KernelError) -> PlainCode {
    match error {
        KernelError::Preparation => PlainCode::ServiceUnavailable,
        KernelError::Extraction | KernelError::DerivationInput => PlainCode::EvidenceNotAvailable,
        KernelError::SourceProtocol => PlainCode::DependencyUnavailable,
        KernelError::Script
        | KernelError::FactsBound
        | KernelError::Output
        | KernelError::UndeclaredOutputProperty(_)
        | KernelError::Bundle
        | KernelError::Artifact(_)
        | KernelError::Requirement
        | KernelError::Evidence => PlainCode::ServiceUnavailable,
    }
}

fn map_authority_kind(kind: AuthorityKind) -> AuditAuthorityKind {
    match kind {
        AuthorityKind::Statutory => AuditAuthorityKind::Statutory,
        AuthorityKind::Organizational => AuditAuthorityKind::Organizational,
        AuthorityKind::Consent => AuditAuthorityKind::Consent,
        AuthorityKind::Delegated => AuditAuthorityKind::Delegated,
        AuthorityKind::ExplicitRequest => AuditAuthorityKind::ExplicitRequest,
    }
}

fn requirement_kind_name(kind: RequirementKind) -> &'static str {
    match kind {
        RequirementKind::Criterion => "criterion",
        RequirementKind::InformationRequirement => "information-requirement",
        RequirementKind::Constraint => "constraint",
    }
}

fn subject_cardinality_name(cardinality: SubjectCardinality) -> &'static str {
    match cardinality {
        SubjectCardinality::One => "one",
    }
}

fn value_origin_name(origin: ValueOrigin) -> &'static str {
    match origin {
        ValueOrigin::AuthenticatedContext => "authenticated-context",
        ValueOrigin::AuthenticatedGrant => "authenticated-grant",
        ValueOrigin::Request => "request",
    }
}

fn audit_scope(trust_domain: &str, purpose: &str, audience: &str) -> String {
    format!(
        "v1:{}:{trust_domain}:{}:{purpose}:{}:{audience}",
        trust_domain.len(),
        purpose.len(),
        audience.len()
    )
}

/// Authorization refusals always remain scoped to the authenticated relying
/// party, before any later event is allowed to select a binding-mode scope.
/// The purpose an operator route refusal is pseudonymized under. The routes
/// have no request purpose, so this fixed one keeps their refusal
/// pseudonyms apart from any relying-party purpose.
const OPERATOR_AUDIT_PURPOSE: &str = "credential-status-operator";

fn authorization_refusal_audit_scope(trust_domain: &str, purpose: &str, audience: &str) -> String {
    audit_scope(trust_domain, purpose, audience)
}

/// Audit scope for a holder-bound operation, which has no audience to bind.
///
/// The distinct `v1-holder:` prefix keeps the derivation domain-separated from
/// the audience-scoped one, so no pseudonym can collide across the two modes
/// even where trust domain and purpose agree. The holder key thumbprint is
/// deliberately absent: a scope naming it would make the audit log itself a
/// place where one wallet key's activity can be picked out.
fn audit_scope_holder_bound(trust_domain: &str, purpose: &str) -> String {
    format!(
        "v1-holder:{}:{trust_domain}:{}:{purpose}",
        trust_domain.len(),
        purpose.len()
    )
}

/// Audit scope for a public check, which has neither an audience nor a holder
/// key. The distinct `v1-public-check:` prefix keeps it domain-separated from
/// both relying-path scopes.
fn audit_scope_public_check(trust_domain: &str, purpose: &str) -> String {
    format!(
        "v1-public-check:{}:{trust_domain}:{}:{purpose}",
        trust_domain.len(),
        purpose.len()
    )
}

/// Rate-limit pseudonyms deliberately omit request-controlled dimensions so a
/// principal cannot multiply its budget by varying purpose, audience, or
/// requirement. The pseudonym class and protected input distinguish request
/// and selector-failure budgets within this deployment scope.
fn rate_limit_scope(trust_domain: &str) -> String {
    format!("v1-rate:{}:{trust_domain}", trust_domain.len())
}

fn canonical_pair(first: &[u8], second: &[u8]) -> Option<Vec<u8>> {
    let first_length = u32::try_from(first.len()).ok()?;
    let second_length = u32::try_from(second.len()).ok()?;
    let mut output = Vec::with_capacity(8 + first.len() + second.len());
    output.extend_from_slice(&first_length.to_be_bytes());
    output.extend_from_slice(first);
    output.extend_from_slice(&second_length.to_be_bytes());
    output.extend_from_slice(second);
    Some(output)
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .min(86_400_000)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::disallowed_methods,
        reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
    )]
    use super::*;
    use chrono::TimeZone as _;

    #[test]
    fn a_release_from_a_captured_extract_counts_as_read_when_it_was_published() {
        let published_at = Utc.with_ymd_and_hms(2026, 12, 17, 6, 0, 0).unwrap();
        let observed_at = Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap();
        let read = status_source_read(Some(published_at), observed_at);
        assert!(
            read == SourceRead::Extract {
                published_at,
                evaluation_instant: observed_at,
            }
        );
        assert_eq!(read.instant(), published_at);
    }

    #[test]
    fn a_release_from_any_other_source_counts_as_read_at_request_time() {
        let observed_at = Utc.with_ymd_and_hms(2026, 12, 18, 9, 30, 0).unwrap();
        let read = status_source_read(None, observed_at);
        assert!(
            read == SourceRead::Http {
                request_time: observed_at
            }
        );
        assert_eq!(read.instant(), observed_at);
    }

    #[test]
    fn bounded_identifier_discovery_projects_a_string_client_contract() {
        let concept: crate::config::ConceptConfig = serde_norway::from_str("handle: report\nuri: urn:example:concept:report\ntype: bounded-identifier\nrequired: true\nconstraints: {prefix: 'urn:example:report:', minimumBytes: 20, maximumBytes: 64}\n").expect("concept parses");
        let discovered = EvidenceRuntime::discovery_concept(&concept).expect("concept projects");
        let wire = serde_json::to_value(discovered).expect("client contract serializes");
        assert_eq!(wire["form"], serde_json::json!({"type": "string"}));
        assert_eq!(wire["concept"], "urn:example:concept:report");
    }

    /// The published definitions document names every form by `type`, with a
    /// list's members beside it, and reads back no other shape.
    #[test]
    fn a_published_concept_form_is_a_mapping_tagged_by_type() {
        use serde_json::json;
        for (form, written) in [
            (EvidenceDefinitionForm::Boolean {}, "boolean"),
            (EvidenceDefinitionForm::Integer {}, "integer"),
            (EvidenceDefinitionForm::String {}, "string"),
            (EvidenceDefinitionForm::DateBucket {}, "date-bucket"),
            (EvidenceDefinitionForm::TimeBucket {}, "time-bucket"),
            (
                EvidenceDefinitionForm::EntityReference {},
                "entity-reference",
            ),
            (EvidenceDefinitionForm::Structured {}, "structured"),
        ] {
            let wire = serde_json::to_value(&form).expect("the form serializes");
            assert_eq!(wire, json!({"type": written}));
            assert!(
                serde_json::from_value::<EvidenceDefinitionForm>(wire).expect("reads back") == form
            );
            assert!(serde_json::from_value::<EvidenceDefinitionForm>(json!(written)).is_err());
            assert!(serde_json::from_value::<EvidenceDefinitionForm>(
                json!({"type": written, "unique": true})
            )
            .is_err());
        }
        let list = EvidenceDefinitionForm::List {
            items: EvidenceDefinitionListItemForm::EntityReference,
            minimum_items: 1,
            maximum_items: 3,
            unique: true,
        };
        let wire = serde_json::to_value(&list).expect("the list form serializes");
        assert_eq!(
            wire,
            json!({
                "type": "list",
                "items": "entity-reference",
                "minimumItems": 1,
                "maximumItems": 3,
                "unique": true
            })
        );
        assert!(
            serde_json::from_value::<EvidenceDefinitionForm>(wire).expect("reads back") == list
        );
        assert!(serde_json::from_value::<EvidenceDefinitionForm>(json!({
            "list": {"items": "string", "minimumItems": 1, "maximumItems": 3, "unique": true}
        }))
        .is_err());
        assert!(serde_json::from_value::<EvidenceDefinitionForm>(json!({
            "type": "list", "items": "string", "minimumItems": 1, "maximumItems": 3,
            "unique": true, "ordered": true
        }))
        .is_err());
    }

    #[test]
    fn runtime_failures_and_rate_keys_are_value_free() {
        let failure = failure(PlainCode::InvalidSelector, "selector");
        let rendered = format!("{failure:?} {failure}");
        assert!(!rendered.contains("protected-principal"));

        let first = canonical_pair(b"a", b"bc").expect("pair");
        let second = canonical_pair(b"ab", b"c").expect("pair");
        assert_ne!(first, second);
    }

    #[test]
    fn every_pack_source_failure_keeps_its_public_class_and_value_free_audit_category() {
        let expected = [
            (
                PackSourceError::Plan,
                ProblemCode::ServiceUnavailable,
                "source-plan",
            ),
            (
                PackSourceError::Inputs,
                ProblemCode::ServiceUnavailable,
                "source-inputs",
            ),
            (
                PackSourceError::Authority,
                ProblemCode::NotAuthorized,
                "source-authority",
            ),
            (
                PackSourceError::Audit,
                ProblemCode::ServiceUnavailable,
                "access-audit",
            ),
            (
                PackSourceError::Budget,
                ProblemCode::DependencyUnavailable,
                "acquisition-budget",
            ),
            (
                PackSourceError::Protocol,
                ProblemCode::DependencyUnavailable,
                "source-protocol",
            ),
            (
                PackSourceError::Dependency,
                ProblemCode::DependencyUnavailable,
                "source-unavailable",
            ),
            (
                PackSourceError::ExtractUnavailable,
                ProblemCode::DependencyUnavailable,
                "source-extract-unavailable",
            ),
            (
                PackSourceError::ExtractStale,
                ProblemCode::DependencyUnavailable,
                "source-extract-stale",
            ),
            (
                PackSourceError::StatementRefused,
                ProblemCode::DependencyUnavailable,
                "source-statement-refused",
            ),
            (
                PackSourceError::StatementParameter,
                ProblemCode::DependencyUnavailable,
                "source-statement-parameter",
            ),
            (
                PackSourceError::StatementBudget,
                ProblemCode::DependencyUnavailable,
                "source-statement-budget",
            ),
            (
                PackSourceError::StatementResult,
                ProblemCode::DependencyUnavailable,
                "source-statement-result",
            ),
            (
                PackSourceError::StatementUnavailable,
                ProblemCode::DependencyUnavailable,
                "source-statement-unavailable",
            ),
            (
                PackSourceError::ResponseTooLarge,
                ProblemCode::DependencyUnavailable,
                "source-response-size",
            ),
            (
                PackSourceError::Concurrency,
                ProblemCode::DependencyUnavailable,
                "source-concurrency",
            ),
            (
                PackSourceError::Credential,
                ProblemCode::DependencyUnavailable,
                "source-credential",
            ),
            (
                PackSourceError::Timeout,
                ProblemCode::DependencyUnavailable,
                "source-timeout",
            ),
        ];

        let mut categories = BTreeSet::new();
        for (error, problem, category) in expected {
            let failure = pack_source_failure(error);
            assert_eq!(failure.problem(), problem);
            assert_eq!(failure.category, category);
            assert_eq!(
                failure.check(),
                (category == "source-authority").then_some(FailedCheck::SourceAuthority),
                "only the authority refusal is recorded as a refusal: {category}"
            );
            assert!(
                categories.insert(category),
                "two pack failures share the category {category}"
            );
            // A pack failure has more than one repair and the category names
            // that repair without carrying a path, endpoint, selector or value.
            assert!(category.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
            }));
        }
    }

    #[test]
    fn refusals_built_outside_the_request_path_carry_the_check_that_refused() {
        let channel = acquisition_channel_refusal();
        assert_eq!(channel.problem(), ProblemCode::NotAuthorized);
        assert_eq!(channel.check(), Some(FailedCheck::AcquisitionChannel));

        let request_rate = map_request_limit(RateLimitError::RequestExceeded);
        assert_eq!(request_rate.problem(), ProblemCode::RateLimited);
        assert_eq!(request_rate.check(), Some(FailedCheck::RateLimit));
        let selector_rate = map_selector_limit(RateLimitError::FailedSelectorExceeded);
        assert_eq!(selector_rate.problem(), ProblemCode::RateLimited);
        assert_eq!(selector_rate.check(), Some(FailedCheck::RateLimit));
        assert_eq!(
            map_request_limit(RateLimitError::CostExceedsBurst).check(),
            None,
            "a request the burst can never hold is not a rate-limit refusal"
        );
    }

    #[tokio::test]
    async fn checked_key_source_and_plain_release_audit_share_wire_bytes_only() {
        let note = RefusalNote::new(FailedCheck::KeySourceUnavailable)
            .with_remedy("review the issuer endpoint");
        let key_source = authentication_refusal(&AuthenticationError::CallerRefusal(note));
        let release_audit = failure(PlainCode::ServiceUnavailable, "release-audit");

        assert_eq!(key_source.category(), "authentication");
        assert_eq!(release_audit.category(), "release-audit");

        let mut extensions = http::Extensions::new();
        let operation = crate::observability::operation_id(&extensions);
        extensions.insert(operation);
        let checked = crate::server::corpus_refusal(key_source, &extensions);
        let plain = crate::server::corpus_refusal(release_audit, &extensions);

        assert_eq!(checked.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(checked.status(), plain.status());
        assert_eq!(checked.headers(), plain.headers());
        for response in [&checked, &plain] {
            assert_eq!(
                response.extensions().get::<ProblemCode>(),
                Some(&ProblemCode::ServiceUnavailable)
            );
        }
        assert_eq!(checked.extensions().get::<RefusalNote>(), Some(&note));
        assert_eq!(plain.extensions().get::<RefusalNote>(), None);
        let checked_bytes = axum::body::to_bytes(checked.into_body(), 16_384)
            .await
            .expect("checked problem body reads");
        let plain_bytes = axum::body::to_bytes(plain.into_body(), 16_384)
            .await
            .expect("plain problem body reads");
        assert_eq!(checked_bytes, plain_bytes);
    }

    #[test]
    fn audit_scope_is_unambiguous_for_component_boundaries() {
        assert_ne!(
            audit_scope("urn:a", "bc", "https://d.invalid"),
            audit_scope("urn:ab", "c", "https://d.invalid")
        );
    }

    #[test]
    fn holder_bound_audit_scope_binds_no_relying_party_and_no_holder_key() {
        let trust_domain = "urn:example:evidence";
        let purpose = "service-enrolment";
        let thumbprint = "hFTvL0-xJhWk2mn9Zq3rXcQd7YbAe1UgPsN4iOtRvKw";

        // Two modes over the same trust domain and purpose derive different
        // scopes, so no pseudonym can be read as belonging to the other mode.
        assert_ne!(
            audit_scope_holder_bound(trust_domain, purpose),
            audit_scope(trust_domain, purpose, "https://relying-party.invalid")
        );
        assert_ne!(
            audit_scope_holder_bound(trust_domain, purpose),
            rate_limit_scope(trust_domain)
        );

        // The scope is the same whichever holder asks, which is the whole
        // point: the audit log must not become a place where one wallet
        // key's activity can be picked out.
        let scope = audit_scope_holder_bound(trust_domain, purpose);
        assert!(!scope.contains(thumbprint));
        assert!(!scope.contains("relying-party"));
        assert_eq!(scope, audit_scope_holder_bound(trust_domain, purpose));

        // Component boundaries stay unambiguous without the audience field
        // that separated them in the audience-scoped form.
        assert_ne!(
            audit_scope_holder_bound("urn:a", "bc"),
            audit_scope_holder_bound("urn:ab", "c")
        );
    }

    #[test]
    fn rate_limit_scope_cannot_be_fragmented_by_request_dimensions() {
        let trust_domain = "urn:example:evidence";
        let shared = rate_limit_scope(trust_domain);

        for (requirement, purpose, audience) in [
            ("adult", "service-enrolment", "https://one.invalid"),
            ("residence", "benefit-eligibility", "https://two.invalid"),
            ("professional", "licence-check", "https://three.invalid"),
        ] {
            assert_eq!(rate_limit_scope(trust_domain), shared);
            assert_ne!(audit_scope(trust_domain, purpose, audience), shared);
            assert!(!shared.contains(requirement));
            assert!(!shared.contains(purpose));
            assert!(!shared.contains(audience));
        }
    }

    #[test]
    fn public_unavailability_does_not_distinguish_no_match_from_ambiguity() {
        let no_match = evidence_unavailable_failure();
        let ambiguous = evidence_unavailable_failure();

        assert_eq!(no_match.problem(), ambiguous.problem());
        assert_eq!(no_match.category(), ambiguous.category());
        assert_eq!(format!("{no_match:?}"), format!("{ambiguous:?}"));
    }

    #[test]
    fn fact_absence_and_trusted_script_failures_have_distinct_public_classes() {
        assert_eq!(
            kernel_failure_problem(&KernelError::Extraction),
            PlainCode::EvidenceNotAvailable
        );
        for failure in [KernelError::Script, KernelError::Output] {
            assert_eq!(
                kernel_failure_problem(&failure),
                PlainCode::ServiceUnavailable
            );
        }
    }

    #[test]
    fn derivation_input_inconsistency_collapses_with_the_unresolved_classes() {
        assert_eq!(
            kernel_failure_problem(&KernelError::DerivationInput),
            kernel_failure_problem(&KernelError::Extraction)
        );
        assert_eq!(
            kernel_failure_problem(&KernelError::DerivationInput),
            PlainCode::EvidenceNotAvailable
        );
        assert_ne!(
            kernel_failure_category(&KernelError::DerivationInput),
            kernel_failure_category(&KernelError::Extraction)
        );
    }

    /// Naming the artifact an adopter has to fix is a startup diagnostic. It
    /// must not become a second externally visible failure class, so it keeps
    /// the audit category and the public problem the bundle class already has.
    #[test]
    fn a_named_artifact_failure_classifies_exactly_as_a_bundle_failure() {
        use crate::bundle::ArtifactFault;
        use crate::config::SchemaFault;

        let artifact = KernelError::Artifact(ArtifactFault::new(
            "derivations/adult-status.rhai",
            SchemaFault::because("script does not compile"),
        ));

        assert_eq!(
            kernel_failure_category(&artifact),
            kernel_failure_category(&KernelError::Bundle)
        );
        assert_eq!(
            kernel_failure_problem(&artifact),
            kernel_failure_problem(&KernelError::Bundle)
        );
    }
}

#[cfg(test)]
mod token_characterisation;

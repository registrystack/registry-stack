// SPDX-License-Identifier: Apache-2.0

//! The served process: the OIDC authenticator, the audit journal, the
//! PostgreSQL pool a stateful deployment needs, and the listener. The server
//! refuses to start without OIDC, without a writable audit destination, and,
//! when it serves a write or payments, without PostgreSQL; there is no open
//! mode.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use http::{header, HeaderMap};
use registry_adapter_core::AdapterRuntimeConfig;
use registry_platform_authcommon::{
    validate_compact_access_token, FailedCheck, RefusalNote, RefusalRecorder,
};
use registry_platform_config::{
    DatabaseConfig, DatabasePoolConfig, JwksSource, OidcIssuerConfig, PooledDatabaseConfig,
    PostureReport, SecretReference as ConfigSecretReference, SecretResolver,
};
use registry_platform_oidc::call_context::{
    refuse_unsupported_acting_for, ActingForUnsupported, CallContextVerificationError,
    CallContextVerifier, VerifiedCallContext,
};
use registry_platform_oidc::{
    fetch_discovery_for_issuer, parse_static_jwks, AccessTokenAlgorithm, ClaimNames, DeclaredKinds,
    IssuerEntry, IssuerNetworkPolicy, IssuerSet, JwksFetcher, JwksFetcherConfig,
    OidcDiscoveryConfig, OidcError, PeerPolicy, TokenVerifier, TokenVerifierConfig,
    ASSERTION_ISSUER_CLAIM,
};
use registry_platform_yaml::SecretReference;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{watch, Semaphore};
use tokio_postgres::Config as PgConfig;
use zeroize::Zeroizing;

use crate::audit::FacadeAudit;
use crate::engine::component::rest::continuation::{ContinuationCodec, CursorKey, CursorTtl};
use crate::engine::effective_contract::EffectiveContract;
use crate::engine::load::{LoadError, Loaded};
use crate::facade::{router, FacadeState};
use crate::idempotent::{
    self, PostgresIdempotencyStore, MAX_CALLER_IDENTITY_BYTES, MAX_CALLER_ISSUER_BYTES,
};
use crate::metrics::Metrics;

#[derive(Debug, Error)]
pub enum ServeError {
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error("{0}")]
    Configuration(String),
    #[error("the listener could not bind: {0}")]
    Bind(String),
    #[error("the server stopped: {0}")]
    Serve(String),
    #[error("the stop signal handler could not be installed: {0}")]
    Signal(String),
    #[error("the {store} retention sweep stopped: {reason}")]
    Retention {
        /// Which store's retention stopped.
        store: &'static str,
        /// Why it stopped.
        reason: String,
    },
}

/// A verified caller.
pub struct Caller {
    /// The verified subject.
    pub reference: String,
    /// The verified issuer and admitted acting client remain process-local;
    /// the idempotency store receives only their namespace digest.
    pub issuer: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub scope_claim: Arc<str>,
}

/// Why a request has no caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerRefusal {
    /// The credential is absent or was refused, at the named check.
    Unauthenticated(RefusalNote),
    /// A production runtime refused a token marked for development.
    DevelopmentAssertion,
    /// The verifier could not reach a verdict (issuer or key set outage).
    Unavailable,
}

impl CallerRefusal {
    /// The check the request failed, for the operator-side counter and log.
    #[must_use]
    pub const fn failed_check(self) -> FailedCheck {
        self.note().check
    }

    pub(crate) const fn note(self) -> RefusalNote {
        match self {
            Self::Unauthenticated(note) => note,
            Self::DevelopmentAssertion => RefusalNote::new(FailedCheck::TaskGrantClaims),
            Self::Unavailable => RefusalNote::new(FailedCheck::KeySourceUnavailable),
        }
    }

    pub(crate) const fn unauthenticated(check: FailedCheck) -> Self {
        Self::Unauthenticated(RefusalNote::new(check))
    }
}

/// The longest subject a verified caller may carry.
const MAXIMUM_SUBJECT_BYTES: usize = 256;

#[derive(Debug)]
pub(crate) enum RequestRefusal {
    Bearer(CallerRefusal),
    InvalidContext,
    ActingForUnsupported(ActingForUnsupported),
}

/// The bearer credential of the `Authorization` header, or the check its
/// header failed: absent or another scheme is a missing credential, an
/// unreadable or empty one is a malformed credential.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Result<&str, FailedCheck> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next().ok_or(FailedCheck::CredentialMissing)?;
    if values.next().is_some() {
        return Err(FailedCheck::CredentialMalformed);
    }
    let value = value
        .to_str()
        .map_err(|_| FailedCheck::CredentialMalformed)?;
    registry_platform_authcommon::parse_bearer_token(value)
        .map_err(registry_platform_authcommon::BearerParseError::failed_check)
}

struct IssuerFacts {
    scope_claim: Arc<str>,
    audience: String,
}

pub struct Authenticator {
    issuers: IssuerSet,
    issuer_facts: HashMap<Arc<str>, IssuerFacts>,
    call_context: Option<CallContextVerifier>,
}

impl Authenticator {
    /// Enforce `peer_policy` on development-marked tokens across every issuer
    /// entry.
    #[must_use]
    pub fn with_peer_policy(self, peer_policy: PeerPolicy) -> Self {
        Self {
            issuers: self.issuers.with_peer_policy(peer_policy),
            issuer_facts: self.issuer_facts,
            call_context: self.call_context,
        }
    }
    pub async fn authenticate(&self, token: &str) -> Result<Caller, CallerRefusal> {
        self.verify_bearer(token).await.map(|(caller, _)| caller)
    }

    /// The bearer alone provides authority. Bind any signed context to that
    /// exact token and its verifying entry before checking party headers.
    pub(crate) async fn authenticate_request(
        &self,
        headers: &HeaderMap,
        recorder: &RefusalRecorder,
    ) -> Result<(Caller, Option<VerifiedCallContext>), RequestRefusal> {
        let token = bearer_token(headers)
            .map_err(|check| RequestRefusal::Bearer(CallerRefusal::unauthenticated(check)))?;
        let (caller, audience) = self
            .verify_bearer(token)
            .await
            .map_err(RequestRefusal::Bearer)?;
        // A RefusalNote would expose the verifier check in development.
        // Record it here instead, under the same per-check log budget.
        let invalid = |error: CallContextVerificationError| {
            if let Some(line) = recorder.record(error.failed_check()) {
                tracing::info!(
                    decision = "refused",
                    failed_check = line.failed_check,
                    suppressed = line.suppressed,
                    code = error.code(),
                    reason = error.reason(),
                    "request refused"
                );
            }
            RequestRefusal::InvalidContext
        };
        let context = match &self.call_context {
            Some(verifier) => verifier
                .verify_optional_header(headers, audience, token)
                .map_err(invalid)?,
            None => None,
        };
        refuse_unsupported_acting_for(headers).map_err(RequestRefusal::ActingForUnsupported)?;
        if context
            .as_ref()
            .is_some_and(|context| context.acting_for.is_some())
        {
            return Err(invalid(
                CallContextVerificationError::MissingActingForHeader,
            ));
        }
        Ok((caller, context))
    }

    async fn verify_bearer(&self, token: &str) -> Result<(Caller, &str), CallerRefusal> {
        validate_compact_access_token(token)
            .map_err(|_| CallerRefusal::unauthenticated(FailedCheck::CredentialMalformed))?;
        let caller = self.issuers.verify(token).await.map_err(|refusal| {
            use registry_platform_authcommon::RefusalClass;
            if matches!(refusal.error, OidcError::DevelopmentAssertion) {
                CallerRefusal::DevelopmentAssertion
            } else if refusal.failed_check().class() == RefusalClass::Unavailable {
                CallerRefusal::Unavailable
            } else {
                let mut note = RefusalNote::new(refusal.failed_check());
                if let Some(remedy) = refusal.remedy {
                    note = note.with_remedy(remedy);
                }
                CallerRefusal::Unauthenticated(note)
            }
        })?;
        let verified = caller.token;
        // An exchanged token names the authority whose assertion produced
        // it. This runtime declares no assertion authority, so it admits
        // no exchanged token.
        if verified.claims.extra.contains_key(ASSERTION_ISSUER_CLAIM) {
            return Err(CallerRefusal::unauthenticated(
                FailedCheck::TokenAssertionIssuer,
            ));
        }
        let issuer = verified
            .claims
            .iss
            .clone()
            .filter(|issuer| {
                !issuer.is_empty()
                    && issuer.len() <= MAX_CALLER_ISSUER_BYTES
                    && !issuer.contains('\0')
            })
            .ok_or(CallerRefusal::unauthenticated(FailedCheck::TokenClaims))?;
        let client_id = verified
            .matched_client_id()
            .ok()
            .flatten()
            .filter(|client| {
                !client.is_empty()
                    && client.len() <= MAX_CALLER_IDENTITY_BYTES
                    && !client.contains('\0')
            })
            .map(str::to_owned)
            .ok_or(CallerRefusal::unauthenticated(FailedCheck::TokenClient))?;
        let reference = verified
            .claims
            .sub
            .clone()
            .filter(|subject| {
                !subject.is_empty()
                    && subject.len() <= MAXIMUM_SUBJECT_BYTES
                    && !subject.contains('\0')
            })
            .ok_or(CallerRefusal::unauthenticated(FailedCheck::TokenClaims))?;
        let facts = self
            .issuer_facts
            .get(&caller.issuer_id)
            .ok_or(CallerRefusal::unauthenticated(FailedCheck::TokenClaims))?;
        let caller = Caller {
            reference,
            issuer,
            client_id,
            scopes: verified.scopes,
            scope_claim: Arc::clone(&facts.scope_claim),
        };
        Ok((caller, &facts.audience))
    }
}

pub(crate) async fn authenticator(
    runtime: &AdapterRuntimeConfig,
    resolver: &SecretResolver,
) -> Result<Authenticator, ServeError> {
    // Resolve Session's local keys before any issuer can start discovery.
    let call_context = runtime
        .authentication
        .as_ref()
        .map(|auth| CallContextVerifier::from_config(&auth.call_context, resolver))
        .transpose()
        .map_err(|_| {
            ServeError::Configuration(
                "authentication.callContext.jwksSource.documentRef could not be loaded. \
                 Check the file and its permissions and supply a public ES256 key set."
                    .to_owned(),
            )
        })?;
    let invalid = |what: &str| ServeError::Configuration(format!("oidc: {what}"));
    let mut entries = Vec::with_capacity(runtime.oidc.set.len());
    let mut issuer_facts = HashMap::with_capacity(runtime.oidc.set.len());
    for (id, entry) in runtime.oidc.set.iter() {
        let id: Arc<str> = Arc::from(id.as_str());
        let core = &entry.core;
        let facts = IssuerFacts {
            scope_claim: Arc::from(core.scope_claim.get().as_str()),
            audience: core.provider.audience.clone(),
        };
        if issuer_facts.insert(id.clone(), facts).is_some() {
            return Err(invalid(&format!("two issuer entries share the id {id}")));
        }
        let config = TokenVerifierConfig::for_caller_issuer(core, accepted_algorithms(), None)
            .map_err(|error| invalid(&error.to_string()))?;
        let declared =
            DeclaredKinds::from_core(core).map_err(|error| invalid(&error.to_string()))?;
        let keys = issuer_keys(&id, &core.provider, resolver).await?;
        entries.push(IssuerEntry::new(
            id,
            TokenVerifier::new(config, Arc::new(keys)),
            declared,
        ));
    }
    let issuers = IssuerSet::new(entries, ClaimNames::default())
        .map_err(|error| invalid(&error.to_string()))?
        .with_peer_policy(PeerPolicy::RefuseDevelopmentPeer);
    Ok(Authenticator {
        issuers,
        issuer_facts,
        call_context,
    })
}

async fn issuer_keys(
    id: &str,
    oidc: &OidcIssuerConfig,
    resolver: &SecretResolver,
) -> Result<JwksFetcher, ServeError> {
    // The issuer network policy's text names the endpoint and the remedy,
    // never the address.
    let oidc_refusal = |field: &str, otherwise: &str, error: OidcError| {
        let refusal = error.policy_refusal();
        let reason = refusal.as_deref().unwrap_or(otherwise);
        ServeError::Configuration(format!("/oidc/issuers/{id}/{field}: {reason}"))
    };
    IssuerNetworkPolicy::new(oidc.issuer.as_str(), oidc.allow_insecure_http)
        .map_err(|error| oidc_refusal("issuer", "the issuer was refused", error))?;
    Ok(match &oidc.jwks_source {
        source @ (JwksSource::Uri { .. } | JwksSource::Discovery {}) => {
            // A declared key endpoint is checked against the issuer network
            // policy now, as a discovered one is.
            let (discovery, policy) = fetch_discovery_for_issuer(
                &OidcDiscoveryConfig {
                    issuer: oidc.issuer.to_string(),
                    jwks_uri_override: source.uri().map(ToOwned::to_owned),
                    discovery_timeout: Duration::from_secs(5),
                    max_doc_bytes: 1024 * 1024,
                },
                oidc.allow_insecure_http,
            )
            .await
            .map_err(|error| {
                let field = if source.uri().is_some() {
                    "jwksSource/uri"
                } else {
                    "issuer"
                };
                oidc_refusal(field, "discovery failed", error)
            })?;
            JwksFetcher::new_with_fetch_url_policy(
                discovery.jwks_uri,
                JwksFetcherConfig::defaults(),
                policy,
            )
        }
        JwksSource::Static { document_ref } | JwksSource::TestIssuer { document_ref } => {
            let invalid = |what: &str| {
                ServeError::Configuration(format!(
                    "/oidc/issuers/{id}/jwksSource/documentRef: {what}"
                ))
            };
            let document = resolver
                .resolve_public_document(document_ref)
                .map_err(|_| invalid("the static key document could not be resolved"))?;
            let jwks = parse_static_jwks(document.expose_secret()).map_err(|error| {
                match error {
                    // The document is the operator's own file, so its text names the
                    // rule it breaks and never a key value.
                    OidcError::StaticKeySet(refused) => invalid(&format!(
                        "the static key document is not a usable key set: {refused}"
                    )),
                    _ => invalid("the static key document was refused"),
                }
            })?;
            JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults())
        }
    })
}

/// The cursor codec the runtime config declares, if any: the current key
/// seals, the previous key still opens.
fn codec(
    runtime: &AdapterRuntimeConfig,
    resolver: &SecretResolver,
) -> Result<Option<ContinuationCodec>, ServeError> {
    let invalid = |what: &str| ServeError::Configuration(format!("cursor key: {what}"));
    let key = |reference: &SecretReference| -> Result<CursorKey, ServeError> {
        // The key is raw bytes, so a file or variable may hold any 32.
        let parsed = ConfigSecretReference::parse(reference.as_str())
            .map_err(|_| invalid("a reference was refused"))?;
        let secret = resolver
            .resolve_binary_reference(&parsed)
            .map_err(|_| invalid("a reference could not be resolved"))?;
        CursorKey::new(Zeroizing::new(secret.expose_secret().to_vec()))
            .map_err(|error| invalid(&error.to_string()))
    };
    let Some(current) = &runtime.cursor_key_ref else {
        return Ok(None);
    };
    let previous = runtime
        .previous_cursor_key_ref
        .as_ref()
        .map(key)
        .transpose()?;
    let ttl = match runtime.cursor_ttl_seconds {
        Some(seconds) => {
            CursorTtl::from_seconds(seconds.get()).map_err(|error| invalid(&error.to_string()))?
        }
        None => CursorTtl::default(),
    };
    Ok(Some(ContinuationCodec::new(key(current)?, previous, ttl)))
}

fn database_transport_error(error: registry_platform_config::DatabaseTransportError) -> ServeError {
    let field = error
        .url_member()
        .map_or("database", |_| error.database_field());
    ServeError::Configuration(format!(
        "{field}: {}: {error}; next: {}",
        error.code(),
        error.suggested_action()
    ))
}

/// Connections a migration-credential pool opens. Startup migration and
/// grants run one transaction at a time, so the pool stays small.
const MIGRATION_POOL_MAX_SIZE: usize = 2;

/// Which credential a pool connects with, and how it is sized and bounded.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PoolRole<'a> {
    /// The runtime request pool, sized by `database.pool` and carrying
    /// bounded PostgreSQL session timeouts.
    Runtime(Option<&'a DatabasePoolConfig>),
    /// Startup migration and grants: socket bounds only, so a long schema
    /// statement is never cut short by a session timeout.
    Migration,
}

impl PoolRole<'_> {
    fn maximum_connections(self) -> usize {
        match self {
            Self::Runtime(pool) => DatabasePoolConfig::effective_maximum_connections(pool),
            Self::Migration => MIGRATION_POOL_MAX_SIZE,
        }
    }

    fn bound_sessions(self, postgres: &mut PgConfig) {
        if let Self::Runtime(_) = self {
            registry_platform_postgres::set_runtime_session_defaults(postgres);
        }
    }
}

pub(crate) fn pool(
    config: &DatabaseConfig,
    resolver: &SecretResolver,
    role: PoolRole<'_>,
    development: Option<&registry_platform_config::DevelopmentWitness>,
) -> Result<Pool, ServeError> {
    let invalid = |what: &str| ServeError::Configuration(format!("database: {what}"));
    let (reference, member) = match role {
        PoolRole::Migration => (
            &config.migration_url_ref,
            registry_platform_config::DatabaseMember::MigrationUrl,
        ),
        PoolRole::Runtime(_) => (
            &config.runtime_url_ref,
            registry_platform_config::DatabaseMember::RuntimeUrl,
        ),
    };
    let protected = resolver
        .resolve(reference)
        .map_err(|_| invalid("a connection reference could not be resolved"))?;
    let url = std::str::from_utf8(protected.expose_secret())
        .map_err(|_| invalid("the connection url is not text"))?;
    let (mut postgres, verified_tls) = driver_config(
        config,
        url,
        development,
        member,
        &registry_platform_config::resolve_database_host,
    )?;
    role.bound_sessions(&mut postgres);
    let manager_config = ManagerConfig {
        recycling_method: RecyclingMethod::Verified,
    };
    let manager = if verified_tls {
        Manager::from_config(postgres, tls_connector(config, resolver)?, manager_config)
    } else {
        Manager::from_config(postgres, tokio_postgres::NoTls, manager_config)
    };
    Pool::builder(manager)
        .max_size(role.maximum_connections())
        .wait_timeout(Some(Duration::from_secs(5)))
        .create_timeout(Some(Duration::from_secs(5)))
        .recycle_timeout(Some(Duration::from_secs(5)))
        .runtime(Runtime::Tokio1)
        .build()
        .map_err(|_| invalid("the pool could not be built"))
}

/// The driver configuration the pool is built from, and whether it requires
/// verified TLS. Under a plaintext transport every TCP host is replaced by
/// the numeric addresses its check accepted, so the driver never resolves a
/// name again.
fn driver_config(
    config: &DatabaseConfig,
    url: &str,
    development: Option<&registry_platform_config::DevelopmentWitness>,
    member: registry_platform_config::DatabaseMember,
    resolve: &registry_platform_config::HostResolver,
) -> Result<(PgConfig, bool), ServeError> {
    let invalid = |what: &str| ServeError::Configuration(format!("database: {what}"));
    let postgres = registry_platform_postgres::parse_runtime_url(url, config, development)
        .map_err(|error| database_transport_error(error.at_url(member)))?;
    if postgres.get_user().is_none() || postgres.get_dbname().is_none() {
        return Err(invalid("the connection url names no user or database"));
    }
    let (transport, mut postgres) =
        registry_platform_postgres::postgres_connection(config, postgres, development, resolve)
            .map_err(database_transport_error)?;
    let verified_tls = transport == registry_platform_config::DatabaseTransport::VerifiedTls;
    postgres.ssl_mode(if verified_tls {
        tokio_postgres::config::SslMode::Require
    } else {
        tokio_postgres::config::SslMode::Disable
    });
    registry_platform_postgres::set_socket_defaults(&mut postgres);
    Ok((postgres, verified_tls))
}

fn tls_connector(
    config: &DatabaseConfig,
    resolver: &SecretResolver,
) -> Result<tokio_postgres_rustls::MakeRustlsConnect, ServeError> {
    let invalid = |what: &str| ServeError::Configuration(format!("database tls: {what}"));
    registry_platform_crypto::tls::install_default_provider()
        .map_err(|_| invalid("a different TLS provider is already installed"))?;
    if let Some(reference) = &config.ca_bundle_ref {
        let certificate = resolver
            .resolve_public_document(reference)
            .map_err(|_| invalid("the trusted root could not be resolved"))?;
        let roots = registry_platform_postgres::pem_root_store(certificate.expose_secret())
            .map_err(|error| invalid(error.message()))?;
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(tokio_postgres_rustls::MakeRustlsConnect::new(client))
    } else {
        tokio_postgres_rustls::MakeRustlsConnect::with_native_certs()
            .map(|value| value.0)
            .map_err(|_| invalid("the system roots could not be loaded"))
    }
}

/// The access-token signature algorithms the facade accepts.
const ACCEPTED_ALGORITHMS: [AccessTokenAlgorithm; 2] =
    [AccessTokenAlgorithm::RS256, AccessTokenAlgorithm::ES256];

fn accepted_algorithms() -> Vec<jsonwebtoken::Algorithm> {
    ACCEPTED_ALGORITHMS
        .into_iter()
        .map(AccessTokenAlgorithm::to_jsonwebtoken)
        .collect()
}

/// Resolve on the first SIGTERM or SIGINT. The handlers are installed here,
/// before anything is served, so a failure to install one refuses startup
/// rather than leaving a runtime that SIGTERM would stop with sends in
/// flight.
pub(crate) fn shutdown_signal() -> Result<impl std::future::Future<Output = ()> + Send, ServeError>
{
    shutdown_after(registry_platform_httpsec::shutdown_signal)
}

/// Install the stop signals with `install`, turning a failure into the
/// startup error [`ServeError::Signal`].
fn shutdown_after<I, S>(install: I) -> Result<S, ServeError>
where
    I: FnOnce() -> std::io::Result<S>,
{
    install().map_err(|error| ServeError::Signal(error.to_string()))
}

/// Run one bounded `sweep` per `cadence` until shutdown. A batch that
/// reaches `batch_bound` is followed at once by another, so a backlog drains
/// without waiting for the next tick. A failed batch is logged at error level,
/// naming the store and the reason, and retried at the next tick, so
/// retention lags while the database fails and the sweeper runs until
/// shutdown. Missing privileges are refused at startup, so only transient
/// failures reach this loop.
async fn sweep_on_cadence<Sweep, Batch>(
    store: &'static str,
    cadence: Duration,
    batch_bound: u64,
    metrics: Arc<Metrics>,
    mut shutdown: watch::Receiver<bool>,
    mut sweep: Sweep,
) -> Result<(), ServeError>
where
    Sweep: FnMut() -> Batch,
    Batch: std::future::Future<Output = Result<u64, String>>,
{
    let closed = || ServeError::Retention {
        store,
        reason: "the shutdown channel closed".to_owned(),
    };
    let mut interval = tokio::time::interval(cadence);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                changed.map_err(|_| closed())?;
                return Ok(());
            }
            _ = interval.tick() => {
                loop {
                    let erased = tokio::select! {
                        changed = shutdown.changed() => {
                            changed.map_err(|_| closed())?;
                            return Ok(());
                        }
                        result = sweep() => match result {
                            Ok(erased) => erased,
                            Err(reason) => {
                                metrics.record_sweep_failure(store);
                                tracing::error!(store, reason = %reason,
                                    "retention sweep failed; retrying at the next tick");
                                break;
                            }
                        }
                    };
                    if erased < batch_bound {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            }
        }
    }
}

/// Erase one bounded response batch per cadence. Claim-time expiry remains a
/// correctness backstop, but custody does not depend on a duplicate arriving.
/// A database failure is logged at error level and retried at the next tick.
async fn sweep_idempotency_responses(
    store: PostgresIdempotencyStore,
    cadence: Duration,
    metrics: Arc<Metrics>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), ServeError> {
    sweep_on_cadence(
        "idempotency response",
        cadence,
        u64::from(idempotent::MAX_SWEEP_BATCH),
        metrics,
        shutdown,
        || {
            let store = store.clone();
            async move {
                store
                    .sweep_expired(SystemTime::now(), idempotent::MAX_SWEEP_BATCH)
                    .await
                    .map_err(|error| error.to_string())
            }
        },
    )
    .await
}

fn retention_cadence(retention: Duration) -> Duration {
    (retention / 2).clamp(Duration::from_secs(1), Duration::from_secs(60))
}

fn source_replay_window_seconds(support: &registry_adapter_core::SourceWriteSupport) -> u64 {
    match support {
        registry_adapter_core::SourceWriteSupport::CreateOne {
            replay_window_seconds,
        }
        | registry_adapter_core::SourceWriteSupport::ConditionalUpdateOne {
            replay_window_seconds,
        } => replay_window_seconds.get(),
    }
}

fn loaded_artifact_digest(deployment: &str) -> Result<[u8; 32], ServeError> {
    let Some(hex) = deployment.strip_prefix("sha256:") else {
        return Err(ServeError::Configuration(
            "the loaded artifact digest is not sha256".to_owned(),
        ));
    };
    if hex.len() != 64 {
        return Err(ServeError::Configuration(
            "the loaded artifact digest has the wrong length".to_owned(),
        ));
    }
    let mut digest = [0_u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).map_err(|_| {
            ServeError::Configuration("the loaded artifact digest is not hexadecimal".to_owned())
        })?;
    }
    Ok(digest)
}

fn async_recovery_admission(
    loaded: &Loaded,
) -> Result<HashMap<String, Arc<Semaphore>>, ServeError> {
    let mut admission = HashMap::new();
    for operation in &loaded.served {
        let Some(completion) = operation.async_completion.as_ref() else {
            continue;
        };
        let mut endpoint_ids = completion.status.endpoint_ids.iter();
        let mut minimum = endpoint_ids
            .next()
            .and_then(|id| loaded.runtime.endpoints.get(id))
            .map(|binding| binding.maximum_concurrency.get())
            .ok_or_else(|| {
                ServeError::Configuration(
                    "an asynchronous status route has no runtime endpoint".to_owned(),
                )
            })?;
        for id in endpoint_ids.chain(
            completion
                .uncertainty
                .iter()
                .flat_map(|recovery| recovery.status.endpoint_ids.iter()),
        ) {
            let concurrency = loaded
                .runtime
                .endpoints
                .get(id)
                .map(|binding| binding.maximum_concurrency.get())
                .ok_or_else(|| {
                    ServeError::Configuration(
                        "an asynchronous recovery route has no runtime endpoint".to_owned(),
                    )
                })?;
            minimum = minimum.min(concurrency);
        }
        let permits = usize::try_from(minimum).map_err(|_| {
            ServeError::Configuration(
                "an asynchronous recovery concurrency does not fit this host".to_owned(),
            )
        })?;
        admission.insert(operation.binding.clone(), Arc::new(Semaphore::new(permits)));
    }
    Ok(admission)
}

/// Load the deployment, open its audit journal, migrate its store when it
/// keeps state, and serve until a stop signal.
pub async fn run(
    project_directory: &std::path::Path,
    profile_path: Option<&std::path::Path>,
    pack_path: Option<&std::path::Path>,
    runtime_path: &std::path::Path,
) -> Result<(), ServeError> {
    let inputs = StartupInputs::load(
        project_directory,
        profile_path,
        pack_path,
        runtime_path,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    )?;
    run_facade(inputs, &[], shutdown_signal).await
}

/// The runtime configuration, project, profile and pack one start serves. They
/// are read once, so what a caller inspected here is what
/// [`Self::serve_until`] runs.
pub struct StartupInputs {
    declared: registry_platform_config::DeclaredPosture,
    loaded: Loaded,
    payments: Option<PaymentsFile>,
    startup_posture: StartupPosture,
    readiness_posture: serde_json::Map<String, serde_json::Value>,
}

impl StartupInputs {
    /// Load a record facade alone. It takes no payment configuration, so it
    /// never serves a payment route.
    pub fn load(
        project_directory: &std::path::Path,
        profile_path: Option<&std::path::Path>,
        pack_path: Option<&std::path::Path>,
        runtime_path: &std::path::Path,
        declared: registry_platform_config::DeclaredPosture,
    ) -> Result<Self, ServeError> {
        Self::load_with_payments(
            project_directory,
            profile_path,
            pack_path,
            runtime_path,
            None,
            declared,
        )
    }

    fn load_with_payments(
        project_directory: &std::path::Path,
        profile_path: Option<&std::path::Path>,
        pack_path: Option<&std::path::Path>,
        runtime_path: &std::path::Path,
        payments_path: Option<&std::path::Path>,
        declared: registry_platform_config::DeclaredPosture,
    ) -> Result<Self, ServeError> {
        let (runtime, payments, readiness_posture) =
            load_serve_configuration(runtime_path, payments_path, declared)?;
        let startup_posture =
            StartupPosture::of(&runtime, runtime_path, payments.as_ref(), payments_path);
        // The posture is reported once, also when an artifact is then refused.
        let loaded = crate::engine::load::load_with_target_from_runtime(
            project_directory,
            profile_path,
            pack_path,
            runtime_path,
            runtime,
            crate::govstack::target_attachment,
        )
        .inspect_err(|_| startup_posture.log())?;
        Ok(Self {
            declared,
            loaded,
            payments,
            startup_posture,
            readiness_posture,
        })
    }

    #[must_use]
    pub fn loaded(&self) -> &Loaded {
        &self.loaded
    }

    /// Serve until `shutdown` resolves, installing no signal handler.
    pub async fn serve_until(
        self,
        shutdown: impl std::future::Future<Output = ()>,
    ) -> Result<(), ServeError> {
        run_facade(self, &[], || Ok(shutdown)).await
    }
}

/// Host a record facade, typed payment routes, or both on one listener.
pub async fn run_configured(
    project_directory: Option<&std::path::Path>,
    profile_path: Option<&std::path::Path>,
    pack_path: Option<&std::path::Path>,
    runtime_path: &std::path::Path,
    payments_path: Option<&std::path::Path>,
    payment_provider_pack: &[std::path::PathBuf],
    declared: registry_platform_config::DeclaredPosture,
) -> Result<(), ServeError> {
    match (project_directory, payments_path) {
        (Some(project), payments) => {
            let inputs = StartupInputs::load_with_payments(
                project,
                profile_path,
                pack_path,
                runtime_path,
                payments,
                declared,
            )?;
            run_facade(inputs, payment_provider_pack, shutdown_signal).await
        }
        (None, Some(payments)) if profile_path.is_none() && pack_path.is_none() => {
            crate::payments::http::run_only(runtime_path, payments, payment_provider_pack, declared)
                .await
        }
        _ => Err(ServeError::Configuration(
            "a project or payment configuration is required".to_owned(),
        )),
    }
}

/// The table privileges the runtime role needs for a deployment, by table:
/// idempotency state when it serves a write, the artifact fence when it
/// declares an asynchronous or resumable write, and the checkpoint bindings
/// when it declares a resumable write. Startup grants those the runtime role
/// lacks and then checks them all.
fn runtime_requirements(
    serves_write: bool,
    declares_recovery: bool,
    declares_resume: bool,
) -> Vec<(&'static str, &'static [&'static str])> {
    let mut required: Vec<(&'static str, &'static [&'static str])> = Vec::new();
    if serves_write {
        required.extend(idempotent::WRITE_RUNTIME_GRANTS);
    }
    if declares_recovery {
        required.push(idempotent::RECOVERY_RUNTIME_GRANTS);
    }
    if declares_resume {
        required.push(idempotent::RESUME_RUNTIME_GRANTS);
    }
    required
}

/// The PostgreSQL connections a deployment needs, by the rule
/// `adapterctl check` and `adapterctl provision` also apply
/// ([`registry_adapter_core::database_use`]). A deployment keeps state, and
/// needs them, when it serves a write (idempotency custody, asynchronous and
/// resumable writes) or hosts payments. One that serves only reads needs
/// none: a `database` block it declares anyway is never connected to,
/// never migrated, and never read by readiness.
///
/// # Errors
///
/// A deployment that keeps state without a `database` block, named with the
/// reason it needs one.
pub(crate) fn required_database(
    runtime: &AdapterRuntimeConfig,
    needs: registry_adapter_core::StateNeeds,
) -> Result<Option<&PooledDatabaseConfig>, ServeError> {
    let decided = registry_adapter_core::database_use(runtime.database.as_ref(), needs)
        .map_err(|required| ServeError::Configuration(required.to_string()))?;
    if decided == registry_adapter_core::DatabaseUse::DeclaredUnused {
        tracing::info!(
            "the declared database is unused: this deployment serves no write and hosts no payments"
        );
    }
    Ok(decided.used())
}

/// Everything a runtime role must hold for a deployment: table privileges, by
/// table, and USAGE on sequences. Startup grants what the role lacks, then
/// checks it.
pub(crate) struct Requirements {
    pub(crate) tables: Vec<(&'static str, &'static [&'static str])>,
    pub(crate) sequences: Vec<&'static str>,
}

impl Requirements {
    /// Nothing beyond what the deployment's own capabilities add.
    fn none() -> Self {
        Self {
            tables: Vec::new(),
            sequences: Vec::new(),
        }
    }

    /// What the payment host requires: the collection tables always, and the
    /// G2P tables when a disbursement connection is declared.
    pub(crate) fn payments(disbursements: bool) -> Self {
        let mut required = Self::collections();
        if disbursements {
            required.extend(Self::disbursements());
        }
        required
    }

    pub(crate) fn collections() -> Self {
        Self {
            tables: crate::payments::store::RUNTIME_GRANTS.to_vec(),
            sequences: vec![crate::payments::store::RUNTIME_SEQUENCE],
        }
    }

    pub(crate) fn disbursements() -> Self {
        Self {
            tables: crate::payments::g2p_store::RUNTIME_GRANTS.to_vec(),
            sequences: vec![crate::payments::g2p_store::RUNTIME_SEQUENCE],
        }
    }

    pub(crate) fn extend(&mut self, other: Self) {
        self.tables.extend(other.tables);
        self.sequences.extend(other.sequences);
    }

    /// Check the runtime session's effective grants in its own search path.
    /// A missing relation, missing grant, or query failure makes it unusable.
    pub(crate) async fn held_by(&self, client: &impl deadpool_postgres::GenericClient) -> bool {
        let (tables, privileges): (Vec<_>, Vec<_>) = self
            .tables
            .iter()
            .flat_map(|(table, privileges)| privileges.iter().map(|privilege| (*table, *privilege)))
            .unzip();
        client
            .query_one(
                "SELECT NOT EXISTS (
                    SELECT FROM unnest($1::text[], $2::text[]) AS wanted(name, privilege)
                    WHERE pg_catalog.has_table_privilege(pg_catalog.to_regclass(name), privilege)
                        IS DISTINCT FROM true
                 ) AND NOT EXISTS (
                    SELECT FROM unnest($3::text[]) AS wanted(name)
                    WHERE pg_catalog.has_sequence_privilege(pg_catalog.to_regclass(name), 'USAGE')
                        IS DISTINCT FROM true
                 )",
                &[&tables, &privileges, &self.sequences],
            )
            .await
            .is_ok_and(|row| row.get(0))
    }
}

/// The advisory-lock key the grant step holds for its transaction, so
/// replicas starting together do not rewrite the same catalog rows at once.
/// Its ASCII bytes spell `adap_gnt`.
const GRANT_LOCK_KEY: i64 = 0x6164_6170_5f67_6e74;

/// A PostgreSQL identifier, quoted.
fn quote_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

/// The server's own message for a failed statement, without its position or
/// the statement text.
fn database_message(error: &tokio_postgres::Error) -> String {
    error
        .as_db_error()
        .map_or_else(|| error.to_string(), |db| db.message().to_owned())
}

fn grant_error(error: &tokio_postgres::Error) -> ServeError {
    ServeError::Configuration(format!("database grants: {}", database_message(error)))
}

/// The `privileges` that `grantee` lacks on `relation` (an already-quoted,
/// schema-qualified name), in the given order; all of them when the relation
/// does not exist.
async fn missing_for(
    transaction: &tokio_postgres::Transaction<'_>,
    grantee: &str,
    relation: &str,
    privileges: &[&'static str],
) -> Result<Vec<&'static str>, tokio_postgres::Error> {
    let names = privileges.to_vec();
    let held = transaction
        .query(
            "SELECT coalesce(has_table_privilege($1, to_regclass($2), privilege), false) \
             FROM unnest($3::text[]) WITH ORDINALITY AS wanted(privilege, position) \
             ORDER BY position",
            &[&grantee, &relation, &names],
        )
        .await?;
    Ok(privileges
        .iter()
        .zip(held.iter())
        .filter(|(_, row)| !row.get::<_, bool>(0))
        .map(|(privilege, _)| *privilege)
        .collect())
}

/// Whether `grantee` lacks USAGE on `relation`, a sequence given as an
/// already-quoted, schema-qualified name; true when it does not exist.
async fn lacks_sequence_usage(
    transaction: &tokio_postgres::Transaction<'_>,
    grantee: &str,
    relation: &str,
) -> Result<bool, tokio_postgres::Error> {
    let held: bool = transaction
        .query_one(
            "SELECT coalesce(has_sequence_privilege($1, to_regclass($2), 'USAGE'), false)",
            &[&grantee, &relation],
        )
        .await?
        .get(0);
    Ok(!held)
}

/// Everything `grantee` still lacks of `required` and of `USAGE` on `schema`,
/// as "PRIVILEGES on object" phrases.
async fn lacking(
    transaction: &tokio_postgres::Transaction<'_>,
    grantee: &str,
    schema: &str,
    required: &Requirements,
) -> Result<Vec<String>, tokio_postgres::Error> {
    let mut lacking = Vec::new();
    for (table, privileges) in &required.tables {
        let missing = missing_for(
            transaction,
            grantee,
            &format!("{schema}.{table}"),
            privileges,
        )
        .await?;
        if !missing.is_empty() {
            lacking.push(format!("{} on {table}", missing.join(", ")));
        }
    }
    for sequence in &required.sequences {
        if lacks_sequence_usage(transaction, grantee, &format!("{schema}.{sequence}")).await? {
            lacking.push(format!("USAGE on sequence {sequence}"));
        }
    }
    let usage: bool = transaction
        .query_one(
            "SELECT has_schema_privilege($1, current_schema(), 'USAGE')",
            &[&grantee],
        )
        .await?
        .get(0);
    if !usage {
        lacking.push(format!("USAGE on schema {schema}"));
    }
    Ok(lacking)
}

/// Grant `grantee`, the runtime session's own role, each privilege in
/// `required` it lacks and `USAGE` on the schema the migrations ran in, from
/// the migration session in one transaction under an advisory lock. A start
/// that finds everything in place issues no GRANT. Nothing beyond `required`
/// is granted: no default privileges, no grant on the idempotency migration
/// ledger.
///
/// When something is missing and the role has members, no grant is made,
/// because they would inherit it: the privilege check that follows then
/// decides, as it does for a hand-granted deployment. A member that holds
/// ADMIN OPTION on the role and has no members of its own does not count. It
/// already controls the role, as the role that created it does in the layout
/// the shared provisioning plan builds. PostgreSQL ignores or refuses a GRANT the
/// migration role has no right to make, so each privilege is checked again
/// before the commit, and a shortfall rolls everything back.
///
/// Returns whether `grantee` ends holding everything `required` names: false
/// when the members rule made no grant.
async fn grant_runtime_privileges(
    client: &mut deadpool_postgres::Client,
    grantee: &str,
    required: &Requirements,
) -> Result<bool, ServeError> {
    let transaction = client.transaction().await.map_err(|e| grant_error(&e))?;
    transaction
        .query_one("SELECT pg_advisory_xact_lock($1)", &[&GRANT_LOCK_KEY])
        .await
        .map_err(|e| grant_error(&e))?;
    let schema: Option<String> = transaction
        .query_one("SELECT quote_ident(current_schema())", &[])
        .await
        .map_err(|e| grant_error(&e))?
        .get(0);
    let schema = schema.ok_or_else(|| {
        ServeError::Configuration(
            "database: the migration role's search path names no schema to grant USAGE on"
                .to_owned(),
        )
    })?;
    let missing = lacking(&transaction, grantee, &schema, required)
        .await
        .map_err(|e| grant_error(&e))?;
    if missing.is_empty() {
        transaction.rollback().await.map_err(|e| grant_error(&e))?;
        return Ok(true);
    }
    let has_members: bool = transaction
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM pg_auth_members m \
                            JOIN pg_roles r ON r.oid = m.roleid \
                            WHERE r.rolname = $1 \
                              AND m.member NOT IN (SELECT a.member FROM pg_auth_members a \
                                                   WHERE a.roleid = r.oid AND a.admin_option \
                                                     AND NOT EXISTS (SELECT 1 FROM pg_auth_members g \
                                                                     WHERE g.roleid = a.member)))",
            &[&grantee],
        )
        .await
        .map_err(|e| grant_error(&e))?
        .get(0);
    if has_members {
        tracing::warn!(
            role = grantee,
            "the runtime role has members, so no privilege is granted to it automatically"
        );
        transaction.rollback().await.map_err(|e| grant_error(&e))?;
        return Ok(false);
    }
    let mut granted = 0_usize;
    let quoted_grantee = quote_identifier(grantee);
    for (table, privileges) in &required.tables {
        let missing = missing_for(
            &transaction,
            grantee,
            &format!("{schema}.{table}"),
            privileges,
        )
        .await
        .map_err(|e| grant_error(&e))?;
        if missing.is_empty() {
            continue;
        }
        granted += missing.len();
        let missing = missing.join(", ");
        transaction
            .batch_execute(&format!(
                "GRANT {missing} ON TABLE {schema}.{table} TO {quoted_grantee}"
            ))
            .await
            .map_err(|error| {
                ServeError::Configuration(format!(
                    "database: could not grant {missing} on {table} to the runtime role: {}",
                    database_message(&error)
                ))
            })?;
    }
    for sequence in &required.sequences {
        if !lacks_sequence_usage(&transaction, grantee, &format!("{schema}.{sequence}"))
            .await
            .map_err(|e| grant_error(&e))?
        {
            continue;
        }
        granted += 1;
        transaction
            .batch_execute(&format!(
                "GRANT USAGE ON SEQUENCE {schema}.{sequence} TO {quoted_grantee}"
            ))
            .await
            .map_err(|error| {
                ServeError::Configuration(format!(
                    "database: could not grant USAGE on sequence {sequence} to the runtime role: {}",
                    database_message(&error)
                ))
            })?;
    }
    let usage: bool = transaction
        .query_one(
            "SELECT has_schema_privilege($1, current_schema(), 'USAGE')",
            &[&grantee],
        )
        .await
        .map_err(|e| grant_error(&e))?
        .get(0);
    if !usage {
        granted += 1;
        transaction
            .batch_execute(&format!(
                "GRANT USAGE ON SCHEMA {schema} TO {quoted_grantee}"
            ))
            .await
            .map_err(|error| {
                ServeError::Configuration(format!(
                    "database: could not grant USAGE on schema {schema} to the runtime role: {}",
                    database_message(&error)
                ))
            })?;
    }
    let still_lacking = lacking(&transaction, grantee, &schema, required)
        .await
        .map_err(|e| grant_error(&e))?;
    if !still_lacking.is_empty() {
        transaction.rollback().await.map_err(|e| grant_error(&e))?;
        return Err(ServeError::Configuration(format!(
            "database: after its grants the runtime role still lacks {}; PostgreSQL ignores or refuses a grant the migration role has no right to make, most likely because the migration role does not own the object, so the grants were rolled back (https://docs.registrystack.org/operate/adapter/#grant-the-runtime-database-role says what to grant by hand)",
            still_lacking.join("; lacks ")
        )));
    }
    transaction.commit().await.map_err(|e| grant_error(&e))?;
    tracing::info!(
        role = grantee,
        privileges = granted,
        "granted the runtime role the privileges it lacked"
    );
    Ok(true)
}

/// Grant the runtime session's role what `required` names, from `migration`,
/// when the two sessions are different roles. The grantee is the role the
/// runtime session proves it holds, read before any grant: a runtime URL
/// naming `public`, a role that cannot log in or a wrong password fails here,
/// and the URL's text never chooses who receives privileges. One role on both
/// sessions issues no grant and returns false, as `grant_runtime_privileges`
/// does when its members rule made none.
pub(crate) async fn grant_when_split(
    migration: &mut deadpool_postgres::Client,
    runtime: &Pool,
    required: &Requirements,
) -> Result<bool, ServeError> {
    let runtime_role: String = runtime
        .get()
        .await
        .map_err(|error| ServeError::Configuration(format!("database runtime: {error}")))?
        .query_one("SELECT current_user::text", &[])
        .await
        .map_err(|error| ServeError::Configuration(format!("database runtime: {error}")))?
        .get(0);
    let migration_role: String = migration
        .query_one("SELECT current_user::text", &[])
        .await
        .map_err(|error| ServeError::Configuration(format!("database: {error}")))?
        .get(0);
    if runtime_role == migration_role {
        return Ok(false);
    }
    grant_runtime_privileges(migration, &runtime_role, required).await
}

type PaymentsFile =
    registry_platform_config::LoadedRuntimeConfig<crate::payments::config::PaymentsConfig>;

type LoadedServeConfig = (
    registry_platform_config::LoadedRuntimeConfig<AdapterRuntimeConfig>,
    Option<PaymentsFile>,
    serde_json::Map<String, serde_json::Value>,
);

/// What startup logs about the posture of the files it read.
pub(crate) struct StartupPosture {
    runtime: (PostureReport, PathBuf),
    payments: Option<(PostureReport, PathBuf)>,
}

impl StartupPosture {
    pub(crate) fn of(
        runtime: &registry_platform_config::LoadedRuntimeConfig<AdapterRuntimeConfig>,
        runtime_path: &std::path::Path,
        payments: Option<&PaymentsFile>,
        payments_path: Option<&std::path::Path>,
    ) -> Self {
        Self {
            runtime: (runtime.posture.clone(), runtime_path.to_owned()),
            payments: payments
                .zip(payments_path)
                .map(|(payments, path)| (payments.posture.clone(), path.to_owned())),
        }
    }

    pub(crate) fn log(&self) {
        let (runtime, runtime_path) = &self.runtime;
        let payments = self
            .payments
            .iter()
            .map(|(posture, path)| (posture, path.as_path()))
            .collect::<Vec<_>>();
        runtime.log_startup_with_files(runtime_path, &payments);
    }
}

/// Read the two files before deciding whether any collected setting is allowed.
pub(crate) fn load_serve_configuration(
    runtime_path: &std::path::Path,
    payments_path: Option<&std::path::Path>,
    declared: registry_platform_config::DeclaredPosture,
) -> Result<LoadedServeConfig, ServeError> {
    use registry_platform_yaml::Severity;

    let runtime = crate::engine::load::runtime_loader(declared)
        .check_offline::<AdapterRuntimeConfig>(runtime_path, true, |_| "");
    let payments = payments_path.map(|path| crate::payments::http::load_config(path, declared));
    let oidc_diagnostics = runtime
        .loaded
        .as_ref()
        .map(|loaded| {
            let issuers = &loaded.config.oidc.set;
            let mut diagnostics = issuers.check("/oidc/issuers");
            diagnostics.extend(
                issuers.check_one_audience("/oidc/issuers", "published effective contract"),
            );
            diagnostics.extend(loaded.config.check_call_context_provider(&runtime));
            diagnostics.extend(loaded.config.check_listener(&runtime));
            diagnostics.extend(loaded.config.check_database_references(&runtime));
            diagnostics
        })
        .unwrap_or_default();
    let diagnostics = runtime
        .diagnostics
        .into_iter()
        .chain(oidc_diagnostics)
        .chain(
            payments
                .iter()
                .flat_map(|file| file.diagnostics.iter().cloned()),
        )
        .collect::<Vec<_>>();
    if diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == Severity::Error)
    {
        let details = diagnostics
            .iter()
            .map(registry_platform_yaml::Diagnostic::render_human)
            .collect::<String>();
        return Err(ServeError::Configuration(format!(
            "the configuration was refused: {}",
            details.trim_end()
        )));
    }
    let mut runtime = runtime.loaded.ok_or_else(|| {
        ServeError::Configuration("the runtime configuration could not be loaded".to_owned())
    })?;
    let payments = payments
        .map(|file| {
            file.loaded.ok_or_else(|| {
                ServeError::Configuration(
                    "the payment configuration could not be loaded".to_owned(),
                )
            })
        })
        .transpose()?;
    registry_adapter_core::record_endpoint_posture(&runtime.config.endpoints, &mut runtime.posture);
    let mut readiness_posture = runtime.posture.ready_member();
    if let Some(payments) = &payments {
        let settings = readiness_posture
            .get_mut("developmentSettings")
            .and_then(serde_json::Value::as_array_mut);
        let mut payment_ready = payments.posture.ready_member();
        if let (Some(settings), Some(serde_json::Value::Array(payment_settings))) =
            (settings, payment_ready.remove("developmentSettings"))
        {
            let file = payments_path.and_then(std::path::Path::file_name);
            settings.extend(payment_settings.into_iter().map(|mut setting| {
                if let Some(file) = file {
                    setting["file"] = serde_json::json!(file.to_string_lossy());
                }
                setting
            }));
        }
    }
    Ok((runtime, payments, readiness_posture))
}

/// What a deployment's store holds, beyond the payment module.
#[derive(Clone, Copy)]
struct StoreNeeds {
    serves_write: bool,
    declares_recovery: bool,
    declares_resume: bool,
}

/// An opened PostgreSQL store: the runtime pool and, when a write is served,
/// the idempotency store with its response retention.
struct OpenedStore {
    runtime: Pool,
    idempotency: Option<(PostgresIdempotencyStore, Duration)>,
}

/// Migrate the store, grant and check the runtime role's privileges, open
/// the idempotency store and the artifact fence, and build the payment
/// routes. Every privilege the deployment uses is checked here, not at its
/// first write claim or retention tick.
async fn open_store(
    loaded: &Loaded,
    database: &PooledDatabaseConfig,
    payments: Option<crate::payments::http::PreparedPayments>,
    response_retention_seconds: Option<u64>,
    needs: StoreNeeds,
    readiness_requirements: &mut Requirements,
) -> Result<(OpenedStore, Option<axum::Router>), ServeError> {
    let StoreNeeds {
        serves_write,
        declares_recovery,
        declares_resume,
    } = needs;
    let database_config = database.as_database_config();
    let migration = pool(
        &database_config,
        &loaded.resolver,
        PoolRole::Migration,
        loaded.development.as_ref(),
    )?;
    let runtime = pool(
        &database_config,
        &loaded.resolver,
        PoolRole::Runtime(database.pool.as_ref()),
        loaded.development.as_ref(),
    )?;
    // Whether the grant step found the runtime role holding everything the
    // deployment requires in the schema the migrations ran in.
    let grants_verified;
    {
        let mut client = migration
            .get()
            .await
            .map_err(|error| ServeError::Configuration(format!("database: {error}")))?;
        idempotent::migrate(&mut client).await.map_err(|error| {
            ServeError::Configuration(format!("idempotency migration: {error}"))
        })?;
        if payments.is_some() {
            crate::payments::http::PreparedPayments::migrate(&mut client).await?;
        }
        let mut required = Requirements {
            tables: runtime_requirements(serves_write, declares_recovery, declares_resume),
            sequences: Vec::new(),
        };
        if let Some(payments) = &payments {
            required.extend(payments.requirements());
        }
        // A deployment that serves only reads uses no table, so its runtime
        // role is granted nothing, not even USAGE on the schema.
        grants_verified = if required.tables.is_empty() && required.sequences.is_empty() {
            false
        } else {
            grant_when_split(&mut client, &runtime, &required).await?
        };
    }
    {
        // A runtime role that lacks a grant this deployment uses is refused
        // here, not at its first write claim or retention tick.
        let client = runtime
            .get()
            .await
            .map_err(|error| ServeError::Configuration(format!("database runtime: {error}")))?;
        let required = runtime_requirements(serves_write, declares_recovery, declares_resume);
        let mut lacking = Vec::new();
        for (table, privileges) in required {
            let missing = missing_table_privileges(&client, table, privileges)
                .await
                .map_err(|error| {
                    ServeError::Configuration(format!("runtime privileges: {error}"))
                })?;
            if !missing.is_empty() {
                lacking.push(format!("{} on {table}", missing.join(", ")));
            }
        }
        if !lacking.is_empty() {
            let remedy = if grants_verified {
                "the role holds them in the schema the migrations ran in, so the runtime session's search path most likely resolves a different schema; point the runtime database URL's search path at the migration schema"
            } else {
                "grant them to the runtime role"
            };
            return Err(ServeError::Configuration(format!(
                "database: the runtime role lacks {}; {remedy} (https://docs.registrystack.org/operate/adapter/#grant-the-runtime-database-role lists every grant)",
                lacking.join("; lacks "),
            )));
        }
    }
    let idempotency = response_retention_seconds
        .map(|seconds| {
            PostgresIdempotencyStore::new(runtime.clone(), Duration::from_secs(seconds))
                .map(|store| (store, Duration::from_secs(seconds)))
                .map_err(|error| ServeError::Configuration(format!("idempotency: {error}")))
        })
        .transpose()?;
    let artifact_digest = loaded_artifact_digest(&loaded.deployment)?;
    // Only a deployment that declares an asynchronous or resumable write
    // touches the durable artifact fence. Activation advances it and is
    // refused while another artifact still owns unfinished recovery work for
    // this deployment. A synchronous or read-only successor leaves the fence
    // alone: it mints no recovery authority, and it answers an older
    // artifact's status links as unknown because each row is bound to its
    // own artifact digest.
    if let (true, Some((store, _))) = (declares_recovery, idempotency.as_ref()) {
        store
            .ensure_async_artifact_compatible(
                loaded.runtime.id.as_str(),
                artifact_digest,
                SystemTime::now(),
            )
            .await
            .map_err(|error| {
                ServeError::Configuration(format!("asynchronous artifact custody: {error}"))
            })?;
    }
    // Readiness holds the runtime role to the custody privileges its writes
    // use, as startup did.
    readiness_requirements.extend(Requirements {
        tables: runtime_requirements(serves_write, declares_recovery, declares_resume),
        sequences: Vec::new(),
    });
    let payments_router = match payments {
        Some(payments) => {
            readiness_requirements.extend(payments.requirements());
            Some(payments.into_router(runtime.clone()).await?)
        }
        None => None,
    };
    Ok((
        OpenedStore {
            runtime,
            idempotency,
        },
        payments_router,
    ))
}

/// The `privileges` the active role lacks on `table`, in the given order;
/// all of them when the table is not in the search path.
pub(crate) async fn missing_table_privileges(
    client: &impl deadpool_postgres::GenericClient,
    table: &str,
    privileges: &[&'static str],
) -> Result<Vec<&'static str>, tokio_postgres::Error> {
    let names = privileges.to_vec();
    let held = client
        .query(
            "SELECT coalesce(has_table_privilege(current_user, to_regclass($1), privilege), false) \
             FROM unnest($2::text[]) WITH ORDINALITY AS wanted(privilege, position) \
             ORDER BY position",
            &[&table, &names],
        )
        .await?;
    Ok(privileges
        .iter()
        .zip(held.iter())
        .filter(|(_, row)| !row.get::<_, bool>(0))
        .map(|(privilege, _)| *privilege)
        .collect())
}

/// `install` supplies the stop request once the configuration is checked and
/// the audit journal is open, before any database work and the listeners.
async fn run_facade<S>(
    inputs: StartupInputs,
    payment_provider_pack: &[std::path::PathBuf],
    install: impl FnOnce() -> Result<S, ServeError>,
) -> Result<(), ServeError>
where
    S: std::future::Future<Output = ()>,
{
    let StartupInputs {
        declared,
        loaded,
        payments,
        startup_posture,
        readiness_posture,
    } = inputs;
    startup_posture.log();
    for unserved in &loaded.unserved {
        tracing::warn!(binding = %unserved.binding, reason = %unserved.reason,
            reason_code = unserved.reason_code, "binding not served");
    }
    if loaded.served.is_empty() {
        return Err(ServeError::Configuration(
            "no binding is servable by this runtime".to_owned(),
        ));
    }
    let effective_contract = EffectiveContract::from_loaded(&loaded)
        .map_err(|error| ServeError::Configuration(error.to_string()))?;
    let serves_write = registry_adapter_core::serves_write(
        &loaded.profile,
        loaded.served.iter().map(|served| served.operation.as_str()),
    );
    let serves_fixed_write = loaded
        .served
        .iter()
        .any(|served| served.write_support.is_some());
    for operation in loaded.served.iter().filter(|served| {
        matches!(
            served.write_support.as_ref(),
            Some(registry_adapter_core::SourceWriteSupport::ConditionalUpdateOne { .. })
        )
    }) {
        let metadata = crate::govstack::write::metadata::resolve_runtime_write(&loaded, operation)
            .map_err(|_| {
                ServeError::Configuration(
                    "a served fixed conditional Write operation requires its exact served companion read"
                        .to_owned(),
                )
            })?;
        if metadata.companion_read.is_none() {
            return Err(ServeError::Configuration(
                "a served fixed conditional Write operation requires its exact served companion read"
                    .to_owned(),
            ));
        }
    }
    let authenticator = authenticator(&loaded.runtime, &loaded.resolver)
        .await?
        .with_peer_policy(PeerPolicy::from_posture(declared.posture));
    // Every secret the runtime reads resolves before the listener binds.
    let codec = codec(&loaded.runtime, &loaded.resolver)?;
    if serves_fixed_write && codec.is_none() {
        return Err(ServeError::Configuration(
            "cursorKeyRef is required when a fixed GovStack Write operation is served; configure one exact 32-byte key reference for opaque write guards and cursors"
                .to_owned(),
        ));
    }
    let declares_recovery = loaded
        .served
        .iter()
        .any(|served| served.async_completion.is_some() || served.resume.is_some());
    let declares_resume = loaded.served.iter().any(|served| served.resume.is_some());
    // A configuration this refuses grants nothing: it settles before any
    // database work.
    let database = required_database(
        &loaded.runtime,
        registry_adapter_core::StateNeeds {
            serves_write,
            hosts_payments: payments.is_some(),
        },
    )?
    .cloned();
    let response_retention_seconds = if serves_write {
        let retention = loaded.runtime.idempotency.ok_or_else(|| {
            ServeError::Configuration(
                "idempotency.responseRetentionSeconds is required when a write is served"
                    .to_owned(),
            )
        })?;
        let seconds = retention.response_retention_seconds.get();
        if loaded.served.iter().any(|served| {
            served
                .write_support
                .as_ref()
                .is_some_and(|support| source_replay_window_seconds(support) < seconds)
        }) {
            return Err(ServeError::Configuration(
                "a source write replay window is shorter than idempotency.responseRetentionSeconds; increase the source replayWindowSeconds or reduce response retention"
                    .to_owned(),
            ));
        }
        Some(seconds)
    } else {
        None
    };
    // The payment configuration, packs and credentials settle before any
    // database work, so a refusal grants nothing.
    let payments = match payments {
        Some(config) => Some(
            crate::payments::http::PreparedPayments::prepare(
                &loaded.runtime,
                config,
                payment_provider_pack,
            )
            .await?,
        ),
        None => None,
    };
    // The audit journal opens before any database work and before the
    // listener binds: a destination the writer cannot open refuses startup.
    let audit =
        FacadeAudit::open(&loaded.runtime, &loaded.resolver, loaded.posture.posture()).await?;
    let shutdown = install()?;
    let mut readiness_requirements = Requirements::none();
    let (store, payments_router) = match &database {
        Some(database) => {
            let (store, payments_router) = open_store(
                &loaded,
                database,
                payments,
                response_retention_seconds,
                StoreNeeds {
                    serves_write,
                    declares_recovery,
                    declares_resume,
                },
                &mut readiness_requirements,
            )
            .await?;
            (Some(store), payments_router)
        }
        None => (None, None),
    };
    let artifact_digest = loaded_artifact_digest(&loaded.deployment)?;
    let async_recovery = async_recovery_admission(&loaded)?;
    let idempotency = store.as_ref().and_then(|store| store.idempotency.clone());
    let async_retention = idempotency.as_ref().map(|(_, retention)| *retention);
    let facade_idempotency = idempotency.as_ref().map(|(store, _)| store.clone());
    let address: SocketAddr = loaded.runtime.listener.bind.0;
    let listener = TcpListener::bind(address)
        .await
        .map_err(|error| ServeError::Bind(error.to_string()))?;
    let local = listener
        .local_addr()
        .map_err(|error| ServeError::Bind(error.to_string()))?;
    for operation in &loaded.served {
        tracing::info!(operation = %operation.operation, binding = %operation.binding, "serving");
    }
    tracing::info!(address = %local, "listening");
    let metrics = Arc::new(Metrics::default());
    let metrics_for_server = Arc::clone(&metrics);
    let metrics_listener = match &loaded.runtime.metrics_listener {
        Some(configured) => {
            let metrics_address = configured.bind.socket_addr();
            if let Some(cause) = registry_adapter_core::metrics_bind_overlap(
                metrics_address,
                "facade listener",
                address,
            ) {
                return Err(ServeError::Configuration(format!(
                    "metricsListener.bind must differ from listener.bind. {}",
                    cause.remedy(registry_adapter_core::METRICS_NETWORK_EXPOSURE_KEY)
                )));
            }
            let bound = TcpListener::bind(metrics_address)
                .await
                .map_err(|error| ServeError::Bind(format!("metrics listener: {error}")))?;
            let metrics_local = bound
                .local_addr()
                .map_err(|error| ServeError::Bind(error.to_string()))?;
            tracing::info!(address = %metrics_local, "serving metrics");
            Some(bound)
        }
        None => None,
    };
    let (shutdown_sender, shutdown_receiver) = watch::channel(false);
    let state = Arc::new(FacadeState {
        metrics: Arc::clone(&metrics),
        codec,
        loaded,
        readiness_posture,
        shutdown: shutdown_receiver.clone(),
        readiness_requirements,
        effective_contract,
        authenticator,
        audit,
        database: store.map(|store| store.runtime),
        idempotency: facade_idempotency,
        artifact_digest,
        async_retention,
        async_recovery,
    });
    let mut server_shutdown = shutdown_receiver.clone();
    let routes = match payments_router {
        Some(payments) => router(state).merge(payments),
        None => router(state),
    }
    .layer(registry_platform_httpsec::refusal_detail::name_failed_check(declared.posture))
    .layer(registry_platform_httpsec::posture_mark(declared.posture));
    let serving = axum::serve(listener, routes).with_graceful_shutdown(async move {
        let _closed = server_shutdown.changed().await;
    });
    let mut metrics_shutdown = shutdown_receiver.clone();
    let metrics_serving = async move {
        match metrics_listener {
            Some(bound) => {
                crate::metrics::serve(
                    bound,
                    Arc::clone(&metrics_for_server),
                    async move {
                        let _closed = metrics_shutdown.changed().await;
                    },
                    crate::metrics::METRICS_SHUTDOWN_TIMEOUT,
                    declared.posture,
                )
                .await
            }
            None => Ok(()),
        }
    };
    let metrics_serving = async move { tolerate_metrics_shutdown_timeout(metrics_serving.await) };
    let server = async move { tokio::try_join!(serving, metrics_serving).map(|_| ()) };
    let sweeper = async move {
        match idempotency {
            Some((store, retention)) => {
                sweep_idempotency_responses(
                    store,
                    retention_cadence(retention),
                    Arc::clone(&metrics),
                    shutdown_receiver,
                )
                .await
            }
            // A deployment with nothing to sweep still supervises until
            // shutdown, so its end never reads as a stopped sweep.
            None => {
                let mut stopping = shutdown_receiver;
                while !*stopping.borrow() {
                    if stopping.changed().await.is_err() {
                        break;
                    }
                }
                Ok(())
            }
        }
    };
    tokio::pin!(server);
    tokio::pin!(sweeper);
    tokio::select! {
        result = &mut server => {
            shutdown_sender.send(true).map_err(|_| ServeError::Serve("the retention supervisor stopped before the server".to_owned()))?;
            result.map_err(|error| ServeError::Serve(error.to_string()))?;
            sweeper.await
        }
        result = &mut sweeper => {
            let failure = result;
            shutdown_sender.send(true).map_err(|_| ServeError::Serve("the server supervisor stopped before retention".to_owned()))?;
            server.await.map_err(|error| ServeError::Serve(error.to_string()))?;
            failure
        }
        () = shutdown => {
            shutdown_sender.send(true).map_err(|_| ServeError::Serve("the server shutdown channel closed".to_owned()))?;
            let server_result = server.await.map_err(|error| ServeError::Serve(error.to_string()));
            let sweeper_result = sweeper.await;
            server_result?;
            sweeper_result
        }
    }
}

/// A metrics client that outlives the metrics listener's shutdown deadline is
/// logged and dropped. It must not end the join with the facade listener, which
/// would cut off the facade's in-flight requests.
fn tolerate_metrics_shutdown_timeout(result: std::io::Result<()>) -> std::io::Result<()> {
    match result {
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            tracing::warn!(%error, "the metrics listener was cut off at the shutdown deadline");
            Ok(())
        }
        other => other,
    }
}

#[cfg(test)]
pub(crate) fn test_runtime(mut value: serde_json::Value) -> AdapterRuntimeConfig {
    use registry_platform_config::{
        DeclaredPosture, Posture, PostureSource, RuntimeConfigLoader, RuntimeEnvelope,
    };
    let envelope = RuntimeEnvelope {
        api_version: registry_adapter_core::ADAPTER_RUNTIME_API_VERSION,
        kind: registry_adapter_core::ADAPTER_RUNTIME_KIND,
    };
    value["apiVersion"] = serde_json::json!(envelope.api_version);
    value["kind"] = serde_json::json!(envelope.kind);
    RuntimeConfigLoader::new(
        envelope,
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        },
    )
    .parse_str::<AdapterRuntimeConfig>(&value.to_string(), |_| None)
    .unwrap_or_else(|error| panic!("runtime: {:?}", error.diagnostics()))
    .config
}

#[cfg(test)]
mod token_characterisation;

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn runtime_pools_default_to_ten_connections_and_honour_the_configured_size() {
        use super::PoolRole;
        use registry_platform_config::DatabasePoolConfig;

        assert_eq!(PoolRole::Runtime(None).maximum_connections(), 10);
        let configured = DatabasePoolConfig {
            maximum_connections: 24,
        };
        assert_eq!(
            PoolRole::Runtime(Some(&configured)).maximum_connections(),
            24
        );
        assert_eq!(PoolRole::Migration.maximum_connections(), 2);
    }

    #[test]
    fn only_runtime_pools_carry_session_timeouts() {
        use super::{PgConfig, PoolRole};

        let mut runtime = PgConfig::new();
        PoolRole::Runtime(None).bound_sessions(&mut runtime);
        let options = runtime.get_options().unwrap_or_default();
        assert!(options.contains("-c statement_timeout="), "{options}");
        assert!(
            options.contains("-c idle_in_transaction_session_timeout="),
            "{options}"
        );

        let mut migration = PgConfig::new();
        PoolRole::Migration.bound_sessions(&mut migration);
        assert_eq!(migration.get_options(), None);
    }

    #[test]
    #[cfg(unix)]
    fn runtime_file_ownership_follows_declared_posture() {
        use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
        use std::os::unix::fs::{symlink, PermissionsExt as _};

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().canonicalize().unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let runtime = root.join("runtime's config.yaml");
        let payments = root.join("payments' config.yaml");
        std::fs::write(
            &runtime,
            include_bytes!(
                "../../../products/adapter/examples/payment-collections/runtime.example.yaml"
            ),
        )
        .unwrap();
        std::fs::write(
            &payments,
            include_bytes!(
                "../../../products/adapter/examples/payment-collections/payments.example.yaml"
            ),
        )
        .unwrap();
        let development = DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        };
        for path in [&runtime, &payments] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)).unwrap();
            for source in [PostureSource::Default, PostureSource::Flag] {
                let production = DeclaredPosture {
                    posture: Posture::Production,
                    source,
                };
                let error = load_serve_configuration(&runtime, Some(&payments), production)
                    .map(drop)
                    .expect_err("production refuses group write")
                    .to_string();
                let quoted = path.display().to_string().replace('\'', "'\\''");
                assert!(
                    error.contains("platform.runtime-config.unsafe-file"),
                    "{error}"
                );
                assert!(error.contains(&path.display().to_string()), "{error}");
                assert!(
                    error.contains(&format!("chmod g-w -- '{quoted}'")),
                    "{error}"
                );
            }
            assert!(load_serve_configuration(&runtime, Some(&payments), development).is_ok());
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let production = DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        };
        for (target, alias) in [
            (&runtime, root.join("runtime-alias.yaml")),
            (&payments, root.join("payments-alias.yaml")),
        ] {
            symlink(target, &alias).unwrap();
            let result = if target == &runtime {
                load_serve_configuration(&alias, None, production)
            } else {
                load_serve_configuration(&runtime, Some(&alias), production)
            };
            let error = result
                .map(drop)
                .expect_err("production refuses symlinks")
                .to_string();
            assert!(
                error.contains("platform.runtime-config.unsafe-file"),
                "{error}"
            );
            assert!(error.contains(&alias.display().to_string()), "{error}");
        }
    }

    use super::*;

    pub(crate) const STAFF_ISSUER: &str = "https://staff.example.test";
    const PARTNER_ISSUER: &str = "https://partner.example.test";

    pub(crate) async fn issuer_fixture(
        extra: serde_json::Value,
        second: bool,
    ) -> (
        Authenticator,
        registry_platform_crypto::PrivateJwk,
        registry_platform_crypto::PrivateJwk,
    ) {
        use registry_platform_testing::access_token_test_key;
        let staff = access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let partner = access_token_test_key(jsonwebtoken::Algorithm::RS256);
        let auth =
            issuer_fixture_with_ids(extra, second, ["staff", "partner"], [&staff, &partner]).await;
        (auth, staff, partner)
    }

    async fn issuer_fixture_with_ids(
        extra: serde_json::Value,
        second: bool,
        ids: [&str; 2],
        keys: [&registry_platform_crypto::PrivateJwk; 2],
    ) -> Authenticator {
        use registry_platform_testing::jwks_from_private_jwk;
        use serde_json::json;
        use std::os::unix::fs::PermissionsExt;

        let [staff_id, partner_id] = ids;
        let directory = tempfile::tempdir().expect("key directory");
        let root = directory.path().canonicalize().expect("physical directory");
        for (name, key) in ["staff", "partner"].into_iter().zip(keys) {
            let file = root.join(format!("{name}.json"));
            std::fs::write(&file, jwks_from_private_jwk(key).to_string()).expect("write key set");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
                .expect("owner-only key file");
        }
        let mut runtime = json!({
            "id": "caller-contract",
            "endpoints": [],
            "listener": {"bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext"},
            "database": {"runtimeUrlRef": "secret:env/DB", "migrationUrlRef": "secret:env/DB"},
            "oidc": {"issuers": {
                (staff_id): {
                    "issuer": STAFF_ISSUER,
                    "audience": "staff-api",
                    "allowedClients": ["staff-client"],
                    "jwksSource": {"type": "static", "documentRef": "secret:file/staff.json"}
                }
            }},
            "allowedPrivateCidrs": ["10.0.0.0/8"],
            "audit": {"hashKeyRef": "secret:env/AUDIT_KEY", "destination": "stdout"}
        });
        runtime["oidc"]["issuers"][staff_id]
            .as_object_mut()
            .expect("issuer object")
            .extend(extra.as_object().expect("issuer overrides").clone());
        if second {
            runtime["oidc"]["issuers"][partner_id] = json!({
                "issuer": PARTNER_ISSUER,
                "audience": "staff-api",
                "allowedClients": ["partner-client"],
                "scopeClaim": "scp",
                "jwksSource": {"type": "static", "documentRef": "secret:file/partner.json"}
            });
        }
        let config = test_runtime(runtime);
        let resolver = SecretResolver::new([registry_platform_config::SecretProvider::File], root)
            .expect("resolver");
        authenticator(&config, &resolver)
            .await
            .expect("authenticator")
    }

    pub(crate) fn issuer_token(
        key: &registry_platform_crypto::PrivateJwk,
        typ: &str,
        issuer: &str,
        overrides: serde_json::Value,
    ) -> String {
        use serde_json::json;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_secs();
        let (audience, client) = if issuer == PARTNER_ISSUER {
            ("staff-api", "partner-client")
        } else {
            ("staff-api", "staff-client")
        };
        let mut claims = json!({
            "iss": issuer, "aud": audience, "client_id": client, "sub": "subject",
            "iat": now, "nbf": now, "exp": now + 120, "scope": "records.read", "jti": "request"
        });
        claims
            .as_object_mut()
            .expect("claims object")
            .extend(overrides.as_object().expect("claim overrides").clone());
        registry_platform_testing::sign_compact_jwt_with_key(
            key,
            typ,
            "canary-resource-key",
            claims,
        )
    }

    #[tokio::test]
    async fn a_token_from_each_configured_issuer_is_verified_under_its_own_rules() {
        use serde_json::json;
        let (auth, staff, partner) = issuer_fixture(json!({}), true).await;
        let staff_token = issuer_token(&staff, "application/at+jwt", STAFF_ISSUER, json!({}));
        let partner_token = issuer_token(
            &partner,
            "at+jwt",
            PARTNER_ISSUER,
            json!({"scp": "partner.read"}),
        );
        let staff = auth.authenticate(&staff_token).await.expect("staff caller");
        let partner = auth
            .authenticate(&partner_token)
            .await
            .expect("partner caller");
        assert_eq!(
            (staff.issuer.as_str(), staff.client_id.as_str()),
            (STAFF_ISSUER, "staff-client")
        );
        assert_eq!(staff.scopes, ["records.read"]);
        assert_eq!(&*staff.scope_claim, "scope");
        assert_eq!(
            (partner.issuer.as_str(), partner.client_id.as_str()),
            (PARTNER_ISSUER, "partner-client")
        );
        assert_eq!(partner.scopes, ["partner.read"]);
        assert_eq!(&*partner.scope_claim, "scp");
    }

    #[tokio::test]
    async fn production_refuses_a_development_marked_token_and_development_admits_it() {
        use registry_platform_oidc::{PeerPolicy, POSTURE_CLAIM};
        use serde_json::json;

        let (auth, staff, partner) = issuer_fixture(json!({}), true).await;
        let staff_marked = issuer_token(
            &staff,
            "application/at+jwt",
            STAFF_ISSUER,
            json!({POSTURE_CLAIM: "development"}),
        );
        let partner_marked = issuer_token(
            &partner,
            "at+jwt",
            PARTNER_ISSUER,
            json!({"scp": "partner.read", POSTURE_CLAIM: "development"}),
        );

        let prod_auth = auth.with_peer_policy(PeerPolicy::RefuseDevelopmentPeer);
        for (label, token) in [("staff", &staff_marked), ("partner", &partner_marked)] {
            let refusal = prod_auth
                .authenticate(token)
                .await
                .err()
                .unwrap_or_else(|| panic!("{label} marked token must be refused in production"));
            assert!(
                matches!(refusal, CallerRefusal::DevelopmentAssertion),
                "{label}: {refusal:?}"
            );
            assert_eq!(
                refusal.failed_check(),
                FailedCheck::TaskGrantClaims,
                "{label}"
            );
        }

        let (dev_base, staff2, partner2) = issuer_fixture(json!({}), true).await;
        let dev_auth = dev_base.with_peer_policy(PeerPolicy::AcceptDevelopmentPeer);
        let staff2_marked = issuer_token(
            &staff2,
            "application/at+jwt",
            STAFF_ISSUER,
            json!({POSTURE_CLAIM: "development"}),
        );
        let partner2_marked = issuer_token(
            &partner2,
            "at+jwt",
            PARTNER_ISSUER,
            json!({"scp": "partner.read", POSTURE_CLAIM: "development"}),
        );
        dev_auth
            .authenticate(&staff2_marked)
            .await
            .expect("development admits marked staff token");
        dev_auth
            .authenticate(&partner2_marked)
            .await
            .expect("development admits marked partner token");
    }

    #[tokio::test]
    async fn a_jwt_typed_token_is_admitted_when_the_issuer_states_it() {
        use serde_json::json;
        let (auth, staff, _) = issuer_fixture(json!({"accessTokenType": "JWT"}), false).await;
        let token = issuer_token(&staff, "JWT", STAFF_ISSUER, json!({}));
        assert!(auth.authenticate(&token).await.is_ok());
    }

    #[tokio::test]
    async fn an_id_token_is_refused_whether_or_not_jwt_is_admitted() {
        use serde_json::json;
        for (typ, config) in [
            ("JWT", json!({})),
            ("JWT", json!({"accessTokenType": "JWT"})),
        ] {
            let (auth, staff, _) = issuer_fixture(config, false).await;
            let token = issuer_token(&staff, typ, STAFF_ISSUER, json!({"nonce": "sample"}));
            assert_eq!(
                auth.authenticate(&token)
                    .await
                    .err()
                    .map(CallerRefusal::failed_check),
                Some(FailedCheck::TokenType),
            );
        }
    }

    #[tokio::test]
    async fn a_declared_client_kind_admits_a_token_without_a_kind() {
        use serde_json::json;
        let (auth, staff, _) = issuer_fixture(
            json!({"clientActorKinds": {"staff-client": "service"}}),
            false,
        )
        .await;
        let token = issuer_token(&staff, "at+jwt", STAFF_ISSUER, json!({"scope": "openid"}));
        assert!(auth.authenticate(&token).await.is_ok());
    }

    #[tokio::test]
    async fn a_token_kind_that_contradicts_the_declared_kind_is_refused() {
        use serde_json::json;
        let (auth, staff, _) = issuer_fixture(json!({"actorKind": "service"}), false).await;
        let token = issuer_token(
            &staff,
            "at+jwt",
            STAFF_ISSUER,
            json!({"registry_actor_kind": "human"}),
        );
        assert_eq!(
            auth.authenticate(&token)
                .await
                .err()
                .map(CallerRefusal::failed_check),
            Some(FailedCheck::ActorKind),
        );
    }

    #[tokio::test]
    async fn an_unlisted_client_is_refused() {
        use serde_json::json;
        let (auth, staff, _) = issuer_fixture(json!({}), true).await;
        let token = issuer_token(
            &staff,
            "at+jwt",
            STAFF_ISSUER,
            json!({"client_id": "unknown"}),
        );
        assert_eq!(
            auth.authenticate(&token)
                .await
                .err()
                .map(CallerRefusal::failed_check),
            Some(FailedCheck::TokenClient),
        );
    }

    #[tokio::test]
    async fn an_identity_only_token_is_refused_without_a_declared_kind() {
        use serde_json::json;
        let (auth, staff, _) = issuer_fixture(json!({}), false).await;
        let token = issuer_token(
            &staff,
            "at+jwt",
            STAFF_ISSUER,
            json!({
                "scope": "openid profile email address phone offline_access"
            }),
        );
        assert_eq!(
            auth.authenticate(&token)
                .await
                .err()
                .map(CallerRefusal::failed_check),
            Some(FailedCheck::ActorKind),
        );
    }

    #[tokio::test]
    async fn a_token_client_listed_only_by_the_other_issuer_is_refused() {
        use serde_json::json;
        let (auth, _, partner) = issuer_fixture(json!({}), true).await;
        let token = issuer_token(
            &partner,
            "at+jwt",
            PARTNER_ISSUER,
            json!({
                "client_id": "staff-client", "scp": "payments:collections"
            }),
        );
        assert_eq!(
            auth.authenticate(&token)
                .await
                .err()
                .map(CallerRefusal::failed_check),
            Some(FailedCheck::TokenClient),
        );
    }

    #[tokio::test]
    async fn an_exchanged_token_from_either_issuer_is_refused() {
        use serde_json::json;
        let (auth, staff, partner) = issuer_fixture(json!({}), true).await;
        for (key, issuer) in [(&staff, STAFF_ISSUER), (&partner, PARTNER_ISSUER)] {
            let token = issuer_token(
                key,
                "at+jwt",
                issuer,
                json!({
                    (ASSERTION_ISSUER_CLAIM): "https://assertion.example.test",
                    "scp": "records.read"
                }),
            );
            assert_eq!(
                auth.authenticate(&token)
                    .await
                    .err()
                    .map(CallerRefusal::failed_check),
                Some(FailedCheck::TokenAssertionIssuer),
            );
        }
    }

    /// The record facade declares no delegation and checks no proof of
    /// possession, so a token from either issuer carrying `act`, `may_act`, or
    /// `cnf` is refused as unauthenticated with the remedy naming the claim.
    #[tokio::test]
    async fn a_delegated_token_is_refused() {
        use serde_json::json;
        let (auth, staff, partner) = issuer_fixture(json!({}), true).await;
        let direct = issuer_token(
            &staff,
            "at+jwt",
            STAFF_ISSUER,
            json!({"scp": "records.read"}),
        );
        auth.authenticate(&direct)
            .await
            .expect("a direct token is admitted");
        for (key, issuer) in [(&staff, STAFF_ISSUER), (&partner, PARTNER_ISSUER)] {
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
                let mut overrides = json!({"scp": "records.read"});
                overrides[claim] = value;
                let token = issuer_token(key, "at+jwt", issuer, overrides);
                let refused = auth.authenticate(&token).await.err();
                let Some(CallerRefusal::Unauthenticated(note)) = refused else {
                    panic!("{issuer} {claim}: {refused:?}");
                };
                assert_eq!(note.check, expected, "{issuer} {claim}");
                assert!(
                    note.remedy.is_some_and(|remedy| remedy.contains(claim)),
                    "{issuer} {claim}"
                );
            }
        }
    }

    const STARTUP_PREFIX: &str = "\
apiVersion: id.registrystack.org/formats/adapter/runtime/v1alpha1
kind: AdapterRuntimeConfig
id: callers
endpoints: []
listener: {bind: '127.0.0.1:8080', tlsTermination: loopback-plaintext}
database: {runtimeUrlRef: 'secret:env/DB', migrationUrlRef: 'secret:env/DB'}
allowedPrivateCidrs: ['10.0.0.0/8']
audit: {hashKeyRef: 'secret:env/AUDIT_KEY', destination: stdout}
";

    fn startup_runtime(oidc: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(
                std::env::temp_dir()
                    .canonicalize()
                    .expect("physical temp root"),
            )
            .expect("runtime directory");
        let file = directory.path().join("runtime.yaml");
        std::fs::write(&file, format!("{STARTUP_PREFIX}{oidc}")).expect("runtime file");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only runtime file");
        (directory, file)
    }

    fn startup_refusal(oidc: &str) -> String {
        let (_directory, file) = startup_runtime(oidc);
        let declared = registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Flag,
        };
        match load_serve_configuration(&file, None, declared) {
            Err(ServeError::Configuration(message)) => message,
            _ => panic!("expected configuration refusal"),
        }
    }

    const STARTUP_CALL_CONTEXT: &str = "\
oidc:
  issuers:
    staff: {issuer: 'https://staff.example.test', audience: api, allowedClients: [staff-client]}
authentication:
  callContext:
    trustDomain: https://canary.example.invalid
    jwksSource:
      type: static
      documentRef: secret:file/canary-jwks
";

    #[test]
    fn call_context_startup_requires_the_file_provider() {
        let line = STARTUP_PREFIX.lines().count() + STARTUP_CALL_CONTEXT.lines().count();
        let location =
            format!("runtime.yaml:{line}:20 /authentication/callContext/jwksSource/documentRef");
        for providers in ["", "secretProviders: {environment: {}}\n"] {
            let message = startup_refusal(&format!("{STARTUP_CALL_CONTEXT}{providers}"));
            assert!(!message.contains("canary"));
            assert!(
                message.contains("config.secret-provider-disabled"),
                "{message}"
            );
            assert!(message.contains(&location), "{message}");
            assert!(message.contains("secretProviders.file.root"), "{message}");
            assert!(message.contains("environment: {}"), "{message}");
        }
    }

    #[test]
    fn call_context_startup_validates_the_file_provider_without_mounted_keys() {
        let root = tempfile::tempdir().expect("empty provider root");
        let (_directory, file) = startup_runtime(&format!(
            "{STARTUP_CALL_CONTEXT}secretProviders:\n  environment: {{}}\n  file:\n    root: '{}'\n",
            root.path().display()
        ));
        let declared = registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Flag,
        };
        load_serve_configuration(&file, None, declared)
            .expect("only the authenticator needs the mounted key set");
    }

    #[test]
    fn two_issuers_cannot_list_the_same_client_at_startup() {
        let message = startup_refusal(
            "oidc:\n  issuers:\n    staff: {issuer: 'https://staff.example.test', audience: api, allowedClients: [shared-client]}\n    partner: {issuer: 'https://partner.example.test', audience: api, allowedClients: [shared-client]}\n",
        );
        assert!(
            message.contains("platform.oidc.client-in-two-issuers"),
            "{message}"
        );
        assert!(
            message.contains("/oidc/issuers/staff/allowedClients/0"),
            "{message}"
        );
    }

    #[test]
    fn test_issuer_key_source_requires_development_at_startup() {
        let oidc = "oidc:\n  issuers:\n    staff: {issuer: 'https://staff.example.test', audience: api, allowedClients: [staff-client], jwksSource: {type: test-issuer, documentRef: 'secret:env/TEST_JWKS'}}\n";
        let message = startup_refusal(oidc);
        assert!(
            message.contains("platform.posture.test-issuer"),
            "{message}"
        );
        assert!(
            message.contains("/oidc/issuers/staff/jwksSource"),
            "{message}"
        );

        let (_directory, file) = startup_runtime(oidc);
        let declared = registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        };
        assert!(load_serve_configuration(&file, None, declared).is_ok());
    }

    #[test]
    fn two_issuers_with_the_same_iss_refuse_at_startup() {
        let message = startup_refusal(
            "oidc:\n  issuers:\n    staff: {issuer: 'https://staff.example.test', audience: api, allowedClients: [staff-client]}\n    partner: {issuer: 'https://staff.example.test', audience: api, allowedClients: [partner-client]}\n",
        );
        assert!(
            message.contains("platform.oidc.duplicate-issuer"),
            "{message}"
        );
        assert!(message.contains("/oidc/issuers/staff/issuer"), "{message}");
    }

    #[test]
    fn issuer_entries_with_different_audiences_are_refused_at_startup() {
        let message = startup_refusal(
            "oidc:\n  issuers:\n    staff: {issuer: 'https://staff.example.test', audience: staff-api, allowedClients: [staff-client]}\n    partner: {issuer: 'https://partner.example.test', audience: partner-api, allowedClients: [partner-client]}\n",
        );
        assert!(
            message.contains("platform.oidc.audiences-differ"),
            "{message}"
        );
        assert!(
            message.contains("published effective contract"),
            "{message}"
        );
    }

    #[test]
    fn moved_oidc_members_name_their_place_in_the_issuer_entry() {
        for (key, value) in [
            ("issuer", "https://legacy.example.test"),
            ("audience", "legacy-api"),
            ("jwksSource", "{type: discovery}"),
            ("allowInsecureHttp", "false"),
        ] {
            let message = startup_refusal(&format!("oidc:\n  {key}: {value}\n"));
            assert!(message.contains(&format!("/oidc/{key}")), "{message}");
            assert!(
                message.contains("Declare it under oidc.issuers.ISSUER_ID."),
                "{message}"
            );
        }
        let message = startup_refusal("allowedClients: [legacy]\n");
        assert!(message.contains("/allowedClients"), "{message}");
        assert!(
            message.contains("Declare it under oidc.issuers.ISSUER_ID.allowedClients."),
            "{message}"
        );
    }

    #[test]
    fn unrestricted_clients_is_refused_at_the_issuer_entry() {
        let message = startup_refusal(
            "oidc:\n  issuers:\n    staff: {issuer: 'https://staff.example.test', audience: api, allowedClients: unrestricted}\n",
        );
        assert!(
            message.contains("/oidc/issuers/staff/allowedClients"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_jwt_typed_token_is_refused_by_default_and_the_log_names_the_setting() {
        use serde_json::json;
        let (auth, staff, _) = issuer_fixture(json!({}), false).await;
        let token = issuer_token(&staff, "JWT", STAFF_ISSUER, json!({}));
        let refusal = auth
            .authenticate(&token)
            .await
            .err()
            .expect("token refused");
        assert_eq!(refusal.failed_check(), FailedCheck::TokenType);
        let recorder = registry_platform_authcommon::RefusalRecorder::new("adapter").unwrap();
        let log = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(log.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            registry_platform_authcommon::record_refusal!(recorder, refusal.note());
        });
        let line = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        assert!(line.contains("accessTokenType"), "{line}");
        assert!(!line.contains(&token), "{line}");
    }

    #[tokio::test]
    async fn a_token_without_a_kind_authenticates_as_unspecified() {
        use serde_json::json;
        let (auth, staff, _) = issuer_fixture(json!({}), false).await;
        let token = issuer_token(&staff, "at+jwt", STAFF_ISSUER, json!({}));
        assert!(auth.authenticate(&token).await.is_ok());
        assert_eq!(
            auth.issuers.verify(&token).await.expect("verified").kind,
            registry_platform_oidc::CallerKind::Unspecified,
        );
    }

    #[tokio::test]
    async fn production_refuses_development_marked_tokens() {
        use serde_json::json;
        let (auth, staff, _) = issuer_fixture(json!({}), false).await;
        let plain = issuer_token(&staff, "at+jwt", STAFF_ISSUER, json!({}));
        auth.authenticate(&plain).await.unwrap();

        let marked = issuer_token(
            &staff,
            "at+jwt",
            STAFF_ISSUER,
            json!({"registry_posture": "development"}),
        );
        let refusal = auth
            .authenticate(&marked)
            .await
            .err()
            .expect("production refuses marked token");
        assert!(matches!(refusal, CallerRefusal::DevelopmentAssertion));
        assert_eq!(refusal.failed_check(), FailedCheck::TaskGrantClaims);

        let dev = auth.with_peer_policy(PeerPolicy::AcceptDevelopmentPeer);
        dev.authenticate(&marked).await.unwrap();
    }

    fn static_key_runtime() -> AdapterRuntimeConfig {
        test_runtime(issuer_runtime_value(
            "https://issuer.example.test",
            serde_json::json!({"type": "static", "documentRef": "secret:file/issuer-keys.json"}),
        ))
    }

    /// A runtime whose primary issuer entry has `issuer` and `jwks_source`.
    fn issuer_runtime_value(issuer: &str, jwks_source: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "id": "static-key-set",
            "endpoints": [{"endpoint": "tracker", "baseUrl": "https://tracker.example.invalid"}],
            "listener": {"bind": "127.0.0.1:8080", "tlsTermination": "loopback-plaintext"},
            "database": {
                "runtimeUrlRef": "secret:file/database-runtime",
                "migrationUrlRef": "secret:file/database-migration"
            },
            "oidc": {"issuers": {"primary": {
                "issuer": issuer,
                "audience": "registry-adapter-test",
                "jwksSource": jwks_source,
                "allowedClients": ["payment-service"]
            }}},
            "allowedPrivateCidrs": ["10.0.0.0/8"],
            "audit": {"hashKeyRef": "secret:env/AUDIT_KEY", "destination": "stdout"}
        })
    }

    async fn authenticator_over(keys: &serde_json::Value) -> Result<Authenticator, ServeError> {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().expect("a scratch directory");
        let root = directory.path().canonicalize().expect("physical directory");
        let file = root.join("issuer-keys.json");
        std::fs::write(&file, keys.to_string()).expect("write the key set");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only key file");
        let resolver = SecretResolver::new([registry_platform_config::SecretProvider::File], root)
            .expect("resolver");
        authenticator(&static_key_runtime(), &resolver).await
    }

    #[tokio::test]
    async fn startup_points_to_the_second_issuer_or_its_declared_key_address() {
        use serde_json::json;

        let resolver =
            SecretResolver::new([registry_platform_config::SecretProvider::Environment], "")
                .expect("resolver");
        for (issuer, keys, field) in [
            (
                "https://169.254.169.254",
                json!({"type": "discovery"}),
                "issuer",
            ),
            (
                PARTNER_ISSUER,
                json!({"type": "uri", "uri": "https://169.254.169.254/keys"}),
                "jwksSource/uri",
            ),
        ] {
            // An allowed, unreachable declared key address does not require a fetch.
            let mut value = issuer_runtime_value(
                STAFF_ISSUER,
                json!({"type": "uri", "uri": "http://127.0.0.1:1/keys"}),
            );
            value["oidc"]["issuers"]["secondary"] = json!({
                "issuer": issuer,
                "audience": "registry-adapter-test",
                "allowedClients": ["partner-client"],
                "jwksSource": keys
            });
            let runtime = test_runtime(value);
            let Err(ServeError::Configuration(message)) = authenticator(&runtime, &resolver).await
            else {
                panic!("the second issuer must be refused at startup");
            };
            assert!(
                message.contains(&format!("/oidc/issuers/secondary/{field}")),
                "{message}"
            );
            assert!(
                message.contains("cloud metadata addresses are never fetched"),
                "{message}"
            );
            assert!(!message.contains("169.254.169.254"), "{message}");
            assert!(!message.contains(PARTNER_ISSUER), "{message}");
        }
    }

    #[tokio::test]
    async fn startup_names_the_remedy_when_the_policy_refuses_the_issuer_or_declared_keys() {
        let directory = tempfile::tempdir().expect("a scratch directory");
        let resolver = SecretResolver::new(
            [registry_platform_config::SecretProvider::File],
            directory.path().canonicalize().expect("physical directory"),
        )
        .expect("resolver");
        for (issuer, jwks_source, endpoint) in [
            (
                "https://169.254.169.254",
                serde_json::json!({"type": "discovery"}),
                "issuer endpoint",
            ),
            (
                "https://issuer.example.test",
                serde_json::json!({"type": "uri", "uri": "https://169.254.169.254/keys"}),
                "configured JWKS endpoint",
            ),
        ] {
            let runtime = test_runtime(issuer_runtime_value(issuer, jwks_source));
            let error = match authenticator(&runtime, &resolver).await {
                Err(error) => error,
                Ok(_) => panic!("the issuer network policy refuses the endpoint"),
            };
            assert!(matches!(error, ServeError::Configuration(_)), "{error}");
            let rendered = error.to_string();
            assert!(rendered.contains("/oidc/issuers/primary/"), "{rendered}");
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

    #[test]
    fn loopback_database_transport_refuses_a_tls_only_url() {
        use registry_platform_config::{DatabaseMember, DatabaseTransport, Gated};
        let mut runtime = static_key_runtime();
        runtime.database.as_mut().unwrap().transport =
            Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap());
        let error = driver_config(
            &runtime.database.as_ref().unwrap().as_database_config(),
            "postgresql://test@127.0.0.1/registry?sslmode=require",
            None,
            DatabaseMember::RuntimeUrl,
            &registry_platform_config::resolve_database_host,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("platform.database.sslmode-transport-mismatch"),
            "{error}"
        );
    }

    #[test]
    fn loopback_database_transport_refuses_a_private_network_host() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let file = root.join("database-runtime");
        std::fs::write(&file, "postgresql://test@10.0.0.5/registry").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let resolver =
            SecretResolver::new([registry_platform_config::SecretProvider::File], root).unwrap();
        let mut runtime = static_key_runtime();
        runtime.database.as_mut().unwrap().transport = Some(
            registry_platform_config::Gated::everywhere(
                registry_platform_config::DatabaseTransport::LoopbackPlaintext,
            )
            .unwrap(),
        );
        let error = pool(
            &runtime.database.as_ref().unwrap().as_database_config(),
            &resolver,
            PoolRole::Runtime(None),
            None,
        )
        .expect_err("loopback plaintext must refuse the private host");
        assert!(
            error
                .to_string()
                .contains("platform.database.transport-host-mismatch"),
            "{error}"
        );
    }

    #[test]
    fn verify_full_reaches_the_verified_tls_pool() {
        let config = static_key_runtime().database.unwrap().as_database_config();
        let (postgres, tls) = driver_config(
            &config,
            "postgresql://app@db.example/registry?sslmode=verify-full",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &|_| panic!("TLS retains the name for certificate verification"),
        )
        .unwrap();
        assert!(tls);
        assert_eq!(
            postgres.get_ssl_mode(),
            tokio_postgres::config::SslMode::Require
        );
        assert_eq!(postgres.get_keepalives_idle(), Duration::from_secs(15));
        assert_eq!(
            postgres.get_keepalives_interval(),
            Some(Duration::from_secs(5))
        );
        assert_eq!(postgres.get_keepalives_retries(), Some(3));
        assert_eq!(
            postgres.get_tcp_user_timeout(),
            Some(&Duration::from_secs(30))
        );
    }

    #[test]
    fn a_loopback_name_reaches_the_pool_as_numeric_loopback_addresses() {
        // A fixed answer, so the test needs no particular `localhost` mapping
        // on the machine that runs it.
        let fixed = |name: &str| -> std::io::Result<Vec<std::net::IpAddr>> {
            assert_eq!(name, "localhost");
            Ok(vec![
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ])
        };
        let mut runtime = static_key_runtime();
        runtime.database.as_mut().unwrap().transport = Some(
            registry_platform_config::Gated::everywhere(
                registry_platform_config::DatabaseTransport::LoopbackPlaintext,
            )
            .unwrap(),
        );
        let (postgres, verified_tls) = driver_config(
            &runtime.database.as_ref().unwrap().as_database_config(),
            "postgresql://app@localhost:5433/adapter",
            None,
            registry_platform_config::DatabaseMember::RuntimeUrl,
            &fixed,
        )
        .unwrap();
        assert!(!verified_tls);
        assert!(postgres.get_hosts().is_empty());
        assert_eq!(
            postgres.get_hostaddrs(),
            &[
                std::net::IpAddr::from([127, 0, 0, 9]),
                std::net::Ipv6Addr::LOCALHOST.into(),
            ]
        );
        assert!(postgres.get_ports().iter().all(|port| *port == 5433));
    }

    #[tokio::test]
    async fn a_static_key_set_with_a_private_member_is_refused_with_the_rule_text() {
        let private =
            registry_platform_testing::access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let mut keys = registry_platform_testing::jwks_from_private_jwk(&private);
        keys["keys"][0]["d"] = serde_json::json!("AQAB");
        let Err(ServeError::Configuration(text)) = authenticator_over(&keys).await else {
            panic!("a key set holding a private member is refused");
        };
        assert!(
            text.contains("not a usable key set"),
            "the refusal names the key set: {text}"
        );
        assert!(
            text.strip_prefix(
                "/oidc/issuers/primary/jwksSource/documentRef: the static key document is not a usable key set: "
            ).is_some_and(|rule| !rule.is_empty()),
            "the rule text follows: {text}"
        );
        assert!(!text.contains("AQAB"), "no key value in the text: {text}");
    }

    #[tokio::test]
    async fn a_static_key_set_with_a_public_ext_member_loads() {
        let private =
            registry_platform_testing::access_token_test_key(jsonwebtoken::Algorithm::ES256);
        let mut keys = registry_platform_testing::jwks_from_private_jwk(&private);
        keys["keys"][0]["ext"] = serde_json::json!(true);
        authenticator_over(&keys)
            .await
            .map(|_| ())
            .expect("a public key set with ext loads");
    }

    const PUBLIC_JWKS: &[u8] =
        include_bytes!("../../../products/platform/examples/identity/keys/case-portal.jwks.json");

    fn mount_public_jwks(directory: &tempfile::TempDir, name: &str, bytes: &[u8]) {
        use std::os::unix::fs::PermissionsExt as _;
        let file = directory.path().join(name);
        std::fs::write(&file, bytes).expect("mount public keys");
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644))
            .expect("public key file writable only by its owner");
    }

    // Both run_facade and PreparedPayments::prepare build this authenticator
    // before opening a pool. Static issuer keys keep discovery offline.
    fn call_context_startup_fixture() -> (tempfile::TempDir, AdapterRuntimeConfig, SecretResolver) {
        let directory = tempfile::tempdir().expect("public key directory");
        mount_public_jwks(&directory, "issuer-keys.json", PUBLIC_JWKS);
        let root = directory.path().canonicalize().expect("physical directory");
        let resolver = SecretResolver::new([registry_platform_config::SecretProvider::File], root)
            .expect("file resolver");
        let mut runtime = static_key_runtime();
        runtime.authentication = Some(
            serde_json::from_value(serde_json::json!({
                "callContext": {
                    "trustDomain": "https://canary.example.invalid",
                    "jwksSource": {"type": "static", "documentRef": "secret:file/canary-jwks"}
                }
            }))
            .expect("call context configuration"),
        );
        (directory, runtime, resolver)
    }

    #[tokio::test]
    async fn call_context_binds_the_verifying_issuers_audience_and_exact_bearer() {
        use registry_platform_oidc::call_context::{
            CallContextCall, CallContextFunction, CallContextService, CallContextSigner,
            CallContextSigningInput, TXN_TOKEN_HEADER,
        };
        use serde_json::json;

        let (mut auth, staff, _) = issuer_fixture(json!({"audience": "records-api"}), false).await;
        let signer = CallContextSigner::from_private_jwk(
            "https://session.example.test",
            registry_platform_testing::access_token_test_key(jsonwebtoken::Algorithm::ES256),
        )
        .unwrap();
        auth.call_context = Some(
            CallContextVerifier::from_jwks_bytes(
                signer.trust_domain(),
                json!({"keys": [signer.public_jwk()]})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap(),
        );
        // A bearer can name other audiences before the one this issuer admits.
        let bearer = |id| {
            issuer_token(
                &staff,
                "at+jwt",
                STAFF_ISSUER,
                json!({"aud": ["staff-api", "records-api"], "jti": id}),
            )
        };
        let token = bearer("one");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        let mut input = CallContextSigningInput {
            call_id: uuid::Uuid::new_v4().simple().to_string(),
            audience: "records-api".to_owned(),
            call: CallContextCall::ServiceFunction {
                service: CallContextService::Machine {
                    client: "synthetic-client".to_owned(),
                    caller_role: None,
                },
                function: CallContextFunction {
                    service: "portal".to_owned(),
                    function: "lookup".to_owned(),
                    declaration_digest: registry_platform_config::sha256_uri(b"synthetic"),
                },
                service_role: None,
            },
        };
        let recorder = RefusalRecorder::new("adapter").unwrap();
        let signed = signer.sign(&input, &token, 60).await.unwrap();
        headers.insert(TXN_TOKEN_HEADER, signed.as_str().parse().unwrap());
        let (caller, context) = auth
            .authenticate_request(&headers, &recorder)
            .await
            .unwrap();
        assert_eq!(caller.reference, "subject");
        assert_eq!(context.unwrap().call_id, input.call_id);

        let log = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(log.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        for (audience, bound, check, reason) in [
            (
                "staff-api",
                token.clone(),
                "token-audience",
                "target-audience-mismatch",
            ),
            ("records-api", bearer("two"), "token-claims", "ath-mismatch"),
        ] {
            input.audience = audience.to_owned();
            let signed = signer.sign(&input, &bound, 60).await.unwrap();
            headers.insert(TXN_TOKEN_HEADER, signed.as_str().parse().unwrap());
            assert!(matches!(
                auth.authenticate_request(&headers, &recorder).await,
                Err(RequestRefusal::InvalidContext)
            ));
            assert_eq!(recorder.counter().get(&[check]), Some(1));
            let line = log.take();
            assert!(
                !line.contains(&token) && !line.contains(&bound) && !line.contains(signed.as_str())
            );
            let event: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(event["fields"]["code"], "call-context.invalid");
            assert_eq!(event["fields"]["failed_check"], check);
            assert_eq!(event["fields"]["reason"], reason);
        }
    }

    #[tokio::test]
    async fn call_context_startup_accepts_omission_and_valid_keys_but_still_requires_oidc() {
        let (directory, mut runtime, resolver) = call_context_startup_fixture();
        let authentication = runtime.authentication.take().expect("configured context");
        let oidc_only = authenticator(&runtime, &resolver)
            .await
            .expect("OIDC alone");
        assert!(oidc_only.call_context.is_none());

        mount_public_jwks(&directory, "canary-jwks", PUBLIC_JWKS);
        CallContextVerifier::from_config(&authentication.call_context, &resolver)
            .expect("the mounted fixture is a valid context key set");
        runtime.authentication = Some(authentication);
        let both = authenticator(&runtime, &resolver)
            .await
            .expect("both key sets")
            .with_peer_policy(PeerPolicy::RefuseDevelopmentPeer);
        assert!(both.call_context.is_some());

        mount_public_jwks(&directory, "issuer-keys.json", b"invalid");
        let Err(ServeError::Configuration(message)) = authenticator(&runtime, &resolver).await
        else {
            panic!("context keys cannot replace OIDC issuer keys");
        };
        assert!(message.contains("oidc"));
    }

    async fn assert_call_context_startup_refused(document: Option<&[u8]>) {
        let (directory, runtime, resolver) = call_context_startup_fixture();
        if let Some(bytes) = document {
            mount_public_jwks(&directory, "canary-jwks", bytes);
        }
        let Err(ServeError::Configuration(message)) = authenticator(&runtime, &resolver).await
        else {
            panic!("unusable call context keys must refuse startup");
        };
        assert!(message.contains("authentication.callContext.jwksSource.documentRef"));
        assert!(message.contains("public ES256 key set"));
        assert!(!message.contains("canary"));
        assert!(!message.contains(directory.path().to_string_lossy().as_ref()));

        // Issuer key loading can perform discovery. Make it fail locally to
        // check that the context refusal comes first without a network call.
        mount_public_jwks(&directory, "issuer-keys.json", b"invalid");
        assert!(matches!(
            authenticator(&runtime, &resolver).await,
            Err(ServeError::Configuration(reason)) if reason == message
        ));
    }

    #[tokio::test]
    async fn call_context_startup_refuses_missing_public_jwks() {
        assert_call_context_startup_refused(None).await;
    }

    #[tokio::test]
    async fn call_context_startup_refuses_invalid_public_jwks_without_disclosing_contents() {
        assert_call_context_startup_refused(Some(br#"{"keys":[{"kty":"EC","kid":"canary-key"}]}"#))
            .await;
    }

    #[test]
    fn runtime_requirements_follow_the_deployment_feature_set() {
        const ENTRIES: (&str, &[&str]) = (
            "adapter_idempotency_entries",
            &["SELECT", "INSERT", "UPDATE", "DELETE"],
        );
        const RESUMES: (&str, &[&str]) = (
            "adapter_idempotency_resumes",
            &["SELECT", "INSERT", "UPDATE", "DELETE"],
        );
        const ARTIFACTS: (&str, &[&str]) = (
            "adapter_idempotency_async_artifacts",
            &["SELECT", "INSERT", "UPDATE"],
        );
        const BINDINGS: (&str, &[&str]) =
            ("adapter_idempotency_resume_bindings", &["SELECT", "INSERT"]);
        assert!(runtime_requirements(false, false, false).is_empty());
        assert_eq!(runtime_requirements(true, false, false), [ENTRIES, RESUMES]);
        assert_eq!(
            runtime_requirements(true, true, false),
            [ENTRIES, RESUMES, ARTIFACTS]
        );
        assert_eq!(
            runtime_requirements(true, true, true),
            [ENTRIES, RESUMES, ARTIFACTS, BINDINGS]
        );
        assert!(runtime_requirements(true, true, true)
            .iter()
            .all(|(table, _)| *table != "adapter_idempotency_schema_migrations"));
    }

    #[test]
    fn payment_requirements_follow_what_the_payment_host_checks() {
        let collections = Requirements::payments(false);
        assert_eq!(
            collections.tables,
            crate::payments::store::RUNTIME_GRANTS.to_vec()
        );
        assert_eq!(
            collections.sequences,
            ["adapter_payment_events_sequence_seq"]
        );
        let both = Requirements::payments(true);
        assert_eq!(both.tables.len(), 6);
        assert!(both
            .tables
            .iter()
            .any(|(table, privileges)| *table == "adapter_g2p_attempts"
                && *privileges == ["SELECT", "INSERT", "UPDATE"]));
        assert_eq!(
            both.sequences,
            [
                "adapter_payment_events_sequence_seq",
                "adapter_g2p_events_sequence_seq"
            ]
        );
    }

    #[test]
    fn a_role_name_is_quoted_as_one_identifier() {
        assert_eq!(quote_identifier("runtime"), "\"runtime\"");
        assert_eq!(
            quote_identifier("a\"; DROP ROLE x; --"),
            "\"a\"\"; DROP ROLE x; --\""
        );
    }

    #[test]
    fn a_metrics_shutdown_timeout_is_not_fatal_but_other_faults_are() {
        let timed_out = std::io::Error::new(std::io::ErrorKind::TimedOut, "stalled client");
        assert!(tolerate_metrics_shutdown_timeout(Err(timed_out)).is_ok());
        let fault = std::io::Error::other("accept failed");
        assert!(tolerate_metrics_shutdown_timeout(Err(fault)).is_err());
        assert!(tolerate_metrics_shutdown_timeout(Ok(())).is_ok());
    }

    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[test]
    fn the_facade_accepts_exactly_rs256_and_es256_access_tokens() {
        assert_eq!(
            accepted_algorithms(),
            vec![
                jsonwebtoken::Algorithm::RS256,
                jsonwebtoken::Algorithm::ES256
            ]
        );
    }

    #[test]
    fn a_stop_signal_install_failure_refuses_startup() {
        let error = shutdown_after(|| -> std::io::Result<std::future::Pending<()>> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "install refused",
            ))
        })
        .expect_err("an install failure is an error, never a silent wait");
        assert!(matches!(error, ServeError::Signal(_)), "{error:?}");
        assert_eq!(
            error.to_string(),
            "the stop signal handler could not be installed: install refused"
        );
    }

    #[tokio::test]
    async fn an_installed_stop_signal_resolves_when_it_fires() {
        let signal = shutdown_after(|| Ok(std::future::ready(()))).expect("installs");
        tokio::time::timeout(Duration::from_secs(5), signal)
            .await
            .expect("a fired signal resolves");
    }

    #[tokio::test]
    async fn a_full_batch_is_followed_at_once_until_one_falls_short() {
        let (sender, receiver) = watch::channel(false);
        let (called, mut calls) = tokio::sync::mpsc::unbounded_channel();
        let batches = Arc::new(Mutex::new(VecDeque::from([10_u64, 10, 3, 10])));
        let sweeping = tokio::spawn(sweep_on_cadence(
            "test",
            Duration::from_secs(3_600),
            10,
            Arc::new(Metrics::default()),
            receiver,
            move || {
                let erased = batches
                    .lock()
                    .expect("the batch list is not poisoned")
                    .pop_front()
                    .expect("the sweep asked for no more batches than listed");
                called.send(erased).expect("the test is listening");
                async move { Ok(erased) }
            },
        ));
        for expected in [10, 10, 3] {
            let erased = tokio::time::timeout(Duration::from_secs(20), calls.recv())
                .await
                .expect("a full batch is followed at once")
                .expect("the sweep is running");
            assert_eq!(erased, expected);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(100), calls.recv())
                .await
                .is_err(),
            "a short batch waits for the next cadence"
        );
        sender.send(true).expect("the sweep is listening");
        tokio::time::timeout(Duration::from_secs(20), sweeping)
            .await
            .expect("shutdown stays responsive")
            .expect("the sweep task joins")
            .expect("shutdown succeeds");
    }

    #[tokio::test]
    async fn shutdown_interrupts_a_sweep_in_flight() {
        let (sender, receiver) = watch::channel(false);
        let sweeping = tokio::spawn(sweep_on_cadence(
            "test",
            Duration::from_secs(3_600),
            10,
            Arc::new(Metrics::default()),
            receiver,
            std::future::pending::<Result<u64, String>>,
        ));
        tokio::task::yield_now().await;
        sender.send(true).expect("the sweep is listening");
        tokio::time::timeout(Duration::from_secs(20), sweeping)
            .await
            .expect("shutdown stays responsive")
            .expect("the sweep task joins")
            .expect("shutdown succeeds");
    }

    #[derive(Clone, Default)]
    pub(crate) struct CapturedLog(Arc<Mutex<Vec<u8>>>);

    impl CapturedLog {
        pub(crate) fn take(&self) -> String {
            String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
        }
    }

    impl std::io::Write for CapturedLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("the log is not poisoned")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLog {
        type Writer = CapturedLog;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[tokio::test]
    async fn a_failed_sweep_is_logged_and_retried_at_the_next_tick() {
        use tracing::instrument::WithSubscriber;

        let log = CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        let cadence = Duration::from_millis(50);
        let started = tokio::time::Instant::now();
        let (sender, receiver) = watch::channel(false);
        let (called, mut calls) = tokio::sync::mpsc::unbounded_channel();
        let batches = Arc::new(Mutex::new(VecDeque::from([
            Err("connection refused".to_owned()),
            Err("connection refused".to_owned()),
            Ok(3_u64),
        ])));
        let sweep_metrics = Arc::new(Metrics::default());
        let sweeping = tokio::spawn(
            sweep_on_cadence(
                "idempotency response",
                cadence,
                10,
                Arc::clone(&sweep_metrics),
                receiver,
                move || {
                    let batch = batches
                        .lock()
                        .expect("the batch list is not poisoned")
                        .pop_front()
                        .expect("the sweep asked for no more batches than listed");
                    called
                        .send((tokio::time::Instant::now(), batch.is_ok()))
                        .expect("the test is listening");
                    async move { batch }
                },
            )
            .with_subscriber(subscriber),
        );
        for (tick, succeeded) in [(0_u32, false), (1, false), (2, true)] {
            let (at, ran_ok) = tokio::time::timeout(Duration::from_secs(5), calls.recv())
                .await
                .expect("the sweep runs again at its next tick")
                .expect("the sweep is still running");
            assert_eq!(ran_ok, succeeded);
            assert!(
                at.duration_since(started) >= cadence * tick,
                "batch {tick} ran before its tick, so a failure was retried at once"
            );
        }
        assert!(
            !sweeping.is_finished(),
            "a failed sweep keeps the sweeper running"
        );
        sender.send(true).expect("the sweep is listening");
        tokio::time::timeout(Duration::from_secs(1), sweeping)
            .await
            .expect("shutdown stays responsive")
            .expect("the sweep task joins")
            .expect("shutdown succeeds after failed sweeps");
        assert!(
            sweep_metrics
                .render()
                .lines()
                .any(|line| line
                    == "adapter_retention_sweep_failures_total{store=\"idempotency\"} 2"),
            "the two failed batches are counted by store"
        );
        let logged = String::from_utf8(log.0.lock().expect("the log is not poisoned").clone())
            .expect("the log is UTF-8");
        let failures = logged
            .lines()
            .filter(|line| {
                line.contains("ERROR")
                    && line.contains("retention sweep failed; retrying at the next tick")
                    && line.contains("store=\"idempotency response\"")
                    && line.contains("connection refused")
            })
            .count();
        assert_eq!(failures, 2, "{logged}");
    }

    #[test]
    fn response_retention_drives_a_bounded_sweep_cadence() {
        assert_eq!(
            retention_cadence(Duration::from_secs(1)),
            Duration::from_secs(1)
        );
        assert_eq!(
            retention_cadence(Duration::from_secs(120)),
            Duration::from_secs(60)
        );
        assert_eq!(
            retention_cadence(Duration::from_secs(365 * 24 * 60 * 60)),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn source_replay_window_is_read_from_both_fixed_write_guarantees() {
        for (support, expected) in [
            (
                serde_json::json!({"type": "create-one", "replayWindowSeconds": 300}),
                300,
            ),
            (
                serde_json::json!({"type": "conditional-update-one", "replayWindowSeconds": 600}),
                600,
            ),
        ] {
            let support = serde_json::from_value(support).expect("source write support");
            assert_eq!(source_replay_window_seconds(&support), expected);
        }
    }
}

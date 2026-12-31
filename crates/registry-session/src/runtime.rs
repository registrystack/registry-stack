// SPDX-License-Identifier: Apache-2.0

//! Assembling the service from a loaded runtime file, and serving its
//! public and private check listeners.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::middleware::map_response;
use axum::Router;
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter};
use registry_platform_config::{LoadedRuntimeConfig, SecretResolver};
use registry_platform_crypto::{
    generate_private_jwk, GeneratedKeyAlgorithm, PrivateJwk, PublicJwk,
};
use registry_platform_httpsec::posture_mark;
use registry_platform_httputil::PeerPolicy;
use registry_platform_oidc::call_context::CallContextSigner;
use registry_platform_posture::Posture;
use registry_platform_ratelimit::token_bucket::{TokenBucketConfig, TokenBucketLimiter};
use serde::Serialize;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::call_ends::LiveCalls;
use crate::check::machine_door::machine_router;
use crate::check::webhook_door::{webhook_router, WebhookKeys};
use crate::check::{carry_server_error, check_router, pass_router, review_router, Checker};
use crate::clock::{Clock, SystemClock};
use crate::config::{describe_secret_failure, RateLimitConfig, RuntimeConfig};
use crate::issuer::{dedicated_key, HttpIssuer};
use crate::journal::{Journal, OpenWriter};
use crate::public::{self, App};
use crate::revoker;
use crate::store::Store;
use crate::store_postgres::Postgres;

/// Why the service could not start. The text names the member at fault and
/// never a value.
#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("{0}")]
    Secret(String),
    /// A call-context key file could not be created or written: its path
    /// and the reason, never key material.
    #[error("{0}")]
    KeyFile(String),
    #[error("a signIns.clientSecretRef does not hold UTF-8 text")]
    ClientSecret,
    #[error("the issuer client could not be configured: {0}")]
    Issuer(String),
    #[error("the audit journal could not be opened: {0}")]
    Audit(String),
    #[error("rateLimits could not be configured")]
    Limits,
    #[error("{0}")]
    Store(String),
}

/// The routers of a running service: the public listener's, the gateway
/// check listener's, and the pass, machine and review check listeners when
/// configured.
pub struct Service {
    pub public: Router,
    pub check: Router,
    pub pass: Option<Router>,
    pub review: Option<Router>,
    pub machine: Option<Router>,
    pub webhook: Option<Router>,
    /// The session store both routers share.
    pub store: Arc<Store>,
    /// The function calls' passes, ended when the service stops.
    pub calls: LiveCalls,
}

/// How often sign-ins and sessions that are over are reaped and their refresh
/// tokens queued for revocation.
const REAP_INTERVAL: Duration = Duration::from_secs(15);

/// How long a stopping service waits for the ends of the calls still held
/// to reach the audit journal.
const CALL_ENDS_GRACE: Duration = Duration::from_secs(5);

const CALL_CONTEXT_SIGNING_KEY_FIELD: &str = "callContext.signingKeyRef";

const NO_CALL_CONTEXT_KEY_LOG: &str =
    "acting for a party is off because no call context signing key is configured";

#[derive(Serialize)]
struct PublicJwks<'a> {
    keys: [&'a PublicJwk; 1],
}

fn secret_resolver(
    loaded: &LoadedRuntimeConfig<RuntimeConfig>,
) -> Result<SecretResolver, RuntimeError> {
    loaded
        .config
        .secret_providers
        .resolver(loaded.development.as_ref())
        .map_err(|error| {
            RuntimeError::Secret(describe_secret_failure(
                "secretProviders",
                "secret providers",
                &error,
            ))
        })
}

fn load_call_context_signer(
    config: &RuntimeConfig,
    secrets: &SecretResolver,
    reference: &str,
    owners: &mut HashMap<String, String>,
) -> Result<CallContextSigner, RuntimeError> {
    let key = dedicated_key(secrets, CALL_CONTEXT_SIGNING_KEY_FIELD, reference, owners)?;
    // Require the explicit algorithm here before building the signer: ES256 on
    // an EC P-256 key (the default), or the ML-DSA-65 opt-in on an RFC 9964
    // AKP key.
    let es256 = key.kty == "EC"
        && key.crv.as_deref() == Some("P-256")
        && key.alg.as_deref() == Some("ES256");
    let ml_dsa_65 = key.kty == "AKP" && key.alg.as_deref() == Some("ML-DSA-65");
    if !es256 && !ml_dsa_65 {
        return Err(RuntimeError::Secret(format!(
            "{CALL_CONTEXT_SIGNING_KEY_FIELD} must hold an EC P-256 private signing JWK with alg ES256, or an AKP private signing JWK with alg ML-DSA-65"
        )));
    }
    if key.kid.as_deref().is_none_or(|kid| kid.trim().is_empty()) {
        return Err(RuntimeError::Secret(format!(
            "{CALL_CONTEXT_SIGNING_KEY_FIELD} must declare a non-empty kid"
        )));
    }
    CallContextSigner::from_private_jwk(config.origin(), key)
        .map_err(|error| RuntimeError::Secret(format!("{CALL_CONTEXT_SIGNING_KEY_FIELD}: {error}")))
}

/// Resolve `callContext.signingKeyRef` from a validated runtime file and
/// serialize its public JWKS document as pretty-printed JSON ending with a
/// newline.
///
/// Resolves no other secret or signer, opens no audit journal or listener, and
/// makes no network call.
pub fn call_context_public_jwks(
    loaded: &LoadedRuntimeConfig<RuntimeConfig>,
) -> Result<String, RuntimeError> {
    let call_context = loaded.config.call_context.as_ref().ok_or_else(|| {
        RuntimeError::Secret(format!(
            "{CALL_CONTEXT_SIGNING_KEY_FIELD} is not configured"
        ))
    })?;
    let secrets = secret_resolver(loaded)?;
    let mut owners = HashMap::new();
    let signer = load_call_context_signer(
        &loaded.config,
        &secrets,
        call_context.signing_key_ref.as_str(),
        &mut owners,
    )?;
    let mut document = serde_json::to_string_pretty(&PublicJwks {
        keys: [signer.public_jwk()],
    })
    .map_err(|_| {
        RuntimeError::Secret(format!(
            "{CALL_CONTEXT_SIGNING_KEY_FIELD}: public JWKS could not be serialized"
        ))
    })?;
    document.push('\n');
    Ok(document)
}

/// The algorithm of a key `call-context generate-key` writes: ES256, the
/// default, or ML-DSA-65 as an opt-in. These are the two a call-context
/// signer accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallContextKeyAlgorithm {
    Es256,
    MlDsa65,
}

impl CallContextKeyAlgorithm {
    /// The command-line names, default first.
    pub const NAMES: [&'static str; 2] = ["es256", "ml-dsa-65"];

    /// The algorithm a command-line name selects.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "es256" => Some(Self::Es256),
            "ml-dsa-65" => Some(Self::MlDsa65),
            _ => None,
        }
    }

    /// The JOSE `alg` name.
    #[must_use]
    pub const fn jwa_name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }

    const fn generated(self) -> GeneratedKeyAlgorithm {
        match self {
            Self::Es256 => GeneratedKeyAlgorithm::Es256,
            Self::MlDsa65 => GeneratedKeyAlgorithm::MlDsa65,
        }
    }
}

/// Generate a fresh call-context signing key and write its private JWK to
/// `output`, created owner-only (0600). Returns the key's `kid`, its RFC 7638
/// thumbprint.
///
/// Refuses a path that already exists, including a symbolic link, so a key is
/// never replaced. The private members appear only in the file, never in the
/// result or an error.
pub fn write_call_context_key(
    algorithm: CallContextKeyAlgorithm,
    output: &std::path::Path,
) -> Result<String, RuntimeError> {
    use std::io::Write as _;

    let refuse = |reason: &str| RuntimeError::KeyFile(format!("{}: {reason}", output.display()));
    let key = generate_private_jwk(algorithm.generated())
        .map_err(|_| refuse("the key could not be generated"))?;
    let kid = key
        .kid
        .clone()
        .ok_or_else(|| refuse("the key has no kid"))?;
    let document =
        private_jwk_document(&key).ok_or_else(|| refuse("the key could not be serialized"))?;
    write_new_owner_only(output, document.as_bytes(), |file, bytes| {
        file.write_all(bytes)?;
        file.sync_all()
    })?;
    Ok(kid)
}

/// Create `output` exclusively and owner-only (0600), then fill it with
/// `write`. A path that already exists, including a symbolic link, is
/// refused. If `write` fails, the file this call created is removed, so a
/// partial key never blocks a retry, and the write error is reported.
fn write_new_owner_only(
    output: &std::path::Path,
    bytes: &[u8],
    write: impl FnOnce(&mut std::fs::File, &[u8]) -> std::io::Result<()>,
) -> Result<(), RuntimeError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let refuse = |reason: &str| RuntimeError::KeyFile(format!("{}: {reason}", output.display()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => {
                refuse("already exists; choose a new path, a key is never replaced")
            }
            _ => refuse(&format!("could not be created: {error}")),
        })?;
    if let Err(error) = write(&mut file, bytes) {
        drop(file);
        let reason = format!("could not be written: {error}");
        // This call created the file exclusively, so removing it removes
        // nothing that existed before.
        return Err(match std::fs::remove_file(output) {
            Ok(()) => refuse(&reason),
            Err(_) => refuse(&format!(
                "{reason}; remove the partial file before trying again"
            )),
        });
    }
    Ok(())
}

/// The private JWK as JSON ending with a newline: its public members, then the
/// private member of its type. Built as text so the secret is held only in a
/// buffer that is wiped on drop.
fn private_jwk_document(key: &PrivateJwk) -> Option<Zeroizing<String>> {
    let public = serde_json::to_string(&key.public()).ok()?;
    let (member, value) = match (key.d.as_deref(), key.priv_key.as_deref()) {
        (Some(d), None) => ("d", d),
        (None, Some(seed)) => ("priv", seed),
        _ => return None,
    };
    let body = public.strip_suffix('}')?;
    let mut document = Zeroizing::new(String::with_capacity(public.len() + value.len() + 16));
    document.push_str(body);
    document.push_str(&format!(",\"{member}\":\""));
    document.push_str(value);
    document.push_str("\"}\n");
    Some(document)
}

fn limiter(rate: RateLimitConfig) -> Result<TokenBucketLimiter, RuntimeError> {
    TokenBucketLimiter::new(TokenBucketConfig {
        requests_per_minute: rate.requests_per_minute.get(),
        burst: rate.burst.get(),
    })
    .map_err(|_| RuntimeError::Limits)
}

fn audit_reopener(destination: AuditDestination, posture: Posture) -> Option<OpenWriter> {
    // A stalled stream recovers when it can write again. Keep its writer
    // attached so subsequent probes never start competing stream threads.
    if !matches!(destination, AuditDestination::File(_)) {
        return None;
    }
    Some(Arc::new(move || {
        let destination = destination.clone();
        Box::pin(AuditWriter::open(destination, posture))
    }))
}

/// Where the service keeps its sessions.
enum Backend {
    /// The database `session.store` names.
    Postgres,
    /// Memory, for tests: a restart loses every session.
    Memory(Arc<dyn Clock>),
}

impl Service {
    /// Resolve the secrets, open the session store and the audit journal,
    /// and build the routers. The store is the database `session.store`
    /// names: its schema is migrated and its runtime role granted what it
    /// lacks before anything is served. A `writer` replaces the configured
    /// audit destination, for tests, and is never reopened.
    pub async fn build(
        loaded: LoadedRuntimeConfig<RuntimeConfig>,
        writer: Option<AuditWriter>,
    ) -> Result<Self, RuntimeError> {
        Self::assemble(loaded, writer, Backend::Postgres).await
    }

    /// [`Service::build`] with its sessions kept in memory and every expiry
    /// read from `clock`, for tests. Nothing survives a restart.
    pub async fn build_with_clock(
        loaded: LoadedRuntimeConfig<RuntimeConfig>,
        writer: Option<AuditWriter>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, RuntimeError> {
        Self::assemble(loaded, writer, Backend::Memory(clock)).await
    }

    async fn assemble(
        loaded: LoadedRuntimeConfig<RuntimeConfig>,
        writer: Option<AuditWriter>,
        backend: Backend,
    ) -> Result<Self, RuntimeError> {
        let posture = loaded.posture.posture();
        let secrets = secret_resolver(&loaded)?;
        let development = loaded.development;
        let config = loaded.config;
        let audit_reference = config.audit.key.hash_key_ref.as_str();
        let audit_key = secrets.resolve(audit_reference).map_err(|error| {
            RuntimeError::Secret(describe_secret_failure(
                "audit.hashKeyRef",
                audit_reference,
                &error,
            ))
        })?;
        let audit_profile = AuditProfile::production_from_secret_bytes(Zeroizing::new(
            audit_key.expose_secret().to_vec(),
        ))
        .map_err(|error| RuntimeError::Audit(error.to_string()))?;
        drop(audit_key);
        let peer = PeerPolicy::from_posture(posture);
        let (issuer, mut key_owners) = HttpIssuer::new(&config, &secrets, peer)?;
        let call_context_signer = config
            .call_context
            .as_ref()
            .map(|call_context| {
                load_call_context_signer(
                    &config,
                    &secrets,
                    call_context.signing_key_ref.as_str(),
                    &mut key_owners,
                )
            })
            .transpose()?;
        let service_tokens =
            crate::service_tokens::ServiceTokens::load(&config, &secrets, peer, &key_owners)?;
        let webhook_keys = WebhookKeys::load(&config, &secrets)?;
        // The store opens once every key above is known good, so a refused
        // key never reaches the database or its migrations.
        let (clock, postgres): (Arc<dyn Clock>, _) = match backend {
            Backend::Postgres => (
                Arc::new(SystemClock),
                Some(
                    Postgres::open(&config.session.store, &secrets, development.as_ref())
                        .await
                        .map_err(RuntimeError::Store)?,
                ),
            ),
            Backend::Memory(clock) => (clock, None),
        };
        let (ended, revoker) = revoker::channel(revoker::QUEUE_CAPACITY);
        let issuer = Arc::new(issuer.with_ended_sessions(ended.clone()));

        let (writer, reopen) = match writer {
            Some(writer) => (writer, None),
            None => {
                let destination = config
                    .audit
                    .destination()
                    .map_err(|error| RuntimeError::Audit(error.to_string()))?;
                let writer = AuditWriter::open(destination.clone(), posture)
                    .await
                    .map_err(|error| RuntimeError::Audit(error.operator_description()))?;
                (writer, audit_reopener(destination, posture))
            }
        };
        let journal = Journal::new(
            writer,
            audit_profile.key_hasher(),
            config.issuer.id.as_str(),
            config
                .sign_ins
                .iter()
                .map(|sign_in| (sign_in.id.as_str(), sign_in.client_id.as_str())),
        )
        .map_err(|_| RuntimeError::Audit("a client pseudonym could not be derived".to_owned()))?;
        let journal = Arc::new(match reopen {
            Some(reopen) => journal.with_reopen(reopen, clock.clone()),
            None => journal,
        });

        let config = Arc::new(config);
        tokio::spawn(revoker.run(issuer.clone()));
        let (sessions, pending) = (config.session.sessions(), config.session.pending_sign_ins());
        let store = match postgres {
            Some(postgres) => Store::postgres(clock, postgres, sessions, pending),
            None => Store::new(clock, sessions, pending),
        };
        let store = Arc::new(
            store
                .with_review_audience(config.review_audience())
                .with_idle_lifetime(Duration::from_secs(config.session.idle_lifetime_seconds()))
                .with_ended_sessions(ended)
                .with_expiry_journal(journal.clone()),
        );
        let reaper = store.clone();
        // A store failure is logged at the store's edge; the next tick tries
        // again.
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(REAP_INTERVAL);
            loop {
                ticker.tick().await;
                reaper.reap().await;
            }
        });
        let per_person = Arc::new(limiter(config.rate_limits.per_person)?);
        let mut checker = Checker::new(config.clone(), store.clone(), issuer.clone())
            .with_people(issuer.people.clone(), per_person.clone())
            .with_service_tokens(service_tokens)
            .with_journal(journal.clone());
        if let Some(signer) = call_context_signer {
            checker = checker.with_call_context_signer(signer);
        }
        // The private doors answer Envoy's HTTP check client, which drops a 5xx
        // answer whole, so each carries its own 5xx.
        let pass = config.pass_check_listener.map(|_| {
            pass_router(checker.clone())
                .layer(map_response(carry_server_error))
                .layer(posture_mark(posture))
        });
        let review = config.review_check_listener.map(|_| {
            review_router(checker.clone())
                .layer(map_response(carry_server_error))
                .layer(posture_mark(posture))
        });
        let machine = issuer.machine.clone().map(|verifier| {
            machine_router(checker.clone(), verifier)
                .layer(map_response(carry_server_error))
                .layer(posture_mark(posture))
        });
        let webhook = webhook_keys.map(|keys| {
            webhook_router(checker.clone(), Arc::new(keys))
                .layer(map_response(carry_server_error))
                .layer(posture_mark(posture))
        });
        let calls = checker.live_calls();
        if let Some(public_calls) = calls.public_calls.clone() {
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(REAP_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    public_calls.flush(false).await;
                }
            });
        }
        if let Some(note) = config.document_store_note() {
            tracing::info!("{note}");
        }
        let app = Arc::new(App {
            global_sign_in: Arc::new(limiter(config.rate_limits.global_sign_in)?),
            per_person,
            config,
            store: store.clone(),
            grants: issuer,
            journal,
        });
        let has_call_context_signer = checker.call_context_signer().is_some();
        if !has_call_context_signer {
            tracing::info!("{NO_CALL_CONTEXT_KEY_LOG}");
        }
        Ok(Self {
            public: public::router(app, has_call_context_signer).layer(posture_mark(posture)),
            check: check_router(checker)
                .layer(map_response(carry_server_error))
                .layer(posture_mark(posture)),
            pass,
            review,
            machine,
            webhook,
            store,
            calls,
        })
    }
}

/// Serve `router` on `listener` until `shutdown` completes, letting requests
/// in flight finish.
pub async fn serve_until(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
}

/// Serve every listener until the process is interrupted or terminated,
/// then end the function calls still held, waiting a bounded time for their
/// ends to be journaled.
/// Each configured private check router requires its corresponding listener.
pub async fn serve(
    public: tokio::net::TcpListener,
    check: tokio::net::TcpListener,
    pass: Option<tokio::net::TcpListener>,
    review: Option<tokio::net::TcpListener>,
    machine: Option<tokio::net::TcpListener>,
    webhook: Option<tokio::net::TcpListener>,
    service: Service,
) -> std::io::Result<()> {
    let pass = match (pass, service.pass) {
        (Some(listener), Some(router)) => Some((listener, router)),
        (None, None) => None,
        _ => {
            return Err(std::io::Error::other(
                "the pass listener and the functions must be configured together",
            ));
        }
    };
    let review = match (review, service.review) {
        (Some(listener), Some(router)) => Some((listener, router)),
        (None, None) => None,
        _ => {
            return Err(std::io::Error::other(
                "the review check listener and sourceReads must be configured together",
            ))
        }
    };
    let machine = match (machine, service.machine) {
        (Some(listener), Some(router)) => Some((listener, router)),
        (None, None) => None,
        _ => {
            return Err(std::io::Error::other(
                "the machine check listener and machine callers must be configured together",
            ))
        }
    };
    let webhook = match (webhook, service.webhook) {
        (Some(listener), Some(router)) => Some((listener, router)),
        (None, None) => None,
        _ => {
            return Err(std::io::Error::other(
                "the webhook check listener and webhook callers must be configured together",
            ))
        }
    };
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let (fault_sender, mut fault) = tokio::sync::oneshot::channel::<std::io::Error>();
    tokio::spawn(async move {
        #[cfg(unix)]
        let terminated = terminate.recv();
        #[cfg(not(unix))]
        let terminated = std::future::pending::<Option<()>>();
        tokio::select! {
            interrupted = tokio::signal::ctrl_c() => {
                if let Err(error) = interrupted {
                    tracing::error!(%error, "the interrupt signal cannot be observed");
                    let _ = fault_sender.send(error);
                }
            }
            _ = terminated => {}
        }
        tracing::info!("the session service is shutting down");
        let _ = stop.send(true);
    });
    let until = |mut stopped: tokio::sync::watch::Receiver<bool>| async move {
        let _ = stopped.wait_for(|stop| *stop).await;
    };
    let optional = |served: Option<(tokio::net::TcpListener, Router)>| {
        let stopped = stopped.clone();
        async move {
            match served {
                Some((listener, router)) => serve_until(listener, router, until(stopped)).await,
                None => Ok(()),
            }
        }
    };
    let (public_result, check_result, pass_result, review_result, machine_result, webhook_result) = tokio::join!(
        serve_until(public, service.public, until(stopped.clone())),
        serve_until(check, service.check, until(stopped.clone())),
        optional(pass),
        optional(review),
        optional(machine),
        optional(webhook),
    );
    service.calls.end_all(CALL_ENDS_GRACE).await;
    public_result?;
    check_result?;
    pass_result?;
    review_result?;
    machine_result?;
    webhook_result?;
    match fault.try_recv() {
        Ok(error) => Err(error),
        Err(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::sync::mpsc;
    use std::thread::{self, ThreadId};

    use registry_platform_crypto::{generate_private_jwk, random_base64url, GeneratedKeyAlgorithm};
    use serde_json::{json, Value};

    use super::*;
    use crate::clock::ManualClock;
    use crate::config::tests::{
        document, external_sign_in, functions_with_signing_identity, written, CALL_CONTEXT_BLOCK,
        TEST_PRODUCTION,
    };
    use crate::issuer::tests::{fixture_key_document, write_fixture_secret};
    use crate::journal::{Action, Outcome};

    struct StallOnce {
        release: Option<mpsc::Receiver<()>>,
        writes: tokio::sync::mpsc::UnboundedSender<ThreadId>,
    }

    impl Write for StallOnce {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.writes
                .send(thread::current().id())
                .map_err(io::Error::other)?;
            if let Some(release) = self.release.take() {
                release.recv().map_err(io::Error::other)?;
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn stalled_stdout_stays_on_one_writer_across_readiness_probes() {
        let (release, stall) = mpsc::channel();
        let (writes, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let writer = AuditWriter::from_line_sink_without_posture(Box::new(StallOnce {
            release: Some(stall),
            writes,
        }));
        let clock = Arc::new(ManualClock::new());
        let journal = Journal::new(
            writer,
            AuditProfile::unkeyed_dev_only().key_hasher(),
            "https://issuer.example",
            [("citizen", "citizen-app")],
        )
        .expect("journal");
        let journal = Arc::new(
            match audit_reopener(AuditDestination::Stdout, Posture::Development) {
                Some(_) => journal.with_reopen(
                    Arc::new(|| {
                        panic!("a readiness probe attempted to spawn another audit writer")
                    }),
                    clock.clone(),
                ),
                None => journal,
            },
        );

        let stalled = tokio::spawn({
            let journal = journal.clone();
            async move {
                journal
                    .record(Action::SignOut, "citizen", None, Outcome::Ok)
                    .await
            }
        });
        let original = tokio::time::timeout(Duration::from_secs(60), observed.recv())
            .await
            .expect("the writer starts")
            .expect("the writer thread ID");
        // Readiness uses the real stream's five-second write deadline.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(stalled.await.expect("record attempt").is_err());
        for _ in 0..3 {
            assert_eq!(journal.state().await, "unavailable");
            clock.advance(Duration::from_secs(1));
        }

        release.send(()).expect("unblock the writer");
        tokio::time::timeout(Duration::from_secs(60), async {
            while !journal.ready().await {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("readiness recovers");
        journal
            .record(Action::SignOut, "citizen", None, Outcome::Ok)
            .await
            .expect("the original writer accepts new records");
        assert_eq!(observed.recv().await, Some(original));
    }

    fn fixture_secrets() -> (tempfile::TempDir, PathBuf, [String; 3]) {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("secret directory");
        let root = dir
            .path()
            .canonicalize()
            .expect("canonical secret directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("owner-only fixture directory");
        let secrets = [
            random_base64url(32).expect("fixture audit key"),
            random_base64url(24).expect("fixture citizen secret"),
            random_base64url(24).expect("fixture staff secret"),
        ];
        for (name, value) in [
            ("audit-key", &secrets[0]),
            ("citizen-secret", &secrets[1]),
            ("staff-secret", &secrets[2]),
        ] {
            write_fixture_secret(&root, name, value);
        }
        (dir, root, secrets)
    }

    fn startup_document(base: &str, secrets_root: &Path) -> String {
        assert!(
            base.contains("root: /run/secrets")
                && base.contains("hashKeyRef: secret:env/SESSION_AUDIT_KEY"),
            "startup fixture must use the shared secret root and audit key placeholders"
        );
        base.replace(
            "root: /run/secrets",
            &format!("root: {}", secrets_root.display()),
        )
        .replace(
            "hashKeyRef: secret:env/SESSION_AUDIT_KEY",
            "hashKeyRef: secret:file/audit-key",
        )
    }

    async fn build_service(text: &str) -> Result<Service, RuntimeError> {
        let (_config_dir, config_path) = written(text);
        let loaded = RuntimeConfig::load(&config_path, TEST_PRODUCTION)
            .expect("startup fixture configuration loads");
        let writer = AuditWriter::from_line_sink_without_posture(Box::new(io::sink()));
        // These startup checks are about keys, not the store.
        Service::build_with_clock(loaded, Some(writer), Arc::new(SystemClock)).await
    }

    fn assert_value_free_diagnostic(
        error: &str,
        label: &str,
        key_document: &Value,
        raw: &str,
        secrets: &[String],
    ) {
        assert!(
            !error.contains(raw),
            "diagnostic for {label} leaked raw JWK"
        );
        for field in ["d", "kid"] {
            if let Some(value) = key_document
                .get(field)
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
            {
                assert!(
                    !error.contains(value),
                    "diagnostic for {label} leaked JWK {field}"
                );
            }
        }
        for secret in secrets {
            assert!(
                !error.contains(secret.as_str()),
                "diagnostic for {label} leaked configured secret"
            );
        }
    }

    #[tokio::test]
    async fn context_key_sharing_another_signer_key_refuses_to_start() {
        let (_dir, root, secrets) = fixture_secrets();
        let signed = external_sign_in(
            &functions_with_signing_identity(),
            "citizen",
            "https://identity.example",
        )
        .replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-key",
        );
        assert!(
            signed.contains(CALL_CONTEXT_BLOCK),
            "functions fixture must declare callContext.signingKeyRef"
        );
        let text = startup_document(&signed, &root);

        let signers = [
            (
                "citizen-key",
                "signIns.citizen.clientSigningKeyRef",
                "context-shared-sign-in-kid",
            ),
            (
                "citizen-exchange-key",
                "signIns.citizen.productTokens.signingKeyRef",
                "context-shared-exchange-kid",
            ),
            (
                "service-key",
                "functions.serviceIdentities.0.signingKeyRef",
                "context-shared-service-kid",
            ),
        ]
        .map(|(file, field, changed_kid)| {
            let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("signer key");
            let doc = fixture_key_document(&key);
            write_fixture_secret(&root, file, &doc.to_string());
            (doc, field, changed_kid)
        });

        for (mut duplicate, other_field, changed_kid) in signers {
            duplicate["kid"] = json!(changed_kid);
            let raw = duplicate.to_string();
            write_fixture_secret(&root, "call-context-key", &raw);

            let error = build_service(&text)
                .await
                .err()
                .unwrap_or_else(|| {
                    panic!("startup must refuse callContext key shared with {other_field}")
                })
                .to_string();
            assert!(
                error.contains("callContext.signingKeyRef")
                    && error.contains(other_field)
                    && error.contains("holds the same key as"),
                "refusal must name callContext.signingKeyRef and {other_field} in either order"
            );
            assert_value_free_diagnostic(&error, other_field, &duplicate, &raw, &secrets);
        }

        let context_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("context key");
        write_fixture_secret(
            &root,
            "call-context-key",
            &fixture_key_document(&context_key).to_string(),
        );
        assert!(
            build_service(&text).await.is_ok(),
            "startup accepts a distinct valid ES256 callContext key"
        );
    }

    #[tokio::test]
    async fn context_key_without_alg_or_kid_refuses_to_start() {
        let (_dir, root, secrets) = fixture_secrets();
        let text = startup_document(&format!("{}{CALL_CONTEXT_BLOCK}", document()), &root);

        let es256 = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
        let es256_doc = fixture_key_document(&es256);
        let without = |field: &str| {
            let mut doc = es256_doc.clone();
            doc.as_object_mut().expect("key object").remove(field);
            doc
        };
        let with_field = |field: &str, value: &str| {
            let mut doc = es256_doc.clone();
            doc[field] = json!(value);
            doc
        };

        for (label, key_document) in [
            ("missing alg", without("alg")),
            ("missing kid", without("kid")),
            ("empty kid", with_field("kid", "")),
            (
                "wrong key type Ed25519",
                fixture_key_document(
                    &generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("Ed25519 key"),
                ),
            ),
            (
                "wrong curve and alg ES384",
                fixture_key_document(
                    &generate_private_jwk(GeneratedKeyAlgorithm::Es384).expect("ES384 key"),
                ),
            ),
            ("wrong alg on P-256", with_field("alg", "ES384")),
            (
                "public JWK without private member",
                serde_json::to_value(es256.public()).expect("fixture public key"),
            ),
        ] {
            let raw = key_document.to_string();
            write_fixture_secret(&root, "call-context-key", &raw);
            let error = build_service(&text)
                .await
                .err()
                .unwrap_or_else(|| panic!("startup must refuse invalid callContext key: {label}"))
                .to_string();
            assert!(
                error.contains("callContext.signingKeyRef"),
                "refusal for {label} must name callContext.signingKeyRef"
            );
            assert_value_free_diagnostic(&error, label, &key_document, &raw, &secrets);
        }

        write_fixture_secret(&root, "call-context-key", &es256_doc.to_string());
        assert!(
            build_service(&text).await.is_ok(),
            "startup accepts a valid ES256 callContext key"
        );
    }

    async fn build_service_capturing_logs(text: &str) -> (Result<Service, RuntimeError>, String) {
        use std::sync::Mutex;
        use tracing::instrument::WithSubscriber as _;

        // Ensure the test binary's global subscriber keeps every callsite
        // enabled even if an earlier parallel test hit it without one.
        let _ = crate::check::tests::captured_logs();

        #[derive(Clone)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().expect("log buffer").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let bytes = Arc::new(Mutex::new(Vec::new()));
        let sink = Buffer(bytes.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        let result = build_service(text).with_subscriber(subscriber).await;
        let logs =
            String::from_utf8(bytes.lock().expect("log buffer").clone()).expect("utf8 startup log");
        (result, logs)
    }

    #[tokio::test]
    async fn startup_accepts_optional_no_context_key_without_functions() {
        let (_dir, root, _secrets) = fixture_secrets();
        let text = startup_document(&document(), &root);
        assert!(
            !text.contains("functions:") && !text.contains("callContext:"),
            "optional no-key control must omit functions and callContext"
        );
        assert!(
            build_service(&text).await.is_ok(),
            "startup accepts a configuration with no functions and no callContext key"
        );
    }

    #[tokio::test]
    async fn startup_logs_once_only_when_context_key_is_absent() {
        let (_dir, root, secrets) = fixture_secrets();
        let without_key = startup_document(&document(), &root);
        let (result, logs_without) = build_service_capturing_logs(&without_key).await;
        assert!(result.is_ok(), "startup without callContext key succeeds");
        assert_eq!(
            logs_without.matches(NO_CALL_CONTEXT_KEY_LOG).count(),
            1,
            "startup without callContext key must emit the absent-key log line once"
        );
        for secret in &secrets {
            assert!(
                !logs_without.contains(secret.as_str()),
                "startup log leaked configured secret"
            );
        }

        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
        let key_doc = fixture_key_document(&key);
        let raw = key_doc.to_string();
        write_fixture_secret(&root, "call-context-key", &raw);
        let with_key = startup_document(&format!("{}{CALL_CONTEXT_BLOCK}", document()), &root);
        let (result, logs_with) = build_service_capturing_logs(&with_key).await;
        assert!(result.is_ok(), "startup with callContext key succeeds");
        assert!(
            !logs_with.contains(NO_CALL_CONTEXT_KEY_LOG),
            "startup with callContext key must not log that acting for a party is off"
        );
        assert_value_free_diagnostic(&logs_with, "startup log", &key_doc, &raw, &secrets);
    }

    #[tokio::test]
    async fn startup_says_once_what_the_document_store_needs_for_outside_people() {
        let (_dir, root, _secrets) = fixture_secrets();
        for file in ["call-context-key", "citizen-exchange-key"] {
            let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
            write_fixture_secret(&root, file, &fixture_key_document(&key).to_string());
        }
        let outside = startup_document(
            &external_sign_in(&document(), "citizen", "https://identity.example"),
            &root,
        );
        let (result, logs) = build_service_capturing_logs(&outside).await;
        assert!(result.is_ok(), "the note stops no startup");
        assert_eq!(logs.matches("authentication.callContext").count(), 1);

        let home = startup_document(&document(), &root);
        let (result, logs) = build_service_capturing_logs(&home).await;
        assert!(result.is_ok());
        assert!(!logs.contains("authentication.callContext"));
    }

    #[test]
    fn context_signer_uses_runtime_origin_and_refuses_invalid_kid() {
        let (_dir, root, secrets) = fixture_secrets();
        let text = startup_document(&format!("{}{CALL_CONTEXT_BLOCK}", document()), &root);
        let (_config_dir, config_path) = written(&text);
        let loaded = RuntimeConfig::load(&config_path, TEST_PRODUCTION)
            .expect("startup fixture configuration loads");
        let resolver = loaded
            .config
            .secret_providers
            .resolver(loaded.development.as_ref())
            .expect("secret resolver");

        let es256 = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
        let es256_doc = fixture_key_document(&es256);
        for (label, kid) in [("blank kid", "   "), ("control character kid", "bad\nkid")] {
            let mut invalid = es256_doc.clone();
            invalid["kid"] = json!(kid);
            let raw = invalid.to_string();
            write_fixture_secret(&root, "call-context-key", &raw);
            let mut owners = HashMap::new();
            let error = load_call_context_signer(
                &loaded.config,
                &resolver,
                "secret:file/call-context-key",
                &mut owners,
            )
            .expect_err("invalid kid must be refused")
            .to_string();
            assert!(
                error.contains(CALL_CONTEXT_SIGNING_KEY_FIELD),
                "refusal for {label} must name callContext.signingKeyRef"
            );
            assert_value_free_diagnostic(&error, label, &invalid, &raw, &secrets);
        }

        write_fixture_secret(&root, "call-context-key", &es256_doc.to_string());
        let mut owners = HashMap::new();
        let signer = load_call_context_signer(
            &loaded.config,
            &resolver,
            "secret:file/call-context-key",
            &mut owners,
        )
        .expect("valid ES256 key builds signer");
        assert_eq!(signer.trust_domain(), loaded.config.origin());
        assert_eq!(Some(signer.key_id()), es256.kid.as_deref());
    }

    #[test]
    fn call_context_public_jwks_projects_public_key_without_resolving_unrelated_secrets() {
        use std::os::unix::fs::PermissionsExt as _;

        use registry_platform_crypto::PRIVATE_JWK_MEMBERS;
        use registry_platform_oidc::call_context::CallContextKeySet;
        use registry_platform_oidc::public_jwks_document;

        let dir = tempfile::tempdir().expect("secret directory");
        let root = dir
            .path()
            .canonicalize()
            .expect("canonical secret directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("owner-only fixture directory");

        // Write ONLY call-context-key; omit audit-key, citizen-secret,
        // staff-secret, and service-key so resolving any other secret fails.
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
        let key_doc = fixture_key_document(&key);
        write_fixture_secret(&root, "call-context-key", &key_doc.to_string());

        let text = startup_document(&functions_with_signing_identity(), &root);
        let (_config_dir, config_path) = written(&text);
        let loaded =
            RuntimeConfig::load(&config_path, TEST_PRODUCTION).expect("runtime config loads");

        let jwks = call_context_public_jwks(&loaded).expect("public JWKS serializes");
        assert!(jwks.ends_with('\n'));
        let parsed = public_jwks_document(jwks.as_bytes()).expect("strict public JWKS");
        let keys = parsed["keys"].as_array().expect("keys array");
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0],
            serde_json::to_value(key.public()).expect("expected public JWK")
        );
        let object = keys[0].as_object().expect("JWK object");
        for member in PRIVATE_JWK_MEMBERS {
            assert!(!object.contains_key(member));
        }
        assert!(
            !jwks.contains(key.d.as_deref().expect("private scalar")),
            "serialized public JWKS leaked private scalar"
        );
        let key_set = CallContextKeySet::from_jwks_bytes(jwks.as_bytes())
            .expect("CallContextKeySet accepts serialized JWKS");
        assert_eq!(key_set.len(), 1);
    }

    /// The ML-DSA-65 opt-in: `callContext.signingKeyRef` may hold an RFC 9964
    /// `AKP` private JWK, and the public JWKS command prints its `AKP` public
    /// half, which the shared call-context key set accepts. ML-DSA-44 and
    /// ML-DSA-87 keys stay refused.
    #[test]
    fn call_context_public_jwks_prints_an_ml_dsa_65_key() {
        use std::os::unix::fs::PermissionsExt as _;

        use registry_platform_crypto::PRIVATE_JWK_MEMBERS;
        use registry_platform_oidc::call_context::CallContextKeySet;
        use registry_platform_oidc::public_jwks_document;

        let dir = tempfile::tempdir().expect("secret directory");
        let root = dir
            .path()
            .canonicalize()
            .expect("canonical secret directory");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .expect("owner-only fixture directory");
        let key = generate_private_jwk(GeneratedKeyAlgorithm::MlDsa65).expect("ML-DSA-65 key");
        let seed = key.priv_key.clone().expect("seed");
        let mut key_doc = serde_json::to_value(key.public()).expect("public members");
        key_doc["priv"] = json!(seed);
        write_fixture_secret(&root, "call-context-key", &key_doc.to_string());

        let text = startup_document(&functions_with_signing_identity(), &root);
        let (_config_dir, config_path) = written(&text);
        let loaded =
            RuntimeConfig::load(&config_path, TEST_PRODUCTION).expect("runtime config loads");
        let jwks = call_context_public_jwks(&loaded).expect("public JWKS serializes");
        let parsed = public_jwks_document(jwks.as_bytes()).expect("strict public JWKS");
        let keys = parsed["keys"].as_array().expect("keys array");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0]["kty"], "AKP");
        assert_eq!(keys[0]["alg"], "ML-DSA-65");
        assert_eq!(
            keys[0],
            serde_json::to_value(key.public()).expect("expected public JWK")
        );
        let object = keys[0].as_object().expect("JWK object");
        for member in PRIVATE_JWK_MEMBERS {
            assert!(!object.contains_key(member), "{member}");
        }
        assert!(!jwks.contains(&seed), "public JWKS leaked the seed");
        CallContextKeySet::from_jwks_bytes(jwks.as_bytes())
            .expect("CallContextKeySet accepts the ML-DSA-65 JWKS");

        // The other ML-DSA sets are refused, naming the field and no value.
        let mut other = key_doc.clone();
        other["alg"] = json!("ML-DSA-87");
        let raw = other.to_string();
        write_fixture_secret(&root, "call-context-key", &raw);
        let error = call_context_public_jwks(&loaded)
            .expect_err("ML-DSA-87 key must be refused")
            .to_string();
        assert!(error.contains(CALL_CONTEXT_SIGNING_KEY_FIELD));
        assert!(!error.contains(&seed));
    }

    /// `call-context generate-key` writes a fresh owner-only private JWK with
    /// a thumbprint kid that Session loads as its call-context signer, for
    /// ES256 and the ML-DSA-65 opt-in, and it never replaces a file.
    #[test]
    fn a_generated_call_context_key_loads_as_the_signer_and_is_never_replaced() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_dir, root, _secrets) = fixture_secrets();
        let text = startup_document(&format!("{}{CALL_CONTEXT_BLOCK}", document()), &root);
        let (_config_dir, config_path) = written(&text);
        let loaded = RuntimeConfig::load(&config_path, TEST_PRODUCTION)
            .expect("startup fixture configuration loads");
        let resolver = loaded
            .config
            .secret_providers
            .resolver(loaded.development.as_ref())
            .expect("secret resolver");
        let output = root.join("call-context-key");

        for (algorithm, alg, private_member) in [
            (CallContextKeyAlgorithm::Es256, "ES256", "d"),
            (CallContextKeyAlgorithm::MlDsa65, "ML-DSA-65", "priv"),
        ] {
            let _ = std::fs::remove_file(&output);
            let kid = write_call_context_key(algorithm, &output).expect("key written");
            let mode = std::fs::metadata(&output)
                .expect("key file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{alg}: owner-only key file");
            let written_text = std::fs::read_to_string(&output).expect("key text");
            let key = PrivateJwk::parse(&written_text).expect("a private JWK");
            assert_eq!(key.alg.as_deref(), Some(alg));
            assert_eq!(key.kid.as_deref(), Some(kid.as_str()));
            assert_eq!(key.public().jkt().expect("thumbprint"), kid);
            let secret: serde_json::Value = serde_json::from_str(&written_text).expect("JSON key");
            let secret = secret[private_member]
                .as_str()
                .expect("private member")
                .to_owned();
            assert!(!kid.contains(&secret));

            let mut owners = HashMap::new();
            let signer = load_call_context_signer(
                &loaded.config,
                &resolver,
                "secret:file/call-context-key",
                &mut owners,
            )
            .expect("the generated key loads as the call-context signer");
            assert_eq!(signer.key_id(), kid);
            assert_eq!(signer.public_jwk(), &key.public());

            let error = write_call_context_key(algorithm, &output)
                .expect_err("an existing file is never replaced")
                .to_string();
            assert!(error.contains("already exists"), "{error}");
            assert!(!error.contains(&secret));
            assert_eq!(
                std::fs::read_to_string(&output).expect("key text"),
                written_text,
                "{alg}: the existing key is unchanged"
            );
        }
    }

    /// A symbolic link at the output path is refused like any existing path,
    /// and the file it points to is never created.
    #[test]
    fn a_symbolic_link_at_the_key_output_is_refused_and_its_target_not_created() {
        let directory = tempfile::tempdir().expect("directory");
        let target = directory.path().join("target-key");
        let output = directory.path().join("call-context-key");
        std::os::unix::fs::symlink(&target, &output).expect("symbolic link");

        let error = write_call_context_key(CallContextKeyAlgorithm::Es256, &output)
            .expect_err("a symbolic link is refused")
            .to_string();
        assert!(error.contains("already exists"), "{error}");
        assert!(!target.exists(), "the link target is never created");
        assert!(std::fs::symlink_metadata(&output)
            .expect("the link stays")
            .file_type()
            .is_symlink());
    }

    /// A write that fails after the file was created removes the partial
    /// file, so a retry at the same path can succeed, and reports the write
    /// error.
    #[test]
    fn a_failed_key_write_removes_the_partial_file_so_a_retry_succeeds() {
        use std::io::Write as _;

        let directory = tempfile::tempdir().expect("directory");
        let output = directory.path().join("call-context-key");
        let error = write_new_owner_only(&output, b"{\"kty\":\"EC\"}\n", |file, bytes| {
            file.write_all(&bytes[..4])?;
            Err(std::io::Error::other("disk full"))
        })
        .expect_err("the failed write is reported")
        .to_string();
        assert!(error.contains("could not be written: disk full"), "{error}");
        assert!(!output.exists(), "the partial file is removed");

        write_call_context_key(CallContextKeyAlgorithm::Es256, &output)
            .expect("a retry at the same path succeeds");
    }

    #[test]
    fn call_context_key_algorithms_parse_by_their_cli_names_only() {
        assert_eq!(
            CallContextKeyAlgorithm::from_name("es256"),
            Some(CallContextKeyAlgorithm::Es256)
        );
        assert_eq!(
            CallContextKeyAlgorithm::from_name("ml-dsa-65"),
            Some(CallContextKeyAlgorithm::MlDsa65)
        );
        for other in ["ES256", "es384", "ml-dsa-44", "ml-dsa-87", ""] {
            assert_eq!(CallContextKeyAlgorithm::from_name(other), None, "{other}");
        }
    }

    #[test]
    fn call_context_public_jwks_refuses_absent_config_and_unusable_key() {
        let (_dir, root, secrets) = fixture_secrets();

        let without_call_context = startup_document(&document(), &root);
        let (_config_dir, config_path) = written(&without_call_context);
        let loaded = RuntimeConfig::load(&config_path, TEST_PRODUCTION)
            .expect("runtime config without callContext loads");
        let error = call_context_public_jwks(&loaded)
            .expect_err("absent callContext must be refused")
            .to_string();
        assert!(error.contains(CALL_CONTEXT_SIGNING_KEY_FIELD));

        let with_call_context =
            startup_document(&format!("{}{CALL_CONTEXT_BLOCK}", document()), &root);
        let (_config_dir2, config_path2) = written(&with_call_context);
        let loaded_with_key = RuntimeConfig::load(&config_path2, TEST_PRODUCTION)
            .expect("runtime config with callContext loads");

        // Missing file on disk.
        let error = call_context_public_jwks(&loaded_with_key)
            .expect_err("missing key file must be refused")
            .to_string();
        assert!(error.contains(CALL_CONTEXT_SIGNING_KEY_FIELD));

        // Public-only JWK and missing alg must be refused without leaking values.
        let es256 = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
        let mut without_alg = fixture_key_document(&es256);
        without_alg
            .as_object_mut()
            .expect("key object")
            .remove("alg");
        for (label, doc) in [
            (
                "public-only JWK",
                serde_json::to_value(es256.public()).expect("public JWK"),
            ),
            ("missing alg", without_alg),
        ] {
            let raw = doc.to_string();
            write_fixture_secret(&root, "call-context-key", &raw);
            let error = call_context_public_jwks(&loaded_with_key)
                .expect_err("unusable key must be refused")
                .to_string();
            assert!(error.contains(CALL_CONTEXT_SIGNING_KEY_FIELD));
            assert_value_free_diagnostic(&error, label, &doc, &raw, &secrets);
        }
    }
}

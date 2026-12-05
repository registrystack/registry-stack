// SPDX-License-Identifier: Apache-2.0

//! Assembling the service from a loaded runtime file, and serving its
//! listeners: the public one, the check listener, and with a source pair the
//! sender listener.

use std::sync::Arc;
use std::time::Duration;

use axum::middleware::map_response;
use axum::Router;
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_config::LoadedRuntimeConfig;
use registry_platform_httpsec::posture_mark;
use registry_platform_httputil::PeerPolicy;
use registry_platform_ratelimit::token_bucket::{TokenBucketConfig, TokenBucketLimiter};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::call_ends::LiveCalls;
use crate::check::machine_door::machine_router;
use crate::check::{carry_server_error, check_router, pass_router, review_router, Checker};
use crate::clock::{Clock, SystemClock};
use crate::config::{describe_secret_failure, RateLimitConfig, RuntimeConfig};
use crate::issuer::HttpIssuer;
use crate::journal::{Journal, OpenWriter};
use crate::public::{self, App};
use crate::revoker;
use crate::sender::{sender_router, Sender};
use crate::store::Store;

/// Why the service could not start. The text names the member at fault and
/// never a value.
#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("{0}")]
    Secret(String),
    #[error("a signIns.clientSecretRef does not hold UTF-8 text")]
    ClientSecret,
    #[error("the issuer client could not be configured: {0}")]
    Issuer(String),
    #[error("the audit journal could not be opened: {0}")]
    Audit(String),
    #[error("rateLimits could not be configured")]
    Limits,
    #[error("{0}")]
    Sender(String),
}

/// The routers of a running service: the public listener's, the gateway
/// check listener's, the sender listener's when a module has a source pair,
/// and the pass listener's when the file declares a function.
pub struct Service {
    pub public: Router,
    pub check: Router,
    pub sender: Option<Router>,
    pub pass: Option<Router>,
    pub review: Option<Router>,
    pub machine: Option<Router>,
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

fn limiter(rate: RateLimitConfig) -> Result<TokenBucketLimiter, RuntimeError> {
    TokenBucketLimiter::new(TokenBucketConfig {
        requests_per_minute: rate.requests_per_minute.get(),
        burst: rate.burst.get(),
    })
    .map_err(|_| RuntimeError::Limits)
}

impl Service {
    /// Resolve the secrets, open the audit journal and build both routers. A
    /// `writer` replaces the configured audit destination, for tests, and is
    /// never reopened.
    pub async fn build(
        loaded: LoadedRuntimeConfig<RuntimeConfig>,
        writer: Option<AuditWriter>,
    ) -> Result<Self, RuntimeError> {
        Self::build_with_clock(loaded, writer, Arc::new(SystemClock)).await
    }

    /// [`Service::build`] with every expiry read from `clock`.
    pub async fn build_with_clock(
        loaded: LoadedRuntimeConfig<RuntimeConfig>,
        writer: Option<AuditWriter>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, RuntimeError> {
        let posture = loaded.posture.posture();
        let config = loaded.config;
        let secrets = config
            .secret_providers
            .resolver(loaded.development.as_ref())
            .map_err(|error| {
                RuntimeError::Secret(describe_secret_failure(
                    "secretProviders",
                    "secret providers",
                    &error,
                ))
            })?;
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
        let service_tokens = crate::service_tokens::ServiceTokens::load(&config, &secrets, peer)?;
        let (ended, revoker) = revoker::channel(revoker::QUEUE_CAPACITY);
        let issuer =
            Arc::new(HttpIssuer::new(&config, &secrets, peer)?.with_ended_sessions(ended.clone()));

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
                // The same destination and posture, opened again after the
                // writer stops.
                let reopen: OpenWriter = Arc::new(move || {
                    let destination = destination.clone();
                    Box::pin(AuditWriter::open(destination, posture))
                });
                (writer, Some(reopen))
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
        let store = Arc::new(
            Store::new(
                clock,
                config.session.sessions(),
                config.session.pending_sign_ins(),
            )
            .with_review_audience(config.review_audience())
            .with_idle_lifetime(Duration::from_secs(config.session.idle_lifetime_seconds()))
            .with_ended_sessions(ended),
        );
        let reaper = store.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(REAP_INTERVAL);
            loop {
                ticker.tick().await;
                reaper.reap();
            }
        });
        let checker = Checker::new(config.clone(), store.clone(), issuer.clone())
            .with_service_tokens(service_tokens)
            .with_journal(journal.clone());
        let sender = source_pair_sender(&config, &secrets, &checker, posture)?
            .map(|sender| sender_router(sender).layer(posture_mark(posture)));
        // Both doors answer Envoy's HTTP check client, which drops a 5xx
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
        let calls = checker.live_calls();
        let app = Arc::new(App {
            global_sign_in: limiter(config.rate_limits.global_sign_in)?,
            per_person: limiter(config.rate_limits.per_person)?,
            config,
            store: store.clone(),
            grants: issuer,
            journal,
        });
        Ok(Self {
            public: public::router(app).layer(posture_mark(posture)),
            check: check_router(checker)
                .layer(map_response(carry_server_error))
                .layer(posture_mark(posture)),
            sender,
            pass,
            review,
            machine,
            store,
            calls,
        })
    }
}

/// The sender for the file's source pair, sharing the check's renewal, with
/// the peer's roots read from `caBundleRef`. `None` without a source pair.
fn source_pair_sender<G: crate::grants::Grants>(
    config: &Arc<RuntimeConfig>,
    secrets: &registry_platform_config::SecretResolver,
    checker: &Checker<G>,
    posture: registry_platform_posture::Posture,
) -> Result<Option<Sender<G>>, RuntimeError> {
    let bundle = match config
        .source_pair()
        .and_then(|(_, pair)| pair.ca_bundle_ref.as_ref())
    {
        Some(reference) => {
            let reference = reference.as_str();
            let secret = secrets.resolve(reference).map_err(|error| {
                RuntimeError::Secret(describe_secret_failure(
                    "modules.sourcePair.caBundleRef",
                    reference,
                    &error,
                ))
            })?;
            Some(Zeroizing::new(secret.expose_secret().to_vec()))
        }
        None => None,
    };
    Sender::new(
        config.clone(),
        checker.clone(),
        PeerPolicy::from_posture(posture),
        bundle.as_deref().map(Vec::as_slice),
    )
    .map_err(|error| RuntimeError::Sender(error.to_string()))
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
/// `sender` is the sender listener, required when the service has a sender
/// router and refused otherwise. The pass and review routers likewise
/// require their respective listeners.
pub async fn serve(
    public: tokio::net::TcpListener,
    check: tokio::net::TcpListener,
    sender: Option<tokio::net::TcpListener>,
    pass: Option<tokio::net::TcpListener>,
    review: Option<tokio::net::TcpListener>,
    machine: Option<tokio::net::TcpListener>,
    service: Service,
) -> std::io::Result<()> {
    let sender = match (sender, service.sender) {
        (Some(listener), Some(router)) => Some((listener, router)),
        (None, None) => None,
        _ => {
            return Err(std::io::Error::other(
                "the sender listener and the source pair must be configured together",
            ));
        }
    };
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
    let (public_result, check_result, sender_result, pass_result, review_result, machine_result) = tokio::join!(
        serve_until(public, service.public, until(stopped.clone())),
        serve_until(check, service.check, until(stopped.clone())),
        optional(sender),
        optional(pass),
        optional(review),
        optional(machine),
    );
    service.calls.end_all(CALL_ENDS_GRACE).await;
    public_result?;
    check_result?;
    sender_result?;
    pass_result?;
    review_result?;
    machine_result?;
    match fault.try_recv() {
        Ok(error) => Err(error),
        Err(_) => Ok(()),
    }
}

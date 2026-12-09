// SPDX-License-Identifier: Apache-2.0

//! Assembling the service from a loaded runtime file, and serving its
//! public and private check listeners.

use std::sync::Arc;
use std::time::Duration;

use axum::middleware::map_response;
use axum::Router;
use registry_platform_audit::{AuditDestination, AuditProfile, AuditWriter};
use registry_platform_config::LoadedRuntimeConfig;
use registry_platform_httpsec::posture_mark;
use registry_platform_httputil::PeerPolicy;
use registry_platform_posture::Posture;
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
        let (issuer, sign_in_keys) = HttpIssuer::new(&config, &secrets, peer)?;
        let service_tokens =
            crate::service_tokens::ServiceTokens::load(&config, &secrets, peer, &sign_in_keys)?;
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
        let store = Arc::new(
            Store::new(
                clock,
                config.session.sessions(),
                config.session.pending_sign_ins(),
            )
            .with_review_audience(config.review_audience())
            .with_idle_lifetime(Duration::from_secs(config.session.idle_lifetime_seconds()))
            .with_ended_sessions(ended)
            .with_expiry_journal(journal.clone()),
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
        let app = Arc::new(App {
            global_sign_in: Arc::new(limiter(config.rate_limits.global_sign_in)?),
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
            pass,
            review,
            machine,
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
    let (public_result, check_result, pass_result, review_result, machine_result) = tokio::join!(
        serve_until(public, service.public, until(stopped.clone())),
        serve_until(check, service.check, until(stopped.clone())),
        optional(pass),
        optional(review),
        optional(machine),
    );
    service.calls.end_all(CALL_ENDS_GRACE).await;
    public_result?;
    check_result?;
    pass_result?;
    review_result?;
    machine_result?;
    match fault.try_recv() {
        Ok(error) => Err(error),
        Err(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};
    use std::sync::mpsc;
    use std::thread::{self, ThreadId};

    use super::*;
    use crate::clock::ManualClock;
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
        let original = tokio::time::timeout(Duration::from_secs(2), observed.recv())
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
        tokio::time::timeout(Duration::from_secs(2), async {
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
}

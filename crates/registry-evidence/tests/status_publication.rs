// SPDX-License-Identifier: Apache-2.0

//! The status list publisher over a real ledger: allocated entries and a
//! transition reach the signed list a relying party reads with the
//! verifier's status check; a ledger outage keeps the last token served until
//! its `exp` and then nothing; the staleness clock caps `exp`. The published
//! token and every log line written meanwhile carry no selector value,
//! pseudonym, record identifier or holder key thumbprint.

mod status_support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{DateTime, TimeDelta, Utc};
use registry_evidence::signing::EvidenceSigner;
use registry_evidence::status::{
    CredentialMembers, EntryStatus, Provenance, PublicationSettings, ReservedPool, ServedList,
    StatusListPublisher, StatusReference, TransitionOutcome, TransitionRequest,
};
use registry_evidence_verifier::status_list::{
    check_status, StatusOutcome, StatusPolicy, StatusReference as VerifierReference,
    StatusUnavailable,
};
use registry_platform_crypto::{LocalJwkSigner, PrivateJwk, SigningProvider};
use status_support::{
    allocate_for, extract_read, http_read, inspector, ledger, now, reason, subject, text,
    thumbprint, TestLedger, MAPPING_BLOCK, PUBLIC_ORIGIN,
};

const SELECTOR_CANARY: &str = "canary-selector-7d21a4f0";
const RECORD_CANARY: &str = "canary-record-5e90c3b8";
const THUMBPRINT_BYTE: u8 = 0xd7;
const SIGNING_KEY: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo"}"#;

const INTERVAL: Duration = Duration::from_secs(300);
const LIFETIME: Duration = Duration::from_secs(86_400);
const BOUND_HOURS: i64 = 36;

fn local_provider() -> LocalJwkSigner {
    LocalJwkSigner::new(PrivateJwk::parse(SIGNING_KEY).unwrap()).unwrap()
}

async fn signer() -> EvidenceSigner {
    let provider: Arc<dyn SigningProvider> = Arc::new(local_provider());
    let key_id = provider.key_id().to_owned();
    EvidenceSigner::initialize(provider, &key_id).await.unwrap()
}

fn publisher_with(
    test: &TestLedger,
    pool: ReservedPool,
    publication_interval: Duration,
    list_lifetime: Duration,
) -> StatusListPublisher {
    let ledger = status_support::ledger_on(&test.schema, status_support::pseudonym_keys());
    StatusListPublisher::new(
        Arc::new(ledger),
        pool,
        PublicationSettings {
            issuer: PUBLIC_ORIGIN.to_owned(),
            publication_interval,
            list_lifetime,
            staleness_bound: Duration::from_secs(36 * 3600),
        },
    )
}

/// A publisher over the test ledger's schema and reserved pool.
fn publisher(test: &TestLedger) -> StatusListPublisher {
    publisher_with(test, test.reserved.clone(), INTERVAL, LIFETIME)
}

fn token(
    publisher: &StatusListPublisher,
    reference: &StatusReference,
    at: DateTime<Utc>,
) -> String {
    match publisher.served(reference.list_id(), at) {
        ServedList::Token { token, .. } => String::from_utf8(token.to_vec()).unwrap(),
        other => panic!("a token is served, not {other:?}"),
    }
}

fn read(
    token: &str,
    signer: &EvidenceSigner,
    reference: &StatusReference,
    at: DateTime<Utc>,
) -> StatusOutcome {
    check_status(
        &VerifierReference::new(reference.uri(), u64::from(reference.idx())).unwrap(),
        token.as_bytes(),
        &[signer.public_jwk()],
        at,
        &StatusPolicy::default(),
    )
}

fn exp_of(token: &str) -> i64 {
    let payload = token.split('.').nth(1).unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    claims["exp"].as_i64().unwrap()
}

async fn suspend(test: &TestLedger, reference: &StatusReference) {
    let outcome = test
        .ledger
        .apply_transition(
            &test.reserved,
            &TransitionRequest {
                entry: reference.entry().clone(),
                to: EntryStatus::Suspended,
                reason: reason("test-category"),
                provenance: Provenance::Operator {
                    principals: vec![text("operator-a")],
                    case_reference: text(RECORD_CANARY),
                },
                source_time: None,
            },
        )
        .await
        .expect("the transition applies");
    assert!(
        matches!(outcome, TransitionOutcome::Applied { .. }),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn a_runtime_login_apart_from_the_migration_login_issues_and_publishes() {
    let (test, runtime_role) = status_support::split_login_ledger().await;
    let issued = allocate_for(
        &test,
        &subject("person-one"),
        http_read(now()),
        CredentialMembers::Unbound { count: 2 },
    )
    .await;
    suspend(&test, &issued[1]).await;
    let publisher = publisher(&test);
    let signer = signer().await;

    let at = now();
    let report = publisher.publish_all(&signer, at).await.unwrap();

    assert_eq!(report.published, 1, "{report:?}");
    let served = token(&publisher, &issued[0], at);
    assert_eq!(read(&served, &signer, &issued[0], at), StatusOutcome::Valid);
    assert_eq!(
        read(&served, &signer, &issued[1], at),
        StatusOutcome::Suspended
    );
    // The runtime login can never remove an issued entry.
    let client = inspector().await;
    client
        .batch_execute(&format!("SET ROLE \"{runtime_role}\""))
        .await
        .unwrap();
    let refused = client
        .execute(&format!("DELETE FROM \"{}\".allocations", test.schema), &[])
        .await
        .unwrap_err();
    assert_eq!(
        refused.code(),
        Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE)
    );
}

/// Captures every log line written on this thread while the guard lives.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for Captured {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

fn canary_forms(test: &TestLedger) -> Vec<(String, String)> {
    let mut forms = vec![
        ("selector value".to_owned(), SELECTOR_CANARY.to_owned()),
        ("record id".to_owned(), RECORD_CANARY.to_owned()),
        (
            "selector (base64url)".to_owned(),
            URL_SAFE_NO_PAD.encode(SELECTOR_CANARY),
        ),
        (
            "thumbprint (base64url)".to_owned(),
            URL_SAFE_NO_PAD.encode([THUMBPRINT_BYTE; 32]),
        ),
        (
            "thumbprint (base64)".to_owned(),
            STANDARD.encode([THUMBPRINT_BYTE; 32]),
        ),
    ];
    let pseudonym = status_support::pseudonym_keys()
        .pseudonym(&subject(SELECTOR_CANARY))
        .unwrap();
    forms.push((
        "pseudonym (base64url)".to_owned(),
        URL_SAFE_NO_PAD.encode(pseudonym.as_bytes()),
    ));
    forms.push((
        "pseudonym (hex)".to_owned(),
        pseudonym.as_bytes()[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    ));
    forms.push(("schema".to_owned(), test.schema.clone()));
    forms
}

#[tokio::test]
async fn a_transition_reaches_the_published_list_a_relying_party_reads() {
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(captured.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let test = ledger().await;
    let holder = [thumbprint(THUMBPRINT_BYTE)];
    let bound = allocate_for(
        &test,
        &subject(SELECTOR_CANARY),
        http_read(now()),
        CredentialMembers::HolderBound(&holder),
    )
    .await;
    let unbound = allocate_for(
        &test,
        &subject(SELECTOR_CANARY),
        http_read(now()),
        CredentialMembers::Unbound { count: 2 },
    )
    .await;
    let publisher = publisher(&test);
    let signer = signer().await;

    let first = now();
    let report = publisher.publish_all(&signer, first).await.unwrap();
    assert_eq!(report.published, 1, "{report:?}");
    let before = token(&publisher, &bound[0], first);
    for reference in bound.iter().chain(&unbound) {
        assert_eq!(
            read(&before, &signer, reference, first),
            StatusOutcome::Valid
        );
    }

    suspend(&test, &unbound[1]).await;
    let second = first + TimeDelta::seconds(1);
    publisher.publish_all(&signer, second).await.unwrap();
    let after = token(&publisher, &bound[0], second);
    assert_eq!(
        read(&after, &signer, &unbound[1], second),
        StatusOutcome::Suspended
    );
    assert_eq!(
        read(&after, &signer, &unbound[0], second),
        StatusOutcome::Valid
    );
    assert_eq!(
        read(&after, &signer, &bound[0], second),
        StatusOutcome::Valid
    );

    let published = String::from_utf8(
        URL_SAFE_NO_PAD
            .decode(after.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    drop(_guard);
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    for (name, form) in canary_forms(&test) {
        for (place, text) in [
            ("token", after.as_str()),
            ("claims", &published),
            ("logs", &logs),
        ] {
            assert!(!text.contains(&form), "the {place} carry the {name}");
        }
    }
}

#[tokio::test]
async fn a_ledger_outage_serves_the_last_token_until_its_exp_then_nothing() {
    let test = ledger().await;
    let references = allocate_for(
        &test,
        &subject("person-outage"),
        http_read(now()),
        CredentialMembers::Unbound { count: 1 },
    )
    .await;
    let publisher = publisher(&test);
    let signer = signer().await;
    let first = now();
    publisher.publish_all(&signer, first).await.unwrap();
    let before = token(&publisher, &references[0], first);

    let client = inspector().await;
    client
        .batch_execute(&format!(
            "ALTER TABLE \"{}\".lists RENAME TO lists_unavailable",
            test.schema
        ))
        .await
        .unwrap();

    let during = first + TimeDelta::seconds(600);
    assert!(publisher.publish_all(&signer, during).await.is_err());
    assert_eq!(token(&publisher, &references[0], during), before);
    assert_eq!(
        read(&before, &signer, &references[0], during),
        StatusOutcome::Valid
    );

    let expiry = DateTime::from_timestamp(exp_of(&before), 0).unwrap();
    assert!(publisher.publish_all(&signer, expiry).await.is_err());
    assert_eq!(
        publisher.served(references[0].list_id(), expiry),
        ServedList::Unavailable
    );
    assert_eq!(
        read(&before, &signer, &references[0], expiry),
        StatusOutcome::Unavailable(StatusUnavailable::Expired)
    );

    // Restoring the ledger lets the publication loop recover with a fresh token.
    client
        .batch_execute(&format!(
            "ALTER TABLE \"{}\".lists_unavailable RENAME TO lists",
            test.schema
        ))
        .await
        .unwrap();
    suspend(&test, &references[0]).await;
    let publisher = Arc::new(publisher);
    let signer = Arc::new(signer);
    let (stop, shutdown) = tokio::sync::oneshot::channel::<()>();
    let run_pub = publisher.clone();
    let run_signer = signer.clone();
    let task = tokio::spawn(async move {
        run_pub
            .run(&run_signer, async move {
                let _ = shutdown.await;
            })
            .await;
    });
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let check_at = Utc::now();
            if let ServedList::Token { token, .. } =
                publisher.served(references[0].list_id(), check_at)
            {
                if let Ok(text) = std::str::from_utf8(&token) {
                    if text != before
                        && read(text, &signer, &references[0], check_at) == StatusOutcome::Suspended
                    {
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("publication loop recovered after ledger outage");
    let _ = stop.send(());
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .expect("publication loop shut down")
        .unwrap();
    let check_at = Utc::now();
    let recovered = token(&publisher, &references[0], check_at);
    assert!(exp_of(&recovered) > check_at.timestamp());
    assert_eq!(
        read(&recovered, &signer, &references[0], check_at),
        StatusOutcome::Suspended
    );
}

#[tokio::test]
async fn the_staleness_clock_caps_exp_and_stops_publication_once_the_bound_passes() {
    let test = ledger().await;
    let references = allocate_for(
        &test,
        &subject("person-staleness"),
        extract_read(now() - TimeDelta::hours(1), now()),
        CredentialMembers::Unbound { count: 1 },
    )
    .await;
    let publisher = publisher(&test);
    let signer = signer().await;
    let run = now();

    let observed = run - TimeDelta::hours(30);
    test.ledger
        .advance_staleness_clock(&test.reserved, MAPPING_BLOCK, observed, run)
        .await
        .unwrap();
    publisher.publish_all(&signer, run).await.unwrap();
    let capped = token(&publisher, &references[0], run);
    assert_eq!(exp_of(&capped), observed.timestamp() + BOUND_HOURS * 3600);
    assert!(!publisher.is_stale(run));
    assert_eq!(publisher.observation_age_seconds(run), Some(30 * 3600));

    let older = run - TimeDelta::hours(40);
    test.ledger
        .advance_staleness_clock(&test.reserved, MAPPING_BLOCK, older, run)
        .await
        .unwrap();
    let report = publisher.publish_all(&signer, run).await.unwrap();
    assert_eq!((report.published, report.stale), (0, 1), "{report:?}");
    assert!(publisher.is_stale(run));
    assert_eq!(
        token(&publisher, &references[0], run),
        capped,
        "the earlier token stays until its own exp"
    );
}

#[tokio::test]
async fn a_mapping_whose_reconciliation_never_runs_goes_stale_after_the_bound() {
    let test = ledger().await;
    let references = allocate_for(
        &test,
        &subject("person-never-reconciled"),
        http_read(now()),
        CredentialMembers::Unbound { count: 1 },
    )
    .await;
    let publisher = publisher(&test);
    let signer = signer().await;

    // Registering a mapping version that declares source changes starts
    // that mapping's clock, though no reconciliation run ever moves it.
    let registered = now();
    test.ledger
        .register_mapping_version(
            &test.reserved,
            status_support::mapping_version(1),
            &[MAPPING_BLOCK],
        )
        .await
        .unwrap();
    let started = test
        .ledger
        .oldest_source_observation(&test.reserved)
        .await
        .unwrap()
        .expect("registration starts the clock")
        .instant();
    assert!((started - registered).num_seconds().abs() <= 5);

    // A later registration does not restart it.
    test.ledger
        .register_mapping_version(
            &test.reserved,
            status_support::mapping_version(1),
            &[MAPPING_BLOCK],
        )
        .await
        .unwrap();
    assert_eq!(
        test.ledger
            .oldest_source_observation(&test.reserved)
            .await
            .unwrap()
            .unwrap()
            .instant(),
        started
    );

    // Within the bound, a list signed once the list lifetime would outrun
    // the bound is capped at registration plus the bound.
    let later = registered + TimeDelta::hours(20);
    publisher.publish_all(&signer, later).await.unwrap();
    assert_eq!(
        exp_of(&token(&publisher, &references[0], later)),
        started.timestamp() + BOUND_HOURS * 3600,
        "exp is capped by the registration's clock"
    );
    assert!(!publisher.is_stale(later));
    let past_bound = started + TimeDelta::hours(BOUND_HOURS) + TimeDelta::seconds(1);
    let report = publisher.publish_all(&signer, past_bound).await.unwrap();
    assert_eq!((report.published, report.stale), (0, 1), "{report:?}");
    assert!(publisher.is_stale(past_bound));
    assert!(publisher.observation_age_seconds(past_bound).unwrap() >= 36 * 3600);
}

#[tokio::test]
async fn a_registration_without_source_changes_starts_no_clock() {
    let test = ledger().await;
    test.ledger
        .register_mapping_version(&test.reserved, status_support::mapping_version(1), &[])
        .await
        .unwrap();
    assert_eq!(
        test.ledger
            .oldest_source_observation(&test.reserved)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn a_current_registration_stops_the_clock_of_a_mapping_that_no_longer_declares_source_changes(
) {
    let test = ledger().await;
    let register = |version, blocks: &'static [&'static str]| {
        let test = &test;
        async move {
            test.ledger
                .register_mapping_version(
                    &test.reserved,
                    status_support::mapping_version(version),
                    blocks,
                )
                .await
                .unwrap();
        }
    };
    let clock = || async {
        test.ledger
            .oldest_source_observation(&test.reserved)
            .await
            .unwrap()
    };

    register(1, &[MAPPING_BLOCK]).await;
    assert!(clock().await.is_some());

    // A process on a superseded mapping version leaves the clocks alone.
    register(2, &[MAPPING_BLOCK]).await;
    register(1, &[]).await;
    assert!(
        clock().await.is_some(),
        "a superseded registration stopped a clock"
    );

    // The current mapping no longer declares source changes: no cap.
    register(2, &[]).await;
    assert_eq!(clock().await, None);
}

mod periodic_publication {
    use super::*;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Poll;

    use registry_evidence::status::PublicationReport;
    use registry_platform_crypto::{KeyReadiness, PublicJwk, SigningAlgorithm, SigningError};
    use tokio::sync::{oneshot, Notify};
    use tokio::time::{advance, Instant};

    const BARRIER_TIMEOUT: Duration = Duration::from_secs(10);

    enum SignAction {
        Delay(Duration),
        Hold(Arc<Notify>),
        Fail,
    }

    struct InFlightGuard<'a>(&'a AtomicUsize, &'a Notify);

    impl Drop for InFlightGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
            self.1.notify_waiters();
        }
    }

    /// Race a future against a real-clock deadline without polling a completed
    /// `JoinHandle` twice.
    async fn race_wall<F: Future>(limit: Duration, fut: F) -> Option<F::Output> {
        let (release, rx) = std::sync::mpsc::channel::<()>();
        let mut timer = tokio::task::spawn_blocking(move || rx.recv_timeout(limit));
        tokio::pin!(fut);
        let result = tokio::select! {
            biased;
            output = &mut fut => Some(output),
            _ = &mut timer => None,
        };
        if result.is_some() {
            let _ = release.send(());
            let _ = timer.await;
        }
        result
    }

    struct TestSigner {
        delegate: LocalJwkSigner,
        armed: AtomicBool,
        calls: AtomicUsize,
        delays_started: AtomicUsize,
        signed: AtomicUsize,
        failed: AtomicUsize,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
        shutdown_polls: Arc<AtomicUsize>,
        polls_at_last_event: AtomicUsize,
        progress: Arc<Notify>,
        plan: Mutex<(VecDeque<SignAction>, Duration)>,
    }

    impl TestSigner {
        async fn new(
            actions: impl IntoIterator<Item = SignAction>,
            default_delay: Duration,
        ) -> (Arc<Self>, Arc<EvidenceSigner>) {
            let provider = Arc::new(Self {
                delegate: local_provider(),
                armed: AtomicBool::new(false),
                calls: AtomicUsize::new(0),
                delays_started: AtomicUsize::new(0),
                signed: AtomicUsize::new(0),
                failed: AtomicUsize::new(0),
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
                shutdown_polls: Arc::new(AtomicUsize::new(0)),
                polls_at_last_event: AtomicUsize::new(0),
                progress: Arc::new(Notify::new()),
                plan: Mutex::new((actions.into_iter().collect(), default_delay)),
            });
            let signer = EvidenceSigner::initialize(provider.clone(), provider.key_id())
                .await
                .unwrap();
            provider.armed.store(true, Ordering::SeqCst);
            (provider, Arc::new(signer))
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn delays_started(&self) -> usize {
            self.delays_started.load(Ordering::SeqCst)
        }

        fn signed(&self) -> usize {
            self.signed.load(Ordering::SeqCst)
        }

        fn failed(&self) -> usize {
            self.failed.load(Ordering::SeqCst)
        }

        fn in_flight(&self) -> usize {
            self.in_flight.load(Ordering::SeqCst)
        }

        fn max_in_flight(&self) -> usize {
            self.max_in_flight.load(Ordering::SeqCst)
        }

        fn shutdown_polls(&self) -> usize {
            self.shutdown_polls.load(Ordering::SeqCst)
        }

        fn polls_at_last_event(&self) -> usize {
            self.polls_at_last_event.load(Ordering::SeqCst)
        }

        fn push_action(&self, action: SignAction) {
            self.plan.lock().unwrap().0.push_back(action);
        }

        fn set_default_delay(&self, delay: Duration) {
            self.plan.lock().unwrap().1 = delay;
        }

        async fn wait_for(&self, condition: impl Fn(&Self) -> bool) {
            loop {
                let notified = self.progress.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if condition(self) {
                    return;
                }
                notified.await;
            }
        }

        async fn wait_bounded(&self, label: &str, condition: impl Fn(&Self) -> bool) {
            race_wall(BARRIER_TIMEOUT, self.wait_for(condition))
                .await
                .unwrap_or_else(|| panic!("signer barrier timed out: {label}"));
        }
    }

    #[async_trait::async_trait]
    impl SigningProvider for TestSigner {
        fn algorithm(&self) -> SigningAlgorithm {
            self.delegate.algorithm()
        }

        fn key_id(&self) -> &str {
            self.delegate.key_id()
        }

        fn public_jwk(&self) -> PublicJwk {
            self.delegate.public_jwk()
        }

        fn readiness(&self) -> KeyReadiness {
            self.delegate.readiness()
        }

        async fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SigningError> {
            if !self.armed.load(Ordering::SeqCst) {
                return self.delegate.sign(payload).await;
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            let current = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            let _guard = InFlightGuard(&self.in_flight, &self.progress);
            self.max_in_flight.fetch_max(current, Ordering::SeqCst);
            self.progress.notify_waiters();
            let action = {
                let mut plan = self.plan.lock().unwrap();
                plan.0.pop_front().unwrap_or(SignAction::Delay(plan.1))
            };
            match action {
                SignAction::Delay(delay) if !delay.is_zero() => {
                    let sleep = tokio::time::sleep(delay);
                    tokio::pin!(sleep);
                    // Register the deadline on the paused clock before
                    // announcing that this signing delay has started.
                    let completed =
                        std::future::poll_fn(|cx| Poll::Ready(sleep.as_mut().poll(cx).is_ready()))
                            .await;
                    self.delays_started.fetch_add(1, Ordering::SeqCst);
                    self.progress.notify_waiters();
                    if !completed {
                        sleep.await;
                    }
                }
                SignAction::Delay(_) => {}
                SignAction::Hold(gate) => gate.notified().await,
                SignAction::Fail => {
                    self.polls_at_last_event
                        .store(self.shutdown_polls(), Ordering::SeqCst);
                    self.failed.fetch_add(1, Ordering::SeqCst);
                    self.progress.notify_waiters();
                    return Err(SigningError::MissingKeyId);
                }
            }
            let signature = self.delegate.sign(payload).await?;
            self.polls_at_last_event
                .store(self.shutdown_polls(), Ordering::SeqCst);
            self.signed.fetch_add(1, Ordering::SeqCst);
            self.progress.notify_waiters();
            Ok(signature)
        }
    }

    struct RunningPublisher {
        publisher: Arc<StatusListPublisher>,
        signer: Arc<EvidenceSigner>,
        provider: Arc<TestSigner>,
        stop: Option<oneshot::Sender<()>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl RunningPublisher {
        fn start(
            test: &TestLedger,
            interval: Duration,
            lifetime: Duration,
            provider: Arc<TestSigner>,
            signer: Arc<EvidenceSigner>,
        ) -> Self {
            let publisher = Arc::new(publisher_with(
                test,
                ReservedPool::new(status_support::pool(4, None)),
                interval,
                lifetime,
            ));
            Self::from_parts(publisher, provider, signer)
        }

        fn from_parts(
            publisher: Arc<StatusListPublisher>,
            provider: Arc<TestSigner>,
            signer: Arc<EvidenceSigner>,
        ) -> Self {
            let (stop, mut shutdown) = oneshot::channel();
            let run_publisher = publisher.clone();
            let run_signer = signer.clone();
            let polls = provider.shutdown_polls.clone();
            let progress = provider.progress.clone();
            let task = tokio::spawn(async move {
                let shutdown_fut = std::future::poll_fn(move |cx| {
                    polls.fetch_add(1, Ordering::SeqCst);
                    progress.notify_waiters();
                    match Pin::new(&mut shutdown).poll(cx) {
                        Poll::Ready(_) => Poll::Ready(()),
                        Poll::Pending => Poll::Pending,
                    }
                });
                run_publisher.run(&run_signer, shutdown_fut).await;
            });
            Self {
                publisher,
                signer,
                provider,
                stop: Some(stop),
                task,
            }
        }

        fn pair(&self, first: &StatusReference, second: &StatusReference) -> [StatusOutcome; 2] {
            verify_pair(&self.publisher, &self.signer, first, second, Utc::now())
        }

        fn triple(
            &self,
            first: &StatusReference,
            second: &StatusReference,
            third: &StatusReference,
        ) -> [StatusOutcome; 3] {
            let at = Utc::now();
            let current = token(&self.publisher, first, at);
            [first, second, third].map(|entry| read(&current, &self.signer, entry, at))
        }

        async fn wait_calls(&self, expected: usize) {
            self.provider
                .wait_bounded("calls", |p| p.calls() >= expected)
                .await;
        }

        async fn wait_delays(&self, expected: usize) {
            self.provider
                .wait_bounded("delays", |p| p.delays_started() >= expected)
                .await;
        }

        async fn wait_settled(&self, expected: usize) {
            self.provider
                .wait_bounded("settled", |p| {
                    p.signed() >= expected && p.shutdown_polls() > p.polls_at_last_event()
                })
                .await;
        }

        async fn wait_idle(&self, expected: usize) {
            self.provider
                .wait_bounded("idle", |p| {
                    p.signed() >= expected
                        && p.in_flight() == 0
                        && p.shutdown_polls() > p.polls_at_last_event()
                })
                .await;
        }

        async fn wait_failed_settled(&self, expected: usize) {
            self.provider
                .wait_bounded("failed", |p| {
                    p.failed() >= expected && p.shutdown_polls() > p.polls_at_last_event()
                })
                .await;
        }

        async fn stop(mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            (&mut self.task).await.unwrap();
            assert_eq!(
                self.provider.in_flight(),
                0,
                "in-flight signing survived shutdown"
            );
        }
    }

    impl Drop for RunningPublisher {
        fn drop(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            self.task.abort();
        }
    }

    async fn run_paused<F, T>(body: F) -> T
    where
        F: Future<Output = T>,
    {
        tokio::time::pause();
        let (ready, started) = oneshot::channel();
        let (release, blocker) = std::sync::mpsc::channel::<()>();
        let mut watchdog = tokio::task::spawn_blocking(move || {
            ready.send(()).unwrap();
            blocker.recv_timeout(Duration::from_secs(30))
        });
        started.await.unwrap();
        let outcome = tokio::select! {
            biased;
            _ = &mut watchdog => panic!("publication fixture wall timeout"),
            value = body => value,
        };
        let _ = release.send(());
        watchdog.await.unwrap().unwrap();
        outcome
    }

    async fn allocate_entries(
        writer: &TestLedger,
        label: &str,
        count: usize,
    ) -> Vec<StatusReference> {
        let entries = allocate_for(
            writer,
            &subject(label),
            http_read(now()),
            CredentialMembers::Unbound { count },
        )
        .await;
        assert_eq!(entries.len(), count);
        assert!(entries
            .windows(2)
            .all(|pair| pair[0].list_id() == pair[1].list_id() && pair[0].idx() != pair[1].idx()));
        entries
    }

    async fn allocate_pair(writer: &TestLedger, label: &str) -> (StatusReference, StatusReference) {
        let mut entries = allocate_entries(writer, label, 2).await;
        let second = entries.pop().unwrap();
        let first = entries.pop().unwrap();
        (first, second)
    }

    fn verify_pair(
        publisher: &StatusListPublisher,
        signer: &EvidenceSigner,
        first: &StatusReference,
        second: &StatusReference,
        at: DateTime<Utc>,
    ) -> [StatusOutcome; 2] {
        let current = token(publisher, first, at);
        [first, second].map(|entry| read(&current, signer, entry, at))
    }

    fn iat_exp_of(token: &str) -> (i64, i64) {
        let payload = token.split('.').nth(1).unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
        (
            claims["iat"].as_i64().unwrap(),
            claims["exp"].as_i64().unwrap(),
        )
    }

    async fn run_precommit_burst_case(slow_startup: bool) {
        let interval = Duration::from_secs(60);
        let lifetime = Duration::from_secs(600);
        let slow = Duration::from_secs(32);
        let writer = ledger().await;
        let label = if slow_startup {
            "periodic-slow-startup-burst"
        } else {
            "periodic-double-wake-burst"
        };
        let (target, neighbor) = allocate_pair(&writer, label).await;
        let initial_delay = if slow_startup { slow } else { Duration::ZERO };
        let (reader_provider, reader_signer) = TestSigner::new([], initial_delay).await;
        let (local_provider_state, local_signer) = TestSigner::new([], initial_delay).await;

        run_paused(async {
            let reader = RunningPublisher::start(
                &writer,
                interval,
                lifetime,
                reader_provider,
                reader_signer,
            );
            let local = RunningPublisher::start(
                &writer,
                interval,
                lifetime,
                local_provider_state,
                local_signer,
            );

            if slow_startup {
                reader.wait_delays(1).await;
                local.wait_delays(1).await;
            } else {
                reader.wait_settled(1).await;
                local.wait_settled(1).await;
                assert_eq!(
                    reader.pair(&target, &neighbor),
                    [StatusOutcome::Valid, StatusOutcome::Valid]
                );
                assert_eq!(
                    local.pair(&target, &neighbor),
                    [StatusOutcome::Valid, StatusOutcome::Valid]
                );
                reader.provider.set_default_delay(slow);
                local.provider.set_default_delay(slow);
                reader.publisher.notify_changed();
                local.publisher.notify_changed();
                reader.wait_delays(1).await;
                local.wait_delays(1).await;
            }

            // Wake 2 at t=1 tries to steal periodic capacity pre-commit.
            advance(Duration::from_secs(1)).await;
            reader.publisher.notify_changed();
            local.publisher.notify_changed();
            if slow_startup {
                reader.wait_delays(2).await;
                local.wait_delays(2).await;
            }

            // Separate writer commits suspension at t=2; notify only local.
            advance(Duration::from_secs(1)).await;
            let committed = Instant::now();
            suspend(&writer, &target).await;
            local.publisher.notify_changed();
            local.publisher.notify_changed();

            // t=21 (past t=20 cadence boundary): dedicated periodic pass starts
            // post-commit on both readers and registers its 32s signing timer.
            let post_commit_delay = if slow_startup { 3 } else { 2 };
            advance(Duration::from_secs(19)).await;
            reader.wait_delays(post_commit_delay).await;
            local.wait_delays(post_commit_delay).await;

            // t=34 (past both t=32 and t=33 pre-commit signing deadlines):
            // pre-commit passes finish; sustained wake on local.
            advance(Duration::from_secs(13)).await;
            reader.wait_settled(2).await;
            local.wait_settled(2).await;
            local.publisher.notify_changed();

            // t=55 (past t=21+32=53s): post-commit periodic pass finishes and
            // swaps [Suspended, Valid] on both readers before advancing to t=62.
            advance(Duration::from_secs(21)).await;
            reader.wait_settled(3).await;
            local.wait_settled(3).await;

            // t=62: exact 60s deadline after t=2 commit (19 + 13 + 21 + 7 = 60s).
            advance(Duration::from_secs(7)).await;
            assert_eq!(Instant::now() - committed, interval);
            assert_eq!(
                local.pair(&target, &neighbor),
                [StatusOutcome::Suspended, StatusOutcome::Valid],
                "notified reader missed 60s interval (slow_startup={slow_startup})"
            );
            assert_eq!(
                reader.pair(&target, &neighbor),
                [StatusOutcome::Suspended, StatusOutcome::Valid],
                "independent reader missed 60s interval (slow_startup={slow_startup})"
            );
            assert!(reader.provider.max_in_flight() <= 3);
            assert!(local.provider.max_in_flight() <= 3);
            reader.stop().await;
            local.stop().await;
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn slow_signing_double_wake_meets_interval_for_both_readers() {
        run_precommit_burst_case(false).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn slow_startup_and_burst_meet_interval_for_both_readers() {
        run_precommit_burst_case(true).await;
    }

    #[tokio::test]
    async fn crossed_list_order_keeps_fresher_snapshot_and_discards_stale_overwrite() {
        let writer =
            status_support::small_list_ledger(4, Duration::from_secs(30 * 24 * 60 * 60)).await;
        let pair_a = allocate_pair(&writer, "crossed-list-a").await;
        let pair_b = allocate_pair(&writer, "crossed-list-b").await;
        let ids = writer
            .ledger
            .status_list_ids(&writer.reserved)
            .await
            .unwrap();
        assert_eq!(ids.len(), 2);
        let ((first_target, first_neighbor), (second_target, second_neighbor)) =
            if pair_a.0.list_id() == &ids[0] {
                (pair_a, pair_b)
            } else {
                assert_eq!(pair_b.0.list_id(), &ids[0]);
                (pair_b, pair_a)
            };
        assert_eq!(second_target.list_id(), &ids[1]);

        let hold_pass1_first = Arc::new(Notify::new());
        let (provider, signer) =
            TestSigner::new([SignAction::Hold(hold_pass1_first.clone())], Duration::ZERO).await;
        let pub_handle = Arc::new(publisher_with(
            &writer,
            ReservedPool::new(status_support::pool(4, None)),
            Duration::from_secs(60),
            Duration::from_secs(600),
        ));
        let t1 = now();
        let t2 = t1 + TimeDelta::seconds(20);

        let pass1_pub = pub_handle.clone();
        let pass1_signer = signer.clone();
        let pass1 =
            tokio::spawn(async move { pass1_pub.publish_all(&pass1_signer, t1).await.unwrap() });
        provider
            .wait_bounded("pass1 enters sign", |p| p.calls() >= 1)
            .await;
        assert_eq!(provider.signed(), 0);

        // Pass 2 overtakes pass 1 at t2: reads first (Suspended) and second (Valid).
        suspend(&writer, &first_target).await;
        let report2 = tokio::time::timeout(BARRIER_TIMEOUT, pub_handle.publish_all(&signer, t2))
            .await
            .expect("pass 2 timed out")
            .unwrap();
        assert_eq!(
            report2,
            PublicationReport {
                published: 2,
                stale: 0,
                failed: 0,
            }
        );
        let tok_first_p2 = token(&pub_handle, &first_target, t2);
        let tok_second_p2 = token(&pub_handle, &second_target, t2);
        assert_eq!(
            iat_exp_of(&tok_first_p2),
            (t2.timestamp(), t2.timestamp() + 600)
        );
        assert_eq!(
            iat_exp_of(&tok_second_p2),
            (t2.timestamp(), t2.timestamp() + 600)
        );
        assert_eq!(
            verify_pair(&pub_handle, &signer, &first_target, &first_neighbor, t2),
            [StatusOutcome::Suspended, StatusOutcome::Valid]
        );
        assert_eq!(
            verify_pair(&pub_handle, &signer, &second_target, &second_neighbor, t2),
            [StatusOutcome::Valid, StatusOutcome::Valid]
        );
        assert!(
            provider.max_in_flight() >= 2,
            "signing must remain concurrent across overlapping passes"
        );

        // Suspend the second list before pass 1 reads it, then release pass 1.
        suspend(&writer, &second_target).await;
        hold_pass1_first.notify_one();
        let report1 = tokio::time::timeout(BARRIER_TIMEOUT, pass1)
            .await
            .expect("pass 1 timed out")
            .unwrap();

        let tok_first_after = token(&pub_handle, &first_target, t2);
        let tok_second_after = token(&pub_handle, &second_target, t2);
        assert_eq!(
            iat_exp_of(&tok_first_after),
            (t2.timestamp(), t2.timestamp() + 600),
            "stale pass 1 must not roll back first list iat/exp"
        );
        assert_eq!(
            verify_pair(&pub_handle, &signer, &first_target, &first_neighbor, t2),
            [StatusOutcome::Suspended, StatusOutcome::Valid],
            "stale pass 1 must not overwrite first list status"
        );
        assert_eq!(
            iat_exp_of(&tok_second_after),
            (t1.timestamp(), t1.timestamp() + 600),
            "fresher second list read by pass 1 must swap with pass 1 supplied time"
        );
        assert_eq!(
            verify_pair(&pub_handle, &signer, &second_target, &second_neighbor, t2),
            [StatusOutcome::Suspended, StatusOutcome::Valid],
            "fresher second list read by pass 1 must not be discarded"
        );
        assert_eq!(
            report1,
            PublicationReport {
                published: 1,
                stale: 0,
                failed: 0,
            },
            "discarded stale first list must not count as published"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    async fn overlap_stall_coalescing_and_late_signing_stay_bounded() {
        let writer = ledger().await;
        let entries = allocate_entries(&writer, "periodic-ordering", 3).await;
        let [target, late_target, neighbor] = entries.as_slice() else {
            panic!("expected three entries");
        };
        let interval = Duration::from_secs(60);
        let lifetime = Duration::from_secs(600);
        let hold_old = Arc::new(Notify::new());
        let (provider, signer) = TestSigner::new(
            [
                SignAction::Delay(Duration::ZERO),
                SignAction::Hold(hold_old.clone()),
            ],
            Duration::ZERO,
        )
        .await;

        run_paused(async {
            let running = RunningPublisher::start(&writer, interval, lifetime, provider, signer);
            running.wait_settled(1).await;
            assert_eq!(
                running.triple(target, late_target, neighbor),
                [
                    StatusOutcome::Valid,
                    StatusOutcome::Valid,
                    StatusOutcome::Valid
                ]
            );

            // Hold pre-commit pass, commit suspension, overlap via periodic slot.
            running.publisher.notify_changed();
            running.wait_calls(2).await;
            suspend(&writer, target).await;
            running.publisher.notify_changed();
            advance(Duration::from_secs(21)).await;
            running.wait_settled(2).await;
            assert_eq!(
                running.provider.signed(),
                2,
                "an overlapping pass must publish while an earlier pass is stalled"
            );
            assert_eq!(
                running.triple(target, late_target, neighbor),
                [
                    StatusOutcome::Suspended,
                    StatusOutcome::Valid,
                    StatusOutcome::Valid
                ]
            );

            hold_old.notify_one();
            running.wait_idle(3).await;
            assert_eq!(
                running.triple(target, late_target, neighbor),
                [
                    StatusOutcome::Suspended,
                    StatusOutcome::Valid,
                    StatusOutcome::Valid
                ],
                "late older signature must not overwrite newer published list"
            );

            // Fill all 3 bounded slots (1 notify + 2 periodic), spam wakes + 3 intervals.
            let hold_a = Arc::new(Notify::new());
            let hold_b = Arc::new(Notify::new());
            let hold_c = Arc::new(Notify::new());
            running
                .provider
                .push_action(SignAction::Hold(hold_a.clone()));
            running
                .provider
                .push_action(SignAction::Hold(hold_b.clone()));
            running
                .provider
                .push_action(SignAction::Hold(hold_c.clone()));
            running.publisher.notify_changed();
            running.wait_calls(4).await;
            advance(Duration::from_secs(21)).await;
            running.wait_calls(5).await;
            advance(Duration::from_secs(21)).await;
            running.wait_calls(6).await;

            for _ in 0..5 {
                running.publisher.notify_changed();
            }
            advance(interval * 3).await;
            assert_eq!(running.provider.calls(), 6);
            assert_eq!(running.provider.max_in_flight(), 3);

            // Let the notification catch up while both periodic slots are
            // occupied. Otherwise the periodic pass can also cover the wake.
            hold_a.notify_one();
            running.wait_calls(7).await;
            hold_b.notify_one();
            hold_c.notify_one();
            // The pending tick must now publish separately. Wait for both
            // passes before changing the delay for the next suspension.
            running.wait_idle(8).await;
            let calls_after_drain = running.provider.calls();
            assert!(
                calls_after_drain <= 8,
                "stalled ticks and wakes must coalesce without catch-up storm: {calls_after_drain}"
            );
            advance(Duration::from_secs(1)).await;
            assert_eq!(running.provider.calls(), calls_after_drain);

            // Late signing (> interval) keeps prior unexpired token served during
            // signing and swaps the actual suspended claim once signing finishes.
            running.provider.set_default_delay(Duration::from_secs(75));
            suspend(&writer, late_target).await;
            let signed_before_late = running.provider.signed();
            let delays_before_late = running.provider.delays_started();
            running.publisher.notify_changed();
            running.wait_delays(delays_before_late + 1).await;

            advance(Duration::from_secs(21)).await;
            running.wait_delays(delays_before_late + 2).await;
            advance(Duration::from_secs(44)).await;
            assert_eq!(running.provider.signed(), signed_before_late);
            assert_eq!(
                running.triple(target, late_target, neighbor),
                [
                    StatusOutcome::Suspended,
                    StatusOutcome::Valid,
                    StatusOutcome::Valid
                ],
                "prior unexpired token must stay served while late signing runs"
            );

            advance(Duration::from_secs(12)).await;
            running.wait_settled(signed_before_late + 1).await;
            assert!(running.provider.signed() > signed_before_late);
            assert_eq!(
                running.triple(target, late_target, neighbor),
                [
                    StatusOutcome::Suspended,
                    StatusOutcome::Suspended,
                    StatusOutcome::Valid
                ],
                "late signing must swap in the actual new status once it finishes"
            );
            assert!(running.provider.max_in_flight() <= 3);
            assert!(
                running.provider.in_flight() > 0,
                "expected an overlapping slow pass still in flight before shutdown"
            );
            running.stop().await;
        })
        .await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn multiple_lists_renew_recover_from_failure_and_survive_restart() {
        let writer =
            status_support::small_list_ledger(4, Duration::from_secs(30 * 24 * 60 * 60)).await;
        let (target_a, neighbor_a) = allocate_pair(&writer, "periodic-list-a").await;
        let (target_b, neighbor_b) = allocate_pair(&writer, "periodic-list-b").await;
        assert_ne!(target_a.list_id(), target_b.list_id());

        let interval = Duration::from_secs(60);
        let lifetime = Duration::from_secs(600);
        let (provider, loop_signer) = TestSigner::new([], Duration::ZERO).await;

        run_paused(async {
            let reader =
                RunningPublisher::start(&writer, interval, lifetime, provider, loop_signer);
            reader.wait_settled(2).await;

            // Seed both unchanged lists with an older valid timestamp so the
            // scheduled periodic pass must advance actual served iat/exp claims.
            let t_past = Utc::now() - TimeDelta::seconds(30);
            reader
                .publisher
                .publish_all(&reader.signer, t_past)
                .await
                .unwrap();
            assert_eq!(
                iat_exp_of(&token(&reader.publisher, &target_a, Utc::now())),
                (t_past.timestamp(), t_past.timestamp() + 600)
            );
            assert_eq!(
                iat_exp_of(&token(&reader.publisher, &target_b, Utc::now())),
                (t_past.timestamp(), t_past.timestamp() + 600)
            );

            let before_renewal = reader.provider.signed();
            advance(interval + Duration::from_secs(1)).await;
            reader.wait_settled(before_renewal + 2).await;
            let (iat_a, exp_a) = iat_exp_of(&token(&reader.publisher, &target_a, Utc::now()));
            let (iat_b, exp_b) = iat_exp_of(&token(&reader.publisher, &target_b, Utc::now()));
            assert!(iat_a > t_past.timestamp() && exp_a > t_past.timestamp() + 600);
            assert!(iat_b > t_past.timestamp() && exp_b > t_past.timestamp() + 600);
            assert_eq!(
                reader.pair(&target_a, &neighbor_a),
                [StatusOutcome::Valid, StatusOutcome::Valid]
            );
            assert_eq!(
                reader.pair(&target_b, &neighbor_b),
                [StatusOutcome::Valid, StatusOutcome::Valid]
            );

            // Signing failures keep serving the prior unexpired tokens.
            reader.provider.push_action(SignAction::Fail);
            reader.provider.push_action(SignAction::Fail);
            reader.publisher.notify_changed();
            reader.wait_failed_settled(2).await;
            assert_eq!(
                reader.pair(&target_a, &neighbor_a),
                [StatusOutcome::Valid, StatusOutcome::Valid]
            );
            assert_eq!(
                reader.pair(&target_b, &neighbor_b),
                [StatusOutcome::Valid, StatusOutcome::Valid]
            );

            // Prompt local wake recovers both lists without waiting for a tick.
            let before_recovery = reader.provider.signed();
            let before_wake = Instant::now();
            suspend(&writer, &target_a).await;
            suspend(&writer, &target_b).await;
            reader.publisher.notify_changed();
            reader.wait_settled(before_recovery + 2).await;
            assert_eq!(Instant::now(), before_wake);
            assert_eq!(
                reader.pair(&target_a, &neighbor_a),
                [StatusOutcome::Suspended, StatusOutcome::Valid]
            );
            assert_eq!(
                reader.pair(&target_b, &neighbor_b),
                [StatusOutcome::Suspended, StatusOutcome::Valid]
            );
            reader.stop().await;

            // Restarted publisher starts Unavailable and republishes committed state.
            let restarted_pub = Arc::new(publisher_with(
                &writer,
                ReservedPool::new(status_support::pool(4, None)),
                interval,
                lifetime,
            ));
            assert_eq!(
                restarted_pub.served(target_a.list_id(), Utc::now()),
                ServedList::Unavailable
            );
            assert_eq!(
                restarted_pub.served(target_b.list_id(), Utc::now()),
                ServedList::Unavailable
            );
            let (restarted_provider, restarted_signer) = TestSigner::new([], Duration::ZERO).await;
            let restarted =
                RunningPublisher::from_parts(restarted_pub, restarted_provider, restarted_signer);
            restarted.wait_settled(2).await;
            assert_eq!(
                restarted.pair(&target_a, &neighbor_a),
                [StatusOutcome::Suspended, StatusOutcome::Valid]
            );
            assert_eq!(
                restarted.pair(&target_b, &neighbor_b),
                [StatusOutcome::Suspended, StatusOutcome::Valid]
            );
            restarted.stop().await;
        })
        .await;
    }

    #[tokio::test]
    async fn per_list_publication_snapshot_reads_bits_and_clock_coherently() {
        let test = ledger().await;
        let (target, neighbor) = allocate_pair(&test, "coherent-snapshot").await;
        let run = now();
        let old_observed = run - TimeDelta::hours(30);
        let new_observed = run - TimeDelta::hours(1);
        test.ledger
            .advance_staleness_clock(&test.reserved, MAPPING_BLOCK, old_observed, run)
            .await
            .unwrap();

        let publisher = publisher(&test);
        let signer = signer().await;
        let mut locker = inspector().await;
        let observer = inspector().await;

        // Lock only this test schema's allocations table so publication_listing
        // and publication_snapshot's staleness_clock query succeed while
        // list_entries blocks waiting for AccessShareLock.
        let tx = locker.transaction().await.unwrap();
        tx.execute(
            &format!(
                "LOCK TABLE \"{}\".allocations IN ACCESS EXCLUSIVE MODE",
                test.schema
            ),
            &[],
        )
        .await
        .unwrap();

        let mut publish_fut = Box::pin(publisher.publish_all(&signer, run));
        let mut blocked = false;
        for _ in 0..100 {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), publish_fut.as_mut())
                    .await
                    .is_err(),
                "publish_all completed while allocations table lock was held"
            );
            let waiting: i64 = observer
                .query_one(
                    "SELECT count(*) \
                     FROM pg_locks l \
                     JOIN pg_class c ON c.oid = l.relation \
                     JOIN pg_namespace n ON n.oid = c.relnamespace \
                     WHERE l.locktype = 'relation' \
                       AND l.mode = 'AccessShareLock' \
                       AND NOT l.granted \
                       AND n.nspname = $1 \
                       AND c.relname = 'allocations'",
                    &[&test.schema],
                )
                .await
                .unwrap()
                .get(0);
            if waiting > 0 {
                blocked = true;
                break;
            }
        }
        assert!(
            blocked,
            "publication_snapshot never blocked on AccessShareLock for allocations"
        );

        // Atomically suspend the target row (status 2) and advance the staleness
        // clock in the same transaction; REPEATABLE READ must keep pre-change bits
        // paired with the original cap on the in-flight read.
        let list_id = target.list_id().as_str();
        let idx = i32::try_from(target.idx()).unwrap();
        let updated_entries = tx
            .execute(
                &format!(
                    "UPDATE \"{}\".allocations SET status = 2 WHERE list_id = $1 AND idx = $2",
                    test.schema
                ),
                &[&list_id, &idx],
            )
            .await
            .unwrap();
        assert_eq!(updated_entries, 1);
        let updated_clock = tx
            .execute(
                &format!(
                    "UPDATE \"{}\".staleness_clock SET last_observed_at = $2 WHERE mapping_block = $1",
                    test.schema
                ),
                &[&MAPPING_BLOCK, &new_observed],
            )
            .await
            .unwrap();
        assert_eq!(updated_clock, 1);
        tx.commit().await.unwrap();

        tokio::time::timeout(BARRIER_TIMEOUT, publish_fut)
            .await
            .expect("in-flight publish_all finished after lock release")
            .unwrap();
        let first_token = token(&publisher, &target, run);
        let old_cap = old_observed.timestamp() + BOUND_HOURS * 3600;
        assert_eq!(exp_of(&first_token), old_cap);
        assert_eq!(
            verify_pair(&publisher, &signer, &target, &neighbor, run),
            [StatusOutcome::Valid, StatusOutcome::Valid],
            "in-flight REPEATABLE READ snapshot must stay on pre-change bits with the original cap"
        );
        assert_eq!(publisher.observation_age_seconds(run), Some(30 * 3600));

        tokio::time::timeout(BARRIER_TIMEOUT, publisher.publish_all(&signer, run))
            .await
            .expect("follow-up publish_all finished")
            .unwrap();
        let next_token = token(&publisher, &target, run);
        let new_cap = run.timestamp() + i64::try_from(LIFETIME.as_secs()).unwrap();
        assert!(new_cap > old_cap);
        assert_eq!(exp_of(&next_token), new_cap);
        assert_eq!(
            verify_pair(&publisher, &signer, &target, &neighbor, run),
            [StatusOutcome::Suspended, StatusOutcome::Valid]
        );
        assert_eq!(publisher.observation_age_seconds(run), Some(3600));
        assert!(!publisher.is_stale(run));
    }
}

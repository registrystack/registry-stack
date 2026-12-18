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
    CredentialMembers, EntryStatus, Provenance, PublicationSettings, ServedList,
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

async fn signer() -> EvidenceSigner {
    let provider: Arc<dyn SigningProvider> =
        Arc::new(LocalJwkSigner::new(PrivateJwk::parse(SIGNING_KEY).unwrap()).unwrap());
    let key_id = provider.key_id().to_owned();
    EvidenceSigner::initialize(provider, &key_id).await.unwrap()
}

/// A publisher over the test ledger's schema and reserved pool.
fn publisher(test: &TestLedger) -> StatusListPublisher {
    let ledger = status_support::ledger_on(&test.schema, status_support::pseudonym_keys());
    StatusListPublisher::new(
        Arc::new(ledger),
        test.reserved.clone(),
        PublicationSettings {
            issuer: PUBLIC_ORIGIN.to_owned(),
            publication_interval: INTERVAL,
            list_lifetime: LIFETIME,
            staleness_bound: Duration::from_secs(36 * 3600),
        },
    )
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

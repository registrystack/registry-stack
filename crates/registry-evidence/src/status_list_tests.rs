//! The status list publisher and its public route, without a database: the
//! token claims and the staleness cap, the signed token read back through
//! the verifier's status check, and the route's answers.

use std::{sync::Arc, time::Duration};

use axum::http::{Method, StatusCode};
use axum_test::TestServer;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use registry_evidence_verifier::status_list::{
    check_status, StatusOutcome, StatusPolicy, StatusReference as VerifierReference,
    StatusUnavailable,
};
use registry_platform_crypto::{LocalJwkSigner, PrivateJwk, SigningProvider};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{
    normalized_tests::EVIDENCE_PRIVATE_JWK,
    runtime_tests::{acceptance_runtime, capture_evidence_logs, AcceptanceRuntime},
    server::{build_app_at_for_test, build_app_with_metrics},
    signing::EvidenceSigner,
    status::{
        EntryStatus, HolderDigestKeyRing, KeyRing, KeyVersion, LedgerConfig, ListPolicy,
        ListSnapshot, PseudonymKeyRing, PublicationSettings, PublishOutcome, ReservedPool,
        SchemaName, ServedList, StatusKey, StatusLedger, StatusListId, StatusListPublisher,
        DEFAULT_CLOCK_SKEW,
    },
};

const ISSUER: &str = "https://status.example.test";
const INTERVAL: Duration = Duration::from_secs(300);
const LIFETIME: Duration = Duration::from_secs(86_400);
const BOUND: Duration = Duration::from_secs(36 * 3600);
const ENTRY_COUNT: u32 = 64;

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0).unwrap()
}

fn list_id() -> StatusListId {
    StatusListId::parse(&URL_SAFE_NO_PAD.encode([0x5a_u8; 16])).unwrap()
}

fn other_list_id() -> StatusListId {
    StatusListId::parse(&URL_SAFE_NO_PAD.encode([0x3c_u8; 16])).unwrap()
}

fn settings() -> PublicationSettings {
    PublicationSettings {
        issuer: ISSUER.to_owned(),
        publication_interval: INTERVAL,
        list_lifetime: LIFETIME,
        staleness_bound: BOUND,
    }
}

fn key(byte: u8) -> StatusKey {
    StatusKey::new(KeyVersion::new(1).unwrap(), Zeroizing::new(vec![byte; 32])).unwrap()
}

/// A ledger over a pool that reaches no database: every read fails as an
/// outage does.
fn unreachable_ledger() -> (Arc<StatusLedger>, ReservedPool) {
    let ledger = StatusLedger::new(LedgerConfig {
        schema: SchemaName::default(),
        public_origin: ISSUER.to_owned(),
        list_policy: ListPolicy::new(Duration::from_secs(30 * 86_400)).unwrap(),
        pseudonym_keys: PseudonymKeyRing::new(KeyRing::new(key(0x51), Vec::new()).unwrap()),
        holder_digest_keys: HolderDigestKeyRing::new(KeyRing::new(key(0x52), Vec::new()).unwrap()),
        clock_skew: DEFAULT_CLOCK_SKEW,
    })
    .unwrap();
    let config: tokio_postgres::Config = "postgresql://evidence@127.0.0.1:1/unreachable"
        .parse()
        .unwrap();
    let manager = Manager::from_config(
        config,
        tokio_postgres::NoTls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        },
    );
    let pool = Pool::builder(manager)
        .max_size(1)
        .runtime(Runtime::Tokio1)
        .build()
        .unwrap();
    (Arc::new(ledger), ReservedPool::new(pool))
}

fn publisher() -> Arc<StatusListPublisher> {
    let (ledger, pool) = unreachable_ledger();
    Arc::new(StatusListPublisher::new(ledger, pool, settings()))
}

async fn signer() -> EvidenceSigner {
    let provider: Arc<dyn SigningProvider> =
        Arc::new(LocalJwkSigner::new(PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).unwrap()).unwrap());
    let key_id = provider.key_id().to_owned();
    EvidenceSigner::initialize(provider, &key_id).await.unwrap()
}

fn snapshot() -> ListSnapshot {
    ListSnapshot::from_entries(
        ENTRY_COUNT,
        vec![
            (3, EntryStatus::Valid),
            (17, EntryStatus::Suspended),
            (42, EntryStatus::Invalid),
        ],
    )
}

fn list_uri(list_id: &StatusListId) -> String {
    format!("{ISSUER}/status/v1/lists/{list_id}")
}

fn token_of(served: ServedList) -> (String, u64) {
    match served {
        ServedList::Token {
            token,
            max_age_seconds,
        } => (String::from_utf8(token.to_vec()).unwrap(), max_age_seconds),
        other => panic!("a token is served, not {other:?}"),
    }
}

fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

fn check(token: &str, signer: &EvidenceSigner, idx: u64, at: DateTime<Utc>) -> StatusOutcome {
    check_status(
        &VerifierReference::new(list_uri(&list_id()), idx).unwrap(),
        token.as_bytes(),
        &[signer.public_jwk()],
        at,
        &StatusPolicy::default(),
    )
}

/// A publisher holding a token for [`list_id`] published at [`now`].
async fn published() -> (Arc<StatusListPublisher>, EvidenceSigner) {
    let publisher = publisher();
    let signer = signer().await;
    publisher.record_listing(&[list_id()], None);
    assert!(publisher
        .publish_snapshot(&signer, &list_id(), &snapshot(), now(), None)
        .await
        .unwrap());
    (publisher, signer)
}

// --- Claims -----------------------------------------------------------------

#[test]
fn claims_name_the_list_the_issuer_and_the_publication_interval() {
    let claims = settings()
        .claims(list_uri(&list_id()), "lst".to_owned(), now(), None)
        .unwrap();
    assert_eq!(claims.sub, list_uri(&list_id()));
    assert_eq!(claims.iss, ISSUER);
    assert_eq!(claims.iat, now().timestamp());
    assert_eq!(claims.exp, now().timestamp() + 86_400);
    assert_eq!(claims.ttl, 300);
    assert_eq!(claims.status_list.bits, 2);
    assert_eq!(claims.status_list.lst, "lst");
}

#[test]
fn the_staleness_bound_caps_exp_only_when_it_is_earlier() {
    let observed = now() - TimeDelta::hours(30);
    let capped = settings()
        .claims(list_uri(&list_id()), String::new(), now(), Some(observed))
        .unwrap();
    assert_eq!(capped.exp, observed.timestamp() + 36 * 3600);
    assert_eq!(capped.exp, now().timestamp() + 6 * 3600);

    let recent = now() - TimeDelta::hours(1);
    let uncapped = settings()
        .claims(list_uri(&list_id()), String::new(), now(), Some(recent))
        .unwrap();
    assert_eq!(uncapped.exp, now().timestamp() + 86_400);
}

#[test]
fn a_list_is_not_signed_once_the_staleness_bound_has_passed() {
    for hours in [36, 37] {
        let observed = now() - TimeDelta::hours(hours);
        assert_eq!(
            settings().claims(list_uri(&list_id()), String::new(), now(), Some(observed)),
            None,
            "{hours} hours after the observation"
        );
    }
}

// --- Publication -------------------------------------------------------------

#[tokio::test]
async fn a_published_list_verifies_and_reads_each_entry_through_the_verifier() {
    let (publisher, signer) = published().await;
    let (token, max_age) = token_of(publisher.served(&list_id(), now()));
    assert_eq!(max_age, 300);
    let claims = claims_of(&token);
    assert_eq!(
        claims
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["exp", "iat", "iss", "status_list", "sub", "ttl"]
    );
    let at = now() + TimeDelta::seconds(1);
    assert_eq!(check(&token, &signer, 3, at), StatusOutcome::Valid);
    assert_eq!(check(&token, &signer, 4, at), StatusOutcome::Valid);
    assert_eq!(check(&token, &signer, 17, at), StatusOutcome::Suspended);
    assert_eq!(check(&token, &signer, 42, at), StatusOutcome::Revoked);
    assert_eq!(
        check(&token, &signer, u64::from(ENTRY_COUNT), at),
        StatusOutcome::Unavailable(StatusUnavailable::IndexOutOfBounds)
    );
}

#[tokio::test]
async fn a_token_is_refused_and_no_longer_served_once_past_its_exp() {
    let (publisher, signer) = published().await;
    let (token, _) = token_of(publisher.served(&list_id(), now()));
    let expiry = now() + TimeDelta::seconds(86_400);
    assert_eq!(
        check(&token, &signer, 17, expiry),
        StatusOutcome::Unavailable(StatusUnavailable::Expired)
    );
    assert_eq!(
        publisher.served(&list_id(), expiry),
        ServedList::Unavailable
    );

    let (_, max_age) = token_of(publisher.served(&list_id(), expiry - TimeDelta::seconds(10)));
    assert_eq!(max_age, 10, "max-age never outlives the token");
}

#[tokio::test]
async fn a_ledger_outage_keeps_the_last_token_until_its_exp_then_serves_nothing() {
    let (publisher, signer) = published().await;
    let (before, _) = token_of(publisher.served(&list_id(), now()));

    let later = now() + TimeDelta::seconds(600);
    assert!(publisher.publish_all(&signer, later).await.is_err());
    let (during, _) = token_of(publisher.served(&list_id(), later));
    assert_eq!(during, before, "the previous token is still served");

    let expiry = now() + TimeDelta::seconds(86_400);
    assert!(publisher.publish_all(&signer, expiry).await.is_err());
    assert_eq!(
        publisher.served(&list_id(), expiry),
        ServedList::Unavailable
    );
}

#[tokio::test]
async fn an_unlisted_identifier_is_unavailable_before_the_first_listing_and_unknown_after() {
    let publisher = publisher();
    assert_eq!(publisher.served(&list_id(), now()), ServedList::Unavailable);
    publisher.record_listing(&[list_id()], None);
    assert_eq!(
        publisher.served(&other_list_id(), now()),
        ServedList::Unknown
    );
    assert_eq!(
        publisher.served(&list_id(), now()),
        ServedList::Unavailable,
        "a listed list with no token yet is unavailable"
    );
}

#[tokio::test]
async fn a_list_past_its_staleness_bound_is_not_signed_and_the_publisher_reports_stale() {
    let publisher = publisher();
    let signer = signer().await;
    let observed = now() - TimeDelta::hours(40);
    publisher.record_listing(&[list_id()], Some(observed));
    assert!(!publisher
        .publish_snapshot(&signer, &list_id(), &snapshot(), now(), Some(observed))
        .await
        .unwrap());
    assert_eq!(publisher.served(&list_id(), now()), ServedList::Unavailable);
    assert!(publisher.is_stale(now()));
    assert_eq!(publisher.observation_age_seconds(now()), Some(40 * 3600));

    publisher.record_listing(&[list_id()], Some(now() - TimeDelta::hours(2)));
    assert!(!publisher.is_stale(now()));
}

// --- Route --------------------------------------------------------------------

fn route(list_id: &StatusListId) -> String {
    format!("/status/v1/lists/{list_id}")
}

async fn runtime_with(publisher: Option<Arc<StatusListPublisher>>) -> AcceptanceRuntime {
    let mut fixture = acceptance_runtime().await;
    if let Some(publisher) = publisher {
        Arc::get_mut(&mut fixture.runtime)
            .expect("the fixture runtime is not shared yet")
            .attach_status_lists(publisher);
    }
    fixture
}

#[tokio::test]
async fn without_a_publisher_the_route_is_an_unknown_route() {
    let fixture = runtime_with(None).await;
    let http = TestServer::new(build_app_at_for_test(Arc::clone(&fixture.runtime), now()));
    let response = http.get(&route(&list_id())).await;
    response.assert_status(StatusCode::NOT_FOUND);
    assert_eq!(
        response.json::<Value>()["code"],
        json!("resource.not-found")
    );
}

#[tokio::test]
async fn the_route_serves_the_token_publicly_with_its_media_type_and_cache_lifetime() {
    let (publisher, _signer) = published().await;
    let (token, _) = token_of(publisher.served(&list_id(), now()));
    let fixture = runtime_with(Some(publisher)).await;
    let http = TestServer::new(build_app_at_for_test(Arc::clone(&fixture.runtime), now()));

    let response = http.get(&route(&list_id())).await;
    response.assert_status_ok();
    assert_eq!(
        response.header("content-type"),
        "application/statuslist+jwt"
    );
    assert_eq!(response.header("cache-control"), "public, max-age=300");
    assert!(response.maybe_header("www-authenticate").is_none());
    assert!(response.maybe_header("location").is_none());
    assert_eq!(response.text(), token);

    // A credential the caller sends changes nothing: the route reads none.
    let with_credential = http
        .get(&route(&list_id()))
        .authorization_bearer("not-a-token")
        .await;
    with_credential.assert_status_ok();
    assert_eq!(with_credential.text(), token);

    let audit = std::fs::read_to_string(&fixture.audit_path).unwrap();
    assert!(audit.is_empty(), "serving a list writes no audit record");
}

#[tokio::test]
async fn the_route_refuses_unknown_and_malformed_ids_other_methods_and_queries() {
    let (publisher, _signer) = published().await;
    let fixture = runtime_with(Some(publisher)).await;
    let http = TestServer::new(build_app_at_for_test(Arc::clone(&fixture.runtime), now()));

    for path in [
        route(&other_list_id()),
        "/status/v1/lists/short".to_owned(),
        "/status/v1/lists/AAAAAAAAAAAAAAAAAAAAA+".to_owned(),
        format!("{}A", route(&list_id())),
    ] {
        let response = http.get(&path).await;
        response.assert_status(StatusCode::NOT_FOUND);
        assert_eq!(
            response.json::<Value>()["code"],
            json!("resource.not-found"),
            "{path}"
        );
    }

    for method in [
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::HEAD,
        Method::OPTIONS,
    ] {
        let response = http.method(method.clone(), &route(&list_id())).await;
        response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.header("allow"), "GET", "{method}");
    }

    for query in ["?time=1700000000", "?", "?idx=17"] {
        let response = http.get(&format!("{}{query}", route(&list_id()))).await;
        response.assert_status(StatusCode::NOT_IMPLEMENTED);
    }
}

#[tokio::test]
async fn the_route_answers_503_once_the_token_has_expired() {
    let (publisher, _signer) = published().await;
    let fixture = runtime_with(Some(publisher)).await;
    let expiry = now() + TimeDelta::seconds(86_400);
    let http = TestServer::new(build_app_at_for_test(Arc::clone(&fixture.runtime), expiry));
    let response = http.get(&route(&list_id())).await;
    response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.json::<Value>()["code"],
        json!("service.unavailable")
    );
}

#[tokio::test]
async fn readiness_and_the_age_gauge_report_the_staleness_clock() {
    let publisher = publisher();
    publisher.record_listing(&[], Some(Utc::now() - TimeDelta::hours(2)));
    let fixture = runtime_with(Some(Arc::clone(&publisher))).await;
    let (app, metrics) = build_app_with_metrics(Arc::clone(&fixture.runtime));
    let http = TestServer::new(app);

    let ready = http.get("/ready").await;
    ready.assert_status_ok();
    assert_eq!(ready.json::<Value>()["credentialStatus"], json!("current"));
    let rendered = metrics.render();
    let age = rendered
        .lines()
        .find_map(|line| line.strip_prefix("evidence_credential_status_observation_age_seconds "))
        .expect("the age gauge is one unlabeled series");
    let age: u64 = age.parse().unwrap();
    assert!((2 * 3600..2 * 3600 + 60).contains(&age), "{age}");

    publisher.record_listing(&[], Some(Utc::now() - TimeDelta::hours(37)));
    let ready = http.get("/ready").await;
    ready.assert_status_ok();
    assert_eq!(ready.json::<Value>()["credentialStatus"], json!("stale"));
}

#[tokio::test]
async fn without_a_publisher_readiness_and_metrics_say_nothing_of_credential_status() {
    let fixture = runtime_with(None).await;
    let (app, metrics) = build_app_with_metrics(Arc::clone(&fixture.runtime));
    let http = TestServer::new(app);
    let ready = http.get("/ready").await;
    ready.assert_status_ok();
    assert!(ready.json::<Value>().get("credentialStatus").is_none());
    assert!(!metrics
        .render()
        .contains("evidence_credential_status_observation_age_seconds"));
}

/// A deployment with no `credentialStatus` block opens no status ledger and
/// attaches no publisher: nothing reaches for a database.
#[tokio::test]
async fn a_deployment_without_the_status_block_opens_no_ledger() {
    let fixture = acceptance_runtime().await;
    assert!(fixture.runtime.credential_status().is_none());
    assert!(fixture.runtime.status_lists().is_none());
}

#[test]
fn serving_a_list_logs_no_index_and_no_token() {
    let logs = capture_evidence_logs(|| async {
        let (publisher, _signer) = published().await;
        let (token, _) = token_of(publisher.served(&list_id(), now()));
        let fixture = runtime_with(Some(publisher)).await;
        let http = TestServer::new(build_app_at_for_test(Arc::clone(&fixture.runtime), now()));
        let served = http.get(&route(&list_id())).await;
        assert_eq!(served.text(), token);
        let _ = http.get(&format!("{}?idx=17", route(&list_id()))).await;
    });
    let rendered = serde_json::to_string(&logs).unwrap();
    assert!(!rendered.contains("idx=17"), "{rendered}");
    assert!(
        !rendered.contains("eyJ"),
        "no token or JOSE segment is logged"
    );
}

#[tokio::test]
async fn older_listing_never_rolls_back_known_lists_or_oldest_observation() {
    let publisher = publisher();
    let signer = signer().await;
    let newer = now() - TimeDelta::seconds(60);
    let stale = now() - TimeDelta::hours(40);

    publisher.record_listing_at(2, &[list_id(), other_list_id()], Some(newer));
    assert_eq!(
        publisher
            .publish_snapshot_at(
                2,
                &signer,
                &other_list_id(),
                &snapshot(),
                now(),
                Some(newer)
            )
            .await
            .unwrap(),
        PublishOutcome::Published
    );

    publisher.record_listing_at(1, &[list_id()], Some(stale));
    assert!(matches!(
        publisher.served(&other_list_id(), now()),
        ServedList::Token { .. }
    ));
    assert_eq!(publisher.observation_age_seconds(now()), Some(60));
    assert!(!publisher.is_stale(now()));
}

#[tokio::test]
async fn older_snapshot_is_discarded_and_never_overwrites_or_resurrects_a_list() {
    let publisher = publisher();
    let signer = signer().await;
    let valid = ListSnapshot::from_entries(ENTRY_COUNT, vec![(17, EntryStatus::Valid)]);
    let suspended = ListSnapshot::from_entries(ENTRY_COUNT, vec![(17, EntryStatus::Suspended)]);

    publisher.record_listing_at(1, &[list_id(), other_list_id()], None);
    assert_eq!(
        publisher
            .publish_snapshot_at(3, &signer, &list_id(), &suspended, now(), None)
            .await
            .unwrap(),
        PublishOutcome::Published
    );
    assert_eq!(
        publisher
            .publish_snapshot_at(2, &signer, &list_id(), &valid, now(), None)
            .await
            .unwrap(),
        PublishOutcome::Discarded
    );
    let (served, _) = token_of(publisher.served(&list_id(), now()));
    assert_eq!(check(&served, &signer, 17, now()), StatusOutcome::Suspended);

    publisher.record_listing_at(4, &[list_id()], None);
    assert_eq!(
        publisher.served(&other_list_id(), now()),
        ServedList::Unknown
    );
    assert_eq!(
        publisher
            .publish_snapshot_at(3, &signer, &other_list_id(), &valid, now(), None)
            .await
            .unwrap(),
        PublishOutcome::Discarded
    );
    assert_eq!(
        publisher.served(&other_list_id(), now()),
        ServedList::Unknown
    );
}

#[tokio::test]
async fn expired_production_swap_is_discarded_and_newer_snapshot_clock_updates_readiness() {
    let (ledger, pool) = unreachable_ledger();
    let publisher = StatusListPublisher::new(
        ledger,
        pool,
        PublicationSettings {
            issuer: ISSUER.to_owned(),
            publication_interval: Duration::from_secs(60),
            list_lifetime: Duration::from_secs(120),
            staleness_bound: BOUND,
        },
    );
    let signer = signer().await;
    let valid = ListSnapshot::from_entries(ENTRY_COUNT, vec![(17, EntryStatus::Valid)]);
    let suspended = ListSnapshot::from_entries(ENTRY_COUNT, vec![(17, EntryStatus::Suspended)]);

    let t0 = now();
    let t20 = t0 + TimeDelta::seconds(20);
    let t40 = t0 + TimeDelta::seconds(40);
    let t130 = t0 + TimeDelta::seconds(130);

    // Pass 2 publishes at t20 (exp=t140). Pass 1 reading fresher bits at t40
    // uses per-snapshot time t40 (exp=t160) rather than pass-start t0.
    publisher.record_listing_at(1, &[list_id()], Some(t0 - TimeDelta::hours(40)));
    assert!(publisher.is_stale(t40));
    publisher.record_observation_at(2, Some(t20 - TimeDelta::seconds(60)));
    assert!(!publisher.is_stale(t40));
    assert_eq!(publisher.observation_age_seconds(t40), Some(80));
    // An older listing or observation never rolls readiness back.
    publisher.record_observation_at(1, Some(t0 - TimeDelta::hours(40)));
    assert!(!publisher.is_stale(t40));

    assert_eq!(
        publisher
            .publish_snapshot_with_swap_time(2, &signer, &list_id(), &valid, t20, t20)
            .await
            .unwrap(),
        PublishOutcome::Published
    );
    // An already-expired production result (signed at t0, exp=t120, swap at t130)
    // is discarded even with a higher sequence, preserving the unexpired token.
    assert_eq!(
        publisher
            .publish_snapshot_with_swap_time(3, &signer, &list_id(), &suspended, t0, t130)
            .await
            .unwrap(),
        PublishOutcome::Discarded
    );
    let (kept, _) = token_of(publisher.served(&list_id(), t130));
    assert_eq!(claims_of(&kept)["exp"], json!(t20.timestamp() + 120));
    assert_eq!(check(&kept, &signer, 17, t130), StatusOutcome::Valid);

    // A fresh unexpired result at t40 (exp=t160) swaps in cleanly.
    assert_eq!(
        publisher
            .publish_snapshot_with_swap_time(4, &signer, &list_id(), &suspended, t40, t40)
            .await
            .unwrap(),
        PublishOutcome::Published
    );
    let (fresh, _) = token_of(publisher.served(&list_id(), t130));
    assert_eq!(claims_of(&fresh)["iat"], json!(t40.timestamp()));
    assert_eq!(claims_of(&fresh)["exp"], json!(t40.timestamp() + 120));
    assert_eq!(check(&fresh, &signer, 17, t130), StatusOutcome::Suspended);
}

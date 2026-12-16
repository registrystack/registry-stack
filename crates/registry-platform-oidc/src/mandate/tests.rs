// SPDX-License-Identifier: Apache-2.0
use super::*;
use axum::{
    http::{HeaderMap, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::post,
    Form, Json, Router,
};
use registry_platform_config::{MandateCheckConfig, SecretProvider, SecretResolver};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use registry_platform_yaml::{ExternalId, LocalId, Url};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    net::Ipv4Addr,
    os::unix::fs::PermissionsExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use tokio::{net::TcpListener, time::Instant};

const PARTY: &str = "3f6c1a52-8b7e-4d0a-9c15-2e4b7a9d6f10";
const RECORD: &str = "8a1f0c3e-5d2b-4e7a-b6c9-0f1e2d3c4b5a";
const AUDIENCE: &str = "urn:register:synthetic";

fn request_json() -> Value {
    json!({
        "basis":"person-context",
        "actor":{"issuer":"urn:synthetic:issuer","subject":"synthetic-subject"},
        "party":PARTY, "mandateSource":"guardianship",
        "operation":"read", "context":"synthetic.context.token"
    })
}

fn request() -> MandateCheckRequest {
    MandateCheckRequest::parse(&serde_json::to_vec(&request_json()).unwrap()).unwrap()
}

fn allowed() -> Value {
    json!({"outcome":"allowed","mandate":{"source":"guardianship","recordId":RECORD,"revision":3}})
}

fn config(base: &str) -> MandateCheckConfig {
    serde_json::from_value(json!({
        "audience":AUDIENCE,"baseUrl":format!("{base}/register/"),
        "tokenEndpoint":format!("{base}/token"),"clientAssertionAudience":"urn:synthetic:identity",
        "clientId":"synthetic-client","privateKeyRef":"secret:file/mandate-key"
    }))
    .unwrap()
}

fn answer(body: impl ToString) -> Response {
    (
        [
            ("content-type", "application/json"),
            ("cache-control", "no-store"),
        ],
        body.to_string(),
    )
        .into_response()
}

struct Fixture {
    base: String,
    registry: MandateCheckRegistry,
    calls: Arc<AtomicUsize>,
    tokens: Arc<AtomicUsize>,
}

impl Fixture {
    fn client(&self) -> &MandateCheckClient {
        self.registry.by_audience(AUDIENCE).unwrap()
    }

    async fn check(&self) -> MandateCheckResult {
        self.client().check(&request(), Instant::now()).await
    }
}

async fn fixture(reply: Response, token_status: StatusCode) -> Fixture {
    let (parts, body) = reply.into_parts();
    let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    fixture_with_register(token_status, move |body| {
        assert!(body == request_json());
        (parts.status, parts.headers.clone(), bytes.clone()).into_response()
    })
    .await
}

async fn fixture_with_register(
    token_status: StatusCode,
    respond: impl Fn(Value) -> Response + Clone + Send + Sync + 'static,
) -> Fixture {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let tokens = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let token_count = tokens.clone();
    let register_count = calls.clone();
    let token = move |Form(form): Form<BTreeMap<String, String>>| async move {
        token_count.fetch_add(1, Ordering::SeqCst);
        let claims =
            registry_platform_httputil::client::unverified_jwt_claims(&form["client_assertion"])
                .unwrap();
        assert!(claims["aud"] == "urn:synthetic:identity");
        assert!(form["client_id"] == "synthetic-client");
        assert!(form["resource"] == AUDIENCE && form["scope"] == "registry:mandates:check");
        let response = json!({
            "access_token": "synthetic-service",
            "token_type": "Bearer",
            "expires_in": 300,
            "scope": form["scope"]
        });
        (token_status, Json(response))
    };
    let register = move |uri: Uri, headers: HeaderMap, Json(body): Json<Value>| async move {
        register_count.fetch_add(1, Ordering::SeqCst);
        assert!(uri.query().is_none());
        assert!(headers["authorization"] == "Bearer synthetic-service");
        assert!(headers["content-type"] == "application/json");
        assert!(!headers.contains_key("txn-token") && !headers.contains_key("registry-acting-for"));
        respond(body)
    };
    let app = Router::new()
        .route("/token", post(token))
        .route("/register/v1/mandate-checks", post(register));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let registry = activate(config(&base));
    Fixture {
        base,
        registry,
        calls,
        tokens,
    }
}

fn activate(config: MandateCheckConfig) -> MandateCheckRegistry {
    activate_entries(BTreeMap::from([(LocalId::new("civil").unwrap(), config)]))
}

fn activate_entries(configs: BTreeMap<LocalId, MandateCheckConfig>) -> MandateCheckRegistry {
    let root = tempfile::tempdir().unwrap();
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let mut private = serde_json::to_value(&key).unwrap();
    private["d"] = json!(key.d);
    let path = root.path().join("mandate-key");
    std::fs::write(&path, serde_json::to_vec(&private).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
    MandateCheckRegistry::activate(&configs, &secrets, PeerPolicy::RefuseDevelopmentPeer).unwrap()
}

async fn check(reply: Response) -> MandateCheckResult {
    fixture(reply, StatusCode::OK).await.check().await
}

#[tokio::test]
async fn mandate_check_posts_once_to_the_fixed_route_with_the_service_credential() {
    let mut test = fixture(answer(allowed()), StatusCode::OK).await;
    assert!(test.registry.by_audience("urn:other").is_none());
    assert_eq!(test.client().register_id().as_str(), "civil");
    let mut invalid = request();
    invalid.actor.subject.clear();
    let mut missing = request();
    missing.context = None;
    let mut unexpected = request();
    unexpected.basis = MandateBasis::ServiceStated;
    let mut oversized = request();
    oversized.context = Some("x".repeat(16 * 1024));
    for bad in [invalid, missing, unexpected, oversized] {
        assert_eq!(
            test.client().check(&bad, Instant::now()).await,
            MandateCheckResult::Unavailable(UnavailableReason::RegisterRejectedRequest)
        );
    }
    assert_eq!(test.tokens.load(Ordering::SeqCst), 0);
    assert!(matches!(test.check().await, MandateCheckResult::Allowed(_)));
    assert_eq!(test.tokens.load(Ordering::SeqCst), 1);
    assert_eq!(test.calls.load(Ordering::SeqCst), 1);
    // A fresh activation has no authority from the previous client's cache.
    test.registry = activate(config(&test.base));
    assert!(matches!(test.check().await, MandateCheckResult::Allowed(_)));
    assert_eq!(test.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn mandate_check_allowed_answer_returns_the_mandate() {
    let mut body = allowed();
    for with_end in [false, true] {
        if with_end {
            body["mandate"]["validUntil"] = json!("2099-06-30T00:00:00Z");
            body["mandate"]["copyAgeSeconds"] = json!(17);
        }
        let MandateCheckResult::Allowed(mandate) = check(answer(&body)).await else {
            panic!("expected allowed")
        };
        assert!(mandate.record_id.to_string() == RECORD && mandate.revision == 3);
        assert!(mandate.source.as_str() == "guardianship");
        assert_eq!(mandate.valid_until.is_some(), with_end);
        assert_eq!(mandate.copy_age_seconds, with_end.then_some(17));
        assert!(json!(MandateCheckAnswer::Allowed { mandate }) == body);
    }
}

#[tokio::test]
async fn mandate_check_refused_answer_is_refused() {
    let refused = json!(MandateCheckAnswer::Refused {});
    assert!(refused == json!({"outcome":"refused"}));
    assert_eq!(check(answer(refused)).await, MandateCheckResult::Refused);
    let mut body = request_json();
    body.as_object_mut().unwrap().remove("context");
    let parse = |value: &Value| MandateCheckRequest::parse(&serde_json::to_vec(value).unwrap());
    let missing = parse(&body).unwrap();
    assert_eq!(missing.basis, MandateBasis::PersonContext);
    assert!(missing.context.is_none());
    for operation in ["list", "read", "download"] {
        body["operation"] = json!(operation);
        assert!(json!(parse(&body).unwrap()) == body);
    }
    body["basis"] = json!("service-stated");
    assert_eq!(parse(&body).unwrap().basis, MandateBasis::ServiceStated);
    body["context"] = json!("synthetic.context.token");
    assert!(parse(&body).is_err());
    for (field, value) in [
        ("context", Value::Null),
        ("basis", json!("unknown")),
        ("operation", json!("update")),
        ("party", json!(PARTY.to_uppercase())),
        ("party", json!(PARTY.replace('-', ""))),
        ("actor", json!(["issuer", "subject"])),
        ("extra", json!(true)),
    ] {
        let mut bad = request_json();
        bad[field] = value;
        assert!(parse(&bad).is_err());
    }
    let mut nested = request_json();
    nested["actor"]["extra"] = json!(true);
    assert!(parse(&nested).is_err());
    let duplicate = request_json()
        .to_string()
        .replacen('{', r#"{"operation":"read","#, 1);
    assert!(MandateCheckRequest::parse(duplicate.as_bytes()).is_err());
    let mut padded = serde_json::to_vec(&request_json()).unwrap();
    padded.resize(16 * 1024, b' ');
    assert!(MandateCheckRequest::parse(&padded).is_ok());
    padded.push(b' ');
    assert!(MandateCheckRequest::parse(&padded).is_err());
}

#[tokio::test]
async fn mandate_check_token_failure_is_unavailable() {
    let test = fixture(answer(allowed()), StatusCode::UNAUTHORIZED).await;
    assert_eq!(
        test.check().await,
        MandateCheckResult::Unavailable(UnavailableReason::CredentialUnavailable)
    );
    assert_eq!(test.tokens.load(Ordering::SeqCst), 1);
    assert_eq!(test.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn mandate_check_connect_failure_and_timeout_are_unavailable() {
    let test = fixture(answer(allowed()), StatusCode::OK).await;
    let stalled = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut entry = config(&test.base);
    let address = stalled.local_addr().unwrap();
    entry.base_url = Url::new(format!("http://{address}")).unwrap();
    let registry = activate(entry.clone());
    let client = registry.by_audience(AUDIENCE).unwrap();
    let request = request();
    let started = Instant::now() - Duration::from_secs(9);
    assert_eq!(
        client.check(&request, started).await,
        MandateCheckResult::Unavailable(UnavailableReason::RegisterTimeout)
    );
    // The listener never replies. HTTPS stalls during the TLS handshake
    // (connect timeout), while HTTP stalls waiting for the response.
    entry.base_url = Url::new(format!("https://{address}")).unwrap();
    let tls = activate(entry);
    let tls_client = tls.by_audience(AUDIENCE).unwrap();
    let (connect, response) = tokio::join!(
        tls_client.check(&request, Instant::now()),
        client.check(&request, Instant::now()),
    );
    assert_eq!(
        connect,
        MandateCheckResult::Unavailable(UnavailableReason::RegisterUnreachable)
    );
    assert_eq!(
        response,
        MandateCheckResult::Unavailable(UnavailableReason::RegisterTimeout)
    );
    drop(stalled);
    assert_eq!(
        client.check(&request, Instant::now()).await,
        MandateCheckResult::Unavailable(UnavailableReason::RegisterUnreachable)
    );
    assert_eq!(test.tokens.load(Ordering::SeqCst), 2);
    assert_eq!(
        test.client()
            .check(&request, Instant::now() - Duration::from_secs(11))
            .await,
        MandateCheckResult::Unavailable(UnavailableReason::RegisterTimeout)
    );
    assert_eq!(test.tokens.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn mandate_check_401_403_404_400_and_5xx_are_unavailable_each_with_its_reason() {
    for (status, reason) in [
        (401, "register-rejected-credential"),
        (403, "register-rejected-client"),
        (404, "register-route-missing"),
        (400, "register-rejected-request"),
        (413, "register-rejected-request"),
        (415, "register-rejected-request"),
        (422, "register-rejected-request"),
        (503, "register-error"),
        (201, "register-error"),
        (302, "register-error"),
    ] {
        let response = (StatusCode::from_u16(status).unwrap(), answer(allowed())).into_response();
        let MandateCheckResult::Unavailable(actual) = check(response).await else {
            panic!("expected unavailable")
        };
        assert_eq!(actual.to_string(), reason);
    }
}

#[tokio::test]
async fn mandate_check_wrong_content_type_oversized_or_unknown_member_is_unavailable() {
    let mut development = answer(allowed());
    development
        .headers_mut()
        .insert("registry-posture", "development".parse().unwrap());
    assert_eq!(
        check(development).await,
        MandateCheckResult::Unavailable(UnavailableReason::DevelopmentPeer)
    );
    let mut wrong_type = answer(allowed());
    wrong_type
        .headers_mut()
        .insert("content-type", "text/plain".parse().unwrap());
    let mut without_cache_control = answer(allowed());
    without_cache_control.headers_mut().remove("cache-control");
    assert!(matches!(
        check(without_cache_control).await,
        MandateCheckResult::Allowed(_)
    ));
    let mut extra = allowed();
    extra["mandate"]["extra"] = json!(true);
    let mut padded = allowed().to_string();
    padded.push_str(&" ".repeat(64 * 1024 - padded.len()));
    assert!(matches!(
        check(answer(&padded)).await,
        MandateCheckResult::Allowed(_)
    ));
    padded.push(' ');
    for reply in [
        wrong_type,
        answer(padded),
        answer(extra),
        answer(r#"{"outcome":"refused","extra":1}"#),
        answer(r#"{"outcome":"refused","outcome":"refused"}"#),
        answer(r#"{"outcome":"unknown"}"#),
        answer("{"),
    ] {
        assert_eq!(
            check(reply).await,
            MandateCheckResult::Unavailable(UnavailableReason::AnswerMalformed)
        );
    }
}

#[tokio::test]
async fn mandate_check_allowed_without_a_mandate_or_refused_with_one_is_unavailable() {
    for body in [
        json!({"outcome":"allowed"}),
        json!({"outcome":"allowed","mandate":null}),
        json!({"outcome":"refused","mandate":allowed()["mandate"]}),
        json!({"outcome":"refused","mandate":null}),
    ] {
        assert_eq!(
            check(answer(body)).await,
            MandateCheckResult::Unavailable(UnavailableReason::AnswerMalformed)
        );
    }
}

#[tokio::test]
async fn mandate_check_answer_for_another_source_is_unavailable() {
    let mut body = allowed();
    body["mandate"]["source"] = json!("another");
    assert_eq!(
        check(answer(body)).await,
        MandateCheckResult::Unavailable(UnavailableReason::AnswerMalformed)
    );
}

#[tokio::test]
async fn mandate_check_allowed_answer_already_expired_is_unavailable() {
    for (field, value) in [
        ("validUntil", json!("2000-01-01T00:00:00Z")),
        ("validUntil", json!("2099-01-01T00:00:00+02:00")),
        ("validUntil", json!("never")),
        ("validUntil", Value::Null),
        ("copyAgeSeconds", Value::Null),
        ("copyAgeSeconds", json!(-1)),
        ("recordId", json!("invalid")),
        ("revision", json!(0)),
        ("revision", json!("3")),
    ] {
        let mut body = allowed();
        body["mandate"][field] = value;
        assert_eq!(
            check(answer(body)).await,
            MandateCheckResult::Unavailable(UnavailableReason::AnswerMalformed)
        );
    }
}

#[test]
fn mandate_checks_configuration_refuses_33_entries_duplicate_audiences_and_unsafe_urls() {
    let entry = config("https://register.test");
    let mut entries = BTreeMap::new();
    for index in 0..33 {
        let mut unique = entry.clone();
        unique.audience = ExternalId::new(format!("urn:register:{index}")).unwrap();
        entries.insert(LocalId::new(format!("r{index}")).unwrap(), unique);
    }
    assert!(MandateCheckRegistry::validate_configuration(&entries).is_err());
    entries.pop_last();
    MandateCheckRegistry::validate_configuration(&entries).unwrap();
    entries.values_mut().next().unwrap().audience = ExternalId::new("urn:register:1").unwrap();
    assert!(MandateCheckRegistry::validate_configuration(&entries).is_err());
    let raw = json!(entry);
    let mut unknown = raw.clone();
    unknown["statusPath"] = json!("/other");
    assert!(serde_json::from_value::<MandateCheckConfig>(unknown).is_err());
    for (field, value) in [
        ("baseUrl", "http://register.test"),
        ("baseUrl", "https://register.test/?query"),
        ("tokenEndpoint", "http://issuer.test"),
        ("tokenEndpoint", "https://issuer.test/#fragment"),
        ("clientId", " "),
        ("clientAssertionAudience", " "),
        ("audience", "relative"),
        ("scope", "two scopes"),
    ] {
        let mut bad = raw.clone();
        bad[field] = json!(value);
        let config: MandateCheckConfig = serde_json::from_value(bad).expect(field);
        let configs = BTreeMap::from([(LocalId::new("civil").unwrap(), config)]);
        assert!(
            MandateCheckRegistry::validate_configuration(&configs).is_err(),
            "{field}"
        );
    }
}

#[tokio::test]
async fn mandate_check_errors_and_debug_output_carry_no_subject_party_or_token() {
    let req = request();
    let test = fixture(answer(request_json()), StatusCode::OK).await;
    let outcome = test.check().await;
    assert_eq!(
        outcome,
        MandateCheckResult::Unavailable(UnavailableReason::AnswerMalformed)
    );
    let invalid = MandateCheckRequest::parse(br#"{"synthetic-subject":1}"#).unwrap_err();
    let success = check(answer(allowed())).await;
    let debug = format!(
        "{req:?} {:?} {:?} {outcome:?} {invalid:?} {invalid} {success:?} {:?}",
        req.actor,
        test.client(),
        config(&test.base)
    );
    for canary in [PARTY, RECORD, "synthetic", "mandate-key", "guardianship"] {
        assert!(!debug.contains(canary));
    }
}

#[tokio::test]
async fn mandate_cache_serves_an_allowed_answer_for_at_most_60_seconds() {
    let test = fixture(answer(allowed()), StatusCode::OK).await;
    let first = test.check().await;
    assert!(matches!(first, MandateCheckResult::Allowed(_)));

    // Resume before socket I/O so a paused runtime cannot skip to a timeout.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::time::resume();
    assert_eq!(test.check().await, first);
    assert_eq!(test.calls.load(Ordering::SeqCst), 1);

    // The hit must not extend the original observation.
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::time::resume();
    assert_eq!(test.check().await, first);
    assert_eq!(test.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn mandate_cache_evicts_the_oldest_of_4096_entries_even_after_a_hit() {
    let mut cache = MandateCache::default();
    let register = LocalId::new("civil").unwrap();
    let mut req = request();
    let mut key = |party| {
        req.party = Uuid::from_u128(party);
        CacheKey::new(&register, &req)
    };
    let mandate: Mandate = serde_json::from_value(allowed()["mandate"].clone()).unwrap();
    let started = Instant::now();
    for party in 1..=4096 {
        cache.insert(key(party), &mandate, started);
    }
    assert_eq!(cache.get(&key(1)).as_ref(), Some(&mandate));
    cache.insert(key(4097), &mandate, started);
    assert!(cache.get(&key(1)).is_none());
    for party in [2, 4096, 4097] {
        assert_eq!(cache.get(&key(party)).as_ref(), Some(&mandate));
    }
}

#[tokio::test]
async fn mandate_cache_age_includes_observation_latency_and_is_bounded_locally() {
    // A caller can spend part of the budget before this check, but cannot
    // extend the cache lifetime by supplying a start instant in the future.
    let offset = Duration::from_secs(5);
    for (future, remaining) in [(false, 55), (true, 60)] {
        let test = fixture(answer(allowed()), StatusCode::OK).await;
        let now = Instant::now();
        let started = if future { now + offset } else { now - offset };
        let first = test.client().check(&request(), started).await;
        assert!(matches!(first, MandateCheckResult::Allowed(_)));
        assert_eq!(test.check().await, first);
        assert_eq!(test.calls.load(Ordering::SeqCst), 1);

        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(remaining)).await;
        tokio::time::resume();
        assert_eq!(test.check().await, first);
        assert_eq!(test.calls.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn mandate_cache_never_outlives_valid_until() {
    let mut body = allowed();
    let end = Utc::now() + Duration::from_secs(2);
    body["mandate"]["validUntil"] = json!(end.to_rfc3339());
    let test = fixture(answer(body), StatusCode::OK).await;
    let first = test.check().await;
    assert!(matches!(first, MandateCheckResult::Allowed(_)));
    assert_eq!(test.check().await, first);
    assert_eq!(test.calls.load(Ordering::SeqCst), 1);

    // validUntil is a UTC instant. The register repeats the now-expired row.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        test.check().await,
        MandateCheckResult::Unavailable(UnavailableReason::AnswerMalformed)
    );
    assert_eq!(test.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn mandate_cache_never_stores_refused_or_unavailable() {
    for (reply, expected) in [
        (
            answer(json!(MandateCheckAnswer::Refused {})),
            MandateCheckResult::Refused,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE.into_response(),
            MandateCheckResult::Unavailable(UnavailableReason::RegisterError),
        ),
    ] {
        let test = fixture(reply, StatusCode::OK).await;
        assert_eq!(test.check().await, expected);
        assert_eq!(test.check().await, expected);
        assert_eq!(test.calls.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn mandate_cache_key_separates_register_actor_party_source_operation_and_basis() {
    let test = fixture_with_register(StatusCode::OK, |body| {
        if body == request_json() {
            answer(allowed())
        } else {
            answer(json!(MandateCheckAnswer::Refused {}))
        }
    })
    .await;
    let civil = config(&test.base);
    let mut other = civil.clone();
    other.audience = ExternalId::new("urn:register:other").unwrap();
    // A hit for the other register would bypass its unavailable credential.
    other.token_endpoint = Url::new(format!("{}/missing", test.base)).unwrap();
    let registry = activate_entries(BTreeMap::from([
        (LocalId::new("civil").unwrap(), civil),
        (LocalId::new("other").unwrap(), other),
    ]));
    let client = registry.by_audience(AUDIENCE).unwrap();
    let first = client.check(&request(), Instant::now()).await;
    assert!(matches!(first, MandateCheckResult::Allowed(_)));
    let mut another_call = request();
    another_call.context = Some("another.context.token".to_owned());
    assert_eq!(client.check(&another_call, Instant::now()).await, first);
    assert_eq!(test.calls.load(Ordering::SeqCst), 1);

    for context in [None, Some("x".repeat(MAX_REQUEST_BYTES))] {
        another_call.context = context;
        assert_eq!(
            client.check(&another_call, Instant::now()).await,
            MandateCheckResult::Unavailable(UnavailableReason::RegisterRejectedRequest)
        );
    }
    assert_eq!(
        client.check(&request(), Instant::now() - BUDGET).await,
        MandateCheckResult::Unavailable(UnavailableReason::RegisterTimeout)
    );
    assert_eq!(test.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        registry
            .by_audience("urn:register:other")
            .unwrap()
            .check(&request(), Instant::now())
            .await,
        MandateCheckResult::Unavailable(UnavailableReason::CredentialUnavailable)
    );

    let mut issuer = request();
    issuer.actor.issuer = "urn:other:issuer".to_owned();
    let mut subject = request();
    subject.actor.subject = "another-subject".to_owned();
    let mut party = request();
    party.party = Uuid::new_v4();
    let mut source = request();
    source.mandate_source = LocalId::new("trusteeship").unwrap();
    let mut operation = request();
    operation.operation = MandateOperation::Download;
    let mut basis = request();
    basis.basis = MandateBasis::ServiceStated;
    basis.context = None;
    for changed in [issuer, subject, party, source, operation, basis] {
        assert_eq!(
            client.check(&changed, Instant::now()).await,
            MandateCheckResult::Refused
        );
    }
    assert_eq!(test.calls.load(Ordering::SeqCst), 7);
}

//! The wallet response endpoint and the Evidence read endpoint, through the
//! router with a simulated wallet that encrypts with the platform's test JWE
//! encrypter.

mod common;

use std::sync::{atomic::Ordering, Arc};

use axum::http::StatusCode;
use axum_test::{TestResponse, TestServer};
use common::{assert_audit_trace_pair, bearer, Harness, Options, HOST, READ_SCOPE};
use registry_evidence_oid4vp::{
    metrics::Event,
    response::Submission,
    service::{build_app, VerifierService},
    session::{audit_ref, Clock, Prior},
};
use registry_platform_crypto::jwe::{encrypt_compact_ecdh_es_for_tests, JweEnc};
use registry_platform_httpsec::response_trace_id;
use registry_platform_testing::assert_json_absent_strings;
use serde_json::{json, Map, Value};

const PID_VALUE: &str = "Maria-Santos-PID-claim-value";

struct Exchange {
    reference: String,
    request_id: String,
    nonce: String,
    state: String,
    key: Map<String, Value>,
}

async fn start(
    harness: &Harness,
    server: &TestServer,
    service: &VerifierService,
    policy: &str,
    subject: &str,
) -> Exchange {
    let token = harness.applicant_token("portal", subject);
    let created: Value = server
        .post("/v1/sessions")
        .add_header("authorization", bearer(&token))
        .json(&json!({ "policy": policy }))
        .await
        .json();
    let reference = created["reference"].as_str().unwrap().to_owned();
    let request_id = created["requestUri"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned();
    // The wallet reads the secrets from the signed request object; the test
    // reads them from the session it created.
    let (nonce, state, key) = service
        .store()
        .with_by_reference(&reference, |session| {
            (
                session.nonce.clone(),
                session.state.clone(),
                session.encryption_key.public_jwk(),
            )
        })
        .expect("the session is live");
    Exchange {
        reference,
        request_id,
        nonce,
        state,
        key,
    }
}

/// The wallet's `vp_token` for the `national-id` policy.
fn national_id_payload(exchange: &Exchange) -> Value {
    json!({
        "vp_token": {"national_id": [format!("eyJhbGciOiJFUzI1NiJ9.{PID_VALUE}~eyJraWQiOiIxIn0")]},
        "state": exchange.state,
    })
}

fn seal(exchange: &Exchange, payload: &Value, enc: JweEnc, kid: Option<&str>) -> String {
    encrypt_compact_ecdh_es_for_tests(
        payload.to_string().as_bytes(),
        &exchange.key,
        enc,
        b"",
        b"",
        kid,
    )
    .expect("the simulated wallet encrypts")
}

/// Seal `plaintext` exactly as written, so a test can send JSON that no
/// `Value` could hold, such as a repeated member.
fn seal_raw(exchange: &Exchange, plaintext: &str) -> String {
    let kid = exchange.key["kid"].as_str().unwrap().to_owned();
    encrypt_compact_ecdh_es_for_tests(
        plaintext.as_bytes(),
        &exchange.key,
        JweEnc::A128Gcm,
        b"",
        b"",
        Some(&kid),
    )
    .expect("the simulated wallet encrypts")
}

fn seal_to_session(exchange: &Exchange, payload: &Value) -> String {
    let kid = exchange.key["kid"].as_str().unwrap().to_owned();
    seal(exchange, payload, JweEnc::A128Gcm, Some(&kid))
}

async fn post_response(server: &TestServer, request_id: &str, jwe: &str) -> TestResponse {
    server
        .post(&format!("/v1/responses/{request_id}"))
        .content_type("application/x-www-form-urlencoded")
        .bytes(format!("response={jwe}").into())
        .await
}

fn assert_refused(response: &TestResponse) {
    response.assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(
        response.json::<Value>(),
        json!({"error": "invalid_request"})
    );
}

async fn read(
    server: &TestServer,
    token: &str,
    reference: &str,
    issuer: &str,
    subject: &str,
) -> TestResponse {
    server
        .post("/v1/presentations/read")
        .add_header("authorization", bearer(token))
        .json(&json!({
            "reference": reference,
            "principal": {"issuer": issuer, "subject": subject},
        }))
        .await
}

#[tokio::test]
async fn a_valid_response_is_accepted_for_each_policy_encryption() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    for enc in [JweEnc::A128Gcm, JweEnc::A256Gcm] {
        let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
        let kid = exchange.key["kid"].as_str().unwrap().to_owned();
        let jwe = seal(&exchange, &national_id_payload(&exchange), enc, Some(&kid));
        let accepted = post_response(&server, &exchange.request_id, &jwe).await;
        accepted.assert_status_ok();
        assert_eq!(accepted.header("content-type"), "application/json");
        assert_eq!(accepted.header("cache-control"), "no-store");
        assert_eq!(accepted.json::<Value>(), json!({}));
    }
}

#[tokio::test]
async fn only_the_evidence_service_credential_reads() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let jwe = seal_to_session(&exchange, &national_id_payload(&exchange));
    post_response(&server, &exchange.request_id, &jwe)
        .await
        .assert_status_ok();
    let issuer = harness.idp.issuer();

    let anonymous = server
        .post("/v1/presentations/read")
        .json(&json!({"reference": exchange.reference,
            "principal": {"issuer": issuer, "subject": "user-1"}}))
        .await;
    anonymous.assert_status_unauthorized();
    assert_eq!(anonymous.header("www-authenticate"), "Bearer");

    let applicant = harness.applicant_token("portal", "user-1");
    let wrong_client = harness.token("portal", "user-1", READ_SCOPE);
    let missing_scope = harness.token("evidence", "evidence-service", "something:else");
    for token in [&applicant, &wrong_client, &missing_scope] {
        let refused = read(&server, token, &exchange.reference, &issuer, "user-1").await;
        refused.assert_status_forbidden();
        assert!(refused.maybe_header("www-authenticate").is_none());
    }

    read(
        &server,
        &harness.evidence_token(),
        &exchange.reference,
        &issuer,
        "user-1",
    )
    .await
    .assert_status_ok();
}

#[tokio::test]
async fn a_read_returns_the_presentation_and_the_session_context() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let payload = national_id_payload(&exchange);
    let presentation = payload["vp_token"].clone();
    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &payload),
    )
    .await
    .assert_status_ok();
    harness.time.fetch_add(7, Ordering::SeqCst);
    let received_at = harness.time.load(Ordering::SeqCst) - 7;

    let issuer = harness.idp.issuer();
    let response = read(
        &server,
        &harness.evidence_token(),
        &exchange.reference,
        &issuer,
        "user-1",
    )
    .await;
    response.assert_status_ok();
    assert_eq!(response.header("cache-control"), "no-store");
    let body: Value = response.json();
    assert_eq!(body["presentation"], presentation);
    let context = &body["context"];
    assert_eq!(context["nonce"], exchange.nonce);
    assert_eq!(context["clientId"], format!("x509_san_dns:{HOST}"));
    assert_eq!(
        context["responseUri"],
        format!("https://{HOST}/v1/responses/{}", exchange.request_id)
    );
    assert_eq!(context["policyId"], "national-id");
    assert_eq!(
        context["createdBy"],
        json!({"issuer": issuer, "subject": "user-1"})
    );
    let thumbprint = service
        .store()
        .with_by_reference(&exchange.reference, |s| {
            s.encryption_key.thumbprint().unwrap()
        })
        .unwrap();
    assert_eq!(context["responseKeyThumbprint"], thumbprint);
    assert_eq!(
        context["receivedAt"],
        chrono::DateTime::from_timestamp(i64::try_from(received_at).unwrap(), 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    // The first successful read consumed the presentation: a later read of the
    // same reference is the 404 an unknown reference gets.
    let unknown = read(
        &server,
        &harness.evidence_token(),
        &"A".repeat(43),
        &issuer,
        "user-1",
    )
    .await;
    let again = read(
        &server,
        &harness.evidence_token(),
        &exchange.reference,
        &issuer,
        "user-1",
    )
    .await;
    again.assert_status_not_found();
    assert_eq!(again.text(), unknown.text());
    assert_eq!(again.header("content-type"), unknown.header("content-type"));
    assert!(!again.text().contains(PID_VALUE));
}

#[tokio::test]
async fn a_read_releases_the_held_bytes_and_leaves_the_status() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let jwe = seal_to_session(&exchange, &national_id_payload(&exchange));
    post_response(&server, &exchange.request_id, &jwe)
        .await
        .assert_status_ok();
    assert!(service.store().held_presentation_bytes() > 0);

    let issuer = harness.idp.issuer();
    read(
        &server,
        &harness.evidence_token(),
        &exchange.reference,
        &issuer,
        "user-1",
    )
    .await
    .assert_status_ok();
    assert_eq!(service.store().held_presentation_bytes(), 0);
    // The wallet's own retry of the identical response is still answered, and
    // the portal still sees the session as received.
    post_response(&server, &exchange.request_id, &jwe)
        .await
        .assert_status_ok();
    let status = server
        .get(&format!("/v1/sessions/{}", exchange.reference))
        .add_header(
            "authorization",
            bearer(&harness.applicant_token("portal", "user-1")),
        )
        .await;
    status.assert_status_ok();
    assert_eq!(status.json::<Value>()["status"], "received");
}

#[tokio::test]
async fn a_wallet_error_is_consumed_by_its_first_read() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();
    let failed = start(&harness, &server, &service, "national-id", "user-1").await;
    let error = json!({"error": "access_denied", "state": failed.state});
    post_response(
        &server,
        &failed.request_id,
        &seal_to_session(&failed, &error),
    )
    .await
    .assert_status_ok();
    read(&server, &token, &failed.reference, &issuer, "user-1")
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    read(&server, &token, &failed.reference, &issuer, "user-1")
        .await
        .assert_status_not_found();
}

#[tokio::test]
async fn a_read_that_does_not_succeed_consumes_nothing() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();

    // Still pending.
    read(&server, &token, &exchange.reference, &issuer, "user-1")
        .await
        .assert_status(StatusCode::CONFLICT);
    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &national_id_payload(&exchange)),
    )
    .await
    .assert_status_ok();

    // Wrong principal, unauthenticated, unknown reference.
    read(&server, &token, &exchange.reference, &issuer, "user-2")
        .await
        .assert_status_not_found();
    server
        .post("/v1/presentations/read")
        .json(&json!({"reference": exchange.reference,
            "principal": {"issuer": issuer, "subject": "user-1"}}))
        .await
        .assert_status_unauthorized();
    read(&server, &token, &"A".repeat(43), &issuer, "user-1")
        .await
        .assert_status_not_found();

    read(&server, &token, &exchange.reference, &issuer, "user-1")
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn a_rate_limited_read_consumes_nothing() {
    let harness = Harness::new(&Options {
        evidence_read_burst: 1,
        ..Options::default()
    })
    .await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &national_id_payload(&exchange)),
    )
    .await
    .assert_status_ok();
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();
    // The one-read burst goes to a pending-style miss, then the real read is
    // refused for rate.
    read(&server, &token, &"A".repeat(43), &issuer, "user-1")
        .await
        .assert_status_not_found();
    read(&server, &token, &exchange.reference, &issuer, "user-1")
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
    // Refused before the session is touched: the presentation is still held.
    assert!(service.store().held_presentation_bytes() > 0);
}

#[tokio::test]
async fn two_concurrent_reads_yield_exactly_one_result() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();
    for round in 0..5 {
        let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
        post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &national_id_payload(&exchange)),
        )
        .await
        .assert_status_ok();
        let (first, second) = tokio::join!(
            read(&server, &token, &exchange.reference, &issuer, "user-1"),
            read(&server, &token, &exchange.reference, &issuer, "user-1"),
        );
        let mut statuses = [first.status_code(), second.status_code()];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::NOT_FOUND],
            "round {round}"
        );
    }
}

#[tokio::test]
async fn a_delivered_read_is_journalled_as_consumed() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &national_id_payload(&exchange)),
    )
    .await
    .assert_status_ok();
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();
    read(&server, &token, &exchange.reference, &issuer, "user-1")
        .await
        .assert_status_ok();
    read(&server, &token, &exchange.reference, &issuer, "user-1")
        .await
        .assert_status_not_found();
    let journal = harness.audit_journal();
    assert!(journal.contains("delivered_and_consumed"), "{journal}");
    assert!(journal.contains("not_found"), "{journal}");
}

#[tokio::test]
async fn a_foreign_principal_and_an_unknown_reference_read_identically() {
    for posture in [
        registry_platform_config::Posture::Production,
        registry_platform_config::Posture::Development,
    ] {
        let harness = Harness::new(&Options::default()).await;
        let (server, service) = harness.server_with_posture(posture).await;
        let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
        post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &national_id_payload(&exchange)),
        )
        .await
        .assert_status_ok();
        let issuer = harness.idp.issuer();
        let token = harness.evidence_token();

        let unknown = read(&server, &token, &"A".repeat(43), &issuer, "user-1").await;
        unknown.assert_status_not_found();
        let other_subject = read(&server, &token, &exchange.reference, &issuer, "user-2").await;
        let other_issuer = read(
            &server,
            &token,
            &exchange.reference,
            "https://other.example",
            "user-1",
        )
        .await;
        for refused in [&other_subject, &other_issuer] {
            refused.assert_status_not_found();
            assert_eq!(refused.text(), unknown.text(), "posture={posture:?}");
            assert_eq!(
                refused.header("content-type"),
                unknown.header("content-type"),
                "posture={posture:?}"
            );
        }
        let unknown_body: Value = unknown.json();
        if posture == registry_platform_config::Posture::Production {
            assert!(
                unknown_body.get("failedCheck").is_none(),
                "production must omit failedCheck: {unknown_body}"
            );
        } else {
            assert_eq!(
                unknown_body["failedCheck"], "visibility",
                "development must name visibility identically: {unknown_body}"
            );
        }
    }
}

#[tokio::test]
async fn a_pending_session_reads_as_not_yet_presented() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let issuer = harness.idp.issuer();
    let pending = read(
        &server,
        &harness.evidence_token(),
        &exchange.reference,
        &issuer,
        "user-1",
    )
    .await;
    pending.assert_status(StatusCode::CONFLICT);
    let body: Value = pending.json();
    assert_eq!(
        body["type"],
        "https://id.registrystack.org/problems/registry-evidence-oid4vp/not-yet-presented"
    );
    assert!(body.get("presentation").is_none());
}

#[tokio::test]
async fn only_one_response_is_accepted_per_session() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let first = seal_to_session(&exchange, &national_id_payload(&exchange));
    post_response(&server, &exchange.request_id, &first)
        .await
        .assert_status_ok();

    // Identical bytes: the same answer, nothing changes.
    let retry = post_response(&server, &exchange.request_id, &first).await;
    retry.assert_status_ok();
    assert_eq!(retry.json::<Value>(), json!({}));

    // A different, otherwise valid response is refused.
    let mut other = national_id_payload(&exchange);
    other["vp_token"]["national_id"] = json!(["a-different-presentation"]);
    assert_refused(
        &post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &other),
        )
        .await,
    );
    // The same payload under a fresh encryption is different bytes.
    assert_refused(
        &post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &national_id_payload(&exchange)),
        )
        .await,
    );

    let issuer = harness.idp.issuer();
    let body: Value = read(
        &server,
        &harness.evidence_token(),
        &exchange.reference,
        &issuer,
        "user-1",
    )
    .await
    .json();
    assert_eq!(
        body["presentation"],
        national_id_payload(&exchange)["vp_token"]
    );
}

#[tokio::test]
async fn a_response_is_refused_for_the_wrong_state_session_key_or_encryption() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;

    // Wrong state, and no state.
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let mut wrong_state = national_id_payload(&exchange);
    wrong_state["state"] = json!("not-the-state");
    assert_refused(
        &post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &wrong_state),
        )
        .await,
    );
    let mut no_state = national_id_payload(&exchange);
    no_state.as_object_mut().unwrap().remove("state");
    assert_refused(
        &post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &no_state),
        )
        .await,
    );

    // Wrong or missing `kid`.
    let payload = national_id_payload(&exchange);
    for kid in [Some("another-key"), None] {
        let jwe = seal(&exchange, &payload, JweEnc::A128Gcm, kid);
        assert_refused(&post_response(&server, &exchange.request_id, &jwe).await);
    }

    // Encrypted to another session's key.
    let other = start(&harness, &server, &service, "national-id", "user-1").await;
    let to_other = seal(
        &other,
        &payload,
        JweEnc::A128Gcm,
        Some(other.key["kid"].as_str().unwrap()),
    );
    assert_refused(&post_response(&server, &exchange.request_id, &to_other).await);

    // `enc` outside the policy's list: age-check accepts only A256GCM.
    let age = start(&harness, &server, &service, "age-check", "user-1").await;
    let age_payload = json!({"vp_token": {"age": ["x"]}, "state": age.state});
    let kid = age.key["kid"].as_str().unwrap().to_owned();
    assert_refused(
        &post_response(
            &server,
            &age.request_id,
            &seal(&age, &age_payload, JweEnc::A128Gcm, Some(&kid)),
        )
        .await,
    );
    post_response(
        &server,
        &age.request_id,
        &seal(&age, &age_payload, JweEnc::A256Gcm, Some(&kid)),
    )
    .await
    .assert_status_ok();

    // Garbage, an unknown request id, and the wrong content type read the
    // same as a decryption failure.
    assert_refused(&post_response(&server, &exchange.request_id, "not.a.jwe").await);
    let jwe = seal_to_session(&exchange, &payload);
    assert_refused(&post_response(&server, &"B".repeat(43), &jwe).await);
    assert_refused(
        &server
            .post(&format!("/v1/responses/{}", exchange.request_id))
            .json(&json!({"response": jwe}))
            .await,
    );
    assert_refused(
        &server
            .post(&format!("/v1/responses/{}", exchange.request_id))
            .content_type("application/x-www-form-urlencoded")
            .bytes("other=1".into())
            .await,
    );

    // None of that spent the session: the right response still lands.
    post_response(&server, &exchange.request_id, &jwe)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn a_payload_that_repeats_a_member_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let token = format!("eyJhbGciOiJFUzI1NiJ9.{PID_VALUE}~eyJraWQiOiIxIn0");
    let vp_token = format!(r#"{{"national_id":["{token}"]}}"#);

    // `state` repeated, the last value the right one: a parser that keeps the
    // last member would accept it.
    let repeated_state = format!(
        r#"{{"state":"not-the-state","vp_token":{vp_token},"state":"{}"}}"#,
        exchange.state
    );
    assert_refused(
        &post_response(
            &server,
            &exchange.request_id,
            &seal_raw(&exchange, &repeated_state),
        )
        .await,
    );

    // `vp_token` repeated, the last one the right one.
    let repeated_vp_token = format!(
        r#"{{"vp_token":{{"unknown":["x"]}},"vp_token":{vp_token},"state":"{}"}}"#,
        exchange.state
    );
    assert_refused(
        &post_response(
            &server,
            &exchange.request_id,
            &seal_raw(&exchange, &repeated_vp_token),
        )
        .await,
    );

    // The same payload without a repeat lands, so the refusals above are the
    // repeat and nothing else.
    let single = format!(r#"{{"vp_token":{vp_token},"state":"{}"}}"#, exchange.state);
    post_response(&server, &exchange.request_id, &seal_raw(&exchange, &single))
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn an_expired_session_refuses_a_response() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let jwe = seal_to_session(&exchange, &national_id_payload(&exchange));
    harness.time.fetch_add(300, Ordering::SeqCst);
    assert_refused(&post_response(&server, &exchange.request_id, &jwe).await);
}

#[tokio::test]
async fn a_vp_token_must_match_the_policy_query() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let presentation = "a-presentation";
    let oversize = "x".repeat(256 * 1024 + 1);
    let cases: Vec<(&str, Value)> = vec![
        (
            "unknown query id",
            json!({"national_id": [presentation], "extra": [presentation]}),
        ),
        ("missing required query", json!({})),
        ("only an unknown query", json!({"other": [presentation]})),
        ("empty array", json!({"national_id": []})),
        (
            "two presentations",
            json!({"national_id": [presentation, presentation]}),
        ),
        ("empty string", json!({"national_id": [""]})),
        ("object presentation", json!({"national_id": [{"a": 1}]})),
        ("not an array", json!({"national_id": presentation})),
        ("oversize presentation", json!({"national_id": [oversize]})),
        ("vp_token not an object", json!([presentation])),
    ];
    for (name, vp_token) in cases {
        let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
        let payload = json!({"vp_token": vp_token, "state": exchange.state});
        let refused = post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &payload),
        )
        .await;
        assert_eq!(refused.status_code(), StatusCode::BAD_REQUEST, "{name}");
        assert_eq!(
            refused.json::<Value>(),
            json!({"error": "invalid_request"}),
            "{name}"
        );
        // The session is still open afterwards.
        post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &national_id_payload(&exchange)),
        )
        .await
        .assert_status_ok();
    }
}

#[tokio::test]
async fn the_response_body_is_bounded_before_it_is_read() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let body = format!("response={}", "A".repeat(2 * 1024 * 1024));
    let refused = server
        .post(&format!("/v1/responses/{}", exchange.request_id))
        .content_type("application/x-www-form-urlencoded")
        .bytes(body.into())
        .await;
    refused.assert_status(StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn a_presentation_at_the_size_limit_is_accepted() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let payload = json!({
        "vp_token": {"national_id": ["x".repeat(256 * 1024)]},
        "state": exchange.state,
    });
    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &payload),
    )
    .await
    .assert_status_ok();
}

/// A response whose one presentation is `length` bytes.
fn sized_payload(exchange: &Exchange, length: usize) -> Value {
    json!({
        "vp_token": {"national_id": ["x".repeat(length)]},
        "state": exchange.state,
    })
}

#[tokio::test]
async fn held_presentation_bytes_are_bounded_across_the_store() {
    const BUDGET: u64 = 1_048_576;
    let harness = Harness::new(&Options {
        maximum_held_presentation_bytes: BUDGET,
        ..Options::default()
    })
    .await;
    let (server, service) = harness.server().await;
    let max = 256 * 1024;

    // Three maximum-size presentations, then one byte short of the budget,
    // then one byte to land exactly on it.
    for length in [max, max, max, max - 1, 1] {
        let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
        post_response(
            &server,
            &exchange.request_id,
            &seal_to_session(&exchange, &sized_payload(&exchange, length)),
        )
        .await
        .assert_status_ok();
    }
    assert_eq!(service.store().held_presentation_bytes(), BUDGET);

    // One byte more is refused: 503, retryable, and the session stays pending.
    let over = start(&harness, &server, &service, "national-id", "user-1").await;
    let before_refusal = harness.audit_entries().len();
    let refused = post_response(
        &server,
        &over.request_id,
        &seal_to_session(&over, &sized_payload(&over, 1)),
    )
    .await;
    refused.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    let refusal_trace = response_trace_id(refused.headers())
        .unwrap()
        .as_str()
        .to_owned();
    assert!(refused.maybe_header("retry-after").is_some());
    assert_eq!(
        refused.json::<Value>(),
        json!({"error": "temporarily_unavailable"})
    );
    assert_eq!(service.store().held_presentation_bytes(), BUDGET);
    let token = harness.applicant_token("portal", "user-1");
    let pending = server
        .get(&format!("/v1/sessions/{}", over.reference))
        .add_header("authorization", bearer(&token))
        .await;
    assert_eq!(pending.json::<Value>()["status"], "pending");

    // The refusal is audited under the 503 response trace, without the presentation.
    let refusal_entries = harness.audit_entries();
    assert_audit_trace_pair(
        &refusal_entries[before_refusal..],
        "response_refusal",
        "held_presentation_budget",
        &audit_ref(&over.reference),
        &refusal_trace,
        &["traceparent", "tracestate"],
    );

    // A wallet error holds no presentation, so it is not refused.
    let failed = start(&harness, &server, &service, "national-id", "user-1").await;
    let error = json!({"error": "access_denied", "state": failed.state});
    post_response(
        &server,
        &failed.request_id,
        &seal_to_session(&failed, &error),
    )
    .await
    .assert_status_ok();

    // Results that expire release their bytes without waiting for a sweep:
    // the same response lands once the earlier results are past their hold.
    harness.time.fetch_add(1_800, Ordering::SeqCst);
    let fresh = start(&harness, &server, &service, "national-id", "user-1").await;
    post_response(
        &server,
        &fresh.request_id,
        &seal_to_session(&fresh, &sized_payload(&fresh, 1)),
    )
    .await
    .assert_status_ok();
    assert_eq!(service.store().held_presentation_bytes(), 1);
}

#[tokio::test]
async fn a_discarded_session_releases_its_held_bytes() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &sized_payload(&exchange, 1_000)),
    )
    .await
    .assert_status_ok();
    assert_eq!(service.store().held_presentation_bytes(), 1_000);
    service.store().discard(&exchange.reference);
    assert_eq!(service.store().held_presentation_bytes(), 0);
}

#[tokio::test]
async fn a_wallet_error_fails_the_session_with_a_closed_category() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();

    // Encrypted, and plain (section 8.3.1 lets a wallet that cannot encrypt
    // send the error unencrypted).
    let encrypted = start(&harness, &server, &service, "national-id", "user-1").await;
    let payload = json!({
        "error": "access_denied",
        "error_description": "Maria Santos refused",
        "state": encrypted.state,
    });
    post_response(
        &server,
        &encrypted.request_id,
        &seal_to_session(&encrypted, &payload),
    )
    .await
    .assert_status_ok();
    let failed = read(&server, &token, &encrypted.reference, &issuer, "user-1").await;
    failed.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    let body: Value = failed.json();
    assert_eq!(
        body["type"],
        "https://id.registrystack.org/problems/registry-evidence-oid4vp/wallet-error"
    );
    assert_eq!(body["category"], "access_denied");
    assert!(!failed.text().contains("Maria"));

    let plain = start(&harness, &server, &service, "national-id", "user-1").await;
    let form = format!(
        "error=something_new&error_description=Maria%20Santos&state={}",
        plain.state
    );
    server
        .post(&format!("/v1/responses/{}", plain.request_id))
        .content_type("application/x-www-form-urlencoded")
        .bytes(form.into())
        .await
        .assert_status_ok();
    let body: Value = read(&server, &token, &plain.reference, &issuer, "user-1")
        .await
        .json();
    assert_eq!(body["category"], "other");

    // A plain error needs the session's state.
    let guessed = start(&harness, &server, &service, "national-id", "user-1").await;
    for form in ["error=access_denied", "error=access_denied&state=guess"] {
        let refused = server
            .post(&format!("/v1/responses/{}", guessed.request_id))
            .content_type("application/x-www-form-urlencoded")
            .bytes(form.to_owned().into())
            .await;
        assert_refused(&refused);
    }
    assert_eq!(
        read(&server, &token, &guessed.reference, &issuer, "user-1")
            .await
            .status_code(),
        StatusCode::CONFLICT
    );

    // A failed session accepts nothing more.
    assert_refused(
        &post_response(
            &server,
            &encrypted.request_id,
            &seal_to_session(&encrypted, &national_id_payload(&encrypted)),
        )
        .await,
    );
}

#[tokio::test]
async fn the_portal_sees_received_and_failed_without_content() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let token = harness.applicant_token("portal", "user-1");
    let status = |reference: String| {
        let server = &server;
        let token = token.clone();
        async move {
            server
                .get(&format!("/v1/sessions/{reference}"))
                .add_header("authorization", bearer(&token))
                .await
        }
    };

    let received = start(&harness, &server, &service, "national-id", "user-1").await;
    post_response(
        &server,
        &received.request_id,
        &seal_to_session(&received, &national_id_payload(&received)),
    )
    .await
    .assert_status_ok();
    let response = status(received.reference.clone()).await;
    assert_eq!(response.json::<Value>()["status"], "received");
    assert!(!response.text().contains(PID_VALUE));

    let failed = start(&harness, &server, &service, "national-id", "user-1").await;
    let error = json!({"error": "access_denied", "state": failed.state});
    post_response(
        &server,
        &failed.request_id,
        &seal_to_session(&failed, &error),
    )
    .await
    .assert_status_ok();
    let failed_status = status(failed.reference.clone()).await;
    let failed_body: Value = failed_status.json();
    assert_eq!(failed_body["status"], "failed");
    // Only the closed category is shown; nothing else the wallet sent.
    assert_eq!(failed_body["failureCategory"], "access_denied");
    assert!(response.json::<Value>().get("failureCategory").is_none());

    let other = start(&harness, &server, &service, "national-id", "user-1").await;
    let unknown_code = json!({
        "error": "Maria Santos refused",
        "error_description": PID_VALUE,
        "state": other.state,
    });
    post_response(
        &server,
        &other.request_id,
        &seal_to_session(&other, &unknown_code),
    )
    .await
    .assert_status_ok();
    let other_status = status(other.reference.clone()).await;
    assert_eq!(other_status.json::<Value>()["failureCategory"], "other");
    assert!(!other_status.text().contains("Maria"));
    assert!(!other_status.text().contains(PID_VALUE));
}

#[tokio::test]
async fn the_result_is_dropped_when_its_hold_ends() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &national_id_payload(&exchange)),
    )
    .await
    .assert_status_ok();
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();

    // Past the exchange window, inside the result hold (1800 seconds).
    harness.time.fetch_add(1_000, Ordering::SeqCst);
    read(&server, &token, &exchange.reference, &issuer, "user-1")
        .await
        .assert_status_ok();
    assert_eq!(service.store().cleanup(), 0);

    harness.time.fetch_add(800, Ordering::SeqCst);
    read(&server, &token, &exchange.reference, &issuer, "user-1")
        .await
        .assert_status_not_found();
    assert_eq!(service.store().cleanup(), 1);
    assert!(service.store().is_empty());
}

#[tokio::test]
async fn the_audit_journal_records_the_outcomes_and_leaks_nothing() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let jwe = seal_to_session(&exchange, &national_id_payload(&exchange));
    assert_refused(
        &post_response(
            &server,
            &exchange.request_id,
            &seal(
                &exchange,
                &national_id_payload(&exchange),
                JweEnc::A128Gcm,
                Some("bad"),
            ),
        )
        .await,
    );
    post_response(&server, &exchange.request_id, &jwe)
        .await
        .assert_status_ok();
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();
    read(&server, &token, &exchange.reference, &issuer, "user-1")
        .await
        .assert_status_ok();
    read(&server, &token, &exchange.reference, &issuer, "user-2")
        .await
        .assert_status_not_found();

    let failed = start(&harness, &server, &service, "national-id", "user-1").await;
    let error =
        json!({"error": "access_denied", "error_description": PID_VALUE, "state": failed.state});
    post_response(
        &server,
        &failed.request_id,
        &seal_to_session(&failed, &error),
    )
    .await
    .assert_status_ok();

    let journal = harness.audit_journal();
    for operation in [
        "response_acceptance",
        "response_refusal",
        "wallet_error",
        "evidence_read",
    ] {
        assert!(journal.contains(operation), "{operation} in {journal}");
    }
    assert!(journal.contains("national-id"));
    assert!(journal.contains("sha256:"));
    assert!(journal.contains("access_denied"));
    assert!(journal.contains("principal_mismatch"));

    let presentation = national_id_payload(&exchange)["vp_token"]["national_id"][0]
        .as_str()
        .unwrap()
        .to_owned();
    let mut forbidden = vec![
        presentation,
        PID_VALUE.to_owned(),
        exchange.nonce.clone(),
        exchange.state.clone(),
        failed.state.clone(),
        exchange.reference.clone(),
        failed.reference.clone(),
        exchange.request_id.clone(),
        jwe,
        token,
        harness.applicant_token("portal", "user-1"),
    ];
    forbidden
        .extend(["x", "y", "kid"].map(|member| exchange.key[member].as_str().unwrap().to_owned()));
    for line in journal.lines() {
        let entry: Value = serde_json::from_str(line).expect("each entry is JSON");
        assert_json_absent_strings(&entry, &forbidden).expect("no secret reaches the journal");
    }
    assert!(!journal.contains("user-1"), "principals are pseudonymized");
}

#[tokio::test]
async fn responses_are_rate_limited_per_request_and_globally() {
    let per_request = Harness::new(&Options {
        response_burst_per_request: 2,
        ..Options::default()
    })
    .await;
    let (server, service) = per_request.server().await;
    let exchange = start(&per_request, &server, &service, "national-id", "user-1").await;
    let mut wrong = national_id_payload(&exchange);
    wrong["state"] = json!("wrong");
    let jwe = seal_to_session(&exchange, &wrong);
    assert_refused(&post_response(&server, &exchange.request_id, &jwe).await);
    assert_refused(&post_response(&server, &exchange.request_id, &jwe).await);
    let limited = post_response(&server, &exchange.request_id, &jwe).await;
    limited.assert_status(StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.maybe_header("retry-after").is_some());
    assert_eq!(
        limited.json::<Value>(),
        json!({"error": "temporarily_unavailable"})
    );
    // Another session is not affected.
    let other = start(&per_request, &server, &service, "national-id", "user-1").await;
    post_response(
        &server,
        &other.request_id,
        &seal_to_session(&other, &national_id_payload(&other)),
    )
    .await
    .assert_status_ok();

    let global = Harness::new(&Options {
        wallet_response_burst: 2,
        ..Options::default()
    })
    .await;
    let (server, _service) = global.server().await;
    for _ in 0..2 {
        assert_refused(&post_response(&server, &"C".repeat(43), "x").await);
    }
    post_response(&server, &"C".repeat(43), "x")
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
}

fn wallet_response_schema(status: &str) -> jsonschema::JSONSchema {
    use registry_evidence_oid4vp::contracts::openapi_document;
    let document = openapi_document();
    let responses = &document["paths"]["/v1/responses/{requestId}"]["post"]["responses"];
    let reference = responses[status]["content"]["application/json"]["schema"]["$ref"]
        .as_str()
        .unwrap();
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(
            document
                .pointer(reference.strip_prefix('#').unwrap())
                .unwrap(),
        )
        .unwrap()
}

#[tokio::test]
async fn wallet_errors_validate_against_their_status_specific_response_contract() {
    use registry_platform_config::Posture;
    let refused = wallet_response_schema("400");
    let limited = wallet_response_schema("429");
    let unavailable = wallet_response_schema("503");
    let incorrectly_tagged =
        json!({"error": "temporarily_unavailable", "failedCheck": "rate-limit"});
    assert!(!unavailable.is_valid(&incorrectly_tagged));
    assert!(!refused.is_valid(&json!({"error": "invalid_request", "failedCheck": "rate-limit"})));
    assert!(
        !limited.is_valid(&json!({"error": "temporarily_unavailable", "failedCheck": "purpose"}))
    );

    for posture in [Posture::Production, Posture::Development] {
        let harness = Harness::new(&Options {
            wallet_response_burst: 1,
            ..Options::default()
        })
        .await;
        let (server, _) = harness.server_with_posture(posture).await;
        let reference = "C".repeat(43);
        let first = post_response(&server, &reference, "x").await;
        first.assert_status(StatusCode::BAD_REQUEST);
        let first = first.json::<Value>();
        assert_eq!(first, json!({"error": "invalid_request"}));
        assert!(refused.is_valid(&first));
        let second = post_response(&server, &reference, "x").await;
        second.assert_status(StatusCode::TOO_MANY_REQUESTS);
        let second = second.json::<Value>();
        assert!(limited.is_valid(&second), "{second}");
        assert_eq!(
            second,
            if posture == Posture::Production {
                json!({"error": "temporarily_unavailable"})
            } else {
                incorrectly_tagged.clone()
            }
        );
    }
}

#[tokio::test]
async fn reads_are_rate_limited_per_evidence_client() {
    let harness = Harness::new(&Options {
        evidence_read_burst: 2,
        ..Options::default()
    })
    .await;
    let (server, _service) = harness.server().await;
    let issuer = harness.idp.issuer();
    let token = harness.evidence_token();
    for _ in 0..2 {
        read(&server, &token, &"A".repeat(43), &issuer, "user-1")
            .await
            .assert_status_not_found();
    }
    let limited = read(&server, &token, &"A".repeat(43), &issuer, "user-1").await;
    limited.assert_status(StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.maybe_header("retry-after").is_some());
}

#[tokio::test]
async fn an_audit_failure_refuses_the_response_and_leaves_the_session_pending() {
    use registry_platform_config::Posture;
    let schema = wallet_response_schema("503");
    for posture in [Posture::Production, Posture::Development] {
        assert_wallet_audit_failure(posture, &schema).await;
    }
}

async fn assert_wallet_audit_failure(
    posture: registry_platform_config::Posture,
    schema: &jsonschema::JSONSchema,
) {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server_with_posture(posture).await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let jwe = seal_to_session(&exchange, &national_id_payload(&exchange));

    // Swapping the journal file for another makes the writer refuse entries.
    let moved = harness.audit_path.with_extension("moved");
    std::fs::rename(&harness.audit_path, &moved).unwrap();
    std::fs::write(&harness.audit_path, b"").unwrap();
    let refused = post_response(&server, &exchange.request_id, &jwe).await;
    refused.assert_status(StatusCode::SERVICE_UNAVAILABLE);
    let body = refused.json::<Value>();
    assert_eq!(body, json!({"error": "temporarily_unavailable"}));
    assert!(schema.is_valid(&body), "{body}");
    assert!(refused.maybe_header("retry-after").is_some());
    // The reservation was released: the session holds nothing for this
    // response and reads as pending.
    let digest = Submission::Encrypted(jwe).digest();
    let (status, prior) = service
        .store()
        .with_by_reference(&exchange.reference, |session| {
            (session.status(), session.prior(&digest))
        })
        .unwrap();
    assert_eq!(status.as_str(), "pending");
    assert_eq!(prior, Prior::None);
}

#[tokio::test]
async fn a_response_recorded_as_accepted_is_accepted_when_the_window_closes_during_the_record() {
    let harness = Harness::new(&Options::default()).await;
    // The clock passes the session window once the journal holds the
    // acceptance record, which is between the reservation and the
    // confirmation of the response.
    let time = Arc::clone(&harness.time);
    let audit_path = harness.audit_path.clone();
    let clock: Clock = Arc::new(move || {
        let base = time.load(Ordering::SeqCst);
        let journal = std::fs::read_to_string(&audit_path).unwrap_or_default();
        if journal.contains("response_acceptance") {
            base + 10_000
        } else {
            base
        }
    });
    let service = Arc::new(
        VerifierService::load_with_clock(harness.config(), clock)
            .await
            .expect("the service starts"),
    );
    let server = TestServer::new(build_app(Arc::clone(&service)));
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;

    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &national_id_payload(&exchange)),
    )
    .await
    .assert_status_ok();

    // The journal and the wallet agree, and Evidence can read the result.
    let journal = harness.audit_journal();
    assert!(journal.contains("\"accepted\""), "{journal}");
    assert!(!journal.contains("response_refusal"), "{journal}");
    read(
        &server,
        &harness.evidence_token(),
        &exchange.reference,
        &harness.idp.issuer(),
        "user-1",
    )
    .await
    .assert_status_ok();
}

#[tokio::test]
async fn a_reserved_session_survives_the_expiry_sweep() {
    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let digest = [5u8; 32];
    service
        .store()
        .with_by_request_id_mut(&exchange.request_id, |session| {
            session.reserve(
                digest,
                registry_evidence_oid4vp::session::Held::WalletError(
                    registry_evidence_oid4vp::session::FailureCategory::Other,
                ),
                0,
            );
        })
        .expect("the session is open");
    harness.time.fetch_add(10_000, Ordering::SeqCst);
    assert_eq!(service.store().cleanup(), 0, "a reservation is not swept");
    assert_eq!(service.store().len(), 1);
}

fn sign_test_access_token(
    key: &registry_platform_crypto::PrivateJwk,
    kid: &str,
    claims: &Value,
) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let header = json!({"alg": "ES256", "typ": "at+jwt", "kid": kid});
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap()),
    );
    let signature = registry_platform_crypto::sign(input.as_bytes(), key).expect("test key signs");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

#[tokio::test]
async fn service_actor_with_sub_opens_session_and_sub_less_token_is_refused() {
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("an ES256 key");
    let kid = "service-key-1";
    let mut public = serde_json::to_value(key.public()).expect("public JWK");
    public["kid"] = json!(kid);
    let jwks_doc = json!({"keys": [public]}).to_string();

    let harness = Harness::new(&Options {
        session_creation_burst: 1,
        applicant_static_jwks: Some("{}"),
        applicant_actor_kind: Some("service"),
        applicant_allowed_clients: Some("[intake-service]"),
        applicant_algorithms: Some("[ES256]"),
        ..Options::default()
    })
    .await;
    common::write_secret(
        &harness
            .config_path
            .parent()
            .expect("runtime directory")
            .join("secrets"),
        "applicant-jwks.json",
        jwks_doc.as_bytes(),
    );
    let (server, service) = harness.server().await;
    let issuer = harness.idp.issuer();
    let now = common::now();

    let make_token =
        |client: &str, subject: Option<&str>, scope: &str, actor_kind: Option<&str>| {
            let mut claims = json!({
                "iss": issuer,
                "aud": common::AUDIENCE,
                "client_id": client,
                "scope": scope,
                "iat": now,
                "exp": now + 300,
            });
            if let Some(sub) = subject {
                claims["sub"] = json!(sub);
            }
            if let Some(kind) = actor_kind {
                claims["registry_actor_kind"] = json!(kind);
            }
            sign_test_access_token(&key, kid, &claims)
        };

    // Unlisted client, missing required scope, or conflicting actor kind are refused with 403.
    for (label, bad_token) in [
        (
            "unlisted client",
            make_token(
                "other-client",
                Some("intake-fn"),
                common::SESSION_SCOPE,
                None,
            ),
        ),
        (
            "wrong scope",
            make_token("intake-service", Some("intake-fn"), "other:scope", None),
        ),
        (
            "conflicting actor kind",
            make_token(
                "intake-service",
                Some("intake-fn"),
                common::SESSION_SCOPE,
                Some("human"),
            ),
        ),
    ] {
        let refused = server
            .post("/v1/sessions")
            .add_header("authorization", bearer(&bad_token))
            .json(&json!({"policy": "national-id"}))
            .await;
        assert_eq!(
            refused.status_code(),
            StatusCode::FORBIDDEN,
            "{label} must be refused with 403"
        );
    }

    // A token without `sub` or with an empty `sub` is refused at open with 403 `forbidden`,
    // creates no session, and counts under the `token-subject` check.
    for (label, sub_less) in [
        (
            "missing sub",
            make_token("intake-service", None, common::SESSION_SCOPE, None),
        ),
        (
            "empty sub",
            make_token("intake-service", Some(""), common::SESSION_SCOPE, None),
        ),
    ] {
        let refused = server
            .post("/v1/sessions")
            .add_header("authorization", bearer(&sub_less))
            .json(&json!({"policy": "national-id"}))
            .await;
        assert_eq!(
            refused.status_code(),
            StatusCode::FORBIDDEN,
            "{label} must be refused with 403"
        );
        assert!(
            refused.maybe_header("www-authenticate").is_none(),
            "{label} 403 omits WWW-Authenticate"
        );
        let body: Value = refused.json();
        assert_eq!(
            body["type"],
            json!("https://id.registrystack.org/problems/registry-evidence-oid4vp/forbidden"),
            "{label}: {body}"
        );
    }
    assert_eq!(
        service.store().len(),
        0,
        "refused sub-less tokens create no session"
    );
    assert_eq!(
        service
            .metrics()
            .refusal_recorder()
            .counter()
            .get(&["token-subject"]),
        Some(2),
        "both missing and empty sub refusals count under token-subject"
    );
    assert_eq!(
        service.metrics().count(Event::SessionRefusedRate),
        0,
        "sub-less 403 refusals must not consume the burst-1 session rate limit"
    );
    assert_eq!(
        service
            .metrics()
            .refusal_recorder()
            .counter()
            .get(&["rate-limit"]),
        Some(0),
        "sub-less 403 refusals must record no rate-limit refusal"
    );

    // A service actor carrying `sub` opens a session, sees its own status, and Evidence reads it
    // only under that exact creating principal (a different principal gets 404).
    let service_with_sub = make_token(
        "intake-service",
        Some("intake-fn"),
        common::SESSION_SCOPE,
        Some("service"),
    );
    let created = server
        .post("/v1/sessions")
        .add_header("authorization", bearer(&service_with_sub))
        .json(&json!({"policy": "national-id"}))
        .await;
    created.assert_status(StatusCode::CREATED);
    // Confirm the burst-1 session limiter is active on valid opens.
    let limited = server
        .post("/v1/sessions")
        .add_header("authorization", bearer(&service_with_sub))
        .json(&json!({"policy": "national-id"}))
        .await;
    limited.assert_status(StatusCode::TOO_MANY_REQUESTS);
    let created_body: Value = created.json();
    let reference = created_body["reference"].as_str().unwrap().to_owned();
    let request_id = created_body["requestUri"]
        .as_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned();
    let (nonce, state, enc_key) = service
        .store()
        .with_by_reference(&reference, |session| {
            (
                session.nonce.clone(),
                session.state.clone(),
                session.encryption_key.public_jwk(),
            )
        })
        .expect("the service session is live");
    let exchange = Exchange {
        reference: reference.clone(),
        request_id: request_id.clone(),
        nonce,
        state,
        key: enc_key,
    };
    post_response(
        &server,
        &exchange.request_id,
        &seal_to_session(&exchange, &national_id_payload(&exchange)),
    )
    .await
    .assert_status_ok();

    let status_resp = server
        .get(&format!("/v1/sessions/{reference}"))
        .add_header("authorization", bearer(&service_with_sub))
        .await;
    status_resp.assert_status_ok();
    assert_eq!(status_resp.json::<Value>()["status"], json!("received"));

    let evidence_token = harness.evidence_token();
    read(&server, &evidence_token, &reference, &issuer, "resident-a")
        .await
        .assert_status_not_found();
    let delivered = read(&server, &evidence_token, &reference, &issuer, "intake-fn").await;
    delivered.assert_status_ok();
    let delivered_body: Value = delivered.json();
    assert_eq!(
        delivered_body["context"]["createdBy"],
        json!({"issuer": issuer, "subject": "intake-fn"})
    );
}

/// The verifier declares no delegation and checks no proof of possession.
/// A portal's token whose `sub` is the resident opens a session, while the
/// same token carrying `act` or `cnf` is refused with 401 under `delegation`
/// or `sender-constraint` before any session exists.
#[tokio::test]
async fn a_resident_token_opens_a_session_and_the_same_token_carrying_act_is_refused() {
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("an ES256 key");
    let kid = "portal-key-1";
    let mut public = serde_json::to_value(key.public()).expect("public JWK");
    public["kid"] = json!(kid);
    let jwks_doc = json!({"keys": [public]}).to_string();

    let harness = Harness::new(&Options {
        applicant_static_jwks: Some("{}"),
        applicant_actor_kind: Some("human"),
        applicant_allowed_clients: Some("[portal]"),
        applicant_algorithms: Some("[ES256]"),
        ..Options::default()
    })
    .await;
    common::write_secret(
        &harness
            .config_path
            .parent()
            .expect("runtime directory")
            .join("secrets"),
        "applicant-jwks.json",
        jwks_doc.as_bytes(),
    );
    let (server, service) = harness.server().await;
    let now = common::now();
    let resident = json!({
        "iss": harness.idp.issuer(),
        "aud": common::AUDIENCE,
        "client_id": "portal",
        "sub": "resident-a",
        "scope": common::SESSION_SCOPE,
        "iat": now,
        "exp": now + 300,
    });
    let mut delegated = resident.clone();
    delegated["act"] = json!({"sub": "portal-service"});
    let mut sender_constrained = resident.clone();
    sender_constrained["cnf"] = json!({"jkt": "thumbprint"});

    for (label, claims, check) in [
        ("delegated", &delegated, "delegation"),
        (
            "sender-constrained",
            &sender_constrained,
            "sender-constraint",
        ),
    ] {
        let refused = server
            .post("/v1/sessions")
            .add_header(
                "authorization",
                bearer(&sign_test_access_token(&key, kid, claims)),
            )
            .json(&json!({"policy": "national-id"}))
            .await;
        refused.assert_status(StatusCode::UNAUTHORIZED);
        assert_eq!(service.store().len(), 0, "{label} token opens no session");
        assert_eq!(
            service.metrics().refusal_recorder().counter().get(&[check]),
            Some(1),
            "{label} refusal counts under {check}"
        );
    }

    let created = server
        .post("/v1/sessions")
        .add_header(
            "authorization",
            bearer(&sign_test_access_token(&key, kid, &resident)),
        )
        .json(&json!({"policy": "national-id"}))
        .await;
    created.assert_status(StatusCode::CREATED);
    assert_eq!(service.store().len(), 1);
}

#[tokio::test]
async fn per_person_sessions_refuse_wrong_resident_status_and_read() {
    let harness = Harness::new(&Options {
        applicant_actor_kind: Some("human"),
        applicant_allowed_clients: Some("[portal]"),
        ..Options::default()
    })
    .await;
    let (server, service) = harness.server().await;
    let issuer = harness.idp.issuer();
    let resident_a = harness.applicant_token("portal", "resident-a");
    let resident_b = harness.applicant_token("portal", "resident-b");
    let evidence_token = harness.evidence_token();

    // Residents A and B each open their own session under their own subject.
    let open_and_present = |token: &str| {
        let server = &server;
        let service = &service;
        let token = token.to_owned();
        async move {
            let created = server
                .post("/v1/sessions")
                .add_header("authorization", bearer(&token))
                .json(&json!({"policy": "national-id"}))
                .await;
            created.assert_status(StatusCode::CREATED);
            let body: Value = created.json();
            let reference = body["reference"].as_str().unwrap().to_owned();
            let request_id = body["requestUri"]
                .as_str()
                .unwrap()
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned();
            let (nonce, state, key) = service
                .store()
                .with_by_reference(&reference, |session| {
                    (
                        session.nonce.clone(),
                        session.state.clone(),
                        session.encryption_key.public_jwk(),
                    )
                })
                .expect("session is live");
            let exchange = Exchange {
                reference: reference.clone(),
                request_id,
                nonce,
                state,
                key,
            };
            post_response(
                server,
                &exchange.request_id,
                &seal_to_session(&exchange, &national_id_payload(&exchange)),
            )
            .await
            .assert_status_ok();
            reference
        }
    };

    let ref_a = open_and_present(&resident_a).await;
    let ref_b = open_and_present(&resident_b).await;
    assert_ne!(ref_a, ref_b);

    // Resident B polling resident A's session gets 404; resident B's principal reading A's session
    // via Evidence also gets 404 and does not consume A's presentation.
    server
        .get(&format!("/v1/sessions/{ref_a}"))
        .add_header("authorization", bearer(&resident_b))
        .await
        .assert_status_not_found();
    read(&server, &evidence_token, &ref_a, &issuer, "resident-b")
        .await
        .assert_status_not_found();

    // Resident A polling and reading A's own session succeeds with A as `createdBy`.
    let status_a = server
        .get(&format!("/v1/sessions/{ref_a}"))
        .add_header("authorization", bearer(&resident_a))
        .await;
    status_a.assert_status_ok();
    assert_eq!(status_a.json::<Value>()["status"], json!("received"));
    let read_a = read(&server, &evidence_token, &ref_a, &issuer, "resident-a").await;
    read_a.assert_status_ok();
    assert_eq!(
        read_a.json::<Value>()["context"]["createdBy"],
        json!({"issuer": issuer, "subject": "resident-a"})
    );

    // Resident B's own session works independently for B.
    let status_b = server
        .get(&format!("/v1/sessions/{ref_b}"))
        .add_header("authorization", bearer(&resident_b))
        .await;
    status_b.assert_status_ok();
    assert_eq!(status_b.json::<Value>()["status"], json!("received"));
    let read_b = read(&server, &evidence_token, &ref_b, &issuer, "resident-b").await;
    read_b.assert_status_ok();
    assert_eq!(
        read_b.json::<Value>()["context"]["createdBy"],
        json!({"issuer": issuer, "subject": "resident-b"})
    );
}

#[tokio::test]
async fn read_refuses_acting_for_headers_without_consuming_the_presentation_and_preserves_wallet_responses(
) {
    use common::{
        assert_acting_for_unsupported, ACTING_FOR_CANARY_ACTOR, ACTING_FOR_HEADER_CASES,
        ACTING_FOR_PARTY,
    };
    use registry_platform_config::Posture;

    let harness = Harness::new(&Options {
        evidence_read_burst: 1,
        ..Options::default()
    })
    .await;
    let (server, service) = harness.server().await;
    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let payload = national_id_payload(&exchange);
    let jwe = seal_to_session(&exchange, &payload);

    // Anonymous wallet response route is unaffected by acting-for headers.
    server
        .post(&format!("/v1/responses/{}", exchange.request_id))
        .add_header("Registry-Acting-For", ACTING_FOR_PARTY)
        .add_header("Registry-Acting-For-Actor", ACTING_FOR_CANARY_ACTOR)
        .content_type("application/x-www-form-urlencoded")
        .bytes(format!("response={jwe}").into())
        .await
        .assert_status_ok();
    let held_before = service.store().held_presentation_bytes();
    assert!(held_before > 0);

    let issuer = harness.idp.issuer();
    let evidence_token = harness.evidence_token();
    let wrong_client = harness.token("portal", "user-1", READ_SCOPE);
    let wrong_scope = harness.token("evidence", "evidence-service", "something:else");
    let read_body = json!({
        "reference": exchange.reference,
        "principal": {"issuer": issuer, "subject": "user-1"},
    });

    // Ordinary authentication precedence runs before the acting-for guard on read.
    let anonymous = server
        .post("/v1/presentations/read")
        .add_header("Registry-Acting-For", ACTING_FOR_PARTY)
        .json(&read_body)
        .await;
    anonymous.assert_status_unauthorized();
    assert_eq!(anonymous.header("www-authenticate"), "Bearer");

    for bad_token in [&wrong_client, &wrong_scope] {
        let refused = server
            .post("/v1/presentations/read")
            .add_header("authorization", bearer(bad_token))
            .add_header("Registry-Acting-For", ACTING_FOR_PARTY)
            .json(&read_body)
            .await;
        refused.assert_status_forbidden();
        assert_eq!(
            refused.json::<Value>()["type"],
            "https://id.registrystack.org/problems/registry-evidence-oid4vp/forbidden"
        );
    }

    // Authenticated reads carrying either acting-for header in any shape are refused with
    // 403 acting-for.unsupported before rate limiting, body parsing, or consumption.
    for headers in ACTING_FOR_HEADER_CASES {
        let mut req = server
            .post("/v1/presentations/read")
            .add_header("authorization", bearer(&evidence_token));
        for &(name, value) in *headers {
            req = req.add_header(name, value);
        }
        let refused = req.json(&read_body).await;
        let _ = assert_acting_for_unsupported(&refused, Posture::Production);
        assert!(
            !refused.text().contains(PID_VALUE),
            "presentation content must not leak into refusal body"
        );
    }

    // Held presentation bytes are untouched and the burst-1 read budget is unspent, so the
    // normal read succeeds and delivers the presentation.
    assert_eq!(service.store().held_presentation_bytes(), held_before);
    let journal_before = harness.audit_journal();
    assert!(
        !journal_before.contains("evidence_read"),
        "refused reads must not record an evidence_read audit entry"
    );
    let delivered = read(
        &server,
        &evidence_token,
        &exchange.reference,
        &issuer,
        "user-1",
    )
    .await;
    delivered.assert_status_ok();
    assert_eq!(
        delivered.json::<Value>()["presentation"],
        payload["vp_token"]
    );
    assert_eq!(service.store().held_presentation_bytes(), 0);
}

#[tokio::test]
async fn wallet_responses_and_evidence_reads_audit_each_requests_response_trace() {
    const TRACE_A: &str = "0123456789abcdef0123456789abcdef";
    const TRACE_B: &str = "fedcba9876543210fedcba9876543210";
    const TRACE_C: &str = "11112222333344445555666677778888";
    const SPAN: &str = "1122334455667788";
    const CANARY: &str = "vendor=wallet-trace-canary";

    let harness = Harness::new(&Options::default()).await;
    let (server, service) = harness.server().await;
    let issuer = harness.idp.issuer();
    let evidence_token = harness.evidence_token();

    let exchange = start(&harness, &server, &service, "national-id", "user-1").await;
    let session_ref = audit_ref(&exchange.reference);
    let create_trace = harness.audit_entries()[0]["record"]["traceId"]
        .as_str()
        .unwrap()
        .to_owned();

    // Refused wallet response (absent traceparent -> generated fallback).
    let before = harness.audit_entries().len();
    let bad_jwe = seal(
        &exchange,
        &national_id_payload(&exchange),
        JweEnc::A128Gcm,
        Some("bad-kid"),
    );
    let refused = post_response(&server, &exchange.request_id, &bad_jwe).await;
    assert_refused(&refused);
    let refusal_trace = response_trace_id(refused.headers())
        .unwrap()
        .as_str()
        .to_owned();
    assert_ne!(refusal_trace, create_trace);
    let entries = harness.audit_entries();
    assert_audit_trace_pair(
        &entries[before..],
        "response_refusal",
        "decryption",
        &session_ref,
        &refusal_trace,
        &[
            CANARY,
            &create_trace,
            PID_VALUE,
            "traceparent",
            "tracestate",
        ],
    );

    // Accepted wallet response (malformed traceparent + tracestate -> generated fallback).
    let before = entries.len();
    let good_jwe = seal_to_session(&exchange, &national_id_payload(&exchange));
    let accepted = server
        .post(&format!("/v1/responses/{}", exchange.request_id))
        .content_type("application/x-www-form-urlencoded")
        .add_header("traceparent", "malformed-trace")
        .add_header("tracestate", CANARY)
        .bytes(format!("response={good_jwe}").into())
        .await;
    accepted.assert_status_ok();
    assert!(accepted.maybe_header("tracestate").is_none());
    let accept_trace = response_trace_id(accepted.headers())
        .unwrap()
        .as_str()
        .to_owned();
    assert_ne!(accept_trace, create_trace);
    assert_ne!(accept_trace, refusal_trace);
    let entries = harness.audit_entries();
    assert_audit_trace_pair(
        &entries[before..],
        "response_acceptance",
        "accepted",
        &session_ref,
        &accept_trace,
        &[
            CANARY,
            "malformed-trace",
            &create_trace,
            &refusal_trace,
            PID_VALUE,
            "traceparent",
            "tracestate",
        ],
    );

    // Identical retry succeeds without adding an audit entry.
    let count_before_retry = entries.len();
    post_response(&server, &exchange.request_id, &good_jwe)
        .await
        .assert_status_ok();
    assert_eq!(harness.audit_entries().len(), count_before_retry);

    // Foreign Evidence read (valid inbound trace) does not consume.
    let before = harness.audit_entries().len();
    let header_a = format!("00-{TRACE_A}-{SPAN}-01");
    let foreign = server
        .post("/v1/presentations/read")
        .add_header("authorization", bearer(&evidence_token))
        .add_header("traceparent", header_a.as_str())
        .add_header("tracestate", CANARY)
        .json(&json!({
            "reference": exchange.reference,
            "principal": {"issuer": issuer, "subject": "user-2"},
        }))
        .await;
    foreign.assert_status_not_found();
    assert_eq!(
        response_trace_id(foreign.headers()).unwrap().as_str(),
        TRACE_A
    );
    let entries = harness.audit_entries();
    assert_audit_trace_pair(
        &entries[before..],
        "evidence_read",
        "principal_mismatch",
        &session_ref,
        TRACE_A,
        &[
            CANARY,
            SPAN,
            &header_a,
            &accept_trace,
            "traceparent",
            "tracestate",
        ],
    );
    assert!(service.store().held_presentation_bytes() > 0);

    // Valid Evidence read (duplicated inbound trace -> generated fallback) consumes and releases bytes.
    let before = entries.len();
    let header_b = format!("00-{TRACE_B}-{SPAN}-01");
    let delivered = server
        .post("/v1/presentations/read")
        .add_header("authorization", bearer(&evidence_token))
        .add_header("traceparent", header_a.as_str())
        .add_header("traceparent", header_b.as_str())
        .add_header("tracestate", CANARY)
        .json(&json!({
            "reference": exchange.reference,
            "principal": {"issuer": issuer, "subject": "user-1"},
        }))
        .await;
    delivered.assert_status_ok();
    assert!(delivered.maybe_header("tracestate").is_none());
    let deliver_trace = response_trace_id(delivered.headers())
        .unwrap()
        .as_str()
        .to_owned();
    assert_ne!(deliver_trace, TRACE_A);
    assert_ne!(deliver_trace, TRACE_B);
    assert_ne!(deliver_trace, accept_trace);
    assert_eq!(service.store().held_presentation_bytes(), 0);
    let entries = harness.audit_entries();
    assert_audit_trace_pair(
        &entries[before..],
        "evidence_read",
        "delivered_and_consumed",
        &session_ref,
        &deliver_trace,
        &[
            CANARY,
            TRACE_A,
            TRACE_B,
            SPAN,
            PID_VALUE,
            "traceparent",
            "tracestate",
        ],
    );

    // Post-consumption read (valid inbound trace C) answers 404 and records trace C.
    let before = entries.len();
    let header_c = format!("00-{TRACE_C}-{SPAN}-01");
    let gone = server
        .post("/v1/presentations/read")
        .add_header("authorization", bearer(&evidence_token))
        .add_header("traceparent", header_c.as_str())
        .json(&json!({
            "reference": exchange.reference,
            "principal": {"issuer": issuer, "subject": "user-1"},
        }))
        .await;
    gone.assert_status_not_found();
    assert_eq!(response_trace_id(gone.headers()).unwrap().as_str(), TRACE_C);
    let entries = harness.audit_entries();
    assert_audit_trace_pair(
        &entries[before..],
        "evidence_read",
        "not_found",
        &session_ref,
        TRACE_C,
        &[SPAN, &header_c, &deliver_trace, "traceparent", "tracestate"],
    );

    // Wallet error (valid inbound trace B) and its consuming 422 read (absent trace -> fallback).
    let failed = start(&harness, &server, &service, "national-id", "user-1").await;
    let failed_ref = audit_ref(&failed.reference);
    let before = harness.audit_entries().len();
    let error_jwe = seal_to_session(
        &failed,
        &json!({
            "error": "access_denied",
            "error_description": PID_VALUE,
            "state": failed.state,
        }),
    );
    let wallet_err = server
        .post(&format!("/v1/responses/{}", failed.request_id))
        .content_type("application/x-www-form-urlencoded")
        .add_header("traceparent", header_b.as_str())
        .add_header("tracestate", CANARY)
        .bytes(format!("response={error_jwe}").into())
        .await;
    wallet_err.assert_status_ok();
    assert_eq!(
        response_trace_id(wallet_err.headers()).unwrap().as_str(),
        TRACE_B
    );
    let entries = harness.audit_entries();
    assert_audit_trace_pair(
        &entries[before..],
        "wallet_error",
        "access_denied",
        &failed_ref,
        TRACE_B,
        &[
            CANARY,
            SPAN,
            &header_b,
            PID_VALUE,
            "traceparent",
            "tracestate",
        ],
    );

    let before = entries.len();
    let failed_read = read(
        &server,
        &evidence_token,
        &failed.reference,
        &issuer,
        "user-1",
    )
    .await;
    failed_read.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    let failed_read_trace = response_trace_id(failed_read.headers())
        .unwrap()
        .as_str()
        .to_owned();
    assert_ne!(failed_read_trace, TRACE_B);
    let entries = harness.audit_entries();
    assert_audit_trace_pair(
        &entries[before..],
        "evidence_read",
        "failed_and_consumed",
        &failed_ref,
        &failed_read_trace,
        &[TRACE_B, PID_VALUE, "traceparent", "tracestate"],
    );
    read(
        &server,
        &evidence_token,
        &failed.reference,
        &issuer,
        "user-1",
    )
    .await
    .assert_status_not_found();
}

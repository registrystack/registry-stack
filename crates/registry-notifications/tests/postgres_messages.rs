#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0

//! Database-backed message route tests: `POST /v1/messages` renders and
//! records a submission under its idempotency key, `GET /v1/messages/{id}`
//! and `POST /v1/messages/{id}/cancel` answer only the submitter and an
//! operator, a cancellation racing the worker's claim has one winner, and
//! no contact, rendered content, template data, principal, or credential
//! reaches the journal or the operational log.
//!
//! Every test runs in its own schema inside the database named by
//! `NOTIFICATIONS_TEST_DATABASE_URL`. A test binary that passes because its
//! database URL is absent is not database verification, so the variable is
//! required: without it every test in this file fails on the spot.

mod support;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use registry_notifications::config::{RuntimeConfig, DEFAULT_POSTURE};
use registry_notifications::dispatch::{dispatcher, Transports};
use registry_notifications::messages::{
    idempotency_key_reference, message_id_for, prepare_submission, MessageStore, MessageStoreError,
    OperatorAction, SettleOutcome, SUBMIT_OPERATION,
};
use registry_notifications::runtime::{assemble, message_reader, Listeners};
use registry_notifications_core::{AccessProfiles, ActorKind, Caller, CallerIdentity, READY_PATH};
use registry_platform_audit::{derive_client_pseudonym, derive_principal_pseudonym, AuditWriter};
use registry_platform_dispatch::postgres::Claim;
use registry_platform_dispatch::{SendOutcome, Sent};
use registry_platform_httpsec::response_trace_id;
use registry_platform_oidc::call_context::{
    CallContextCall, CallContextFunction, CallContextPerson, CallContextService, CallContextSigner,
    CallContextSigningInput, TXN_TOKEN_HEADER,
};
use registry_platform_testing::{
    access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
};
use serde_json::{json, Value};
use support::{
    copy_tree, email_submission, operator_token, rotated_test_audit, sender_token,
    sender_token_for, sms_submission, submit_to, test_audit, token, Harness, RefusingAuditSink,
    NAME, OTHER_SENDER_PRINCIPAL, RECIPIENT, SENDER_PRINCIPAL,
};
use tower::ServiceExt as _;
use uuid::Uuid;

fn assert_problem(answer: &(StatusCode, Value), status: StatusCode, code: &str) {
    assert_eq!(answer.0, status, "{}", answer.1);
    assert_eq!(answer.1["code"], code, "{}", answer.1);
}

/// The runtime file of the harness says `allowedClients: from-package` and
/// lists no client. The package's two requester clients both reach their
/// profile, and a client the package does not name is refused.
#[tokio::test]
async fn a_runtime_that_admits_the_package_clients_serves_a_call_from_each() {
    let harness = Harness::start().await;
    let text = std::fs::read_to_string(harness.runtime_path()).unwrap();
    assert!(text.contains("allowedClients: from-package"), "{text}");

    let accepted = harness
        .submit(&sender_token(), "from-package-key", &email_submission())
        .await;
    assert_eq!(accepted.0, StatusCode::ACCEPTED, "{}", accepted.1);
    let uri = format!("/v1/messages/{}", accepted.1["id"].as_str().unwrap());
    let (status, view) = harness.call("GET", &uri, Some(&operator_token())).await;
    assert_eq!(status, StatusCode::OK, "{view}");

    let stranger = token(json!({
        "sub": "unlisted-principal",
        "azp": "reporting-job",
        "registry_scopes": "notifications:send",
        "registry_actor_kind": "service",
    }));
    let refused = harness.call("GET", &uri, Some(&stranger)).await;
    assert_problem(&refused, StatusCode::FORBIDDEN, "profile.not-authorized");
}

#[tokio::test]
async fn operator_reads_and_action_previews_ignore_a_refused_audit_destination() {
    let harness = Harness::start().await;
    let message_id = harness.accepted(&email_submission()).await;
    let audit_path = harness
        .config
        .audit
        .path
        .as_ref()
        .expect("a file audit destination");
    let blocked_parent = audit_path
        .parent()
        .unwrap()
        .join("reader-audit-parent-is-a-file");
    std::fs::write(&blocked_parent, b"not a directory").unwrap();
    let mut config = harness.config.clone();
    config.audit.path = Some(blocked_parent.join("audit.jsonl"));

    let reader = message_reader(&config)
        .await
        .expect("read-only access does not open the audit destination");
    assert_eq!(reader.list(None, 10).await.unwrap().len(), 1);
    assert!(reader.read(message_id).await.unwrap().is_some());
    let preview = reader
        .operate(message_id, OperatorAction::Cancel)
        .await
        .unwrap()
        .expect("the message exists");
    assert!(preview.eligible);
    assert!(!preview.applied);
    assert_eq!(harness.state(message_id).await, "pending");
}

#[tokio::test]
async fn an_accepted_submission_records_its_rendered_parts_and_answers_a_receipt() {
    let harness = Harness::start().await;
    let (status, receipt) = harness
        .submit(&sender_token(), "submission-1", &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let id = receipt["id"].as_str().unwrap();
    assert_eq!(
        receipt,
        json!({
            "id": id,
            "status": "queued",
            "links": {"self": format!("/v1/messages/{id}"), "cancel": format!("/v1/messages/{id}/cancel")}
        })
    );
    let message_id = Uuid::parse_str(id).unwrap();
    let row = harness
        .isolated
        .admin
        .query_one(
            "SELECT message.template_id, message.template_version, message.template_locale, \
                    message.package_digest, message.sender, message.provider, \
                    payload.recipient, payload.subject, payload.text_body, payload.erased_at IS NULL \
               FROM messaging_messages AS message \
               JOIN messaging_message_payloads AS payload USING (message_id) \
              WHERE message_id = $1",
            &[&message_id],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "appointment-reminder");
    assert_eq!(row.get::<_, String>(1), "1");
    assert_eq!(row.get::<_, String>(2), "en");
    assert_eq!(row.get::<_, String>(3), harness.package.digest());
    assert_eq!(row.get::<_, String>(4), "notices@example.org");
    assert_eq!(row.get::<_, String>(5), "mail-relay");
    assert_eq!(row.get::<_, String>(6), RECIPIENT);
    assert!(row.get::<_, Option<String>>(7).is_some());
    // The parts are rendered at acceptance; the data they came from is not
    // stored anywhere.
    assert!(row.get::<_, String>(8).contains(NAME));
    assert!(row.get::<_, bool>(9));
    assert_eq!(harness.state(message_id).await, "pending");
    let responses = harness.audit_responses().await;
    let accepted: Vec<&Value> = responses
        .iter()
        .filter(|record| record["event"] == "notifications.message.accepted")
        .collect();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0]["messageId"], id);
}

#[tokio::test]
async fn an_audit_request_refusal_records_no_submission() {
    let harness = Harness::start().await;
    let audit = test_audit(AuditWriter::from_line_sink(
        Box::new(RefusingAuditSink::after(0)),
        registry_platform_config::Posture::Production,
    ));
    let app = harness.app_with_audit(audit).await;
    let (status, _, problem) = submit_to(
        app,
        &sender_token(),
        "audit-request-refused",
        &email_submission(),
    )
    .await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        0
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_idempotency")
            .await,
        0
    );
}

#[tokio::test]
async fn a_post_commit_audit_refusal_replays_one_committed_submission_receipt() {
    let harness = Harness::start().await;
    let audit = test_audit(AuditWriter::from_line_sink(
        Box::new(RefusingAuditSink::after(1)),
        registry_platform_config::Posture::Production,
    ));
    let app = harness.app_with_audit(audit).await;
    let key = "audit-response-refused";
    let (status, _, problem) = submit_to(app, &sender_token(), key, &email_submission()).await;

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        1
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_idempotency")
            .await,
        1
    );

    let (status, receipt) = harness
        .submit(&sender_token(), key, &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let committed_id: Uuid = harness
        .isolated
        .admin
        .query_one(
            "SELECT message_id FROM messaging_idempotency WHERE idempotency_key = $1",
            &[&key],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(receipt["id"], committed_id.to_string());
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        1
    );
}

#[tokio::test]
async fn readiness_fails_when_the_audit_writer_loses_its_destination() {
    let harness = Harness::start().await;
    let audit = test_audit(AuditWriter::from_line_sink(
        Box::new(RefusingAuditSink::after(0)),
        registry_platform_config::Posture::Production,
    ));
    assert!(audit
        .append_background(json!({"event": "notifications.test.probe"}))
        .await
        .is_err());
    let app = harness.app_with_audit(audit).await;
    let response = app
        .oneshot(
            Request::builder()
                .uri(READY_PATH)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

/// Serve the activated package with independent issuer and Session keys.
/// Only public keys go on disk. The served runtime has its own journal.
fn call_context_runtime(harness: &Harness) -> (RuntimeConfig, CallContextSigner, String) {
    use std::fs;
    use std::os::unix::fs::DirBuilderExt as _;

    let path = harness.runtime_path();
    let root = path.parent().unwrap();
    let keys = root.join("keys");
    fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
    let issuer_key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
    let mut session_key = access_token_test_key(jsonwebtoken::Algorithm::ES256);
    session_key.kid = Some("session".to_owned());
    let signer =
        CallContextSigner::from_private_jwk("https://session.example.test", session_key).unwrap();
    fs::write(
        keys.join("issuer"),
        jwks_from_private_jwk(&issuer_key).to_string(),
    )
    .unwrap();
    fs::write(
        keys.join("session"),
        json!({"keys": [signer.public_jwk()]}).to_string(),
    )
    .unwrap();
    let mut runtime: Value = serde_norway::from_slice(&fs::read(&path).unwrap()).unwrap();
    runtime["secretProviders"]["file"] = json!({"root": keys});
    let issuer = &mut runtime["authentication"]["oidc"]["issuers"]["main"];
    issuer["scopeClaim"] = json!("registry_scopes");
    issuer["jwksSource"] = json!({"type": "static", "documentRef": "secret:file/issuer"});
    runtime["authentication"]["callContext"] = json!({
        "trustDomain": signer.trust_domain(),
        "jwksSource": {"type": "static", "documentRef": "secret:file/session"}
    });
    runtime["audit"]["path"] = json!(root.join("served.jsonl"));
    let served = root.join("served.yaml");
    fs::write(&served, serde_norway::to_string(&runtime).unwrap()).unwrap();
    let config = RuntimeConfig::load(served, DEFAULT_POSTURE).unwrap();
    let now = chrono::Utc::now().timestamp();
    let mut claims = support::sender_claims(SENDER_PRINCIPAL);
    claims["iss"] = json!(support::ISSUER);
    claims["aud"] = json!(support::AUDIENCE);
    claims["iat"] = json!(now);
    claims["exp"] = json!(now + 300);
    let bearer = sign_compact_jwt_with_key(
        &issuer_key,
        "at+jwt",
        issuer_key.kid.as_deref().unwrap(),
        claims,
    );
    (config, signer, bearer)
}

#[tokio::test]
async fn http_call_context_stays_on_each_message_request_audit() {
    const MACHINE: &str = "machine-canary";
    const PERSON: &str = "person-canary";
    const SIGN_IN_ISSUER: &str = "https://signin.example.test";

    let harness = Harness::start().await;
    let (config, signer, bearer) = call_context_runtime(&harness);
    let listeners = Listeners::bind(&config).await.unwrap();
    let app = assemble(&config, Transports::new()).await.unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let serving = tokio::spawn(listeners.serve_until(app, async {
        stopped.await.expect("the test requests shutdown");
    }));

    // Both function callers use the same service bearer and receipt owner.
    let function = CallContextFunction {
        service: "notices".to_owned(),
        function: "reminder".to_owned(),
        declaration_digest: format!("sha256:{}", "a".repeat(64)),
    };
    let machine = CallContextCall::ServiceFunction {
        service: CallContextService::Machine {
            client: MACHINE.to_owned(),
            caller_role: None,
        },
        function: function.clone(),
        service_role: Some("sender".to_owned()),
    };
    let person = CallContextCall::PersonFunction {
        person: CallContextPerson {
            sign_in_issuer: SIGN_IN_ISSUER.to_owned(),
            sign_in: "staff".to_owned(),
            subject: PERSON.to_owned(),
        },
        function: function.clone(),
        service_role: Some("sender".to_owned()),
        acting_for: None,
    };
    let keys = support::test_audit_keys();
    let client = derive_client_pseudonym(&keys, MACHINE).unwrap();
    let principal = derive_principal_pseudonym(&keys, SIGN_IN_ISSUER, PERSON).unwrap();
    let machine_fields =
        json!({"callerKind": "service", "via": "machine", "clientPseudonym": client});
    let person_fields = json!({
        "callerKind": "person", "via": "page", "signIn": "staff", "principalPseudonym": principal
    });

    let http = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let url = format!("http://{}/v1/messages", config.listener.bind.socket_addr());
    // Keep the live dispatch worker from claiming the message before cancellation.
    let mut body = email_submission();
    body["notBefore"] = json!((chrono::Utc::now() + chrono::Duration::hours(1)).to_rfc3339());
    let keyed = |suffix: &str| {
        http.post(format!("{url}{suffix}"))
            .header("idempotency-key", "context-replay")
            .json(&body)
    };
    let mut calls = Vec::new();
    let mut post = async |mut request: reqwest::RequestBuilder,
                          call: &CallContextCall,
                          inbound: bool,
                          status: StatusCode| {
        let input = CallContextSigningInput {
            call_id: Uuid::new_v4().simple().to_string(),
            audience: support::AUDIENCE.to_owned(),
            call: call.clone(),
        };
        let signed = signer.sign(&input, &bearer, 60).await.unwrap();
        if inbound {
            request = request.header(
                "traceparent",
                format!("00-{}-1234567890abcdef-01", input.call_id),
            );
        }
        let response = request
            .bearer_auth(&bearer)
            .header(TXN_TOKEN_HEADER, signed.as_str())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        let trace = response_trace_id(response.headers()).unwrap();
        if inbound {
            assert!(trace.as_str() == input.call_id);
        }
        calls.push((input.call_id, trace, signed));
        response.json::<Value>().await.unwrap()
    };

    let original = post(keyed(""), &machine, true, StatusCode::ACCEPTED).await;
    let replay = post(keyed(""), &person, false, StatusCode::ACCEPTED).await;
    let lookup = post(keyed("/receipt"), &machine, false, StatusCode::OK).await;
    assert!(replay == original);
    assert!(lookup == original);
    let id = Uuid::parse_str(original["id"].as_str().unwrap()).unwrap();
    let cancel = http.post(format!("{url}/{id}/cancel"));
    let cancelled = post(cancel, &person, true, StatusCode::OK).await;
    assert!(cancelled["status"] == "cancelled");
    stop.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), serving)
        .await
        .expect("shutdown completes")
        .expect("the server task joins")
        .expect("the server shuts down cleanly");

    let written = std::fs::read_to_string(config.audit.path.unwrap()).unwrap();
    let mut entries: Vec<Value> = written
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let submit = "notifications.message.requested";
    let receipt = "notifications.message.receipt-read";
    let transition = "notifications.dispatch.transition";
    let events = [
        (
            submit,
            "notifications.message.accepted",
            machine_fields.clone(),
        ),
        (
            submit,
            "notifications.message.replayed",
            person_fields.clone(),
        ),
        (receipt, receipt, machine_fields),
        (transition, transition, person_fields),
    ];
    // The startup record precedes the four request/response pairs.
    assert_eq!(entries.len(), 1 + 2 * events.len());
    let pairs = entries[1..].chunks_exact_mut(2);
    for (pair, (event, call)) in pairs.zip(events.into_iter().zip(&calls)) {
        let (requested, answered, mut context) = event;
        let (call_id, trace, _) = call;
        assert!(pair[0]["phase"] == "request" && pair[1]["phase"] == "response");
        assert!(pair[0]["correlation"] == pair[1]["correlation"]);
        assert!(pair[0]["record"]["event"] == requested, "{requested}");
        assert!(pair[1]["record"]["event"] == answered, "{answered}");
        context["callId"] = json!(call_id);
        context["function"] = json!(function.function);
        context["declarationDigest"] = json!(function.declaration_digest);
        context["serviceRole"] = json!("sender");
        let record = pair[0]["record"].as_object_mut().unwrap();
        assert!(
            record.remove("traceId").unwrap() == trace.as_str(),
            "{answered}"
        );
        assert!(
            record.remove("callContext").unwrap() == context,
            "{answered}"
        );
    }
    // With only the verified request fields removed, no copy may remain.
    let remainder = serde_json::to_string(&entries).unwrap();
    let responses = json!([original, replay, lookup, cancelled]).to_string();
    let logs = support::captured_logs();
    assert!(!remainder.contains("traceId"));
    for (call_id, trace, _) in &calls {
        assert!(!remainder.contains(call_id.as_str()));
        assert!(!remainder.contains(trace.as_str()));
    }
    for output in [&remainder, &responses, &logs] {
        for private in [
            MACHINE,
            PERSON,
            SIGN_IN_ISSUER,
            SENDER_PRINCIPAL,
            &bearer,
            &client,
            &principal,
            "callContext",
            "callId",
            &function.declaration_digest,
        ] {
            assert!(!output.contains(private));
        }
        for (_, _, token) in &calls {
            assert!(!output.contains(token.as_str()));
        }
    }
}

#[tokio::test]
async fn an_idempotency_key_replays_one_request_and_refuses_another() {
    let harness = Harness::start().await;
    let sender = sender_token();
    let first = harness.submit(&sender, "key-1", &email_submission()).await;
    assert_eq!(first.0, StatusCode::ACCEPTED);
    let replay = harness.submit(&sender, "key-1", &email_submission()).await;
    assert_eq!(replay, first);

    let mut different = email_submission();
    different["correlationId"] = json!("case-43");
    assert_problem(
        &harness.submit(&sender, "key-1", &different).await,
        StatusCode::CONFLICT,
        "idempotency.key-reused",
    );
    // The key belongs to the principal: another sender's same key is its own.
    let other = harness
        .submit(
            &sender_token_for(OTHER_SENDER_PRINCIPAL),
            "key-1",
            &different,
        )
        .await;
    assert_eq!(other.0, StatusCode::ACCEPTED);
    assert_ne!(other.1["id"], first.1["id"]);

    harness
        .execute(
            "UPDATE messaging_idempotency SET expires_at = now() - interval '1 second' \
              WHERE message_id = $1",
            &[&Uuid::parse_str(first.1["id"].as_str().unwrap()).unwrap()],
        )
        .await;
    // Past its receipt horizon the exact request answers expired, and a
    // different request under the key is still a reuse, as it was inside
    // the horizon.
    assert_problem(
        &harness.submit(&sender, "key-1", &email_submission()).await,
        StatusCode::GONE,
        "idempotency.expired",
    );
    assert_problem(
        &harness.submit(&sender, "key-1", &different).await,
        StatusCode::CONFLICT,
        "idempotency.key-reused",
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        2
    );

    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/v1/messages")
        .header("authorization", format!("Bearer {sender}"))
        .header("content-type", "application/json")
        .body(axum::body::Body::from(
            serde_json::to_vec(&email_submission()).unwrap(),
        ))
        .unwrap();
    let response = tower::ServiceExt::oneshot(harness.app.clone(), request)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        2
    );
}

#[tokio::test]
async fn an_exact_retry_across_an_audit_key_rotation_replays_and_never_sends_again() {
    let harness = Harness::start().await;
    let sender = sender_token();
    let first = harness.submit(&sender, "key-1", &email_submission()).await;
    assert_eq!(first.0, StatusCode::ACCEPTED, "{}", first.1);

    // A runtime restarted after an `audit.hashKeyRef` rotation computes
    // another pseudonym for the same caller. The spent key belongs to the
    // caller's issuer and subject, so the rotation does not free it.
    let journal = RefusingAuditSink::after(usize::MAX);
    let rotated = harness
        .app_with_audit(rotated_test_audit(AuditWriter::from_line_sink(
            Box::new(journal.clone()),
            registry_platform_config::Posture::Production,
        )))
        .await;
    let (status, _, replay) =
        submit_to(rotated.clone(), &sender, "key-1", &email_submission()).await;
    assert_eq!((status, replay), first);

    let mut different = email_submission();
    different["correlationId"] = json!("case-43");
    let (status, _, problem) = submit_to(rotated.clone(), &sender, "key-1", &different).await;
    assert_problem(
        &(status, problem),
        StatusCode::CONFLICT,
        "idempotency.key-reused",
    );
    // The key is still the caller's own: another sender's same key, under
    // the rotated key, records its own message.
    let (status, _, other) = submit_to(
        rotated.clone(),
        &sender_token_for(OTHER_SENDER_PRINCIPAL),
        "key-1",
        &email_submission(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{other}");
    assert_ne!(other["id"], first.1["id"]);

    harness
        .execute(
            "UPDATE messaging_idempotency SET expires_at = now() - interval '1 second' \
              WHERE message_id = $1",
            &[&Uuid::parse_str(first.1["id"].as_str().unwrap()).unwrap()],
        )
        .await;
    for (body, status_code, code) in [
        (email_submission(), StatusCode::GONE, "idempotency.expired"),
        (different, StatusCode::CONFLICT, "idempotency.key-reused"),
    ] {
        let (status, _, problem) = submit_to(rotated.clone(), &sender, "key-1", &body).await;
        assert_problem(&(status, problem), status_code, code);
    }

    // One message and one dispatch job for the first caller's key, and one
    // for the other sender's.
    for table in ["messaging_messages", "messaging_dispatch_jobs"] {
        assert_eq!(
            harness
                .count(&format!("SELECT count(*) FROM {table}"))
                .await,
            2,
            "{table}"
        );
    }
    // The journal still names callers only by their pseudonyms.
    let entries = journal.entries();
    assert!(
        entries
            .iter()
            .any(|entry| entry["record"]["event"] == "notifications.message.replayed"),
        "{entries:?}"
    );
    support::assert_absent("the rotated journal", &Value::Array(entries));
}

#[tokio::test]
async fn an_idempotency_key_is_scoped_to_the_issuer_as_well_as_the_subject() {
    let harness = Harness::start().await;
    let first = harness
        .submit(&sender_token(), "key-1", &email_submission())
        .await;
    assert_eq!(first.0, StatusCode::ACCEPTED, "{}", first.1);

    // The same subject under another issuer is another caller, and its key
    // is its own.
    let caller = Caller {
        identity: CallerIdentity {
            issuer: "https://another-identity.example.test".to_owned(),
            subject: SENDER_PRINCIPAL.to_owned(),
        },
        actor_kind: Some(ActorKind::Service),
        profile: harness
            .package
            .access_profiles()
            .get("case-notices")
            .expect("the starter sender profile")
            .clone(),
    };
    let submission = prepare_submission(
        &harness.package,
        &caller,
        &serde_json::to_vec(&email_submission()).unwrap(),
    )
    .expect("the prepared submission");
    let answer = harness
        .service
        .submit(&caller, "key-1", &submission)
        .await
        .expect("the other issuer's submission");
    assert!(!answer.replayed);
    assert_ne!(answer.message_id.to_string(), first.1["id"]);
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        2
    );
}

#[tokio::test]
async fn an_exact_retry_the_caller_may_no_longer_send_is_refused_while_the_first_attempt_stands() {
    let harness = Harness::start().await;
    let sender = sender_token();
    let first = harness.submit(&sender, "key-1", &email_submission()).await;
    assert_eq!(first.0, StatusCode::ACCEPTED, "{}", first.1);
    let message_id = Uuid::parse_str(first.1["id"].as_str().unwrap()).unwrap();

    // An activation removes the template from the caller's access profile.
    // A retry is authorized again before its key is looked up, so the exact
    // retry is refused although the first attempt was accepted and is
    // queued to send.
    let narrowed = AccessProfiles::new(
        harness
            .package
            .access_profiles()
            .iter()
            .cloned()
            .map(|mut profile| {
                profile
                    .templates
                    .retain(|template| template != "appointment-reminder");
                profile
            })
            .collect(),
    )
    .expect("the narrowed access profiles");
    let narrowed_app = harness.app_with_access_profiles(narrowed).await;
    let (status, _, problem) = submit_to(narrowed_app, &sender, "key-1", &email_submission()).await;
    assert_problem(
        &(status, problem),
        StatusCode::FORBIDDEN,
        "profile.not-authorized",
    );
    assert_eq!(harness.state(message_id).await, "pending");
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        1
    );

    // Under a profile that allows it again, the same retry answers the first
    // attempt's receipt: the refusal said nothing about that attempt.
    let replay = harness.submit(&sender, "key-1", &email_submission()).await;
    assert_eq!(replay, first);
}

#[tokio::test]
async fn concurrent_submissions_under_one_key_record_one_message() {
    let harness = Harness::start().await;
    let sender = sender_token();
    let mut submissions = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let app = harness.app.clone();
        let sender = sender.clone();
        submissions.spawn(async move {
            let request = axum::http::Request::builder()
                .method("POST")
                .uri("/v1/messages")
                .header("authorization", format!("Bearer {sender}"))
                .header("idempotency-key", "shared-key")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    serde_json::to_vec(&email_submission()).unwrap(),
                ))
                .unwrap();
            let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        });
    }
    let answers = submissions.join_all().await;
    for answer in &answers {
        assert_eq!(answer.0, StatusCode::ACCEPTED, "{}", answer.1);
        assert_eq!(answer.1["id"], answers[0].1["id"]);
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        1
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_dispatch_jobs")
            .await,
        1
    );
}

/// The id a sender's submission under `key` is given, as anyone who knows
/// the issuer, the subject, and the key can compute it.
fn predicted_id(subject: &str, key: &str) -> Uuid {
    message_id_for(&idempotency_key_reference(
        &CallerIdentity {
            issuer: support::ISSUER.to_owned(),
            subject: subject.to_owned(),
        },
        SUBMIT_OPERATION,
        key,
    ))
}

/// A message whose spent-key row is missing keeps its id taken: a submission
/// that would be given that id fails, and the stored message is neither
/// replaced nor answered as the new submission's.
#[tokio::test]
async fn a_submission_meeting_a_message_that_holds_its_id_is_refused_and_changes_nothing() {
    let harness = Harness::start().await;
    let key = "orphaned-key";
    let (status, receipt) = harness
        .submit(&sender_token(), key, &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let id = predicted_id(SENDER_PRINCIPAL, key);
    assert_eq!(receipt["id"], id.to_string());
    harness
        .execute("DELETE FROM messaging_idempotency", &[])
        .await;
    let stored = async || -> String {
        harness
            .isolated
            .admin
            .query_one(
                "SELECT jsonb_build_array(to_jsonb(message), to_jsonb(payload), \
                                          to_jsonb(job))::text \
                   FROM messaging_messages AS message \
                   JOIN messaging_message_payloads AS payload USING (message_id) \
                   JOIN messaging_dispatch_jobs AS job USING (message_id)",
                &[],
            )
            .await
            .expect("exactly one message")
            .get(0)
    };
    let before = stored().await;

    let mut other = email_submission();
    other["to"] = json!({"email": "someone.else@example.org"});
    for body in [email_submission(), other] {
        let refused = harness.submit(&sender_token(), key, &body).await;
        assert_problem(
            &refused,
            StatusCode::SERVICE_UNAVAILABLE,
            "service.unavailable",
        );
        assert_eq!(stored().await, before);
        assert_eq!(
            harness
                .count("SELECT count(*) FROM messaging_idempotency")
                .await,
            0
        );
    }
}

/// SEC-04: predicting an id tells another caller nothing. The id of a stored
/// message and the id of one never submitted get the same answer on every
/// message route.
#[tokio::test]
async fn a_predicted_message_id_does_not_tell_another_caller_whether_it_exists() {
    let harness = Harness::start().await;
    let (status, receipt) = harness
        .submit(&sender_token(), "guessable-1", &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let stored = predicted_id(SENDER_PRINCIPAL, "guessable-1");
    assert_eq!(receipt["id"], stored.to_string());
    let absent = predicted_id(SENDER_PRINCIPAL, "guessable-2");

    let other = sender_token_for(OTHER_SENDER_PRINCIPAL);
    for (method, suffix) in [("GET", ""), ("POST", "/cancel")] {
        let mut answers = Vec::new();
        for id in [stored, absent] {
            let mut answer = harness
                .call(method, &format!("/v1/messages/{id}{suffix}"), Some(&other))
                .await;
            assert_problem(&answer, StatusCode::NOT_FOUND, "message.not-visible");
            // The trace id is the request's own.
            answer.1.as_object_mut().unwrap().remove("traceId");
            assert!(!answer.1.to_string().contains(&id.to_string()));
            answers.push(answer);
        }
        assert_eq!(answers[0], answers[1], "{method} {suffix}");
    }
    assert_eq!(harness.state(stored).await, "pending");
}

/// SEC-04: visibility is decided before the attempts are read. With the
/// attempts out of reach, a read that needs them fails, while a message the
/// caller may not see and one that does not exist are both still answered.
#[tokio::test]
async fn visibility_is_decided_before_the_attempts_are_read() {
    let harness = Harness::start().await;
    let stored = harness.accepted(&email_submission()).await;
    let absent = Uuid::new_v4();
    harness
        .execute(
            "ALTER TABLE messaging_attempts RENAME TO messaging_attempts_out_of_reach",
            &[],
        )
        .await;

    let submitter = sender_token();
    let other = sender_token_for(OTHER_SENDER_PRINCIPAL);
    let operator = operator_token();
    for (method, suffix) in [("GET", ""), ("POST", "/cancel")] {
        for (token, id) in [(&submitter, stored), (&operator, stored)] {
            let answer = harness
                .call(method, &format!("/v1/messages/{id}{suffix}"), Some(token))
                .await;
            assert_problem(
                &answer,
                StatusCode::SERVICE_UNAVAILABLE,
                "service.unavailable",
            );
        }
        for (token, id) in [
            (&other, stored),
            (&other, absent),
            (&submitter, absent),
            (&operator, absent),
        ] {
            let answer = harness
                .call(method, &format!("/v1/messages/{id}{suffix}"), Some(token))
                .await;
            assert_problem(&answer, StatusCode::NOT_FOUND, "message.not-visible");
        }
    }
    assert_eq!(harness.state(stored).await, "pending");
}

/// SEC-01: only a sender submits, and only through what its profile lists.
#[tokio::test]
async fn a_submission_outside_the_callers_role_or_profile_is_refused_before_the_store() {
    let harness = Harness::start().await;
    assert_problem(
        &harness
            .submit(&operator_token(), "key-1", &email_submission())
            .await,
        StatusCode::FORBIDDEN,
        "operation.not-authorized",
    );
    let mut unlisted_profile = email_submission();
    unlisted_profile["senderProfile"] = json!("another-program");
    let mut unlisted_template = email_submission();
    unlisted_template["template"] = json!({"id": "unshipped", "version": "1"});
    let direct = json!({
        "senderProfile": "transactional",
        "to": {"email": RECIPIENT},
        "content": {"subject": "Hello", "text": NAME}
    });
    for body in [unlisted_profile, unlisted_template, direct] {
        assert_problem(
            &harness.submit(&sender_token(), "key-1", &body).await,
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        );
    }
    let unscoped = token(json!({
        "sub": support::SENDER_PRINCIPAL,
        "azp": "case-system",
        "registry_scopes": "notifications:read",
        "registry_actor_kind": "service",
    }));
    assert_problem(
        &harness
            .submit(&unscoped, "key-1", &email_submission())
            .await,
        StatusCode::FORBIDDEN,
        "profile.not-authorized",
    );
    let (status, _) = harness.call("POST", "/v1/messages", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        0
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_idempotency")
            .await,
        0
    );
}

/// SEC-02: the body is closed; a member the contract does not name, such
/// as a provider or a credential reference, is refused and nothing is kept.
#[tokio::test]
async fn a_submission_naming_an_unknown_member_is_refused_and_records_nothing() {
    let harness = Harness::start().await;
    let mut provider_chosen = email_submission();
    provider_chosen["provider"] = json!("https://attacker.example");
    let mut credential_chosen = email_submission();
    credential_chosen["to"]["passwordRef"] = json!("secret:env/SMTP");
    let mut wrong_channel = email_submission();
    wrong_channel["to"] = json!({"phone": "+15551234567"});
    for body in [provider_chosen, credential_chosen, wrong_channel] {
        assert_problem(
            &harness.submit(&sender_token(), "key-1", &body).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "request.unprocessable",
        );
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        0
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_idempotency")
            .await,
        0
    );
}

/// SEC-04: a message is visible to its submitter and to an operator only,
/// and one the caller may not see answers exactly like one that does not
/// exist.
#[tokio::test]
async fn a_message_is_visible_to_its_submitter_and_an_operator_only() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    let uri = format!("/v1/messages/{id}");

    let (status, view) = harness.call("GET", &uri, Some(&sender_token())).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["id"], id.to_string());
    assert_eq!(view["status"], "queued");
    assert_eq!(view["dispatch"], "queued");
    // The email goes through an SMTP provider, which records no receipts.
    assert_eq!(view["report"], "unavailable");
    assert!(view.get("reportedAt").is_none(), "{view}");
    assert_eq!(view["to"], json!({"email": "redacted"}));
    assert_eq!(
        view["template"],
        json!({"id": "appointment-reminder", "version": "1"})
    );
    assert_eq!(view["correlationId"], "case-42");
    for absent in [
        "data", "content", "parts", "subject", "text", "html", "provider",
    ] {
        assert!(view.get(absent).is_none(), "{absent} in {view}");
    }
    support::assert_absent("the message view", &view);

    // The SMS goes through an HTTP provider that declares receipts, so no
    // report has arrived yet.
    let sms = harness.accepted(&sms_submission()).await;
    let (status, sms_view) = harness
        .call("GET", &format!("/v1/messages/{sms}"), Some(&sender_token()))
        .await;
    assert_eq!(status, StatusCode::OK, "{sms_view}");
    assert_eq!(
        (
            &sms_view["status"],
            &sms_view["dispatch"],
            &sms_view["report"]
        ),
        (&json!("queued"), &json!("queued"), &json!("none"))
    );

    let (status, operator_view) = harness.call("GET", &uri, Some(&operator_token())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(operator_view["id"], view["id"]);

    let other = sender_token_for(OTHER_SENDER_PRINCIPAL);
    let hidden = harness.call("GET", &uri, Some(&other)).await;
    assert_problem(&hidden, StatusCode::NOT_FOUND, "message.not-visible");
    let absent = harness
        .call(
            "GET",
            &format!("/v1/messages/{}", Uuid::new_v4()),
            Some(&other),
        )
        .await;
    assert_problem(&absent, StatusCode::NOT_FOUND, "message.not-visible");
    assert_eq!(hidden.1["title"], absent.1["title"]);
    assert_eq!(hidden.1["detail"], absent.1["detail"]);
    let hidden_cancel = harness
        .call("POST", &format!("{uri}/cancel"), Some(&other))
        .await;
    assert_problem(&hidden_cancel, StatusCode::NOT_FOUND, "message.not-visible");
    assert_eq!(harness.state(id).await, "pending");
    let (status, _) = harness.call("GET", &uri, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// NOTIFICATIONS-DEC-15: a status read is answered from the store and writes
/// no audit record, whether the caller sees the message or not.
#[tokio::test]
async fn a_status_read_writes_no_audit_record() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    harness.publish().await;
    let audit_responses = harness.audit_responses().await.len();
    let journal = harness.journal().len();
    let uri = format!("/v1/messages/{id}");

    let (status, _) = harness.call("GET", &uri, Some(&sender_token())).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = harness.call("GET", &uri, Some(&operator_token())).await;
    assert_eq!(status, StatusCode::OK);
    let other = sender_token_for(OTHER_SENDER_PRINCIPAL);
    let (status, _) = harness.call("GET", &uri, Some(&other)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    harness.publish().await;

    assert_eq!(harness.audit_responses().await.len(), audit_responses);
    assert_eq!(harness.journal().len(), journal);
}

#[tokio::test]
async fn a_queued_message_cancels_once_and_a_claimed_one_does_not() {
    let harness = Harness::start().await;
    let queued = harness.accepted(&email_submission()).await;
    let cancel = format!("/v1/messages/{queued}/cancel");
    let (status, view) = harness.call("POST", &cancel, Some(&sender_token())).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["status"], "cancelled");
    assert_eq!(view["to"], json!({"email": "redacted"}));
    assert_problem(
        &harness.call("POST", &cancel, Some(&operator_token())).await,
        StatusCode::CONFLICT,
        "message.terminal",
    );

    let claimed = harness.accepted(&sms_submission()).await;
    let leased = harness
        .service
        .messages()
        .dispatcher()
        .claim()
        .await
        .unwrap()
        .leased()
        .expect("the queued message is leased");
    assert_eq!(leased.key.id(), claimed);
    assert_problem(
        &harness
            .call(
                "POST",
                &format!("/v1/messages/{claimed}/cancel"),
                Some(&operator_token()),
            )
            .await,
        StatusCode::CONFLICT,
        "message.dispatch-started",
    );
    assert_eq!(harness.state(claimed).await, "leased");

    harness.publish().await;
    let cancelled: Vec<Value> = harness
        .journal()
        .into_iter()
        .filter(|entry| entry["record"]["event"] == "notifications.dispatch.transition")
        .filter(|entry| entry["record"]["disposition"] == "cancelled")
        .collect();
    assert_eq!(cancelled.len(), 2, "{cancelled:?}");
    assert_eq!(cancelled[0]["phase"], "request");
    assert_eq!(cancelled[1]["phase"], "response");
    assert_eq!(cancelled[0]["correlation"], cancelled[1]["correlation"]);
    assert_eq!(cancelled[1]["record"]["actor"]["kind"], "caller");
    assert_eq!(
        cancelled[1]["record"]["actor"]["accessProfile"],
        "case-notices"
    );
}

/// Start with the SMS sender profile set to `onUncertain: retry`.
async fn retrying_harness() -> Harness {
    Harness::start_with(Value::Null, |package| {
        let path = package.join("notifications.yaml");
        let source = std::fs::read_to_string(&path).unwrap();
        let mut manifest: Value = serde_norway::from_str(&source).unwrap();
        manifest["senderProfiles"]["reminders-sms"]["onUncertain"] =
            Value::String("retry".to_owned());
        std::fs::write(path, serde_norway::to_string(&manifest).unwrap()).unwrap();
    })
    .await
}

/// Lease the message and finish its attempt with `outcome`.
async fn attempt(harness: &Harness, id: Uuid, outcome: SendOutcome) {
    let dispatcher = harness.service.messages().dispatcher();
    let leased = dispatcher
        .claim()
        .await
        .unwrap()
        .leased()
        .expect("the queued message is leased");
    assert_eq!(leased.key.id(), id);
    dispatcher
        .finish(
            &leased,
            Sent {
                outcome,
                detail: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(harness.state(id).await, "pending");
}

/// NOTIFICATIONS-DEC-09: a message waiting to retry after attempts that were
/// definitely not sent is still withdrawn by a cancel.
#[tokio::test]
async fn a_message_retrying_after_transient_failures_cancels() {
    let harness = retrying_harness().await;
    let id = harness.accepted(&sms_submission()).await;
    attempt(&harness, id, SendOutcome::Transient { retry_after: None }).await;
    let preview = harness
        .service
        .messages()
        .operate(id, OperatorAction::Cancel, false)
        .await
        .unwrap()
        .expect("the message exists");
    assert!(preview.eligible, "the operator preview agrees");
    let (status, view) = harness
        .call(
            "POST",
            &format!("/v1/messages/{id}/cancel"),
            Some(&sender_token()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{view}");
    assert_eq!(view["status"], "cancelled");
    assert_eq!(harness.state(id).await, "cancelled");
}

/// NOTIFICATIONS-DEC-09: a message waiting to retry after an attempt that may
/// have reached its provider, whether the provider answered maybe-sent or
/// the lease lapsed mid-attempt, is refused as started and keeps its retry.
#[tokio::test]
async fn a_message_retrying_after_an_attempt_that_may_have_been_sent_does_not_cancel() {
    let harness = retrying_harness().await;
    let maybe_sent = harness.accepted(&sms_submission()).await;
    attempt(&harness, maybe_sent, SendOutcome::MaybeSent).await;

    let lapsed = harness.accepted(&sms_submission()).await;
    let dispatcher = harness.service.messages().dispatcher();
    let leased = dispatcher.claim().await.unwrap().leased().unwrap();
    assert_eq!(leased.key.id(), lapsed);
    assert_eq!(
        harness
            .execute(
                "UPDATE messaging_dispatch_jobs \
                    SET attempt_started_at = now() - interval '2 minutes', \
                        lease_expires_at = now() - interval '1 minute' \
                  WHERE message_id = $1 AND state = 'leased'",
                &[&lapsed],
            )
            .await,
        1
    );
    assert!(dispatcher.claim().await.unwrap().leased().is_none());
    assert_eq!(harness.state(lapsed).await, "pending");

    for id in [maybe_sent, lapsed] {
        assert_problem(
            &harness
                .call(
                    "POST",
                    &format!("/v1/messages/{id}/cancel"),
                    Some(&operator_token()),
                )
                .await,
            StatusCode::CONFLICT,
            "message.dispatch-started",
        );
        assert_eq!(harness.state(id).await, "pending");
        for apply in [false, true] {
            let report = harness
                .service
                .messages()
                .operate(id, OperatorAction::Cancel, apply)
                .await
                .unwrap()
                .expect("the message exists");
            assert!(
                !report.eligible && !report.applied,
                "the operator preview agrees with the cancel: {report:?}"
            );
            assert_eq!(report.next_status, None);
        }
        assert_eq!(harness.state(id).await, "pending");
    }
}

/// A cancellation racing the worker's claim has exactly one winner: the
/// message is cancelled and never leased, or leased and the cancellation is
/// refused as started. The two run on separate worker threads and the claim
/// starts a little later on some rounds, so which one wins a round is left
/// to the database; the test holds that exactly one does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancellation_racing_a_claim_has_one_winner() {
    const ROUNDS: u64 = 40;
    let harness = Harness::start().await;
    let dispatcher = harness.service.messages().dispatcher().clone();
    let mut claims = 0_i64;
    for round in 0..ROUNDS {
        let id = harness.accepted(&email_submission()).await;
        let uri = format!("/v1/messages/{id}/cancel");
        let token = sender_token();
        let stagger = Duration::from_micros((round % 8) * 400);
        let claim = {
            let dispatcher = dispatcher.clone();
            tokio::spawn(async move {
                if !stagger.is_zero() {
                    tokio::time::sleep(stagger).await;
                }
                dispatcher.claim().await
            })
        };
        let cancel = harness.call("POST", &uri, Some(&token)).await;
        match (claim.await.unwrap().unwrap(), cancel.0) {
            (Claim::Idle, StatusCode::OK) => {
                assert_eq!(harness.state(id).await, "cancelled");
            }
            (Claim::Leased(job), StatusCode::CONFLICT) => {
                assert_eq!(job.key.id(), id);
                assert_eq!(cancel.1["code"], "message.dispatch-started");
                assert_eq!(harness.state(id).await, "leased");
                claims += 1;
            }
            (claim, status) => panic!("both or neither won: {claim:?} and {status}"),
        }
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_attempts")
            .await,
        claims
    );
}

/// A cancelled message is never leased.
#[tokio::test]
async fn a_cancelled_message_is_never_claimed() {
    let harness = Harness::start().await;
    let id = harness.accepted(&email_submission()).await;
    let (status, _) = harness
        .call(
            "POST",
            &format!("/v1/messages/{id}/cancel"),
            Some(&sender_token()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let claim = harness
        .service
        .messages()
        .dispatcher()
        .claim()
        .await
        .unwrap();
    assert_eq!(claim, Claim::Idle);
    assert_eq!(harness.state(id).await, "cancelled");
}

/// Submissions, replays, refusals, reads, and cancellations journal their
/// references and outcomes only.
#[tokio::test]
async fn no_contact_content_data_principal_or_credential_reaches_the_journal_or_the_log() {
    let harness = Harness::start().await;
    let sender = sender_token();
    let first = harness.submit(&sender, "key-1", &email_submission()).await;
    assert_eq!(first.0, StatusCode::ACCEPTED);
    let _ = harness.submit(&sender, "key-1", &email_submission()).await;
    let mut different = email_submission();
    different["locale"] = json!("fr");
    let _ = harness.submit(&sender, "key-1", &different).await;
    let _ = harness
        .submit(&operator_token(), "key-2", &email_submission())
        .await;
    let sms = harness.accepted(&sms_submission()).await;
    let id = first.1["id"].as_str().unwrap();
    let _ = harness
        .call("GET", &format!("/v1/messages/{id}"), Some(&sender))
        .await;
    let _ = harness
        .call("POST", &format!("/v1/messages/{sms}/cancel"), Some(&sender))
        .await;
    harness.publish().await;

    let journal = harness.journal();
    let events: Vec<&str> = journal
        .iter()
        .filter_map(|entry| entry["record"]["event"].as_str())
        .collect();
    for expected in [
        "notifications.message.accepted",
        "notifications.message.replayed",
        "notifications.message.refused",
        "notifications.dispatch.transition",
    ] {
        assert!(
            events.contains(&expected),
            "{expected} missing from {events:?}"
        );
    }
    let accepted = journal
        .iter()
        .find(|entry| entry["record"]["event"] == "notifications.message.accepted")
        .unwrap();
    assert!(
        accepted["record"]["recipientReference"].is_string(),
        "{accepted}"
    );
    support::assert_absent("the journal", &Value::Array(journal));
    support::assert_absent(
        "the audit responses",
        &Value::Array(harness.audit_responses().await),
    );
    support::assert_logs_clean();
}

/// A subject past the stored bound fails the idempotency insert on its
/// CHECK, and PostgreSQL's account of that failure repeats the failing row:
/// the caller's issuer, subject, and key. The operational log names the
/// failure and none of the row: a store error displays the driver's kind of
/// failure, and the database's message and detail stay its source.
#[tokio::test]
async fn a_refused_store_write_logs_no_part_of_the_refused_row() {
    let harness = Harness::start().await;
    let subject = format!("over-long-subject-{}", "s".repeat(1024));
    let key = "a-key-the-log-never-names";
    let (status, problem) = harness
        .submit(&sender_token_for(&subject), key, &email_submission())
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");

    let logs = support::captured_logs();
    assert!(
        logs.contains("the Notifications store could not record a submission"),
        "{logs}"
    );
    for value in ["over-long-subject", key, "Failing row"] {
        assert!(!logs.contains(value), "the log names {value}: {logs}");
    }
    support::assert_logs_clean();
}

/// Give the starter's sender profile a daily limit of `limit`.
fn with_daily_limit(limit: u32) -> impl FnOnce(&std::path::Path) {
    with_profile_limit("maximumMessagesPerDay", limit)
}

/// Give the starter's sender profile a daily limit of `limit` for one address.
fn with_recipient_limit(limit: u32) -> impl FnOnce(&std::path::Path) {
    with_profile_limit("maximumMessagesPerRecipientPerDay", limit)
}

fn with_profile_limit(member: &'static str, limit: u32) -> impl FnOnce(&std::path::Path) {
    move |package: &std::path::Path| {
        let manifest = package.join("notifications.yaml");
        let text = std::fs::read_to_string(&manifest).unwrap();
        let limited = text.replacen(
            "    burst: 10\n",
            &format!("    burst: 10\n    {member}: {limit}\n"),
            1,
        );
        assert_ne!(limited, text, "the starter's sender profile moved");
        std::fs::write(&manifest, limited).unwrap();
    }
}

#[tokio::test]
async fn a_profile_past_its_daily_limit_is_refused_across_a_restart() {
    let harness = Harness::start_with(Value::Null, with_daily_limit(3)).await;
    let sender = sender_token();
    for key in ["daily-1", "daily-2", "daily-3"] {
        let (status, receipt) = harness.submit(&sender, key, &email_submission()).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    }
    // A replay answers its stored receipt and is not counted again.
    assert_eq!(
        harness
            .submit(&sender, "daily-1", &email_submission())
            .await
            .0,
        StatusCode::ACCEPTED
    );
    // The limit belongs to the profile, not the principal.
    let (status, headers, problem) = submit_to(
        harness.restarted_app().await,
        &sender_token_for(OTHER_SENDER_PRINCIPAL),
        "daily-4",
        &email_submission(),
    )
    .await;
    assert_problem(
        &(status, problem),
        StatusCode::TOO_MANY_REQUESTS,
        "quota.exceeded",
    );
    // The oldest counted acceptance leaves the window a day after it was
    // accepted, which is at most a day from now.
    let retry_after: u64 = headers
        .get("retry-after")
        .expect("a Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((86_300..=86_400).contains(&retry_after), "{retry_after}");
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        3
    );

    // Once the oldest acceptance is a day old, one more is admitted.
    harness
        .execute(
            "UPDATE messaging_messages SET accepted_at = accepted_at - interval '1 day' \
              WHERE accepted_at = (SELECT min(accepted_at) FROM messaging_messages)",
            &[],
        )
        .await;
    assert_eq!(
        harness
            .submit(&sender, "daily-5", &email_submission())
            .await
            .0,
        StatusCode::ACCEPTED
    );
    assert_problem(
        &harness
            .submit(&sender, "daily-6", &email_submission())
            .await,
        StatusCode::TOO_MANY_REQUESTS,
        "quota.exceeded",
    );
    harness.publish().await;
    let refused: Vec<Value> = harness
        .journal()
        .into_iter()
        .filter(|entry| entry["record"]["problem"] == "quota.exceeded")
        .collect();
    assert_eq!(refused.len(), 2);
    assert!(refused
        .iter()
        .all(|entry| entry["record"]["event"] == "notifications.message.refused"));
    // Each process counts its own refusals: the restarted runtime counted
    // the first, this one the second.
    assert_eq!(
        harness
            .sample("notifications_limit_refusals_total{limit=\"daily\"}")
            .await,
        Some(1)
    );
    assert_eq!(
        harness
            .sample("notifications_limit_refusals_total{limit=\"rate\"}")
            .await,
        Some(0)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_submissions_never_take_more_than_the_daily_limit() {
    let harness = Harness::start_with(Value::Null, with_daily_limit(5)).await;
    let sender = sender_token();
    let submissions = (0..12).map(|index| {
        let app = harness.app.clone();
        let sender = sender.clone();
        tokio::spawn(async move {
            submit_to(app, &sender, &format!("race-{index}"), &email_submission())
                .await
                .0
        })
    });
    let mut accepted = 0;
    let mut refused = 0;
    for submission in submissions.collect::<Vec<_>>() {
        match submission.await.unwrap() {
            StatusCode::ACCEPTED => accepted += 1,
            StatusCode::TOO_MANY_REQUESTS => refused += 1,
            other => panic!("unexpected {other}"),
        }
    }
    assert_eq!((accepted, refused), (5, 7));
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        5
    );
}

/// The advisory-lock name a profile's daily count is taken under.
const CASE_NOTICES_DAILY_LOCK: &str = "registry-notifications.daily-limit:case-notices";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_key_submissions_racing_for_the_last_daily_place_answer_one_receipt() {
    let harness = Harness::start_with(Value::Null, with_daily_limit(2)).await;
    let sender = sender_token();
    let (status, receipt) = harness.submit(&sender, "first", &email_submission()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    // Hold the profile's daily-limit lock so both submissions find no
    // record under their key before either reaches the count.
    let admin = &harness.isolated.admin;
    admin.batch_execute("BEGIN").await.unwrap();
    admin
        .execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&CASE_NOTICES_DAILY_LOCK],
        )
        .await
        .unwrap();
    let submissions: Vec<_> = (0..2)
        .map(|_| {
            let app = harness.app.clone();
            let sender = sender.clone();
            tokio::spawn(async move {
                let (status, _, body) =
                    submit_to(app, &sender, "shared", &email_submission()).await;
                (status, body)
            })
        })
        .collect();
    let mut waiting = 0;
    for _ in 0..3000 {
        waiting = admin
            .query_one(
                "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0);
        if waiting >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        waiting >= 2,
        "both submissions wait on the daily-limit lock"
    );
    admin.batch_execute("COMMIT").await.unwrap();
    let mut answers = Vec::new();
    for submission in submissions {
        answers.push(submission.await.unwrap());
    }
    for answer in &answers {
        assert_eq!(answer.0, StatusCode::ACCEPTED, "{}", answer.1);
        assert_eq!(answer.1["id"], answers[0].1["id"]);
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        2
    );
}

#[tokio::test]
async fn a_daily_limit_wait_never_exceeds_the_window() {
    let harness = Harness::start_with(Value::Null, with_daily_limit(1)).await;
    let sender = sender_token();
    let (status, receipt) = harness.submit(&sender, "first", &email_submission()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    // An acceptance committed by a transaction that started after this
    // submission's own carries a later instant than the submission's now.
    harness
        .execute(
            "UPDATE messaging_messages SET accepted_at = now() + interval '1 hour'",
            &[],
        )
        .await;
    let (status, headers, problem) =
        submit_to(harness.app.clone(), &sender, "second", &email_submission()).await;
    assert_problem(
        &(status, problem),
        StatusCode::TOO_MANY_REQUESTS,
        "quota.exceeded",
    );
    assert_eq!(headers.get("retry-after").unwrap(), "86400");
}

fn email_to(address: &str) -> Value {
    let mut body = email_submission();
    body["to"] = json!({"email": address});
    body
}

#[tokio::test]
async fn an_address_past_its_daily_limit_is_refused_across_a_restart_and_every_other_goes_on() {
    let harness = Harness::start_with(Value::Null, with_recipient_limit(2)).await;
    let sender = sender_token();
    let submit = |key: &'static str, body: Value| {
        let harness = &harness;
        let sender = &sender;
        async move { harness.submit(sender, key, &body).await }
    };
    // The case of an email address does not make another address of it.
    for (key, address) in [
        ("first", "Reader@Example.test"),
        ("second", "reader@example.test"),
    ] {
        let (status, receipt) = submit(key, email_to(address)).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    }
    // A replay answers its stored receipt and is not counted again.
    assert_eq!(
        submit("second", email_to("reader@example.test")).await.0,
        StatusCode::ACCEPTED
    );
    // The place that is free first is the one of the older message.
    harness
        .execute(
            "UPDATE messaging_recipient_counts SET accepted_at = accepted_at - interval '1 hour' \
              WHERE accepted_at = (SELECT min(accepted_at) FROM messaging_recipient_counts)",
            &[],
        )
        .await;
    // The count belongs to the profile, not to the principal or the process.
    let (status, headers, problem) = submit_to(
        harness.restarted_app().await,
        &sender_token_for(OTHER_SENDER_PRINCIPAL),
        "third",
        &email_to("READER@example.test"),
    )
    .await;
    assert_problem(
        &(status, problem.clone()),
        StatusCode::TOO_MANY_REQUESTS,
        "recipient-quota.exceeded",
    );
    assert!(!problem.to_string().to_lowercase().contains("reader@"));
    let retry_after: u64 = headers
        .get("retry-after")
        .expect("a Retry-After")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((82_700..=82_800).contains(&retry_after), "{retry_after}");
    // The refused message was never accepted, and another address is free.
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        2
    );
    assert_eq!(
        submit("other", email_to("neighbour@example.test")).await.0,
        StatusCode::ACCEPTED
    );
    // Once the older message is a day old, one more is accepted, not two.
    harness
        .execute(
            "UPDATE messaging_recipient_counts SET accepted_at = accepted_at - interval '23 hours' \
              WHERE accepted_at = (SELECT min(accepted_at) FROM messaging_recipient_counts)",
            &[],
        )
        .await;
    assert_eq!(
        submit("fourth", email_to("reader@example.test")).await.0,
        StatusCode::ACCEPTED
    );
    assert_problem(
        &submit("fifth", email_to("reader@example.test")).await,
        StatusCode::TOO_MANY_REQUESTS,
        "recipient-quota.exceeded",
    );
    assert_eq!(
        harness
            .sample("notifications_limit_refusals_total{limit=\"recipient\"}")
            .await,
        Some(1)
    );
}

#[tokio::test]
async fn a_fixed_address_is_outside_the_limit_for_one_address() {
    let harness = Harness::start_with(Value::Null, with_recipient_limit(1)).await;
    let sender = sender_token();
    let mut office = email_to("office@example.test");
    office["fixedRecipient"] = json!(true);
    for key in ["office-1", "office-2", "office-3"] {
        let (status, receipt) = harness.submit(&sender, key, &office).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_recipient_counts")
            .await,
        0
    );
    // The same address from a case starts its own count.
    let from_a_case = email_to("office@example.test");
    assert_eq!(
        harness.submit(&sender, "case-1", &from_a_case).await.0,
        StatusCode::ACCEPTED
    );
    assert_problem(
        &harness.submit(&sender, "case-2", &from_a_case).await,
        StatusCode::TOO_MANY_REQUESTS,
        "recipient-quota.exceeded",
    );
    // The journal says which messages the caller called fixed.
    harness.publish().await;
    let mut fixed: Vec<bool> = harness
        .journal()
        .iter()
        .filter(|entry| entry["record"]["event"] == "notifications.message.accepted")
        .map(|entry| entry["record"]["fixedRecipient"].as_bool().unwrap())
        .collect();
    fixed.sort_unstable();
    assert_eq!(fixed, [false, true, true, true]);
}

/// The starter with a second email template, a second version of the first
/// one, and a caller that may send direct content.
fn with_more_content(package: &std::path::Path) {
    let templates = package.join("templates");
    let reminder = templates.join("appointment-reminder/1");
    copy_tree(&reminder, &templates.join("appointment-reminder/2"));
    copy_tree(&reminder, &templates.join("decision/1"));
    let manifest = package.join("notifications.yaml");
    let mut text = std::fs::read_to_string(&manifest).unwrap();
    for (from, to) in [
        (
            "  - id: appointment-reminder-sms\n",
            "  - id: appointment-reminder\n    version: \"2\"\n  - id: decision\n    version: \"1\"\n  - id: appointment-reminder-sms\n",
        ),
        (
            "    templates: [appointment-reminder, appointment-reminder-sms]\n",
            "    templates: [appointment-reminder, appointment-reminder-sms, decision]\n    allowDirectContent: true\n",
        ),
    ] {
        assert_eq!(text.matches(from).count(), 1, "the starter moved: {from}");
        text = text.replace(from, to);
    }
    std::fs::write(&manifest, text).unwrap();
}

fn with_template(id: &str, version: &str) -> Value {
    let mut body = email_to("reader@example.test");
    body["template"] = json!({"id": id, "version": version});
    body
}

#[tokio::test]
async fn a_hundred_receipts_do_not_hold_up_a_decision() {
    let harness = Harness::start_with(Value::Null, with_more_content).await;
    let sender = sender_token();
    let receipt = with_template("appointment-reminder", "1");
    for number in 0..100 {
        let (status, answer) = harness
            .submit(&sender, &format!("receipt-{number}"), &receipt)
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    }
    assert_problem(
        &harness.submit(&sender, "receipt-100", &receipt).await,
        StatusCode::TOO_MANY_REQUESTS,
        "recipient-quota.exceeded",
    );
    let (status, answer) = harness
        .submit(&sender, "decision", &with_template("decision", "1"))
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
}

#[tokio::test]
async fn versions_of_a_template_share_a_count_and_so_does_direct_content() {
    let harness = Harness::start_with(Value::Null, |package: &std::path::Path| {
        with_recipient_limit(1)(package);
        with_more_content(package);
    })
    .await;
    let sender = sender_token();
    let direct = |text: &str| {
        json!({"senderProfile": "transactional", "to": {"email": "reader@example.test"},
            "content": {"subject": "Your visit", "text": text}})
    };
    for (key, body) in [
        ("first", with_template("appointment-reminder", "1")),
        ("direct", direct("Come on Monday.")),
    ] {
        let (status, answer) = harness.submit(&sender, key, &body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
    }
    for (key, body) in [
        ("next-version", with_template("appointment-reminder", "2")),
        ("other-text", direct("Come on Tuesday.")),
    ] {
        assert_problem(
            &harness.submit(&sender, key, &body).await,
            StatusCode::TOO_MANY_REQUESTS,
            "recipient-quota.exceeded",
        );
    }
}

#[tokio::test]
async fn a_limit_lowered_below_what_was_sent_waits_for_the_newest_that_counts() {
    let harness = Harness::start_with(Value::Null, with_recipient_limit(3)).await;
    let sender = sender_token();
    let body = email_to("reader@example.test");
    // Sent three, two and one hours ago.
    for key in ["first", "second", "third"] {
        let (status, answer) = harness.submit(&sender, key, &body).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        harness
            .execute(
                "UPDATE messaging_recipient_counts SET accepted_at = accepted_at - interval '1 hour'",
                &[],
            )
            .await;
    }
    let lowered = harness.package.access_profiles().iter().cloned();
    let lowered = lowered
        .map(|mut profile| {
            profile.maximum_messages_per_recipient_per_day = 1;
            profile
        })
        .collect();
    let app = harness
        .app_with_access_profiles(AccessProfiles::new(lowered).unwrap())
        .await;
    let (status, headers, problem) = submit_to(app, &sender, "fourth", &body).await;
    assert_problem(
        &(status, problem),
        StatusCode::TOO_MANY_REQUESTS,
        "recipient-quota.exceeded",
    );
    // With one place, only the message of an hour ago has to leave the day.
    let retry_after: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((82_700..=82_800).contains(&retry_after), "{retry_after}");
}

#[tokio::test]
async fn the_count_for_an_address_names_neither_the_address_nor_the_journal_reference() {
    let harness = Harness::start_with(Value::Null, with_recipient_limit(1)).await;
    let (status, receipt) = harness
        .submit(&sender_token(), "counted", &email_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    harness.publish().await;
    let row = harness
        .isolated
        .admin
        .query_one(
            "SELECT to_jsonb(count), recipient_reference FROM messaging_recipient_counts AS count",
            &[],
        )
        .await
        .unwrap();
    let (stored, reference): (Value, String) = (row.get(0), row.get(1));
    support::assert_absent("the count for an address", &stored);
    assert!(!stored.to_string().contains(receipt["id"].as_str().unwrap()));
    // Anyone can compute a plain digest of a guessed address.
    let address = email_submission()["to"]["email"]
        .as_str()
        .unwrap()
        .to_owned();
    for guess in [
        address.clone(),
        address.to_ascii_lowercase(),
        json!({"email": address}).to_string(),
    ] {
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(guess.as_bytes()));
        assert!(!reference.contains(&digest));
    }
    // A reader of the journal cannot tell which case the count belongs to.
    let journal = harness.journal();
    let accepted = journal
        .iter()
        .find(|entry| entry["record"]["event"] == "notifications.message.accepted")
        .unwrap();
    assert_ne!(accepted["record"]["recipientReference"], json!(reference));
    assert!(!Value::Array(journal).to_string().contains(&reference));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_submissions_at_once_take_the_last_place_of_an_address_only_once() {
    let harness = Harness::start_with(Value::Null, with_recipient_limit(2)).await;
    let sender = sender_token();
    let (status, receipt) = harness.submit(&sender, "first", &email_submission()).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    // Nobody can read or write the count until both submissions wait for it.
    let admin = &harness.isolated.admin;
    admin
        .batch_execute("BEGIN; LOCK TABLE messaging_recipient_counts IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let submissions: Vec<_> = ["left", "right"]
        .into_iter()
        .map(|key| {
            let app = harness.app.clone();
            let sender = sender.clone();
            tokio::spawn(async move {
                let (status, _, body) = submit_to(app, &sender, key, &email_submission()).await;
                (status, body)
            })
        })
        .collect();
    tokio::time::timeout(
        Duration::from_secs(30),
        harness.isolated.sessions_behind_admin(2),
    )
    .await
    .expect("both submissions wait for the count");
    admin.batch_execute("COMMIT").await.unwrap();
    let mut answers = Vec::new();
    for submission in submissions {
        answers.push(submission.await.unwrap());
    }
    answers.sort_by_key(|(status, _)| *status);
    assert_eq!(answers[0].0, StatusCode::ACCEPTED, "{}", answers[0].1);
    assert_problem(
        &answers[1],
        StatusCode::TOO_MANY_REQUESTS,
        "recipient-quota.exceeded",
    );
    for (table, rows) in [("messaging_messages", 2), ("messaging_recipient_counts", 2)] {
        assert_eq!(
            harness
                .count(&format!("SELECT count(*) FROM {table}"))
                .await,
            rows,
            "{table}"
        );
    }
}

#[tokio::test]
async fn a_window_narrower_than_the_stored_precision_is_unprocessable() {
    let harness = Harness::start().await;
    // PostgreSQL keeps microseconds: these instants differ only below that.
    let second = (chrono::Utc::now() + chrono::Duration::hours(1)).format("%Y-%m-%dT%H:%M:%S");
    let mut body = email_submission();
    body["notBefore"] = json!(format!("{second}.0000001Z"));
    body["expiresAt"] = json!(format!("{second}.0000009Z"));
    assert_problem(
        &harness.submit(&sender_token(), "narrow", &body).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "request.unprocessable",
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        0
    );
}

#[tokio::test]
async fn the_runtime_is_ready_only_while_the_ledger_names_its_package_active() {
    let harness = Harness::start().await;
    assert_eq!(harness.call("GET", "/ready", None).await.0, StatusCode::OK);

    // An operator applies another package; this runtime still serves the
    // one it loaded, so it stops answering ready until it is restarted.
    let other = format!("sha256:{}", "0".repeat(64));
    harness
        .execute(
            "INSERT INTO messaging_activations \
               (activation_id, apply_order, package_digest, predecessor_package_digest, \
                database_id, plan_kind, applied_at, role_mode, posture) \
             SELECT gen_random_uuid(), apply_order + 1, $1, package_digest, \
                    database_id, 'successor', now(), role_mode, posture \
               FROM messaging_activations ORDER BY apply_order DESC LIMIT 1",
            &[&other],
        )
        .await;
    let (status, problem) = harness.call("GET", "/ready", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    assert_eq!(harness.call("GET", "/health", None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn readiness_rechecks_the_database_identity_recorded_after_startup() {
    let harness = Harness::start().await;
    assert_eq!(harness.call("GET", "/ready", None).await.0, StatusCode::OK);

    let digest = harness.package.digest().to_owned();
    harness
        .execute(
            "INSERT INTO messaging_activations \
               (activation_id, apply_order, package_digest, predecessor_package_digest, \
                database_id, plan_kind, applied_at, role_mode, posture) \
             SELECT gen_random_uuid(), apply_order + 1, $1, package_digest, \
                    'another-deployment', 'successor', now(), role_mode, posture \
               FROM messaging_activations ORDER BY apply_order DESC LIMIT 1",
            &[&digest],
        )
        .await;
    let (status, problem) = harness.call("GET", "/ready", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
}

/// Put one message's dispatch job in the unknown outcome an operator
/// settles.
async fn make_unknown(harness: &Harness, message_id: Uuid) {
    let changed = harness
        .execute(
            "UPDATE messaging_dispatch_jobs \
                SET state = 'unknown', attempt = 1, next_attempt_at = NULL \
              WHERE message_id = $1",
            &[&message_id],
        )
        .await;
    assert_eq!(changed, 1);
}

/// Make every later write to a dispatch job change nothing, as a write
/// that lost a race with another transaction does.
async fn skip_job_writes(harness: &Harness) {
    harness
        .execute(
            "CREATE FUNCTION skip_job_write() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RETURN NULL; END $$",
            &[],
        )
        .await;
    harness
        .execute(
            "CREATE TRIGGER skip_job_write BEFORE UPDATE ON messaging_dispatch_jobs \
             FOR EACH ROW EXECUTE FUNCTION skip_job_write()",
            &[],
        )
        .await;
}

fn settlement_responses(journal: &[Value]) -> Vec<Value> {
    journal
        .iter()
        .filter(|entry| {
            entry["phase"] == "response"
                && entry["record"]["messageId"].is_string()
                && entry["record"]["event"]
                    .as_str()
                    .is_some_and(|event| event.contains("settle"))
        })
        .map(|entry| entry["record"].clone())
        .collect()
}

#[tokio::test]
async fn a_settlement_the_store_refuses_is_reported_changed_and_journaled_refused() {
    let harness = Harness::start().await;
    let message_id = harness.accepted(&email_submission()).await;
    make_unknown(&harness, message_id).await;
    skip_job_writes(&harness).await;

    let refused = harness
        .service
        .messages()
        .operate(
            message_id,
            OperatorAction::Settle(SettleOutcome::Sent),
            true,
        )
        .await
        .expect_err("a settlement that changed no row is refused");
    assert!(matches!(refused, MessageStoreError::Refused), "{refused}");
    assert_eq!(harness.state(message_id).await, "unknown");
    let responses = settlement_responses(&harness.journal());
    assert_eq!(responses.len(), 1, "{responses:?}");
    assert_eq!(responses[0]["outcome"], "refused");
}

#[tokio::test]
async fn a_dispatch_core_refusal_is_reported_as_an_outcome_that_may_have_applied() {
    let harness = Harness::start().await;
    let message_id = harness.accepted(&email_submission()).await;
    skip_job_writes(&harness).await;

    let unknown = harness
        .service
        .messages()
        .operate(message_id, OperatorAction::Cancel, true)
        .await
        .expect_err("the dispatch core refuses a cancellation that changed no row");
    assert!(
        matches!(unknown, MessageStoreError::OutcomeUnknown),
        "{unknown}"
    );
}

/// A message store over the harness's schema whose audit writer accepts
/// only its first `accepted_writes` records.
async fn store_with_audit(harness: &Harness, accepted_writes: usize) -> MessageStore {
    let audit = test_audit(AuditWriter::from_line_sink(
        Box::new(RefusingAuditSink::after(accepted_writes)),
        registry_platform_config::Posture::Production,
    ));
    let schema = harness.store.current_schema().await.unwrap();
    MessageStore::new(
        harness.store.clone(),
        dispatcher(
            harness.store.clone(),
            &schema,
            Arc::clone(&harness.transports),
            Arc::clone(&audit),
        )
        .unwrap(),
        audit,
    )
}

#[tokio::test]
async fn a_settlement_whose_request_record_is_refused_changes_nothing() {
    let harness = Harness::start().await;
    let message_id = harness.accepted(&email_submission()).await;
    make_unknown(&harness, message_id).await;

    let refused = store_with_audit(&harness, 0)
        .await
        .operate(
            message_id,
            OperatorAction::Settle(SettleOutcome::Sent),
            true,
        )
        .await
        .expect_err("a settlement requires its request record");
    assert!(
        matches!(refused, MessageStoreError::AuditUnavailable),
        "{refused}"
    );
    assert_eq!(harness.state(message_id).await, "unknown");
}

#[tokio::test]
async fn a_settlement_whose_outcome_record_is_refused_is_applied_and_unconfirmed() {
    let harness = Harness::start().await;
    let message_id = harness.accepted(&email_submission()).await;
    make_unknown(&harness, message_id).await;

    let unconfirmed = store_with_audit(&harness, 1)
        .await
        .operate(
            message_id,
            OperatorAction::Settle(SettleOutcome::Sent),
            true,
        )
        .await
        .expect_err("the outcome record is written after the commit");
    assert!(
        matches!(unconfirmed, MessageStoreError::AuditUnconfirmed),
        "{unconfirmed}"
    );
    assert_eq!(harness.state(message_id).await, "delivered");
}

#[tokio::test]
async fn original_receipt_reads_preserve_ownership_request_expiry_and_product_state() {
    let harness = Harness::start().await;
    let body = email_submission();
    let key = "original-receipt-canary-key";
    let (status, original) = harness.submit(&sender_token(), key, &body).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = Uuid::parse_str(original["id"].as_str().unwrap()).unwrap();
    let before = harness
        .count("SELECT count(*) FROM messaging_messages")
        .await;
    async fn lookup(h: &Harness, bearer: &str, key: &str, body: &Value) -> (StatusCode, Value) {
        h.send(
            Request::builder()
                .method("POST")
                .uri("/v1/messages/receipt")
                .header("authorization", format!("Bearer {bearer}"))
                .header("content-type", "application/json")
                .header("idempotency-key", key)
                .body(Body::from(serde_json::to_vec(body).unwrap()))
                .unwrap(),
        )
        .await
    }
    let answer = lookup(&harness, &sender_token(), key, &body).await;
    assert_eq!(answer, (StatusCode::OK, original));
    let mut changed = body.clone();
    changed["data"]["name"] = json!("receipt-sensitive-canary");
    for (bearer, command_key, request) in [
        (sender_token_for(OTHER_SENDER_PRINCIPAL), key, body.clone()),
        (sender_token(), "unseen-receipt-key", body.clone()),
        (sender_token(), key, changed),
    ] {
        assert_problem(
            &lookup(&harness, &bearer, command_key, &request).await,
            StatusCode::CONFLICT,
            "receipt.unresolved",
        );
    }
    harness.isolated.admin.execute("UPDATE messaging_idempotency SET expires_at=transaction_timestamp()-interval '1 second' WHERE message_id=$1", &[&id]).await.unwrap();
    assert_problem(
        &lookup(&harness, &sender_token(), key, &body).await,
        StatusCode::CONFLICT,
        "receipt.unresolved",
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        before
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_idempotency")
            .await,
        1
    );
    assert_eq!(harness.state(id).await, "pending");
    let audit = serde_json::to_string(&harness.audit_responses().await).unwrap();
    assert!(!audit.contains("receipt-sensitive-canary"));
    assert!(!audit.contains(key));
}

#[tokio::test]
async fn original_receipt_reads_neither_spend_nor_require_submission_budget() {
    let harness = Harness::start().await;
    let body = email_submission();
    let sender = sender_token();
    let key = "receipt-before-rate-limit";
    let (status, original) = harness.submit(&sender, key, &body).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let profiles = AccessProfiles::new(
        harness
            .package
            .access_profiles()
            .iter()
            .cloned()
            .map(|mut profile| {
                profile.requests_per_minute = 1;
                profile.burst = 1;
                profile
            })
            .collect(),
    )
    .unwrap();
    let app = harness
        .app_with_caller_limits(
            registry_notifications::limits::CallerLimits::new(&profiles).unwrap(),
        )
        .await;
    for after_submission in [false, true] {
        if after_submission {
            let (status, _, _) = submit_to(app.clone(), &sender, "one-budgeted-send", &body).await;
            assert_eq!(status, StatusCode::ACCEPTED);
        }
        for _ in 0..3 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/messages/receipt")
                        .header("authorization", format!("Bearer {sender}"))
                        .header("content-type", "application/json")
                        .header("idempotency-key", key)
                        .body(Body::from(serde_json::to_vec(&body).unwrap()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), original);
        }
    }
    let (status, _, problem) = submit_to(app, &sender, "send-over-budget", &body).await;
    assert_problem(
        &(status, problem),
        StatusCode::TOO_MANY_REQUESTS,
        "rate-limit.exceeded",
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        2
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_idempotency")
            .await,
        2
    );
}

async fn settle_message(
    app: axum::Router,
    bearer: &str,
    key: &str,
    body: &Value,
) -> (StatusCode, Value) {
    support::send_app(
        app,
        Request::builder()
            .method("POST")
            .uri("/v1/messages/settle")
            .header("authorization", format!("Bearer {bearer}"))
            .header("content-type", "application/json")
            .header("idempotency-key", key)
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn message_settlement_prevents_only_the_original_senders_key_across_restart() {
    let h = Harness::start().await;
    let sender = sender_token();
    let key = "permanent-prevention-canary";
    let body = email_submission();
    let mut changed = body.clone();
    changed["data"]["name"] = json!("settlement-sensitive-canary");
    let prevented = settle_message(h.app.clone(), &sender, key, &body).await;
    assert_eq!(prevented.0, StatusCode::OK, "{}", prevented.1);
    assert_eq!(prevented.1["outcome"], "prevented");
    assert_eq!(prevented.1["binding"].as_str().unwrap().len(), 71);
    assert!(prevented.1.get("receipt").is_none());
    let app = h.restarted_app().await;
    assert_eq!(
        settle_message(app.clone(), &sender, key, &body).await,
        prevented
    );
    assert_problem(
        &settle_message(app.clone(), &sender, key, &changed).await,
        StatusCode::CONFLICT,
        "receipt.unresolved",
    );
    for late in [&body, &changed] {
        let (status, _, refusal) = submit_to(app.clone(), &sender, key, late).await;
        assert_problem(&(status, refusal), StatusCode::GONE, "idempotency.expired");
    }
    assert_eq!(h.count("SELECT count(*) FROM messaging_messages").await, 0);
    assert_eq!(
        h.count(
            "SELECT count(*) FROM messaging_idempotency WHERE erased_at IS NOT NULL \
             AND message_id IS NULL AND submitter_issuer IS NULL AND submitter_subject IS NULL \
             AND idempotency_key IS NULL AND request_hash IS NULL AND receipt IS NULL"
        )
        .await,
        1
    );
    let audit = serde_json::to_string(&h.audit_responses().await).unwrap();
    for private in [
        key,
        "settlement-sensitive-canary",
        NAME,
        RECIPIENT,
        prevented.1["binding"].as_str().unwrap(),
    ] {
        assert!(!audit.contains(private));
    }
    let other = sender_token_for(OTHER_SENDER_PRINCIPAL);
    let (status, _, _) = submit_to(app, &other, key, &body).await;
    assert_eq!(status, StatusCode::ACCEPTED);
}

#[tokio::test]
async fn a_sender_can_close_its_key_after_the_template_or_the_sender_was_withdrawn() {
    let h = Harness::start().await;
    let sender = sender_token();
    let body = email_submission();
    let used = body["senderProfile"].as_str().unwrap().to_owned();
    for (number, sender_withdrawn) in [(1, false), (2, true)] {
        let sent_before = format!("sent-before-{number}");
        let never_sent = format!("never-sent-{number}");
        let accepted = h.submit(&sender, &sent_before, &body).await;
        assert_eq!(accepted.0, StatusCode::ACCEPTED, "{}", accepted.1);

        let withdrawn = h.package.access_profiles().iter().cloned();
        let withdrawn = withdrawn.map(|mut profile| {
            if sender_withdrawn {
                profile.sender_profiles.retain(|id| *id != used);
            } else {
                profile.templates.retain(|id| id != "appointment-reminder");
            }
            profile
        });
        let app = h
            .app_with_access_profiles(AccessProfiles::new(withdrawn.collect()).unwrap())
            .await;
        let refused = submit_to(app.clone(), &sender, &never_sent, &body).await;
        assert_eq!(refused.0, StatusCode::FORBIDDEN, "{}", refused.2);

        // Closing reads and renders nothing: the sender, its key and the
        // original request are enough.
        let sent = settle_message(app.clone(), &sender, &sent_before, &body).await;
        assert_eq!(sent.0, StatusCode::OK, "{}", sent.1);
        assert_eq!(sent.1["outcome"], "accepted");
        assert_eq!(sent.1["receipt"], accepted.1);
        let closed = settle_message(app.clone(), &sender, &never_sent, &body).await;
        assert_eq!(closed.0, StatusCode::OK, "{}", closed.1);
        assert_eq!(closed.1["outcome"], "prevented");
        let reader = settle_message(app.clone(), &operator_token(), &sent_before, &body).await;
        assert_eq!(reader.0, StatusCode::FORBIDDEN, "{}", reader.1);

        let mut changed = body.clone();
        changed["to"]["email"] = json!("someone-else@example.test");
        assert_problem(
            &settle_message(app, &sender, &sent_before, &changed).await,
            StatusCode::CONFLICT,
            "receipt.unresolved",
        );
        // The key stays closed when the template or the sender returns.
        let (status, _, late) =
            submit_to(h.restarted_app().await, &sender, &never_sent, &body).await;
        assert_problem(&(status, late), StatusCode::GONE, "idempotency.expired");
    }
    assert_eq!(h.count("SELECT count(*) FROM messaging_messages").await, 2);
}

async fn predecessor_submission(h: &Harness, key: &str, body: &Value) -> (Uuid, Value) {
    let sender = sender_token();
    let (status, mut receipt) = h.submit(&sender, key, body).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let current = Uuid::parse_str(receipt["id"].as_str().unwrap()).unwrap();

    // The preceding release stored one random UUID across all four records.
    let earlier = Uuid::new_v4();
    receipt["id"] = json!(earlier);
    receipt["links"] = json!(registry_notifications_core::MessageLinks::for_message(
        &earlier.to_string()
    ));
    assert_eq!(h.execute(
        "WITH moved AS (UPDATE messaging_messages SET message_id=$2 WHERE message_id=$1), \
              payload AS (UPDATE messaging_message_payloads SET message_id=$2 WHERE message_id=$1), \
              job AS (UPDATE messaging_dispatch_jobs SET message_id=$2 WHERE message_id=$1) \
         UPDATE messaging_idempotency SET message_id=$2, receipt=$3 WHERE message_id=$1",
        &[&current, &earlier, &receipt],
    ).await, 1);
    (earlier, receipt)
}

#[tokio::test]
async fn settlement_checks_a_predecessor_receipt_against_its_original_acceptance() {
    let h = Harness::start().await;
    let sender = sender_token();
    let key = "before-upgrade";
    let body = email_submission();
    let (earlier, receipt) = predecessor_submission(&h, key, &body).await;
    let app = h.restarted_app().await;
    let answer = settle_message(app.clone(), &sender, key, &body).await;
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
    assert_eq!(answer.1["outcome"], "accepted");
    assert_eq!(answer.1["receipt"], receipt);
    assert_eq!(
        h.submit(&sender, key, &body).await,
        (StatusCode::ACCEPTED, receipt)
    );
    assert_eq!(
        h.count("SELECT count(*) FROM messaging_dispatch_jobs")
            .await,
        1
    );
    assert_eq!(h.state(earlier).await, "pending");

    // A UUID version alone never proves an acceptance.
    for update in [
        "UPDATE messaging_idempotency SET idempotency_key='other'",
        "UPDATE messaging_idempotency SET idempotency_key='before-upgrade', created_at=created_at-interval '1 second'",
        "UPDATE messaging_idempotency SET created_at=created_at+interval '1 second', submitter_subject='other'",
    ] {
        assert_eq!(h.execute(update, &[]).await, 1);
        assert_problem(
            &settle_message(app.clone(), &sender, key, &body).await,
            StatusCode::CONFLICT,
            "receipt.unresolved",
        );
    }
    assert_eq!(h.count("SELECT count(*) FROM messaging_attempts").await, 0);
}

#[tokio::test]
async fn settlement_never_prevents_or_resends_a_predecessor_message_with_a_lost_key() {
    let h = Harness::start().await;
    let sender = sender_token();
    let key = "before-upgrade";
    let body = email_submission();
    let (id, _) = predecessor_submission(&h, key, &body).await;
    let dispatcher = h.service.messages().dispatcher();
    let lease = dispatcher.claim().await.unwrap().leased().unwrap();
    dispatcher
        .finish(
            &lease,
            Sent {
                outcome: SendOutcome::Accepted {
                    receiver_reference: None,
                },
                detail: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(h.state(id).await, "delivered");

    // An intact predecessor receipt leaves a different key free.
    let fresh = settle_message(h.app.clone(), &sender, "unused", &body).await;
    assert_eq!(fresh.1["outcome"], "prevented", "{}", fresh.1);
    assert_eq!(
        h.execute(
            "DELETE FROM messaging_idempotency WHERE message_id=$1",
            &[&id],
        )
        .await,
        1
    );

    let app = h.restarted_app().await;
    assert_problem(
        &settle_message(app.clone(), &sender, key, &body).await,
        StatusCode::CONFLICT,
        "receipt.unresolved",
    );
    assert_eq!(
        h.count("SELECT count(*) FROM messaging_idempotency").await,
        1
    );
    assert_problem(
        &h.submit(&sender, key, &body).await,
        StatusCode::SERVICE_UNAVAILABLE,
        "service.unavailable",
    );
    assert_eq!(
        h.count("SELECT count(*) FROM messaging_dispatch_jobs")
            .await,
        1
    );
    assert_eq!(dispatcher.claim().await.unwrap(), Claim::Idle);

    // The ambiguity is confined to the original issuer and subject.
    let other = sender_token_for(OTHER_SENDER_PRINCIPAL);
    let fresh = settle_message(app, &other, key, &body).await;
    assert_eq!(fresh.1["outcome"], "prevented", "{}", fresh.1);
}

#[tokio::test]
async fn message_settlement_returns_the_committed_receipt_and_never_promotes_expiry_to_prevention()
{
    let h = Harness::start().await;
    let sender = sender_token();
    let key = "accepted-key";
    let body = email_submission();
    let (status, receipt) = h.submit(&sender, key, &body).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = Uuid::parse_str(receipt["id"].as_str().unwrap()).unwrap();
    let app = h.restarted_app().await;
    let answer = settle_message(app.clone(), &sender, key, &body).await;
    assert_eq!(answer.0, StatusCode::OK, "{}", answer.1);
    assert_eq!(answer.1["outcome"], "accepted");
    assert_eq!(answer.1["receipt"], receipt);
    assert_eq!(
        settle_message(app.clone(), &sender, key, &body).await,
        answer
    );
    let mut changed = body.clone();
    changed["correlationId"] = json!("case-43");
    assert_problem(
        &settle_message(app.clone(), &sender, key, &changed).await,
        StatusCode::CONFLICT,
        "receipt.unresolved",
    );
    h.execute(
        "UPDATE messaging_idempotency SET expires_at=now()-interval '1 second' WHERE message_id=$1",
        &[&id],
    )
    .await;
    assert_problem(
        &settle_message(app, &sender, key, &body).await,
        StatusCode::CONFLICT,
        "receipt.unresolved",
    );
    assert_eq!(h.state(id).await, "pending");
    assert_eq!(h.count("SELECT count(*) FROM messaging_messages").await, 1);
    // Missing key evidence with a surviving message is never proof of prevention.
    h.execute(
        "DELETE FROM messaging_idempotency WHERE message_id=$1",
        &[&id],
    )
    .await;
    assert_problem(
        &settle_message(h.app.clone(), &sender, key, &body).await,
        StatusCode::CONFLICT,
        "receipt.unresolved",
    );
    assert_eq!(
        h.count("SELECT count(*) FROM messaging_idempotency").await,
        0
    );
}

#[tokio::test]
async fn message_settlement_requires_authorized_sender_and_valid_submission_before_spending_a_key()
{
    let h = Harness::start().await;
    let key = "authorized-submission";
    let body = email_submission();
    assert_problem(
        &settle_message(h.app.clone(), &operator_token(), key, &body).await,
        StatusCode::FORBIDDEN,
        "operation.not-authorized",
    );
    // The current template is not consulted, but the closed shape is.
    let mut unknown = body.clone();
    unknown["resend"] = json!(true);
    let mut unaddressed = body.clone();
    unaddressed.as_object_mut().unwrap().remove("to");
    for invalid in [unknown, unaddressed] {
        let refused = settle_message(h.app.clone(), &sender_token(), key, &invalid).await;
        assert!(refused.0.is_client_error(), "{}", refused.1);
    }
    assert_eq!(
        h.count("SELECT count(*) FROM messaging_idempotency").await,
        0
    );
    assert_eq!(
        h.submit(&sender_token(), key, &body).await.0,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn message_settlement_audits_before_prevention_and_replays_after_a_lost_reply() {
    let h = Harness::start().await;
    let body = email_submission();
    let sender = sender_token();
    let key = "audit-gated-prevention";
    for accepted_writes in [0, 1] {
        let audit = test_audit(AuditWriter::from_line_sink(
            Box::new(RefusingAuditSink::after(accepted_writes)),
            registry_platform_config::Posture::Production,
        ));
        let app = h.app_with_audit(audit).await;
        assert_problem(
            &settle_message(app, &sender, key, &body).await,
            StatusCode::SERVICE_UNAVAILABLE,
            "service.unavailable",
        );
        assert_eq!(
            h.count("SELECT count(*) FROM messaging_idempotency").await,
            accepted_writes as i64
        );
    }
    let replay = settle_message(h.restarted_app().await, &sender, key, &body).await;
    assert_eq!(replay.0, StatusCode::OK);
    assert_eq!(replay.1["outcome"], "prevented");
    assert_problem(
        &h.submit(&sender, key, &body).await,
        StatusCode::GONE,
        "idempotency.expired",
    );
}

#[tokio::test]
async fn message_settlement_racing_submission_has_one_durable_outcome() {
    let h = Harness::start().await;
    let sender = sender_token();
    let key = "racing-message";
    let body = email_submission();
    let (submit, settle) = tokio::join!(
        h.submit(&sender, key, &body),
        settle_message(h.app.clone(), &sender, key, &body)
    );
    assert_eq!(settle.0, StatusCode::OK, "{}", settle.1);
    let count = h.count("SELECT count(*) FROM messaging_messages").await;
    match settle.1["outcome"].as_str() {
        Some("accepted") => {
            assert_eq!(submit, (StatusCode::ACCEPTED, settle.1["receipt"].clone()));
            assert_eq!(count, 1);
        }
        Some("prevented") => {
            assert_problem(&submit, StatusCode::GONE, "idempotency.expired");
            assert_eq!(count, 0);
        }
        _ => panic!("missing settlement outcome"),
    }
    assert_eq!(
        h.count("SELECT count(*) FROM messaging_idempotency").await,
        1
    );
    assert_eq!(
        settle_message(h.restarted_app().await, &sender, key, &body).await,
        settle
    );
}

#[tokio::test]
async fn original_receipt_disclosure_requires_both_audit_entries() {
    let harness = Harness::start().await;
    let body = email_submission();
    let key = "audit-gated-original-receipt";
    assert_eq!(
        harness.submit(&sender_token(), key, &body).await.0,
        StatusCode::ACCEPTED
    );
    for accepted_writes in [0, 1] {
        let audit = test_audit(AuditWriter::from_line_sink(
            Box::new(RefusingAuditSink::after(accepted_writes)),
            registry_platform_config::Posture::Production,
        ));
        let app = harness.app_with_audit(audit).await;
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/messages/receipt")
                    .header("authorization", format!("Bearer {}", sender_token()))
                    .header("content-type", "application/json")
                    .header("idempotency-key", key)
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let problem: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(problem["code"], "service.unavailable");
    }
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_messages")
            .await,
        1
    );
    assert_eq!(
        harness
            .count("SELECT count(*) FROM messaging_idempotency")
            .await,
        1
    );
}

// SPDX-License-Identifier: Apache-2.0

//! Database-backed provider callback tests (spec 7.4): a callback the
//! provider's configured verifier accepts is read by the package's receipt
//! script and applied to the message whose attempt carries the reference, in
//! one transaction with its audit record; one it refuses changes nothing.
//!
//! Each message is sent through the starter's `sms-gateway` HTTP provider,
//! activated as the runtime activates it, against a loopback gateway that
//! answers every send with a reference derived from the message id. The
//! callbacks then go through the public router, as a provider's would.
//!
//! Every test runs in its own schema inside the database named by
//! `NOTIFICATIONS_TEST_DATABASE_URL`. A test binary that passes because its
//! database URL is absent is not database verification, so the variable is
//! required: without it every test in this file fails on the spot.

mod support;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use aws_lc_rs::hmac;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use registry_notifications::dispatch::{
    dispatcher, MessageDispatcher, MessageSender, MessageTransport, OutboundMessage, Transports,
};
use registry_notifications::messages::{MessageStoreError, OperatorAction, SettleOutcome};
use registry_notifications::receipts::{
    record_receipt, MAXIMUM_STORED_RECEIPTS, RECEIPT_RECORDED_EVENT,
};
use registry_notifications::retention::RetentionSweep;
use registry_notifications_core::{DeliveryReport, MessageStatus, Receipt};
use registry_platform_audit::AuditWriter;
use registry_platform_dispatch::postgres::DispatchOutcome;
use registry_platform_dispatch::{ReceiverReference, SendOutcome};
use registry_platform_httpsec::{response_trace_id, TraceContext};
use registry_platform_oidc::call_context::TXN_TOKEN_HEADER;
use serde_json::{json, Value};
use support::{
    assert_absent, assert_logs_clean, captured_logs, email_submission, send_app, sender_token,
    sms_submission, test_audit, Harness, RefusingAuditSink, NAME, OFFICE, RECIPIENT,
};
use tokio::sync::Notify;
use tower::ServiceExt as _;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request as GatewayRequest, ResponseTemplate};

const CALLBACK_ROUTE: &str = "/v1/provider-callbacks/sms-gateway";
/// The external URL an `hmac-sha1-url-form` provider is given and signs.
const EXTERNAL_CALLBACK_URL: &str =
    "https://messaging.example.org/v1/provider-callbacks/sms-gateway";
const BODY_SECRET: &str = "a-body-signing-secret-for-callbacks";
const FORM_SECRET: &str = "a-form-signing-secret-for-callbacks";
const PATH_TOKEN: &str = "a-path-token-for-callbacks-6c02e1";
const SIGNATURE_HEADER: &str = "x-gateway-signature";
const FORM_SIGNATURE_HEADER: &str = "x-form-signature";

/// Which verifier the deployment configures for `sms-gateway`.
#[derive(Clone, Copy, Debug)]
enum Verifier {
    Body,
    Form,
    PathToken,
}

/// A deployment whose `sms-gateway` sends to a loopback gateway and
/// receives callbacks under `verifier`, with the worker that sends through it.
struct Deployment {
    harness: Harness,
    gateway: MockServer,
    dispatcher: MessageDispatcher,
    sender: MessageSender,
    verifier: Verifier,
}

struct FixedReference {
    reference: String,
    attempted: Notify,
}

#[async_trait]
impl MessageTransport for FixedReference {
    async fn send(&self, _message: &OutboundMessage) -> SendOutcome {
        self.attempted.notify_one();
        SendOutcome::Accepted {
            receiver_reference: Some(ReceiverReference::new(&self.reference).unwrap()),
        }
    }
}

/// An environment variable holding `value`, as the secret reference that
/// resolves it.
fn secret(value: &str) -> String {
    let name = format!("NOTIFICATIONS_CALLBACK_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&name, value);
    format!("secret:env/{name}")
}

fn verifier_config(verifier: Verifier) -> Value {
    match verifier {
        Verifier::Body => json!({
            "type": "hmac-sha256-body",
            "header": SIGNATURE_HEADER,
            "encoding": "hex",
            "secretRef": secret(BODY_SECRET)
        }),
        Verifier::Form => json!({
            "type": "hmac-sha1-url-form",
            "url": EXTERNAL_CALLBACK_URL,
            "header": FORM_SIGNATURE_HEADER,
            "secretRef": secret(FORM_SECRET)
        }),
        Verifier::PathToken => json!({"type": "path-token", "tokenRef": secret(PATH_TOKEN)}),
    }
}

/// The reference the gateway answers for the message whose id it was sent.
fn reference_for(message_id: Uuid) -> String {
    format!("gw-{message_id}")
}

async fn deployment(verifier: Verifier) -> Deployment {
    let gateway = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(|request: &GatewayRequest| {
            let message_id = request
                .headers
                .get("x-request-id")
                .and_then(|value| value.to_str().ok())
                .expect("the prepare script names the message");
            ResponseTemplate::new(200).set_body_json(json!({"id": format!("gw-{message_id}")}))
        })
        .mount(&gateway)
        .await;
    let providers = json!({"sms-gateway": {
        "type": "http",
        "baseUrl": format!("{}/v1/", gateway.uri()),
        "attemptTimeoutMilliseconds": 5000,
        "maximumResponseBytes": 65536,
        "maximumConcurrentRequests": 4,
        "redirects": "deny",
        "authentication": {"type": "none"},
        "callbackVerifier": verifier_config(verifier)
    }});
    let harness = Harness::start_with(providers, |package: &Path| {
        if matches!(verifier, Verifier::Form) {
            let form = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/notifications/examples/providers/form-sms-gateway/scripts");
            std::fs::copy(
                form.join("receipt.rhai"),
                package.join("providers/sms-gateway/scripts/receipt.rhai"),
            )
            .expect("the form receipt script");
        }
    })
    .await;
    let dispatcher = dispatcher(
        harness.store.clone(),
        &harness.isolated.schema,
        Arc::clone(&harness.transports),
        Arc::clone(&harness.audit),
    )
    .unwrap();
    let sender = MessageSender::new(
        dispatcher.clone(),
        Arc::clone(&harness.transports),
        Arc::clone(&harness.metrics),
    );
    Deployment {
        harness,
        gateway,
        dispatcher,
        sender,
        verifier,
    }
}

impl Deployment {
    /// Accept one SMS and send it, so its attempt carries the gateway's
    /// reference.
    async fn sent(&self) -> Uuid {
        let id = self.harness.accepted(&sms_submission()).await;
        assert_eq!(
            self.dispatcher.dispatch_once(&self.sender).await.unwrap(),
            DispatchOutcome::Delivered
        );
        let stored: Option<String> = self
            .harness
            .isolated
            .admin
            .query_one(
                "SELECT provider_reference FROM messaging_attempts WHERE message_id = $1",
                &[&id],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(stored, Some(reference_for(id)));
        id
    }

    /// A callback reporting `status` for `reference`, signed or carrying the
    /// token as the verifier requires, or forged when `forged`.
    fn callback(
        &self,
        reference: &str,
        status: &str,
        code: Option<&str>,
        forged: bool,
    ) -> Request<Body> {
        match self.verifier {
            Verifier::Body => {
                let mut report = json!({"id": reference, "status": status});
                if let Some(code) = code {
                    report["code"] = json!(code);
                }
                let body = serde_json::to_vec(&report).unwrap();
                let secret = if forged {
                    "not-the-secret"
                } else {
                    BODY_SECRET
                };
                let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()), &body);
                Request::builder()
                    .method("POST")
                    .uri(CALLBACK_ROUTE)
                    .header(CONTENT_TYPE, "application/json")
                    .header(SIGNATURE_HEADER, hex::encode(tag.as_ref()))
                    .body(Body::from(body))
                    .unwrap()
            }
            Verifier::Form => {
                let mut parameters = vec![
                    ("MessageSid", reference.to_owned()),
                    ("MessageStatus", status.to_owned()),
                    ("To", "+15550009999".to_owned()),
                ];
                if let Some(code) = code {
                    parameters.push(("ErrorCode", code.to_owned()));
                }
                let mut signed = EXTERNAL_CALLBACK_URL.to_owned();
                let mut sorted = parameters.clone();
                sorted.sort_by(|left, right| left.0.cmp(right.0));
                for (name, value) in &sorted {
                    signed.push_str(name);
                    signed.push_str(value);
                }
                let secret = if forged {
                    "not-the-secret"
                } else {
                    FORM_SECRET
                };
                let tag = hmac::sign(
                    &hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret.as_bytes()),
                    signed.as_bytes(),
                );
                let body = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(
                        parameters
                            .iter()
                            .map(|(name, value)| (*name, value.as_str())),
                    )
                    .finish();
                Request::builder()
                    .method("POST")
                    .uri(CALLBACK_ROUTE)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(FORM_SIGNATURE_HEADER, STANDARD.encode(tag.as_ref()))
                    .body(Body::from(body))
                    .unwrap()
            }
            Verifier::PathToken => {
                let mut report = json!({"id": reference, "status": status});
                if let Some(code) = code {
                    report["code"] = json!(code);
                }
                let token = if forged {
                    "not-the-path-token"
                } else {
                    PATH_TOKEN
                };
                Request::builder()
                    .method("POST")
                    .uri(format!("{CALLBACK_ROUTE}/{token}"))
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&report).unwrap()))
                    .unwrap()
            }
        }
    }

    async fn report(
        &self,
        reference: &str,
        status: &str,
        code: Option<&str>,
    ) -> (StatusCode, Value) {
        self.harness
            .send(self.callback(reference, status, code, false))
            .await
    }

    /// The stored report of one message and whether its time is set with it.
    async fn stored_report(&self, message_id: Uuid) -> Option<String> {
        let row = self
            .harness
            .isolated
            .admin
            .query_one(
                "SELECT report, report_at IS NOT NULL FROM messaging_messages \
                  WHERE message_id = $1",
                &[&message_id],
            )
            .await
            .unwrap();
        let report: Option<String> = row.get(0);
        let timed: bool = row.get(1);
        assert_eq!(report.is_some(), timed);
        report
    }

    /// The stored receipts of one message, in order: report, code, applied.
    async fn receipts(&self, message_id: Uuid) -> Vec<(String, Option<String>, bool)> {
        self.harness
            .isolated
            .admin
            .query(
                "SELECT report, code, applied FROM messaging_receipts \
                  WHERE message_id = $1 ORDER BY sequence",
                &[&message_id],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect()
    }

    /// The message as its submitter reads it over the public route.
    async fn view(&self, message_id: Uuid) -> Value {
        let (status, view) = self
            .harness
            .call(
                "GET",
                &format!("/v1/messages/{message_id}"),
                Some(&sender_token()),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{view}");
        view
    }

    /// The ids the operator listing names for `status`.
    async fn listed(&self, status: MessageStatus) -> Vec<String> {
        self.harness
            .service
            .messages()
            .list(Some(status), 100)
            .await
            .unwrap()
            .into_iter()
            .map(|summary| summary.id)
            .collect()
    }

    /// The accepted receipt response records.
    async fn receipt_records(&self) -> Vec<Value> {
        self.harness
            .audit_responses()
            .await
            .into_iter()
            .filter(|record| record["event"] == RECEIPT_RECORDED_EVENT)
            .collect()
    }

    fn counted(&self, outcome: &str) -> u64 {
        let rendered = self.harness.metrics.render(None);
        let prefix = format!("notifications_provider_callbacks_total{{outcome=\"{outcome}\"}} ");
        rendered
            .lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("no {outcome} counter in {rendered}"))
            .parse()
            .unwrap()
    }
}

/// Neither a log line nor a journal record carries the provider reference,
/// a callback secret, or the path token, beside the suite's forbidden values.
fn assert_nothing_leaked(deployment: &Deployment, references: &[String]) {
    assert_logs_clean();
    let logs = captured_logs();
    for secret in [BODY_SECRET, FORM_SECRET, PATH_TOKEN] {
        assert!(
            !logs.contains(secret),
            "a log line carries a callback secret"
        );
    }
    for reference in references {
        assert!(
            !logs.contains(reference.as_str()),
            "a log line carries a provider reference"
        );
    }
    let journal = Value::Array(deployment.harness.journal());
    assert_absent("the journal", &journal);
    let text = journal.to_string();
    for value in references
        .iter()
        .map(String::as_str)
        .chain([BODY_SECRET, FORM_SECRET, PATH_TOKEN])
    {
        assert!(!text.contains(value), "the journal carries {value:?}");
    }
}

async fn a_verified_callback_is_applied_and_a_forged_one_changes_nothing(verifier: Verifier) {
    let deployment = deployment(verifier).await;
    let id = deployment.sent().await;
    let reference = reference_for(id);
    let view = deployment.view(id).await;
    assert_eq!(
        (&view["status"], &view["dispatch"], &view["report"]),
        (&json!("submitted"), &json!("submitted"), &json!("none"))
    );
    assert!(view.get("reportedAt").is_none(), "{view}");
    let (status, body) = deployment
        .harness
        .send(deployment.callback(&reference, "delivered", None, true))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "callback.unverified");
    assert_eq!(deployment.stored_report(id).await, None);
    assert!(deployment.receipts(id).await.is_empty());
    assert!(deployment.receipt_records().await.is_empty());
    assert_eq!(deployment.counted("unverified"), 1);

    let (status, body) = deployment.report(&reference, "delivered", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(body, Value::Null);
    assert_eq!(
        deployment.stored_report(id).await.as_deref(),
        Some("delivered")
    );
    assert_eq!(
        deployment.receipts(id).await,
        vec![("delivered".to_owned(), None, true)]
    );
    let records = deployment.receipt_records().await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["messageId"], id.to_string());
    assert_eq!(records[0]["provider"], "sms-gateway");
    assert_eq!(records[0]["report"], "delivered");
    assert_eq!(records[0]["applied"], true);
    assert_eq!(records[0]["from"], Value::Null);
    assert_eq!(records[0]["disposition"], "delivered");
    assert_eq!(deployment.counted("applied"), 1);

    // The submitter now reads the message as delivered, and the operator
    // listing files it there and no longer under submitted.
    let view = deployment.view(id).await;
    assert_eq!(
        (&view["status"], &view["dispatch"], &view["report"]),
        (
            &json!("delivered"),
            &json!("submitted"),
            &json!("delivered")
        )
    );
    assert!(view["reportedAt"].is_string(), "{view}");
    assert_eq!(
        deployment.listed(MessageStatus::Delivered).await,
        vec![id.to_string()]
    );
    assert!(deployment.listed(MessageStatus::Submitted).await.is_empty());

    deployment.harness.publish().await;
    assert!(deployment
        .harness
        .journal()
        .iter()
        .any(|record| record.to_string().contains(RECEIPT_RECORDED_EVENT)));
    assert_nothing_leaked(&deployment, &[reference]);
}

#[tokio::test]
async fn an_hmac_sha256_body_callback_is_applied_and_a_forged_one_is_unverified() {
    a_verified_callback_is_applied_and_a_forged_one_changes_nothing(Verifier::Body).await;
}

#[tokio::test]
async fn an_hmac_sha1_url_form_callback_is_applied_and_a_forged_one_is_unverified() {
    a_verified_callback_is_applied_and_a_forged_one_changes_nothing(Verifier::Form).await;
}

#[tokio::test]
async fn a_path_token_callback_is_applied_and_a_wrong_token_is_unverified() {
    a_verified_callback_is_applied_and_a_forged_one_changes_nothing(Verifier::PathToken).await;
}

/// A provider that refuses the sign-in has not taken the message: it waits,
/// goes out once the provider signs in again, and is not sent after that.
#[tokio::test]
async fn a_message_refused_at_the_sign_in_is_delivered_once_by_a_later_attempt() {
    let deployment = deployment(Verifier::Body).await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&deployment.gateway)
        .await;
    let id = deployment.harness.accepted(&sms_submission()).await;
    let dispatch = || deployment.dispatcher.dispatch_once(&deployment.sender);

    assert_eq!(dispatch().await.unwrap(), DispatchOutcome::RetryScheduled);
    assert_eq!(deployment.view(id).await["status"], "queued");

    deployment
        .harness
        .execute(
            "UPDATE messaging_dispatch_jobs SET next_attempt_at = now() WHERE message_id = $1",
            &[&id],
        )
        .await;
    assert_eq!(dispatch().await.unwrap(), DispatchOutcome::Delivered);
    assert_eq!(dispatch().await.unwrap(), DispatchOutcome::Idle);

    let sends = deployment.gateway.received_requests().await.unwrap();
    assert_eq!(sends.len(), 2, "one refused send and one accepted send");
    let (status, body) = deployment
        .report(&reference_for(id), "delivered", None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(deployment.view(id).await["status"], "delivered");
}

#[tokio::test]
async fn provider_callbacks_audit_the_returned_trace_without_call_context() {
    let deployment = deployment(Verifier::Body).await;
    let reference = reference_for(deployment.sent().await);
    let harness = &deployment.harness;
    let inbound = TraceContext::server_created();
    for (report, trace) in [("sent", Some(&inbound)), ("delivered", None)] {
        let mut request = deployment.callback(&reference, report, None, false);
        // The provider signature authenticates only the report.
        request
            .headers_mut()
            .insert(TXN_TOKEN_HEADER, "unverified".parse().unwrap());
        if let Some(parent) = trace {
            parent.apply(request.headers_mut());
        }
        let before = harness.journal();
        let response = harness.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let returned = response_trace_id(response.headers()).unwrap();
        if let Some(parent) = trace {
            assert!(returned == parent.trace_id);
        }

        // The harness reads files in name order, so activation entries can
        // follow the callback even though they were written first.
        let mut entries = harness.journal();
        entries.retain(|entry| !before.contains(entry));
        let [requested, recorded] = entries.as_slice() else {
            panic!("expected one receipt audit pair");
        };
        assert!(requested["phase"] == "request");
        assert!(requested["record"]["event"] == "notifications.receipt.requested");
        assert!(requested["record"]["traceId"] == returned.as_str());
        assert!(requested["record"].get("callContext").is_none());
        assert!(recorded["phase"] == "response");
        assert!(recorded["record"]["event"] == RECEIPT_RECORDED_EVENT);
        assert!(recorded["record"].get("traceId").is_none());
        assert!(recorded["record"].get("callContext").is_none());
    }
}

#[tokio::test]
async fn duplicate_and_out_of_order_receipts_never_regress_the_report() {
    let deployment = deployment(Verifier::Body).await;
    let id = deployment.sent().await;
    let reference = reference_for(id);
    let steps = [
        ("sent", None, Some("sent")),
        ("sent", None, Some("sent")),
        ("delivered", None, Some("delivered")),
        ("sent", None, Some("delivered")),
        ("failed", Some("gateway.expired"), Some("delivered")),
        ("delivered", None, Some("delivered")),
    ];
    for (status, code, expected) in steps {
        let (answer, body) = deployment.report(&reference, status, code).await;
        assert_eq!(answer, StatusCode::NO_CONTENT, "{status}: {body}");
        assert_eq!(deployment.stored_report(id).await.as_deref(), expected);
    }
    assert_eq!(
        deployment.receipts(id).await,
        vec![
            ("sent".to_owned(), None, true),
            ("delivered".to_owned(), None, true),
            (
                "undelivered".to_owned(),
                Some("gateway.expired".to_owned()),
                false
            ),
        ]
    );
    // One record for each receipt that joined the history or moved the
    // report; the exact duplicates wrote none.
    let records = deployment.receipt_records().await;
    let summary: Vec<(Value, Value, Value)> = records
        .iter()
        .map(|record| {
            (
                record["report"].clone(),
                record["applied"].clone(),
                record["disposition"].clone(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (json!("sent"), json!(true), json!("sent")),
            (json!("delivered"), json!(true), json!("delivered")),
            (json!("undelivered"), json!(false), json!("delivered")),
        ]
    );
    assert_eq!(records[2]["code"], "gateway.expired");
    assert_eq!(records[2]["from"], "delivered");
    assert_eq!(deployment.counted("applied"), 2);
    assert_eq!(deployment.counted("unchanged"), 4);

    deployment.harness.publish().await;
    assert_nothing_leaked(&deployment, &[reference]);
}

#[tokio::test]
async fn a_post_commit_callback_audit_refusal_retries_without_duplicate_history() {
    let deployment = deployment(Verifier::Body).await;
    let id = deployment.sent().await;
    let reference = reference_for(id);
    let sink = RefusingAuditSink::after(1);
    let audit = test_audit(AuditWriter::from_line_sink(
        Box::new(sink.clone()),
        registry_platform_config::Posture::Production,
    ));
    let app = deployment.harness.app_with_audit(audit).await;

    let (status, problem) = send_app(
        app,
        deployment.callback(&reference, "delivered", None, false),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{problem}");
    assert_eq!(problem["code"], "service.unavailable");
    assert_eq!(
        deployment.receipts(id).await,
        vec![("delivered".to_owned(), None, true)]
    );
    assert_eq!(
        deployment.stored_report(id).await.as_deref(),
        Some("delivered")
    );
    let entries = sink.entries();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0]["phase"], "request");

    let (status, body) = deployment.report(&reference, "delivered", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(
        deployment.receipts(id).await,
        vec![("delivered".to_owned(), None, true)]
    );
    assert_eq!(
        deployment.stored_report(id).await.as_deref(),
        Some("delivered")
    );
    assert!(
        deployment.receipt_records().await.is_empty(),
        "the retry neither duplicates history nor fabricates a repair response"
    );
}

/// A receipt whose request record is refused changes nothing; one whose
/// outcome record is refused after the commit is applied, and each is
/// reported as what it is rather than as a refused transition.
#[tokio::test]
async fn a_receipt_audit_failure_names_whether_the_receipt_was_applied() {
    let deployment = deployment(Verifier::Body).await;
    let id = deployment.sent().await;
    let receipt = Receipt {
        provider_reference: reference_for(id),
        report: DeliveryReport::Delivered,
        code: None,
    };

    let unavailable = record_receipt(
        &deployment.harness.store,
        &test_audit(AuditWriter::from_line_sink(
            Box::new(RefusingAuditSink::after(0)),
            registry_platform_config::Posture::Production,
        )),
        "sms-gateway",
        &receipt,
    )
    .await
    .expect_err("a receipt requires its request record");
    assert!(
        matches!(unavailable, MessageStoreError::AuditUnavailable),
        "{unavailable}"
    );
    assert!(deployment.receipts(id).await.is_empty());

    let unconfirmed = record_receipt(
        &deployment.harness.store,
        &test_audit(AuditWriter::from_line_sink(
            Box::new(RefusingAuditSink::after(1)),
            registry_platform_config::Posture::Production,
        )),
        "sms-gateway",
        &receipt,
    )
    .await
    .expect_err("the outcome record is written after the commit");
    assert!(
        matches!(unconfirmed, MessageStoreError::AuditUnconfirmed),
        "{unconfirmed}"
    );
    assert_eq!(
        deployment.stored_report(id).await.as_deref(),
        Some("delivered")
    );
}

#[tokio::test]
async fn a_final_undelivered_report_is_not_replaced_by_a_late_delivered_one() {
    let deployment = deployment(Verifier::PathToken).await;
    let id = deployment.sent().await;
    let reference = reference_for(id);
    for status in ["failed", "delivered", "sent"] {
        let (answer, body) = deployment.report(&reference, status, None).await;
        assert_eq!(answer, StatusCode::NO_CONTENT, "{body}");
    }
    assert_eq!(
        deployment.stored_report(id).await.as_deref(),
        Some("undelivered")
    );
    assert_eq!(
        deployment.receipts(id).await,
        vec![
            ("undelivered".to_owned(), None, true),
            ("delivered".to_owned(), None, false),
            ("sent".to_owned(), None, false),
        ]
    );
    // A submitted message the provider could not deliver has failed.
    let view = deployment.view(id).await;
    assert_eq!(
        (&view["status"], &view["dispatch"], &view["report"]),
        (&json!("failed"), &json!("submitted"), &json!("undelivered"))
    );
    assert_eq!(
        deployment.listed(MessageStatus::Failed).await,
        vec![id.to_string()]
    );
    assert!(deployment.listed(MessageStatus::Delivered).await.is_empty());
    assert!(deployment.listed(MessageStatus::Submitted).await.is_empty());
}

#[tokio::test]
async fn a_message_keeps_a_bounded_history_of_distinct_receipts() {
    let deployment = deployment(Verifier::Body).await;
    let id = deployment.sent().await;
    let reference = reference_for(id);
    let (answer, _) = deployment.report(&reference, "delivered", None).await;
    assert_eq!(answer, StatusCode::NO_CONTENT);
    for index in 0..MAXIMUM_STORED_RECEIPTS + 4 {
        let code = format!("gateway.late-{index}");
        let (answer, body) = deployment.report(&reference, "failed", Some(&code)).await;
        assert_eq!(answer, StatusCode::NO_CONTENT, "{body}");
    }
    let receipts = deployment.receipts(id).await;
    assert_eq!(
        receipts.len(),
        usize::try_from(MAXIMUM_STORED_RECEIPTS).unwrap()
    );
    assert_eq!(receipts[0], ("delivered".to_owned(), None, true));
    assert_eq!(
        deployment.stored_report(id).await.as_deref(),
        Some("delivered")
    );
    // A receipt past the bound neither joins the history nor is audited.
    assert_eq!(
        deployment.receipt_records().await.len(),
        usize::try_from(MAXIMUM_STORED_RECEIPTS).unwrap()
    );
}

#[tokio::test]
async fn a_verified_receipt_naming_no_message_is_received_and_counted() {
    let deployment = deployment(Verifier::Body).await;
    let id = deployment.sent().await;
    for reference in ["gw-no-such-message", &"r".repeat(129)] {
        let (answer, body) = deployment.report(reference, "delivered", None).await;
        assert_eq!(answer, StatusCode::NO_CONTENT, "{body}");
    }
    assert_eq!(deployment.counted("unmatched"), 2);
    assert_eq!(deployment.stored_report(id).await, None);
    assert_eq!(
        deployment
            .harness
            .count("SELECT count(*) FROM messaging_receipts")
            .await,
        0
    );
    assert!(deployment.receipt_records().await.is_empty());
}

#[tokio::test]
async fn a_reference_scoped_to_another_provider_names_nothing() {
    let deployment = deployment(Verifier::Body).await;
    let id = deployment.sent().await;
    let reference = reference_for(id);
    deployment
        .harness
        .execute(
            "UPDATE messaging_messages SET provider = 'mail-relay' WHERE message_id = $1",
            &[&id],
        )
        .await;
    let (answer, _) = deployment.report(&reference, "delivered", None).await;
    assert_eq!(answer, StatusCode::NO_CONTENT);
    assert_eq!(deployment.counted("unmatched"), 1);
    assert_eq!(deployment.stored_report(id).await, None);
}

#[tokio::test]
async fn a_reference_two_messages_carry_is_received_and_applied_to_neither() {
    let deployment = deployment(Verifier::Body).await;
    let first = deployment.sent().await;
    let second = deployment.sent().await;
    let reference = reference_for(first);
    deployment
        .harness
        .execute(
            "UPDATE messaging_attempts SET provider_reference = $2 WHERE message_id = $1",
            &[&second, &reference],
        )
        .await;
    let (answer, _) = deployment.report(&reference, "delivered", None).await;
    assert_eq!(answer, StatusCode::NO_CONTENT);
    assert_eq!(deployment.counted("ambiguous"), 1);
    assert_eq!(deployment.stored_report(first).await, None);
    assert_eq!(deployment.stored_report(second).await, None);
    assert!(deployment.receipt_records().await.is_empty());
}

#[tokio::test]
async fn receipt_resolution_waits_for_a_concurrent_reference_assignment() {
    let deployment = deployment(Verifier::Body).await;
    let first = deployment.sent().await;
    let second = deployment.harness.accepted(&sms_submission()).await;
    let reference = reference_for(first);
    let admin = &deployment.harness.isolated.admin;

    // Hold the reference lock while a real dispatch finish tries to assign
    // the same reference to the second message.
    admin
        .query_one(
            "SELECT pg_advisory_lock(hashtext($1), hashtext($2))",
            &[&"sms-gateway", &reference],
        )
        .await
        .unwrap();
    let transport = Arc::new(FixedReference {
        reference: reference.clone(),
        attempted: Notify::new(),
    });
    let attempted = transport.attempted.notified();
    let mut transports = Transports::new();
    transports.insert("sms-gateway", transport.clone()).unwrap();
    let transports = Arc::new(transports);
    let dispatcher = dispatcher(
        deployment.harness.store.clone(),
        &deployment.harness.isolated.schema,
        Arc::clone(&transports),
        Arc::clone(&deployment.harness.audit),
    )
    .unwrap();
    let sender = MessageSender::new(
        dispatcher.clone(),
        transports,
        Arc::clone(&deployment.harness.metrics),
    );
    let dispatch = tokio::spawn(async move { dispatcher.dispatch_once(&sender).await });
    attempted.await;
    // PostgreSQL grants the lock in the order it was asked for, so dispatch
    // has to be waiting before the callback starts.
    let isolated = &deployment.harness.isolated;
    tokio::time::timeout(Duration::from_secs(30), isolated.sessions_behind_admin(1))
        .await
        .expect("dispatch waits for the reference lock");
    assert!(
        !dispatch.is_finished(),
        "dispatch assigned the reference while its lock was held"
    );

    let callback = deployment.report(&reference, "delivered", None);
    tokio::pin!(callback);
    tokio::select! {
        answer = &mut callback => {
            panic!("receipt resolution did not wait for reference assignment: {answer:?}")
        }
        waiting = tokio::time::timeout(
            Duration::from_secs(30),
            isolated.sessions_behind_admin(2),
        ) => waiting.expect("the callback waits for the reference lock"),
    }
    assert!(admin
        .query_one(
            "SELECT pg_advisory_unlock(hashtext($1), hashtext($2))",
            &[&"sms-gateway", &reference],
        )
        .await
        .unwrap()
        .get::<_, bool>(0));

    assert_eq!(dispatch.await.unwrap().unwrap(), DispatchOutcome::Delivered);

    let (answer, body) = callback.await;
    assert_eq!(answer, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(deployment.counted("ambiguous"), 1);
    assert_eq!(deployment.stored_report(first).await, None);
    assert_eq!(deployment.stored_report(second).await, None);
    assert!(deployment.receipt_records().await.is_empty());
}

#[tokio::test]
async fn a_verified_callback_the_script_cannot_read_or_does_not_record() {
    let deployment = deployment(Verifier::Body).await;
    let id = deployment.sent().await;
    let body = br#"{"unexpected": true}"#.to_vec();
    let tag = hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, BODY_SECRET.as_bytes()),
        &body,
    );
    let request = Request::builder()
        .method("POST")
        .uri(CALLBACK_ROUTE)
        .header(CONTENT_TYPE, "application/json")
        .header(SIGNATURE_HEADER, hex::encode(tag.as_ref()))
        .body(Body::from(body))
        .unwrap();
    let (answer, problem) = deployment.harness.send(request).await;
    assert_eq!(answer, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["code"], "callback.unreadable");
    assert_eq!(deployment.counted("unreadable"), 1);

    // An intermediate state the script reports as nothing is received.
    let (answer, _) = deployment.report(&reference_for(id), "queued", None).await;
    assert_eq!(answer, StatusCode::NO_CONTENT);
    assert_eq!(deployment.counted("ignored"), 1);
    assert_eq!(deployment.stored_report(id).await, None);
    assert!(deployment.receipts(id).await.is_empty());
}

/// NOTIFICATIONS-SEC-08: one journey through the audited operations, a
/// preview, an acceptance, a replay, a refusal, sends that succeed and
/// fail, a forged and a signed callback, a status read, an interrupted
/// send an operator settles, an operator's retry, a caller's cancellation,
/// and a retention sweep, leaves no
/// recipient, body, template datum, principal, or credential in the
/// audit stream, the operational log, or the metrics.
#[tokio::test]
async fn a_full_journey_leaves_no_payload_value_in_the_journal_log_or_metrics() {
    let deployment = deployment(Verifier::Body).await;
    let harness = &deployment.harness;
    let sender = sender_token();

    let preview = Request::builder()
        .method("POST")
        .uri("/v1/templates/appointment-reminder/versions/1/preview")
        .header(AUTHORIZATION, format!("Bearer {sender}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "locale": "en",
                "data": {"name": NAME, "day": "2026-10-01", "office": OFFICE}
            }))
            .unwrap(),
        ))
        .unwrap();
    let (status, rendered) = harness.send(preview).await;
    assert_eq!(status, StatusCode::OK, "{rendered}");

    // An SMS is accepted, replayed under its key, sent, and reported.
    let (status, receipt) = harness
        .submit(&sender, "journey-sms", &sms_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{receipt}");
    let sms = Uuid::parse_str(receipt["id"].as_str().unwrap()).unwrap();
    let (status, replayed) = harness
        .submit(&sender, "journey-sms", &sms_submission())
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(replayed["id"], receipt["id"]);
    let mut misaddressed = sms_submission();
    misaddressed["to"] = json!({"email": RECIPIENT});
    let (status, _) = harness
        .submit(&sender, "journey-refused", &misaddressed)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        deployment
            .dispatcher
            .dispatch_once(&deployment.sender)
            .await
            .unwrap(),
        DispatchOutcome::Delivered
    );
    let (status, _) = harness
        .send(deployment.callback(&reference_for(sms), "delivered", None, true))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = deployment
        .report(&reference_for(sms), "delivered", None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(deployment.view(sms).await["status"], "delivered");

    // An email for a provider this deployment does not connect fails, an
    // operator retries it, and it fails again.
    let email = harness.accepted(&email_submission()).await;
    assert_eq!(
        deployment
            .dispatcher
            .dispatch_once(&deployment.sender)
            .await
            .unwrap(),
        DispatchOutcome::DeadLettered
    );
    assert!(
        harness
            .service
            .messages()
            .operate(email, OperatorAction::Retry, true)
            .await
            .unwrap()
            .unwrap()
            .applied
    );
    assert_eq!(
        deployment
            .dispatcher
            .dispatch_once(&deployment.sender)
            .await
            .unwrap(),
        DispatchOutcome::DeadLettered
    );

    // A worker dies mid-send, and an operator settles the unknown outcome.
    let interrupted = harness.accepted(&sms_submission()).await;
    let lease = deployment
        .dispatcher
        .claim()
        .await
        .unwrap()
        .leased()
        .unwrap();
    assert_eq!(lease.key.id(), interrupted);
    drop(lease);
    harness
        .execute(
            "UPDATE messaging_dispatch_jobs \
                SET attempt_started_at = now() - interval '2 minutes', \
                    lease_expires_at = now() - interval '1 minute' \
              WHERE message_id = $1 AND state = 'leased'",
            &[&interrupted],
        )
        .await;
    assert_eq!(
        deployment
            .dispatcher
            .dispatch_once(&deployment.sender)
            .await
            .unwrap(),
        DispatchOutcome::Idle
    );
    assert!(
        harness
            .service
            .messages()
            .operate(
                interrupted,
                OperatorAction::Settle(SettleOutcome::Sent),
                true
            )
            .await
            .unwrap()
            .unwrap()
            .applied
    );

    // The caller cancels a message still queued.
    let queued = harness.accepted(&email_submission()).await;
    let (status, cancelled) = harness
        .call(
            "POST",
            &format!("/v1/messages/{queued}/cancel"),
            Some(&sender),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");

    // Long after, retention erases every terminal message and its key.
    harness
        .execute(
            "UPDATE messaging_dispatch_jobs SET updated_at = updated_at - interval '4000 days' \
              WHERE state IN ('delivered', 'dead-lettered', 'expired', 'cancelled')",
            &[],
        )
        .await;
    harness
        .execute(
            "UPDATE messaging_idempotency SET expires_at = now() - interval '1 day'",
            &[],
        )
        .await;
    let report = RetentionSweep::new(
        harness.store.clone(),
        Arc::clone(&harness.audit),
        harness.config.retention,
        Arc::clone(&harness.metrics),
    )
    .pass()
    .await
    .unwrap();
    assert_eq!(report.records, 4);
    let (status, _) = harness
        .call("GET", &format!("/v1/messages/{sms}"), Some(&sender))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    harness.publish().await;
    let journal = harness.journal();
    let events: std::collections::BTreeSet<&str> = journal
        .iter()
        .filter_map(|entry| entry["record"]["event"].as_str())
        .collect();
    for expected in [
        "notifications.template.previewed",
        "notifications.message.accepted",
        "notifications.message.replayed",
        "notifications.message.refused",
        "notifications.attempt.started",
        "notifications.attempt.finished",
        "notifications.receipt.recorded",
        "notifications.message.settled",
        "notifications.dispatch.transition",
        "notifications.retention.erased",
    ] {
        assert!(
            events.contains(expected),
            "{expected} missing from {events:?}"
        );
    }
    assert_eq!(harness.verify_journal(), journal.len());
    assert_absent("the journal", &Value::Array(journal));
    let audit_responses = harness.audit_responses().await;
    assert!(
        !serde_json::to_string(&audit_responses)
            .unwrap()
            .contains(&reference_for(sms)),
        "the provider reference is kept for receipts, never journaled"
    );
    assert_absent("the audit responses", &Value::Array(audit_responses));
    let scraped = harness.scrape().await;
    assert_absent("the metrics", &Value::String(scraped));
    assert_logs_clean();
}

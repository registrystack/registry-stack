// SPDX-License-Identifier: Apache-2.0

//! Database-backed document tests over PostgreSQL storage: reservation,
//! content upload, verification on dispatch, and release, with every
//! refusal the upload design names. Callers present real access tokens
//! from a test issuer; the verifier is a fake that approves, rejects, or
//! does not answer.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::http::Method;
use futures::StreamExt as _;
use registry_documents::audit::DocumentsAudit;
use registry_documents::config::RuntimeConfig;
use registry_documents::content::ContentStorage;
use registry_documents::runtime::{prepare_with_verifier, Prepared, RuntimeError};
use registry_documents::store::PostgresStore;
use registry_documents::transfer::TransferBudget;
use registry_documents::verification::{
    dispatcher, Graces, VerdictSource, VerificationStore, VerificationTransport, MAXIMUM_ATTEMPTS,
};
use registry_documents_core::{DocumentsProject, ProblemCode, DOCUMENT_POLICY_DIGEST_SCHEMA};
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_dispatch::DispatchError;
use registry_platform_objectstore::{Verdict, VerifierError};
use registry_platform_oidc::call_context::{
    ActingForContext, CallContextCall, CallContextFunction, CallContextPerson, CallContextService,
    CallContextSigner, CallContextSigningInput, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_platform_oidc::mandate::{
    Mandate, MandateBasis, MandateCheckAnswer, MandateCheckRequest, MandateOperation,
    MANDATE_CHECK_PATH,
};
use registry_platform_testing::CapturedDiagnosticLogs;
use registry_platform_yaml::LocalId;
use serde_json::json;
use support::{
    access_project, pdf, reservation, reservation_body, sha256, signed_in_here, Api, Deployment,
    FakeVerifier, APP, APPROVE, CITIZEN, CITIZEN_AS_READER, DATABASE_STORAGE, DISABLED_VERIFIER,
    OTHER_APP, OTHER_CITIZEN, PARTNER_SERVICE, READER, REJECT, STAFF, STARTER_PROJECT, STRANGER,
    UNAVAILABLE,
};
use tracing::instrument::WithSubscriber as _;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const PDF: &str = "application/pdf";

async fn deployment() -> Deployment {
    let deployment = Deployment::new(DATABASE_STORAGE, DISABLED_VERIFIER).await;
    deployment.migrate().await;
    deployment
}

async fn start(deployment: &Deployment, verifier: &Arc<FakeVerifier>) -> (Prepared, Api) {
    let prepared =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
            .await
            .expect("the runtime prepares");
    let api = Api::new(&prepared);
    (prepared, api)
}

/// Reserve and upload `content` for the citizen and return the document
/// and version ids.
async fn upload(api: &Api, content: &[u8]) -> (String, String) {
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(content),
        content.len() as u64,
        PDF,
    );
    let key = Uuid::new_v4().to_string();
    let reserved = api.reserve_body(APP, &key, &signed_in_here(body)).await;
    let (document, version, path) = reservation(&reserved);
    let put = api.put(APP, &path, PDF, Body::from(content.to_vec())).await;
    assert_eq!(put.status, 200, "{}", String::from_utf8_lossy(&put.body));
    (document, version)
}

fn status(answer: &support::Answer) -> String {
    answer.json()["version"]["status"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn an_uploaded_document_is_released_only_after_it_is_verified() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(4096, 7);

    let reserved = api
        .reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
        .await;
    let (document, version, path) = reservation(&reserved);
    assert_eq!(
        reserved.json()["document"]["version"]["status"],
        "awaiting-content"
    );
    assert_eq!(
        reserved.headers["location"],
        format!("/v1/documents/{document}")
    );

    let put = api.put(APP, &path, PDF, Body::from(content.clone())).await;
    assert_eq!(put.status, 200);
    assert_eq!(status(&put), "pending");
    assert_eq!(put.json()["version"]["expectedDigest"], sha256(&content));
    assert!(put.json()["version"]["finalizedAt"].is_string());

    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);

    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(status(&api.read(CITIZEN, &document).await), "ready");

    let released = api.download(CITIZEN, &document, &version).await;
    assert_eq!(released.status, 200);
    assert_eq!(released.body, content);
    assert_eq!(released.headers["content-type"], PDF);
    assert_eq!(released.headers["content-length"], "4096");
    assert_eq!(released.headers["content-disposition"], "attachment");
    assert_eq!(released.headers["cache-control"], "no-store");

    // The reserving system sees the metadata it placed, never the content:
    // custody went to the citizen. It is refused as unauthorized, since it
    // already knows the document exists.
    let placed = api.read(APP, &document).await;
    assert_eq!(placed.status, 200);
    assert_eq!(placed.json()["actions"], serde_json::json!([]));
    api.download(APP, &document, &version)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);

    // A caller that is neither the custodian nor the reserving caller learns
    // nothing, and a request with no credential is refused before anything
    // is looked up.
    api.read(STRANGER, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(STRANGER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    let anonymous = api
        .call(
            axum::http::Request::get(format!("/v1/documents/{document}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    anonymous.assert_problem(ProblemCode::AuthenticationRefused);

    // Provenance is written once, from the actor, never from the body.
    let institution: String = deployment
        .scalar("SELECT issuing_institution FROM documents_versions")
        .await;
    assert_eq!(institution, "civil-registry");
    let pinned: String = deployment
        .scalar("SELECT backend FROM documents_storage_binding")
        .await;
    assert_eq!(pinned, "database");

    let entries = deployment.audit_entries();
    let events = |event: &str| {
        entries
            .iter()
            .filter(|entry| entry["record"]["event"] == event)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(events("documents.upload-reservation").len(), 2);
    let content_entries = events("documents.upload-content");
    assert_eq!(content_entries.len(), 2);
    assert_eq!(content_entries[1]["record"]["outcome"], "finalized");
    assert_eq!(content_entries[1]["record"]["byteCount"], 4096);
    assert!(!events("documents.content-verification").is_empty());
    let released = events("documents.content-download")
        .into_iter()
        .filter(|entry| entry["record"]["outcome"] == "released")
        .count();
    assert_eq!(released, 1);
    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    assert!(
        !journal.contains(CITIZEN.subject),
        "the journal names no caller"
    );
}

/// A grant for a reader in a store that verifies call contexts.
fn signed_in_grant(version: &str, reader: support::Principal) -> serde_json::Value {
    json!({
        "versionId": version,
        "grantee": {
            "signInIssuer": support::TEST_ISSUER,
            "subject": reader.subject,
            "kind": reader.kind,
        },
    })
}

async fn grant_to_reader(
    api: &Api,
    caller: support::Principal,
    document: &str,
    version: &str,
    reader: support::Principal,
) -> String {
    grant_id(
        &api.send_json(
            caller,
            Method::POST,
            &format!("/v1/documents/{document}/grants"),
            Some(&Uuid::new_v4().to_string()),
            &signed_in_grant(version, reader),
        )
        .await,
    )
}

fn call_context(caller: support::Principal, operation: &str) -> CallContextSigningInput {
    let function = CallContextFunction {
        function: operation.to_owned(),
        service: "portal".to_owned(),
        declaration_digest: format!("sha256:{}", "a".repeat(64)),
    };
    let call = if caller.kind == "service" {
        CallContextCall::ServiceFunction {
            service: CallContextService::Machine {
                client: caller.client.to_owned(),
                caller_role: None,
            },
            function,
            service_role: None,
        }
    } else {
        CallContextCall::PersonFunction {
            person: CallContextPerson {
                sign_in_issuer: support::TEST_ISSUER.to_owned(),
                subject: caller.subject.to_owned(),
                sign_in: "main".to_owned(),
            },
            function,
            service_role: None,
            acting_for: None,
        }
    };
    CallContextSigningInput {
        call_id: Uuid::new_v4().simple().to_string(),
        audience: support::TEST_AUDIENCE.to_owned(),
        call,
    }
}

#[tokio::test]
async fn party_header_requires_context_on_document_reads_and_is_unsupported_on_grants() {
    let mut deployment = deployment().await;
    let signer = deployment.configure_call_context();
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let (document, version) = ready(&prepared, &api, &pdf(600, 45)).await;
    let path = format!("/v1/documents/{document}");
    let download = format!("{path}/versions/{version}/content");
    let grants = format!("{path}/grants");
    let access = signed_in_grant(&version, READER);
    let grant = grant_id(
        &api.send_json(CITIZEN, Method::POST, &grants, Some("give"), &access)
            .await,
    );
    let revoke = format!("/v1/document-grants/{grant}");
    let party = Uuid::new_v4().to_string();
    let request = |method, uri: &str| {
        support::request(CITIZEN, method, uri).header(ACTING_FOR_HEADER, &party)
    };
    let assert_refused = |answer: support::Answer, code| {
        answer.assert_problem(code);
        let body = std::str::from_utf8(&answer.body).unwrap();
        for value in [&document, &version, &grant, &party] {
            assert!(!body.contains(value), "identifier in refusal");
        }
    };

    let before = deployment.audit_entries().len();
    for uri in ["/v1/documents", &path, &download] {
        let answer = api
            .call(request(Method::GET, uri).body(Body::empty()).unwrap())
            .await;
        assert_refused(answer, ProblemCode::CallContextRequired);
    }
    for (method, uri) in [(Method::GET, &grants), (Method::DELETE, &revoke)] {
        let answer = api
            .call(request(method, uri).body(Body::empty()).unwrap())
            .await;
        assert_refused(answer, ProblemCode::ActingForUnsupported);
    }

    // A signature bound to a different bearer fails before the party guard.
    let signed = signer
        .sign(
            &call_context(CITIZEN, "grant-revoke"),
            &support::token(OTHER_CITIZEN),
            60,
        )
        .await
        .unwrap();
    let invalid = request(Method::DELETE, &revoke)
        .header(TXN_TOKEN_HEADER, signed.as_str())
        .body(Body::empty())
        .unwrap();
    assert_refused(api.call(invalid).await, ProblemCode::CallContextInvalid);
    assert_eq!(deployment.audit_entries().len(), before);

    let active: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants WHERE revoked_at IS NULL")
        .await;
    assert_eq!(active, 1);
}

#[tokio::test]
async fn call_context_on_request_phase_only() {
    let mut deployment = deployment().await;
    let signer = deployment.configure_call_context();
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let (document, version) = ready(&prepared, &api, &pdf(600, 45)).await;
    let path = format!("/v1/documents/{document}");
    let download = format!("{path}/versions/{version}/content");
    let bearer = support::token(CITIZEN);
    let input = call_context(CITIZEN, "read-letter");
    let signed = signer.sign(&input, &bearer, 60).await.unwrap();
    let request = |uri: &str, token: &str| {
        axum::http::Request::get(uri)
            .header("authorization", format!("Bearer {token}"))
            .header(TXN_TOKEN_HEADER, signed.as_str())
            .body(Body::empty())
            .unwrap()
    };

    let before = deployment.audit_entries().len();
    assert_eq!(api.call(request(&download, &bearer)).await.status, 200);
    assert_eq!(api.download(CITIZEN, &document, &version).await.status, 200);
    let entries = deployment.audit_entries();
    let downloads = &entries[before..];
    assert_eq!(downloads.len(), 4);
    for pair in downloads.chunks_exact(2) {
        assert_eq!(pair[0]["record"]["event"], "documents.content-download");
        assert_eq!(pair[0]["phase"], "request");
        assert_eq!(pair[1]["phase"], "response");
        assert_eq!(pair[1]["record"]["outcome"], "released");
    }

    // Neither metadata route audits a person reading their own documents.
    for uri in [path.as_str(), "/v1/documents"] {
        assert_eq!(api.call(request(uri, &bearer)).await.status, 200);
    }
    assert_eq!(deployment.audit_entries().len(), entries.len());

    // A genuine signature bound to a different bearer supplies no audit facts.
    let other = support::token(OTHER_CITIZEN);
    api.call(request(&download, &other))
        .await
        .assert_problem(ProblemCode::CallContextInvalid);
    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    for raw in [
        CITIZEN.subject,
        CITIZEN.client,
        OTHER_CITIZEN.subject,
        support::TEST_ISSUER,
        &bearer,
        &other,
        signed.as_str(),
    ] {
        assert!(
            !journal.contains(raw),
            "raw identity or credential in journal"
        );
    }
    assert_eq!(journal.matches(&input.call_id).count(), 1);
    assert_eq!(journal.matches("\"callContext\"").count(), 1);
    let hasher = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        support::TEST_AUDIT_KEY.as_bytes().to_vec(),
    ))
    .unwrap()
    .key_hasher();
    let pseudonym = registry_platform_audit::derive_principal_pseudonym(
        &hasher,
        support::TEST_ISSUER,
        CITIZEN.subject,
    )
    .unwrap();
    assert!(
        downloads[0]["record"]["callContext"]
            == json!({
                "callerKind": "person",
                "via": "page",
                "callId": input.call_id,
                "function": "read-letter",
                "declarationDigest": format!("sha256:{}", "a".repeat(64)),
                "signIn": "main",
                "principalPseudonym": pseudonym,
            }),
        "download request context differs from the verified call"
    );
}

#[tokio::test]
async fn document_writes_record_call_context_on_request_phase_only() {
    use axum::http::Request;
    use support::operator::{dead_letter_verifications, OPERATOR, POLICY_A, VERIFICATION_JOBS};

    let mut deployment = deployment().await;
    let signer = deployment.configure_call_context();
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let post = |path: &str, body: serde_json::Value| {
        Request::post(path)
            .header("content-type", "application/json")
            .header("idempotency-key", Uuid::new_v4().to_string())
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let send = async |caller: support::Principal, operation: &str, mut request: Request<Body>| {
        let bearer = support::token(caller);
        let input = call_context(caller, operation);
        let signed = signer.sign(&input, &bearer, 60).await.unwrap();
        request
            .headers_mut()
            .insert("authorization", format!("Bearer {bearer}").parse().unwrap());
        request
            .headers_mut()
            .insert(TXN_TOKEN_HEADER, signed.as_str().parse().unwrap());
        let before = deployment.audit_entries().len();
        let answer = api.call(request).await;
        let entries = deployment.audit_entries();
        let event = format!("documents.{operation}");
        let mut requests = entries[before..]
            .iter()
            .filter(|entry| entry["phase"] == "request" && entry["record"]["event"] == event);
        let context = &requests.next().expect("missing request")["record"]["callContext"];
        assert!(requests.next().is_none());
        assert!(
            context["callId"] == input.call_id && context["function"] == operation,
            "wrong verified context for {operation}"
        );
        let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
        for raw in [
            caller.subject,
            caller.client,
            support::TEST_ISSUER,
            &bearer,
            signed.as_str(),
        ] {
            assert!(
                !journal.contains(raw),
                "raw identity or credential in journal"
            );
        }
        answer
    };

    let content = pdf(600, 45);
    let body = signed_in_here(reservation_body(
        POLICY_A,
        CITIZEN.subject,
        &sha256(&content),
        content.len() as u64,
        PDF,
    ));
    // OTHER_APP has the custody profile, but its subject differs from the logged profile id.
    let reserved = send(OTHER_APP, "upload-reservation", post("/v1/documents", body)).await;
    assert_eq!(reserved.status, 201);
    let (document, version, path) = reservation(&reserved);
    let upload = Request::put(path)
        .header("content-type", PDF)
        .body(Body::from(content))
        .unwrap();
    assert_eq!(send(OTHER_APP, "upload-content", upload).await.status, 200);

    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let replay = post(
        &format!("{VERIFICATION_JOBS}/{version}/replay"),
        json!({"expectedGeneration": 1, "reasonCode": "dependency-restored", "operatorReference": "OPS-1042"}),
    );
    assert_eq!(send(OPERATOR, "operator-action", replay).await.status, 200);
    verifier.answer(APPROVE);
    assert_eq!(prepared.verify_due().await, 1);

    let issue = post(
        &format!("/v1/documents/{document}/grants"),
        signed_in_grant(&version, READER),
    );
    let issued = send(CITIZEN, "grant-issue", issue).await;
    assert_eq!(issued.status, 201);
    let grant = grant_id(&issued);
    let revoke = Request::delete(format!("/v1/document-grants/{grant}"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(CITIZEN, "grant-revoke", revoke).await.status, 200);
    let erase = Request::post(format!("/v1/documents/{document}/erasure"))
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(CITIZEN, "erasure-request", erase).await.status, 200);

    // Neither response entries nor work triggered by the writes inherit a context.
    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    assert_eq!(journal.matches("\"callContext\"").count(), 6);
}

#[tokio::test]
async fn content_that_differs_from_the_reserved_digest_or_length_never_finalizes() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(2048, 1);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );

    api.put(APP, &path, PDF, Body::from(pdf(2048, 2)))
        .await
        .assert_problem(ProblemCode::UploadDigestMismatch);
    api.put(APP, &path, PDF, Body::from(content[..2047].to_vec()))
        .await
        .assert_problem(ProblemCode::UploadLengthMismatch);
    let kept: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(kept, 0);
    let state: String = deployment
        .scalar("SELECT upload_state FROM documents_versions")
        .await;
    assert_eq!(state, "reserved");
    let jobs: i64 = deployment
        .scalar("SELECT count(*) FROM documents_verification_jobs")
        .await;
    assert_eq!(jobs, 0);

    // The reservation stays open: the right content still finalizes it.
    assert_eq!(
        api.put(APP, &path, PDF, Body::from(content)).await.status,
        200
    );
}

#[tokio::test]
async fn a_body_over_the_reserved_length_is_cut_off_and_keeps_nothing() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(1000, 3);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );

    // An unbounded body sent one byte at a time is read only to the
    // reserved length plus one byte.
    let pulled = Arc::new(AtomicUsize::new(0));
    let counter = pulled.clone();
    let endless = futures::stream::repeat_with(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        Ok::<_, std::io::Error>(Bytes::from_static(b"x"))
    });
    api.put(APP, &path, PDF, Body::from_stream(endless))
        .await
        .assert_problem(ProblemCode::UploadLengthMismatch);
    assert_eq!(pulled.load(Ordering::SeqCst), 1001);

    // A declared length above the deployment ceiling is refused before any
    // byte is read, and one other than the reserved length too.
    let over = api
        .call(
            support::request(APP, axum::http::Method::PUT, &path)
                .header("content-type", PDF)
                .header("content-length", "16777217")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    over.assert_problem(ProblemCode::RequestBodyTooLarge);
    let other = api
        .call(
            support::request(APP, axum::http::Method::PUT, &path)
                .header("content-type", PDF)
                .header("content-length", "999")
                .body(Body::from(content[..999].to_vec()))
                .unwrap(),
        )
        .await;
    other.assert_problem(ProblemCode::UploadLengthMismatch);

    let kept: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(kept, 0);
}

#[tokio::test]
async fn a_media_type_outside_the_policy_is_refused_at_reservation_and_at_upload_without_sniffing()
{
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;

    api.reserve(
        APP,
        "citizen-delivery",
        CITIZEN.subject,
        b"plain text",
        "text/plain",
    )
    .await
    .assert_problem(ProblemCode::DocumentContentTypeNotAllowed);
    api.reserve(
        APP,
        "citizen-delivery",
        CITIZEN.subject,
        b"%PDF",
        "application/pdf; charset=binary",
    )
    .await
    .assert_problem(ProblemCode::DocumentContentTypeNotAllowed);

    // PNG bytes declared as a PDF: the declared type is what is checked and
    // recorded; the bytes are never inspected for a type.
    let png = b"\x89PNG\r\n\x1a\nnot-really-an-image".to_vec();
    let (document, version, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &png, PDF)
            .await,
    );
    api.put(APP, &path, "image/png", Body::from(png.clone()))
        .await
        .assert_problem(ProblemCode::UploadContentTypeMismatch);
    let missing = api
        .call(
            support::request(APP, axum::http::Method::PUT, &path)
                .body(Body::from(png.clone()))
                .unwrap(),
        )
        .await;
    missing.assert_problem(ProblemCode::UploadContentTypeMismatch);
    assert_eq!(
        api.put(APP, &path, PDF, Body::from(png.clone()))
            .await
            .status,
        200
    );
    prepared.verify_due().await;
    let released = api.download(CITIZEN, &document, &version).await;
    assert_eq!(released.status, 200);
    assert_eq!(released.headers["content-type"], PDF);
    assert_eq!(released.body, png);
}

#[tokio::test]
async fn a_document_above_the_policy_size_is_refused_before_any_byte_moves() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let digest = sha256(b"unused");
    api.reserve_declared(
        APP,
        "citizen-delivery",
        CITIZEN.subject,
        &digest,
        16_777_217,
        PDF,
    )
    .await
    .assert_problem(ProblemCode::DocumentTooLarge);
    api.reserve_declared(
        APP,
        "named-share",
        CITIZEN.subject,
        &digest,
        10_485_761,
        PDF,
    )
    .await
    .assert_problem(ProblemCode::DocumentTooLarge);
    api.reserve_declared(APP, "no-such-policy", CITIZEN.subject, &digest, 10, PDF)
        .await
        .assert_problem(ProblemCode::DocumentPolicyUnknown);
    api.reserve_declared(APP, "citizen-delivery", CITIZEN.subject, &digest, 0, PDF)
        .await
        .assert_problem(ProblemCode::RequestUnprocessable);
    let reserved: i64 = deployment
        .scalar("SELECT count(*) FROM documents_versions")
        .await;
    assert_eq!(reserved, 0);
}

#[tokio::test]
async fn stored_content_that_no_longer_matches_its_digest_is_never_released() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, &pdf(512, 9)).await;
    prepared.verify_due().await;
    assert_eq!(api.download(CITIZEN, &document, &version).await.status, 200);

    deployment
        .execute("UPDATE documents_contents SET content = overlay(content placing '\\x00'::bytea from 200)")
        .await;
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    let refused = deployment
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["record"]["outcome"] == "storage-integrity")
        .collect::<Vec<_>>();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["record"]["byteCount"], 0);
}

/// The download outcomes the journal recorded, in order.
fn download_outcomes(deployment: &Deployment) -> Vec<serde_json::Value> {
    deployment
        .audit_entries()
        .into_iter()
        .filter(|entry| {
            entry["record"]["event"] == "documents.content-download"
                && entry["record"]["outcome"].is_string()
        })
        .map(|entry| entry["record"].clone())
        .collect()
}

/// A content read that fails for a reason other than the content itself
/// is answered unavailable and journaled `storage-unavailable`, never as
/// an integrity failure.
#[tokio::test]
async fn a_failed_content_query_is_journaled_unavailable_not_as_an_integrity_failure() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(512, 70)).await;

    deployment
        .execute("ALTER TABLE documents_contents RENAME COLUMN content TO withheld")
        .await;
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    let outcomes = download_outcomes(&deployment);
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    assert_eq!(outcomes[0]["outcome"], "storage-unavailable");
    assert_eq!(outcomes[0]["byteCount"], 0);
}

/// Content that is gone while its version is not under removal is an
/// integrity event.
#[tokio::test]
async fn content_missing_outside_a_removal_is_an_integrity_failure() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(512, 71)).await;

    deployment.execute("DELETE FROM documents_contents").await;
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    let outcomes = download_outcomes(&deployment);
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    assert_eq!(outcomes[0]["outcome"], "storage-integrity");
}

/// Content removed between the record read and the content read is
/// answered and journaled as a download of removed content.
#[tokio::test]
async fn content_removed_during_a_download_is_answered_as_removed() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(512, 72)).await;

    // Reading the content records the removal and removes the content, as
    // a removal and its erasure committing between the two reads would.
    deployment
        .execute(
            "ALTER TABLE documents_contents RENAME TO documents_contents_held;
             CREATE FUNCTION documents_contents_removed() RETURNS SETOF documents_contents_held
               LANGUAGE plpgsql VOLATILE AS $$
               BEGIN
                 UPDATE documents_versions
                    SET erasure_state = 'pending', eligibility = 'suspended',
                        erasure_requested_at = now(), erasure_due_at = now() + interval '1 day';
                 DELETE FROM documents_contents_held;
                 RETURN;
               END $$;
             CREATE VIEW documents_contents AS SELECT * FROM documents_contents_removed();",
        )
        .await;
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    let outcomes = download_outcomes(&deployment);
    assert_eq!(outcomes.len(), 1, "{outcomes:?}");
    assert_eq!(outcomes[0]["outcome"], "refused");
    assert_eq!(outcomes[0]["code"], "document-version.not-releasable");
}

#[tokio::test]
async fn the_storage_binding_is_pinned_at_the_first_write() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let pins: i64 = deployment
        .scalar("SELECT count(*) FROM documents_storage_binding")
        .await;
    assert_eq!(pins, 0, "nothing is pinned before the first write");
    upload(&api, &pdf(64, 4)).await;
    let pins: i64 = deployment
        .scalar("SELECT count(*) FROM documents_storage_binding")
        .await;
    assert_eq!(pins, 1);

    // A running deployment whose pin moved finalizes nothing.
    deployment
        .execute(&format!(
            "UPDATE documents_storage_binding SET binding_digest = '{}'",
            "0".repeat(64)
        ))
        .await;
    let content = pdf(64, 5);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );
    api.put(APP, &path, PDF, Body::from(content))
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);

    // A start whose storage is not the pinned one is refused.
    drop((prepared, api));
    let error = prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
        .await
        .expect_err("startup is refused");
    assert!(
        matches!(error, RuntimeError::StorageBindingChanged),
        "{error}"
    );
    let kept: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(kept, 1);
}

#[tokio::test]
async fn concurrent_uploads_of_one_reservation_finalize_once() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(65_536, 6);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );

    let attempts = (0..8)
        .map(|_| {
            let api = api.clone();
            let path = path.clone();
            let content = content.clone();
            tokio::spawn(async move { api.put(APP, &path, PDF, Body::from(content)).await })
        })
        .collect::<Vec<_>>();
    // Every attempt that carries the reserved content succeeds: the losers
    // of the finalize race are answered with the finalized view.
    let mut views = Vec::new();
    for attempt in attempts {
        let answer = attempt.await.unwrap();
        assert_eq!(
            answer.status,
            200,
            "{}",
            String::from_utf8_lossy(&answer.body)
        );
        views.push(answer.json());
    }
    assert_eq!(views.len(), 8);
    assert!(views.windows(2).all(|pair| pair[0] == pair[1]));
    let contents: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    let jobs: i64 = deployment
        .scalar("SELECT count(*) FROM documents_verification_jobs")
        .await;
    assert_eq!((contents, jobs), (1, 1));
}

/// A client that lost the answer to a finished upload may send it again:
/// the same bytes are answered with the finalized view, and other bytes of
/// the same length are refused without touching what was stored.
#[tokio::test]
async fn a_retry_after_finalize_with_the_same_content_is_answered_and_other_content_is_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(2048, 9);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );
    let first = api.put(APP, &path, PDF, Body::from(content.clone())).await;
    assert_eq!(first.status, 200);

    let retry = api.put(APP, &path, PDF, Body::from(content.clone())).await;
    assert_eq!(retry.status, 200);
    assert_eq!(retry.json(), first.json());

    api.put(APP, &path, PDF, Body::from(pdf(2048, 10)))
        .await
        .assert_problem(ProblemCode::UploadFinalized);
    let stored: Vec<u8> = deployment
        .scalar("SELECT content FROM documents_contents")
        .await;
    assert_eq!(stored, content);
    let jobs: i64 = deployment
        .scalar("SELECT count(*) FROM documents_verification_jobs")
        .await;
    assert_eq!(jobs, 1);
}

#[tokio::test]
async fn the_custodian_quota_holds_against_concurrent_reservations() {
    let project = STARTER_PROJECT.replacen(
        "maximumCustodianBytes: 1073741824",
        "maximumCustodianBytes: 16777216",
        1,
    );
    assert_ne!(project, STARTER_PROJECT);
    let deployment = Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, &project).await;
    deployment.migrate().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let digest = sha256(b"quota");

    let attempts = (0..8)
        .map(|_| {
            let api = api.clone();
            let digest = digest.clone();
            tokio::spawn(async move {
                api.reserve_declared(
                    APP,
                    "citizen-delivery",
                    CITIZEN.subject,
                    &digest,
                    10_000_000,
                    PDF,
                )
                .await
            })
        })
        .collect::<Vec<_>>();
    let mut reserved = 0;
    for attempt in attempts {
        let answer = attempt.await.unwrap();
        if answer.status == 201 {
            reserved += 1;
        } else {
            answer.assert_problem(ProblemCode::CustodyQuotaExceeded);
        }
    }
    assert_eq!(reserved, 1);

    // The quota is per custodian: another custodian is not counted.
    assert_eq!(
        api.reserve_declared(
            APP,
            "citizen-delivery",
            "citizen-2",
            &digest,
            10_000_000,
            PDF
        )
        .await
        .status,
        201
    );
    // A reservation that lapsed holds nothing.
    deployment
        .execute(
            "UPDATE documents_versions
                SET reserved_at = reserved_at - interval '2 days',
                    upload_expires_at = now() - interval '1 second'",
        )
        .await;
    assert_eq!(
        api.reserve_declared(
            APP,
            "citizen-delivery",
            CITIZEN.subject,
            &digest,
            10_000_000,
            PDF
        )
        .await
        .status,
        201
    );
}

/// The space of an upload that never started is free as soon as it is removed.
/// Content that arrived counts until it is erased.
#[tokio::test]
async fn a_removed_document_counts_against_the_quota_only_while_it_has_content() {
    let project = STARTER_PROJECT.replacen(
        "maximumCustodianBytes: 1073741824",
        "maximumCustodianBytes: 1000",
        1,
    );
    assert_ne!(project, STARTER_PROJECT);
    let deployment = Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, &project).await;
    deployment.migrate().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let reserve = |seed| {
        let (api, content) = (api.clone(), pdf(600, seed));
        async move {
            api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
                .await
        }
    };

    // Many uploads that never start, each removed, leave room for the next.
    for seed in 0..5 {
        let (document, _, _) = reservation(&reserve(seed).await);
        reserve(100)
            .await
            .assert_problem(ProblemCode::CustodyQuotaExceeded);
        assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    }

    let (document, _, path) = reservation(&reserve(6).await);
    let put = api.put(APP, &path, PDF, Body::from(pdf(600, 6))).await;
    assert_eq!(put.status, 200);
    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    reserve(7)
        .await
        .assert_problem(ProblemCode::CustodyQuotaExceeded);
}

#[tokio::test]
async fn custodian_quotas_are_independent_for_humans_and_services_with_the_same_subject() {
    let project = STARTER_PROJECT.replacen(
        "maximumCustodianBytes: 268435456",
        "maximumCustodianBytes: 10485760",
        1,
    );
    assert_ne!(project, STARTER_PROJECT);
    let deployment = Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, &project).await;
    deployment.migrate().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let digest = sha256(b"quota-canary");
    let limit = 10_485_760;
    let human = api
        .reserve_declared(CITIZEN, "named-share", CITIZEN.subject, &digest, limit, PDF)
        .await;
    let (human_document, _, _) = reservation(&human);

    // A different service acting for the human spends the human's quota,
    // just as a further reservation by the human itself does.
    for actor in [CITIZEN, APP] {
        api.reserve_declared(actor, "named-share", CITIZEN.subject, &digest, 1, PDF)
            .await
            .assert_problem(ProblemCode::CustodyQuotaExceeded);
    }

    // This service holds its own custody despite sharing the human's subject.
    let service = support::Principal {
        subject: CITIZEN.subject,
        ..APP
    };
    let other = api
        .reserve_declared(service, "named-share", CITIZEN.subject, &digest, limit, PDF)
        .await;
    let (service_document, _, _) = reservation(&other);
    assert_ne!(human_document, service_document);
    api.reserve_declared(service, "named-share", CITIZEN.subject, &digest, 1, PDF)
        .await
        .assert_problem(ProblemCode::CustodyQuotaExceeded);

    for table in [
        "documents_documents",
        "documents_versions",
        "documents_idempotency",
    ] {
        assert_eq!(
            deployment
                .scalar::<i64>(&format!("SELECT count(*) FROM {table}"))
                .await,
            2,
            "each kind owns one reservation and refused attempts reserve nothing"
        );
    }
    for kind in ["human", "service"] {
        let held: i64 = deployment
            .scalar(&format!(
                "SELECT COALESCE(SUM(version.length), 0)::bigint
                   FROM documents_versions AS version
                   JOIN documents_documents AS document
                     ON document.document_id = version.document_id
                  WHERE document.custodian_kind = '{kind}'"
            ))
            .await;
        assert_eq!(held, i64::try_from(limit).unwrap());
    }
}

#[tokio::test]
async fn a_rejected_version_is_never_released() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", REJECT);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, &pdf(256, 8)).await;
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(status(&api.read(APP, &document).await), "rejected");
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    let job: String = deployment
        .scalar("SELECT state FROM documents_verification_jobs")
        .await;
    assert_eq!(job, "delivered");

    // A later approval under the same binding does not undo a rejection.
    verifier.answer(APPROVE);
    deployment
        .execute(
            "UPDATE documents_verification_jobs
                SET state = 'pending', next_attempt_at = now(), delivered_at = NULL",
        )
        .await;
    prepared.verify_due().await;
    assert_eq!(status(&api.read(APP, &document).await), "rejected");
}

/// A rejection arms the erasure of the rejected bytes after the policy's
/// `cleanupGraceHours`, through the same sweep a removal uses. The version
/// reads as rejected until its bytes are erased, and its record stays.
#[tokio::test]
async fn a_rejected_version_is_erased_after_its_grace() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", REJECT);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = upload(&api, &pdf(256, 95)).await;
    prepared.verify_due().await;
    assert_eq!(status(&api.read(APP, &document).await), "rejected");
    let armed: bool = deployment
        .scalar(
            "SELECT erasure_state = 'pending'
                    AND erasure_requested_at = verified_at
                    AND erasure_due_at = verified_at + interval '24 hours'
               FROM documents_versions",
        )
        .await;
    assert!(armed, "the rejection arms erasure after the policy's grace");
    prepared.sweep_due().await;
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(held, 1, "the grace has not ended");
    deployment
        .execute(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'",
        )
        .await;
    prepared.sweep_due().await;
    let (held, verification): (i64, String) = (
        deployment
            .scalar("SELECT count(*) FROM documents_contents")
            .await,
        deployment
            .scalar("SELECT verification_state FROM documents_versions")
            .await,
    );
    assert_eq!(held, 0);
    assert_eq!(verification, "rejected");
    assert_eq!(status(&api.read(APP, &document).await), "erased");
}

#[tokio::test]
async fn an_unavailable_verifier_never_releases_and_a_dead_letter_neither_approves_nor_rejects() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, &pdf(256, 10)).await;

    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
    assert_eq!(status(&api.read(APP, &document).await), "pending");
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    let scheduled: bool = deployment
        .scalar(
            "SELECT state = 'pending' AND attempt = 1 AND next_attempt_at > now()
               FROM documents_verification_jobs",
        )
        .await;
    assert!(scheduled, "the attempt is retried later");

    // The last attempt dead-letters the job; the version stays pending and
    // suspended.
    deployment
        .execute(&format!(
            "UPDATE documents_verification_jobs
                SET attempt = {}, next_attempt_at = now()",
            MAXIMUM_ATTEMPTS - 1
        ))
        .await;
    assert_eq!(prepared.verify_due().await, 1);
    let job: String = deployment
        .scalar("SELECT state FROM documents_verification_jobs")
        .await;
    assert_eq!(job, "dead-lettered");
    let (verification, eligibility): (String, String) = {
        let verification = deployment
            .scalar("SELECT verification_state FROM documents_versions")
            .await;
        let eligibility = deployment
            .scalar("SELECT eligibility FROM documents_versions")
            .await;
        (verification, eligibility)
    };
    assert_eq!(
        (verification.as_str(), eligibility.as_str()),
        ("pending", "suspended")
    );
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    // A dead-lettered verification waits for a replay, so its bytes are
    // kept.
    prepared.sweep_due().await;
    let (erasure, held): (String, i64) = (
        deployment
            .scalar("SELECT erasure_state FROM documents_versions")
            .await,
        deployment
            .scalar("SELECT count(*) FROM documents_contents")
            .await,
    );
    assert_eq!((erasure.as_str(), held), ("none", 1));
}

#[tokio::test]
async fn a_verifier_binding_change_at_restart_suspends_and_verifies_again() {
    let deployment = deployment().await;
    let first = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &first).await;
    let (ready, ready_version) = upload(&api, &pdf(300, 11)).await;
    // Finalizing records the version's part under the binding it finalized
    // under.
    let finalized_part: String = deployment
        .scalar(&format!(
            "SELECT current_verification_part FROM documents_versions WHERE version_id = '{ready_version}'"
        ))
        .await;
    assert_eq!(
        finalized_part,
        registry_documents::verification::job_part(ready_version.parse().unwrap(), "binding-a")
    );
    prepared.verify_due().await;
    assert_eq!(status(&api.read(APP, &ready).await), "ready");
    // A second version is finalized while its verifier does not answer.
    first.answer(UNAVAILABLE);
    let (waiting, _) = upload(&api, &pdf(300, 12)).await;
    prepared.verify_due().await;
    assert_eq!(status(&api.read(APP, &waiting).await), "pending");
    drop((prepared, api));

    let second = FakeVerifier::new("binding-b", UNAVAILABLE);
    let (restarted, api) = start(&deployment, &second).await;
    assert_eq!(status(&api.read(APP, &ready).await), "suspended");
    api.download(CITIZEN, &ready, &ready_version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    let jobs: i64 = deployment
        .scalar("SELECT count(*) FROM documents_verification_jobs WHERE state = 'pending'")
        .await;
    assert_eq!(jobs, 2, "one job per version under the new binding");
    let cancelled: i64 = deployment
        .scalar("SELECT count(*) FROM documents_verification_jobs WHERE state = 'cancelled'")
        .await;
    assert_eq!(
        cancelled, 1,
        "the stale job under the old binding is cancelled"
    );
    // The sweep records each version's part under the new binding with it,
    // so every pending job is its version's current one.
    let current_part: String = deployment
        .scalar(&format!(
            "SELECT current_verification_part FROM documents_versions WHERE version_id = '{ready_version}'"
        ))
        .await;
    assert_eq!(
        current_part,
        registry_documents::verification::job_part(ready_version.parse().unwrap(), "binding-b")
    );
    let not_current: i64 = deployment
        .scalar(
            "SELECT count(*) FROM documents_verification_jobs AS j
               JOIN documents_versions AS v ON v.version_id = j.version_id
              WHERE j.state = 'pending' AND j.part <> v.current_verification_part",
        )
        .await;
    assert_eq!(not_current, 0);

    // The new binding's verdict is the one recorded.
    deployment
        .execute(
            "UPDATE documents_verification_jobs SET next_attempt_at = now()
              WHERE state = 'pending'",
        )
        .await;
    second.answer(APPROVE);
    restarted.verify_due().await;
    let dead_lettered: i64 = deployment
        .scalar("SELECT count(*) FROM documents_verification_jobs WHERE state = 'dead-lettered'")
        .await;
    assert_eq!(dead_lettered, 0);
    assert_eq!(status(&api.read(APP, &ready).await), "ready");
    assert_eq!(status(&api.read(APP, &waiting).await), "ready");
    assert_eq!(second.calls.load(Ordering::SeqCst), 2);
    let binding: String = deployment
        .scalar(&format!(
            "SELECT verified_binding_digest FROM documents_versions WHERE version_id = '{ready_version}'"
        ))
        .await;
    assert_eq!(binding, "binding-b");
    assert_eq!(
        api.download(CITIZEN, &ready, &ready_version).await.status,
        200
    );
}

/// SEC-18: a start under another verifier binding that is refused after the
/// binding sweep could run, here because its listener cannot bind, leaves
/// every version as the running instance verified it.
#[tokio::test]
async fn a_start_refused_at_its_listener_does_not_suspend_verified_versions() {
    let deployment = deployment().await;
    let running = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &running).await;
    let (ready, ready_version) = upload(&api, &pdf(300, 13)).await;
    prepared.verify_due().await;
    assert_eq!(status(&api.read(APP, &ready).await), "ready");

    // A candidate under a new binding, with its own audit journal, whose
    // listener address is already taken.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let audit = deployment.audit_path();
    let candidate_runtime = deployment.directory.path().join("runtime-candidate.yaml");
    std::fs::write(
        &candidate_runtime,
        std::fs::read_to_string(&deployment.runtime)
            .unwrap()
            .replace(
                &audit.display().to_string(),
                &audit
                    .with_extension("candidate.ndjson")
                    .display()
                    .to_string(),
            )
            .replace(
                "bind: 127.0.0.1:0",
                &format!("bind: {}", taken.local_addr().unwrap()),
            ),
    )
    .unwrap();
    let candidate = FakeVerifier::new("binding-b", APPROVE);
    let error = prepare_with_verifier(&candidate_runtime, candidate.clone(), support::TEST_POSTURE)
        .await
        .expect_err("the candidate cannot bind its listener");
    assert!(matches!(error, RuntimeError::Listen(_)), "{error}");

    assert_eq!(status(&api.read(APP, &ready).await), "ready");
    let (binding, jobs): (String, i64) = (
        deployment
            .scalar(&format!(
                "SELECT verified_binding_digest FROM documents_versions WHERE version_id = '{ready_version}'"
            ))
            .await,
        deployment
            .scalar("SELECT count(*) FROM documents_verification_jobs WHERE state = 'pending'")
            .await,
    );
    assert_eq!((binding.as_str(), jobs), ("binding-a", 0));
    assert_eq!(
        api.download(CITIZEN, &ready, &ready_version).await.status,
        200
    );
}

/// SEC-18: while two instances run under different verifier bindings, a
/// job is never dead-lettered only because the worker that claimed it holds
/// the other binding. It stays pending for a worker under the version's own
/// binding, and the stale job a restart supersedes is cancelled.
#[tokio::test]
async fn a_worker_under_another_binding_leaves_the_job_pending_for_its_own() {
    let deployment = deployment().await;
    let old = FakeVerifier::new("binding-a", APPROVE);
    let (old_instance, old_api) = start(&deployment, &old).await;
    let (swept, _) = upload(&old_api, &pdf(300, 31)).await;

    // A second instance starts under a new binding while the first runs,
    // writing its own audit journal.
    let audit = deployment.audit_path();
    let second_runtime = deployment.directory.path().join("runtime-second.yaml");
    std::fs::write(
        &second_runtime,
        std::fs::read_to_string(&deployment.runtime)
            .unwrap()
            .replace(
                &audit.display().to_string(),
                &audit.with_extension("second.ndjson").display().to_string(),
            ),
    )
    .unwrap();
    let new = FakeVerifier::new("binding-b", APPROVE);
    let new_instance = prepare_with_verifier(&second_runtime, new.clone(), support::TEST_POSTURE)
        .await
        .expect("the second instance prepares");
    let new_api = Api::new(&new_instance);
    let states: Vec<String> = deployment
        .admin
        .query(
            &format!(
                "SELECT state FROM {}.documents_verification_jobs ORDER BY state",
                deployment.schema
            ),
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(states, ["cancelled", "pending"]);

    // The old instance finalizes a version under its own binding.
    let (late, late_version) = upload(&old_api, &pdf(300, 32)).await;
    let due = "UPDATE documents_verification_jobs SET next_attempt_at = now()
                WHERE state = 'pending'";

    // The new instance claims both jobs; only the one under its binding is
    // verified, and the other is retried rather than dead-lettered.
    deployment.execute(due).await;
    new_instance.verify_due().await;
    assert_eq!(new.calls.load(Ordering::SeqCst), 1);
    assert_eq!(status(&new_api.read(APP, &swept).await), "ready");
    assert_eq!(status(&new_api.read(APP, &late).await), "pending");
    let late_job: String = deployment
        .scalar(&format!(
            "SELECT state FROM documents_verification_jobs WHERE version_id = '{late_version}'"
        ))
        .await;
    assert_eq!(late_job, "pending");
    let dead_lettered: i64 = deployment
        .scalar("SELECT count(*) FROM documents_verification_jobs WHERE state = 'dead-lettered'")
        .await;
    assert_eq!(dead_lettered, 0);

    // A worker under the version's own binding verifies it.
    deployment.execute(due).await;
    old_instance.verify_due().await;
    assert_eq!(old.calls.load(Ordering::SeqCst), 1);
    assert_eq!(status(&old_api.read(APP, &late).await), "ready");
}

/// A verifier that approves, and while it answers changes the version's
/// recorded media type once, as a concurrent writer would.
struct TamperingVerifier {
    client: tokio_postgres::Client,
    schema: String,
    tampered: AtomicBool,
}

#[async_trait::async_trait]
impl VerdictSource for TamperingVerifier {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn verdict(&self, _: &str, _: &str, _: Vec<u8>) -> Result<Verdict, VerifierError> {
        if !self.tampered.swap(true, Ordering::SeqCst) {
            self.client
                .batch_execute(&format!(
                    "UPDATE {}.documents_versions SET media_type = 'image/png'",
                    self.schema
                ))
                .await
                .expect("the version is changed under the verifier");
        }
        Ok(Verdict::Approved)
    }
}

/// A verdict that records nothing while the version is still under the
/// verifier's binding is not taken as delivered: the attempt is not
/// committed, and the job is retried once its lease lapses.
#[tokio::test]
async fn a_verdict_that_records_nothing_under_the_current_binding_is_retried() {
    let deployment = deployment().await;
    let (client, connection) =
        tokio_postgres::connect(&support::database_url(), tokio_postgres::NoTls)
            .await
            .unwrap();
    tokio::spawn(async move { connection.await.expect("the tampering connection") });
    let verifier = Arc::new(TamperingVerifier {
        client,
        schema: deployment.schema.clone(),
        tampered: AtomicBool::new(false),
    });
    let prepared = prepare_with_verifier(&deployment.runtime, verifier, support::TEST_POSTURE)
        .await
        .expect("the runtime prepares");
    let api = Api::new(&prepared);
    let (document, _) = upload(&api, &pdf(300, 33)).await;

    prepared.verify_due().await;
    let job: String = deployment
        .scalar("SELECT state FROM documents_verification_jobs")
        .await;
    assert_eq!(job, "leased", "the attempt is not committed");
    assert_eq!(status(&api.read(APP, &document).await), "pending");

    // Once the version matches again and the lease lapses, the job is
    // verified.
    deployment
        .execute(
            "UPDATE documents_versions SET media_type = 'application/pdf';
             UPDATE documents_verification_jobs
                SET attempt_started_at = now() - interval '2 hours',
                    lease_expires_at = now() - interval '1 hour'",
        )
        .await;
    prepared.verify_due().await;
    deployment
        .execute(
            "UPDATE documents_verification_jobs SET next_attempt_at = now()
              WHERE state = 'pending'",
        )
        .await;
    prepared.verify_due().await;
    assert_eq!(status(&api.read(APP, &document).await), "ready");
}

/// An audit sink that refuses every line.
struct FailingSink;

impl std::io::Write for FailingSink {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("the audit sink refuses"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("the audit sink refuses"))
    }
}

/// A verification attempt whose audit entry cannot be written is
/// refused before the verifier is asked, and records no verdict.
#[tokio::test]
async fn a_verification_audit_failure_refuses_the_claim_and_records_no_verdict() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = upload(&api, &pdf(300, 34)).await;

    let config =
        RuntimeConfig::load_with_posture(&deployment.runtime, support::TEST_POSTURE).unwrap();
    let secrets = Arc::new(config.secret_resolver().unwrap());
    let store = registry_documents::runtime::activated_store_for_test(&config)
        .await
        .unwrap();
    let audit = DocumentsAudit::new(
        AuditWriter::from_line_sink(Box::new(FailingSink), support::TEST_POSTURE.posture),
        AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
            b"documents-test-audit-key-not-a-secret".to_vec(),
        ))
        .unwrap()
        .key_hasher(),
    );
    let storage = Arc::new(
        ContentStorage::activate(
            &config.storage,
            "registry-documents-test",
            secrets,
            config.peer_policy(),
        )
        .await
        .unwrap(),
    );
    let failing = dispatcher(VerificationStore::new(
        store.clone(),
        deployment.schema.clone(),
        audit,
        Graces::default(),
        registry_documents::runtime::activated_hooks(&config, deployment.schema.clone()).unwrap(),
    ))
    .unwrap();
    let transport = VerificationTransport::new(
        store,
        storage,
        verifier.clone(),
        TransferBudget::new(16_777_216),
    );

    let outcome = failing.dispatch_once(&transport).await;
    assert!(
        matches!(outcome, Err(DispatchError::Unavailable)),
        "{outcome:?}"
    );
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 0);
    assert_eq!(status(&api.read(APP, &document).await), "pending");
    let verdicts: i64 = deployment
        .scalar("SELECT count(*) FROM documents_versions WHERE verified_at IS NOT NULL")
        .await;
    assert_eq!(verdicts, 0);
    let job: String = deployment
        .scalar("SELECT state || ':' || attempt FROM documents_verification_jobs")
        .await;
    assert_eq!(job, "pending:0", "the claim is not committed");
}

/// SEC-17 and SEC-18: the database refuses a releasable version whose
/// verdict is not bound to its digest, its media type, and the verifier
/// binding it is currently recorded under, whichever writer tries it.
#[tokio::test]
async fn the_database_refuses_a_releasable_version_under_a_stale_or_mismatched_verdict() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, &pdf(300, 35)).await;
    prepared.verify_due().await;
    assert_eq!(status(&api.read(APP, &document).await), "ready");

    for change in [
        "verification_binding_digest = 'binding-b'",
        "verified_digest = 'sha256:' || repeat('0', 64)",
        "verified_media_type = 'image/png'",
    ] {
        let error = deployment
            .admin
            .batch_execute(&format!(
                "UPDATE {}.documents_versions SET {change} WHERE version_id = '{version}'",
                deployment.schema
            ))
            .await
            .expect_err(change);
        let constraint = error
            .as_db_error()
            .and_then(|error| error.constraint())
            .map(str::to_owned);
        assert_eq!(
            constraint.as_deref(),
            Some("documents_versions_release_shape"),
            "{change}: {error}"
        );
    }
    assert_eq!(api.download(CITIZEN, &document, &version).await.status, 200);
}

#[tokio::test]
async fn the_database_refuses_a_releasable_version_with_a_null_verdict_column() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = upload(&api, &pdf(300, 36)).await;
    prepared.verify_due().await;
    assert_eq!(status(&api.read(APP, &document).await), "ready");

    // Each write runs in its own rolled-back transaction, so every variant is
    // tried against the same releasable row.
    let mut accepted = Vec::new();
    for column in [
        "verified_binding_digest",
        "verified_digest",
        "verified_media_type",
    ] {
        let outcome = deployment
            .admin
            .batch_execute(&format!(
                "BEGIN; UPDATE {}.documents_versions SET {column} = NULL \
                 WHERE version_id = '{version}'; ROLLBACK",
                deployment.schema
            ))
            .await;
        match outcome {
            Ok(()) => accepted.push(column),
            Err(error) => {
                deployment
                    .admin
                    .batch_execute("ROLLBACK")
                    .await
                    .expect("rolls back the refused write");
                let constraint = error
                    .as_db_error()
                    .and_then(|error| error.constraint())
                    .map(str::to_owned);
                assert_eq!(
                    constraint.as_deref(),
                    Some("documents_versions_release_shape"),
                    "{column}: {error}"
                );
            }
        }
    }
    assert!(accepted.is_empty(), "accepted NULL in {accepted:?}");
    assert_eq!(api.download(CITIZEN, &document, &version).await.status, 200);
}

#[tokio::test]
async fn the_job_tables_refuse_a_lease_without_an_expiry() {
    let deployment = deployment().await;
    for table in ["documents_verification_jobs", "documents_erasure_jobs"] {
        // A copy with the job table's checks and without its foreign key,
        // so one row exercises the shape check alone.
        deployment
            .admin
            .batch_execute(&format!(
                "CREATE TABLE {schema}.{table}_probe
                     (LIKE {schema}.{table} INCLUDING DEFAULTS INCLUDING CONSTRAINTS);",
                schema = deployment.schema,
            ))
            .await
            .expect("copy the job table checks");
        let leased = |expiry: &str| {
            format!(
                "INSERT INTO {schema}.{table}_probe
                     (version_id, part, generation, state, attempt,
                      attempt_started_at, lease_expires_at, lease_token)
                 VALUES (gen_random_uuid(), 'job', 1, 'leased', 1,
                         transaction_timestamp(), {expiry}, gen_random_uuid())",
                schema = deployment.schema,
            )
        };
        let error = deployment
            .admin
            .batch_execute(&leased("NULL"))
            .await
            .expect_err("a leased job without a lease expiry is refused");
        let database = error.as_db_error().expect("a database refusal");
        assert_eq!(
            database.code(),
            &tokio_postgres::error::SqlState::CHECK_VIOLATION,
            "{table}"
        );
        let shape = format!("{table}_shape");
        assert_eq!(database.constraint(), Some(shape.as_str()));
        deployment
            .admin
            .batch_execute(&leased("transaction_timestamp() + interval '1 minute'"))
            .await
            .expect("the same lease with an expiry is admitted");
    }
}

#[tokio::test]
async fn the_database_refuses_a_finalized_version_without_a_computed_digest() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = upload(&api, &pdf(300, 37)).await;

    let error = deployment
        .admin
        .batch_execute(&format!(
            "UPDATE {}.documents_versions SET computed_digest = NULL WHERE version_id = '{version}'",
            deployment.schema
        ))
        .await
        .expect_err("a finalized version without a computed digest");
    let constraint = error
        .as_db_error()
        .and_then(|error| error.constraint())
        .map(str::to_owned);
    assert_eq!(
        constraint.as_deref(),
        Some("documents_versions_finalized_shape"),
        "{error}"
    );
}

/// A grant names one version of the document it is on: the database
/// refuses a grant whose version belongs to another document, and a grant
/// whose grantee kind is outside the closed vocabulary.
#[tokio::test]
async fn the_database_refuses_a_grant_on_another_document_s_version_or_of_an_unknown_kind() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(300, 64)).await;
    let (_, other_version) = ready(&prepared, &api, &pdf(300, 65)).await;

    let insert = |version: &str, kind: &str| {
        format!(
            "INSERT INTO {}.documents_grants
                 (grant_id, document_id, version_id, grantee_issuer, grantee_subject,
                  grantee_kind, granted_by_issuer, granted_by_subject, granted_by_profile,
                  issued_at, expires_at)
             VALUES ('{}', '{document}', '{version}', 'https://issuer.example.test',
                     'reader-1', '{kind}', 'https://issuer.example.test', 'custodian-app',
                     'custodian-app', now(), now() + interval '1 hour')",
            deployment.schema,
            Uuid::new_v4()
        )
    };
    let error = deployment
        .admin
        .batch_execute(&insert(&other_version, "human"))
        .await
        .expect_err("a grant on another document's version");
    let constraint = error
        .as_db_error()
        .and_then(|error| error.constraint())
        .map(str::to_owned);
    assert_eq!(
        constraint.as_deref(),
        Some("documents_grants_document_version"),
        "{error}"
    );
    let error = deployment
        .admin
        .batch_execute(&insert(&version, "organization"))
        .await
        .expect_err("a grant of an unknown grantee kind");
    assert!(
        error
            .as_db_error()
            .and_then(|error| error.constraint())
            .is_some_and(|name| name.starts_with("documents_grants_grantee_kind")),
        "{error}"
    );
    deployment
        .admin
        .batch_execute(&insert(&version, "service"))
        .await
        .expect("a grant on the document's own version");
}

#[tokio::test]
async fn identical_content_uploaded_twice_gives_two_documents() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(128, 13);
    let (first, _) = upload(&api, &content).await;
    let (second, _) = upload(&api, &content).await;
    assert_ne!(first, second);
    let contents: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(contents, 2);
}

/// An upload that finalizes a version wakes the verification worker of
/// its process, so the version is verified without waiting for the idle
/// poll; a reservation alone enqueues nothing and wakes nothing.
#[tokio::test]
async fn a_finalized_upload_wakes_the_verification_worker() {
    use futures::FutureExt as _;

    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let wake = prepared.service().verification_wake();
    let content = pdf(128, 14);
    let reserved = api
        .reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
        .await;
    assert!(wake.notified().now_or_never().is_none());

    let (_, _, path) = reservation(&reserved);
    let put = api.put(APP, &path, PDF, Body::from(content)).await;
    assert_eq!(put.status, 200, "{}", String::from_utf8_lossy(&put.body));
    assert!(wake.notified().now_or_never().is_some());
}

#[tokio::test]
async fn an_expired_or_unknown_upload_is_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(128, 14);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );
    api.put(STRANGER, &path, PDF, Body::from(content.clone()))
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.put(
        APP,
        "/v1/uploads/00000000-0000-4000-8000-000000000000/content",
        PDF,
        Body::from(content.clone()),
    )
    .await
    .assert_problem(ProblemCode::ResourceNotFound);
    deployment
        .execute(
            "UPDATE documents_versions
                SET reserved_at = reserved_at - interval '2 days',
                    upload_expires_at = now() - interval '1 second'",
        )
        .await;
    api.put(APP, &path, PDF, Body::from(content))
        .await
        .assert_problem(ProblemCode::UploadExpired);
}

/// Upload `content` for the citizen and let the verifier approve it.
async fn ready(prepared: &Prepared, api: &Api, content: &[u8]) -> (String, String) {
    let (document, version) = upload(api, content).await;
    assert_eq!(prepared.verify_due().await, 1);
    (document, version)
}

fn grant_id(answer: &support::Answer) -> String {
    assert_eq!(
        answer.status,
        201,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    answer.json()["id"].as_str().unwrap().to_owned()
}

/// DD18: a human places a document only in its own custody, and only a
/// profile the policy lists as a custody profile places one at all.
#[tokio::test]
async fn custody_is_placed_only_by_a_custody_profile_and_a_human_only_into_its_own() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(512, 40);

    // The citizen is a custody profile under named-share, for itself only.
    api.reserve(CITIZEN, "named-share", OTHER_CITIZEN.subject, &content, PDF)
        .await
        .assert_problem(ProblemCode::CustodyNotPermitted);
    let own = api
        .reserve(CITIZEN, "named-share", CITIZEN.subject, &content, PDF)
        .await;
    assert_eq!(own.status, 201, "{}", String::from_utf8_lossy(&own.body));

    // Under citizen-delivery only the owning system places custody.
    api.reserve(CITIZEN, "citizen-delivery", CITIZEN.subject, &content, PDF)
        .await
        .assert_problem(ProblemCode::CustodyNotPermitted);
    api.reserve(READER, "citizen-delivery", READER.subject, &content, PDF)
        .await
        .assert_problem(ProblemCode::CustodyNotPermitted);

    let reserved: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(reserved, 1);
}

async fn representation_deployment() -> (Deployment, CallContextSigner) {
    representation_deployment_at(
        "https://register.example.test",
        "https://identity.example.test/oauth2/token",
    )
    .await
}

fn with_representation(project: &str, label: &str, source: &str) -> String {
    let field = format!("    label: {label}");
    project.replace(
        &field,
        &format!(
            "{field}
    representation:
      register: civil-register
      mandateSources: [{source}]
      representativeProfiles: [citizen]"
        ),
    )
}

async fn representation_deployment_at(
    base_url: &str,
    token_endpoint: &str,
) -> (Deployment, CallContextSigner) {
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

    // Both callers can reserve under named-share for the same citizen.
    let project = with_representation(STARTER_PROJECT, "Named share", "guardianship");
    let mut deployment =
        Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, &project).await;
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    // PrivateJwk serializes only the public members.
    let mut jwk = json!(key);
    jwk["d"] = json!(key.d);
    deployment.secret("mandate-key", &jwk.to_string());
    deployment.configure(&format!(
        "mandateChecks:
  civil-register:
    audience: https://register.example.test
    baseUrl: {base_url}
    tokenEndpoint: {token_endpoint}
    clientAssertionAudience: https://identity.example.test
    clientId: documents-mandate-check
    privateKeyRef: secret:file/mandate-key
",
    ));
    let signer = deployment.configure_call_context();
    deployment.migrate().await;
    (deployment, signer)
}

const PARTY: &str = "3f6c1a52-8b7e-4d0a-9c15-2e4b7a9d6f10";

fn party_context(caller: support::Principal, register: &str) -> CallContextSigningInput {
    let mut context = call_context(caller, "read-letter");
    let CallContextCall::PersonFunction { acting_for, .. } = &mut context.call else {
        panic!("a party requires a person");
    };
    *acting_for = Some(ActingForContext {
        register: register.to_owned(),
        party: PARTY.to_owned(),
    });
    context
}

fn party_read_paths(document: &str, version: &str) -> [(MandateOperation, String); 5] {
    use MandateOperation::{Download, List, Read};

    let existing = format!("/v1/documents/{document}");
    let missing = format!("/v1/documents/{}", Uuid::new_v4());
    [
        (List, "/v1/documents".to_owned()),
        (Read, existing.clone()),
        (Download, format!("{existing}/versions/{version}/content")),
        (Read, missing.clone()),
        (
            Download,
            format!("{missing}/versions/{}/content", Uuid::new_v4()),
        ),
    ]
}

async fn assert_party_reads_refused(
    caller: support::Principal,
    context: Option<CallContextSigningInput>,
    code: ProblemCode,
    reason: Option<&str>,
) {
    let (deployment, signer) = representation_deployment().await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let content = pdf(512, 42);
    let (document, version) =
        ready_under(&prepared, &api, "named-share", CITIZEN.subject, &content).await;
    let bearer = support::token(caller);
    let signed = match context {
        Some(input) => Some(signer.sign(&input, &bearer, 60).await.unwrap()),
        None => None,
    };

    // Admission must give the same answer before looking up either document.
    for (_, path) in party_read_paths(&document, &version) {
        let mut request = axum::http::Request::get(path)
            .header("authorization", format!("Bearer {bearer}"))
            .header(ACTING_FOR_HEADER, PARTY);
        if let Some(token) = &signed {
            request = request.header(TXN_TOKEN_HEADER, token.as_str());
        }
        let logs = CapturedDiagnosticLogs::default();
        let answer = api
            .call(request.body(Body::empty()).unwrap())
            .with_subscriber(logs.subscriber())
            .await;
        answer.assert_problem(code);
        if let Some(reason) = reason {
            // The reason is operator-only: the log names it, the caller gets only the code.
            assert!(answer.refusal.is_none(), "public refusal note for {reason}");
            let text = logs.text();
            let mut lines = text.lines().filter(|line| line.contains("request refused"));
            let line: serde_json::Value =
                serde_json::from_str(lines.next().expect("a refusal line")).unwrap();
            assert!(lines.next().is_none(), "more than one refusal line");
            assert!(
                line["fields"]["remedy"].as_str() == Some(reason),
                "wrong logged reason for {reason}"
            );
            let body = std::str::from_utf8(&answer.body).unwrap();
            assert!(!body.contains(reason), "reason {reason} in the body");
            assert!(!body.contains("remedy"), "remedy in the body");
        }
    }
}

async fn mandate_deployment(
    response: ResponseTemplate,
) -> (Deployment, CallContextSigner, MockServer) {
    let register = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/oauth2/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "synthetic-service",
            "token_type": "Bearer",
            "expires_in": 300,
            "scope": "registry:mandates:check"
        })))
        .mount(&register)
        .await;
    Mock::given(method("POST"))
        .and(path(MANDATE_CHECK_PATH))
        .respond_with(response)
        .mount(&register)
        .await;
    let base = register.uri();
    let (deployment, signer) =
        representation_deployment_at(&base, &format!("{base}/oauth2/token")).await;
    (deployment, signer, register)
}

async fn ready_for_party(
    prepared: &Prepared,
    api: &Api,
    party: &str,
    content: &[u8],
) -> (String, String) {
    ready_for_party_under(prepared, api, "named-share", party, content).await
}

async fn ready_for_party_under(
    prepared: &Prepared,
    api: &Api,
    policy: &str,
    party: &str,
    content: &[u8],
) -> (String, String) {
    let mut body = reservation_under(policy, CITIZEN.subject, content);
    body["party"] = json!(party);
    let reserved = api
        .reserve_body(APP, &Uuid::new_v4().to_string(), &body)
        .await;
    let (document, version, path) = reservation(&reserved);
    let uploaded = api.put(APP, &path, PDF, Body::from(content.to_vec())).await;
    assert_eq!(uploaded.status, 200);
    assert_eq!(prepared.verify_due().await, 1);
    (document, version)
}

fn assert_mandate_problem(
    answer: &support::Answer,
    expected: ProblemCode,
    operation: MandateOperation,
) {
    assert_eq!(answer.status, expected.http_status(), "{operation:?}");
    assert!(answer.headers["content-type"] == "application/problem+json");
    // Development adds the refusal note's check to the wire problem.
    let mut body = answer.json();
    let check = answer.refusal.expect("a refusal note").check;
    assert!(
        body.as_object_mut().unwrap().remove("failedCheck") == Some(json!(check.as_str())),
        "{operation:?} must name the failed check"
    );
    // Only the trace may vary between an existing and a missing document.
    let problem: registry_documents_core::ProblemDocument =
        serde_json::from_value(body).unwrap_or_else(|_| panic!("invalid problem body"));
    assert_eq!(problem.problem(), Some(expected), "{operation:?}");
    assert!(problem.current_generation.is_none());
    assert!(registry_platform_httpsec::TraceId::parse(&problem.trace_id).is_ok());
    if expected == ProblemCode::MandateUnavailable {
        assert!(answer.headers["retry-after"] == "5");
    } else {
        assert!(!answer.headers.contains_key("retry-after"));
    }
}

async fn exercise_mandate_failure(
    response: ResponseTemplate,
    list: ProblemCode,
    item: ProblemCode,
) {
    let (deployment, signer, register) = mandate_deployment(response).await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let (document, version) = ready_for_party(&prepared, &api, PARTY, &pdf(512, 43)).await;

    // The bearer has personal custody. Only the signed context names the
    // sign-in issuer and subject the register must check for this party.
    let bearer = support::token(CITIZEN);
    let mut context = party_context(OTHER_CITIZEN, "https://register.example.test");
    let CallContextCall::PersonFunction { person, .. } = &mut context.call else {
        panic!("a party requires a person");
    };
    person.sign_in_issuer = "https://sign-in.example.test".to_owned();
    let signed = signer.sign(&context, &bearer, 60).await.unwrap();

    for (index, (operation, uri)) in party_read_paths(&document, &version)
        .into_iter()
        .enumerate()
    {
        let request = axum::http::Request::get(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header(ACTING_FOR_HEADER, PARTY)
            .header(TXN_TOKEN_HEADER, signed.as_str())
            .body(Body::empty())
            .unwrap();
        let answer = api.call(request).await;
        let expected = if operation == MandateOperation::List {
            list
        } else {
            item
        };
        assert_mandate_problem(&answer, expected, operation);

        // Even a missing document must reach the register before lookup.
        let requests = register.received_requests().await.unwrap();
        let checks: Vec<_> = requests
            .iter()
            .filter(|request| request.url.path() == MANDATE_CHECK_PATH)
            .collect();
        assert_eq!(checks.len(), index + 1, "{operation:?}");
        let request = checks[index];
        assert_eq!(request.method, Method::POST);
        assert!(
            request.headers["authorization"] == "Bearer synthetic-service",
            "the register must receive the service credential"
        );
        assert!(!request.headers.contains_key(TXN_TOKEN_HEADER));
        assert!(!request.headers.contains_key(ACTING_FOR_HEADER));
        let check = MandateCheckRequest::parse(&request.body).unwrap();
        assert_eq!(check.basis, MandateBasis::PersonContext);
        assert!(check.context.as_deref() == Some(signed.as_str()));
        assert!(check.actor.issuer == "https://sign-in.example.test");
        assert!(check.actor.subject == OTHER_CITIZEN.subject);
        assert!(check.party == Uuid::parse_str(PARTY).unwrap());
        assert_eq!(check.operation, operation);
        assert_eq!(check.mandate_source.as_str(), "guardianship");
    }
}

const REGISTER: &str = "https://register.example.test";

fn allowed_mandate(record_id: Uuid, copy_age_seconds: Option<u64>) -> ResponseTemplate {
    ResponseTemplate::new(200)
        .insert_header("cache-control", "no-store")
        .set_body_json(MandateCheckAnswer::Allowed {
            mandate: Mandate {
                source: LocalId::new("guardianship").unwrap(),
                record_id,
                revision: 3,
                valid_until: None,
                copy_age_seconds,
            },
        })
}

async fn allowed_mandate_deployment() -> (Deployment, CallContextSigner, MockServer) {
    mandate_deployment(allowed_mandate(Uuid::new_v4(), None)).await
}

async fn mandate_requests(register: &MockServer) -> Vec<MandateCheckRequest> {
    register
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == MANDATE_CHECK_PATH)
        .map(|request| MandateCheckRequest::parse(&request.body).unwrap())
        .collect()
}

async fn party_requests(
    signer: &CallContextSigner,
    caller: support::Principal,
    register: &str,
) -> impl Fn(Method, &str) -> axum::http::request::Builder {
    let bearer = support::token(caller);
    let signed = signer
        .sign(&party_context(caller, register), &bearer, 60)
        .await
        .unwrap();
    move |method, uri| {
        axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {bearer}"))
            .header(ACTING_FOR_HEADER, PARTY)
            .header(TXN_TOKEN_HEADER, signed.as_str())
    }
}

async fn assert_party_hidden(
    api: &Api,
    signer: &CallContextSigner,
    register: &str,
    document: &str,
    version: &str,
) {
    let request = party_requests(signer, CITIZEN, register).await;
    let mut concealed = None;
    for (operation, uri) in party_read_paths(document, version) {
        let answer = api
            .call(request(Method::GET, &uri).body(Body::empty()).unwrap())
            .await;
        if operation == MandateOperation::List {
            assert_eq!(answer.status, 200);
            assert_eq!(answer.json(), json!({"items": []}));
        } else {
            assert_mandate_problem(&answer, ProblemCode::ResourceNotFound, operation);
            let check = answer.refusal.unwrap().check;
            assert_eq!(check, *concealed.get_or_insert(check));
        }
    }
}

#[tokio::test]
async fn representative_lists_reads_and_downloads_a_partys_documents() {
    let (deployment, signer, register) = allowed_mandate_deployment().await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    // The other party's earlier document must not consume the first page.
    let (other, other_version) =
        ready_for_party(&prepared, &api, &Uuid::new_v4().to_string(), &pdf(512, 51)).await;
    let content = pdf(640, 52);
    let (document, version) = ready_for_party(&prepared, &api, PARTY, &content).await;
    api.read(OTHER_CITIZEN, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    let request = party_requests(&signer, OTHER_CITIZEN, REGISTER).await;
    let get = async |uri: &str| {
        api.call(request(Method::GET, uri).body(Body::empty()).unwrap())
            .await
    };
    let path = format!("/v1/documents/{document}");
    let list = get("/v1/documents?limit=1").await;
    assert_eq!(list.status, 200);
    let read = get(&path).await;
    assert_eq!(read.status, 200);
    let view = read.json();
    assert_eq!(view["id"], document);
    assert_eq!(view["version"]["id"], version);
    assert_eq!(view["party"], PARTY);
    assert_eq!(view["actions"], json!(["download"]));
    assert_eq!(list.json(), json!({"items": [view]}));
    let download = get(&format!("{path}/versions/{version}/content")).await;
    assert_eq!(download.status, 200);
    assert_eq!(download.body, content);

    let checks = mandate_requests(&register).await;
    use MandateOperation::{Download, List, Read};
    assert_eq!(checks.len(), 3);
    for (check, operation) in checks.iter().zip([List, Read, Download]) {
        assert_eq!(check.operation, operation);
        assert_eq!(check.basis, MandateBasis::PersonContext);
        assert!(check.actor.subject == OTHER_CITIZEN.subject);
        assert!(check.actor.issuer == support::TEST_ISSUER);
        assert!(check.party == Uuid::parse_str(PARTY).unwrap());
        assert_eq!(check.mandate_source.as_str(), "guardianship");
    }

    let hidden = format!("/v1/documents/{other}");
    get(&hidden)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    get(&format!("{hidden}/versions/{other_version}/content"))
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
}

#[tokio::test]
async fn representative_cannot_reserve_upload_grant_revoke_or_erase() {
    let (deployment, signer, register) = allowed_mandate_deployment().await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let content = pdf(512, 53);
    let (document, version) = ready_for_party(&prepared, &api, PARTY, &content).await;
    // The same person has custody and a live upload in their personal capacity.
    let grant = grant_to_reader(&api, CITIZEN, &document, &version, READER).await;
    let body = reservation_body("named-share", CITIZEN.subject, &sha256(&content), 512, PDF);
    let (_, _, upload) = reservation(&api.reserve_body(CITIZEN, "personal", &body).await);
    let request = party_requests(&signer, CITIZEN, REGISTER).await;
    let post = |uri: &str, body: serde_json::Value| {
        request(Method::POST, uri)
            .header("content-type", "application/json")
            .header("idempotency-key", Uuid::new_v4().to_string())
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    let path = format!("/v1/documents/{document}");
    for write in [
        post("/v1/documents", body),
        request(Method::PUT, &upload)
            .header("content-type", PDF)
            .body(Body::from(content))
            .unwrap(),
        post(
            &format!("{path}/grants"),
            json!({
                "versionId": version, "grantee": {"subject": STAFF.subject, "kind": "human"}
            }),
        ),
        request(Method::DELETE, &format!("/v1/document-grants/{grant}"))
            .body(Body::empty())
            .unwrap(),
        request(Method::POST, &format!("{path}/erasure"))
            .body(Body::empty())
            .unwrap(),
    ] {
        api.call(write)
            .await
            .assert_problem(ProblemCode::ActingForUnsupported);
    }
    assert!(register.received_requests().await.unwrap().is_empty());
    for (rows, expected) in [
        ("documents_documents", 2),
        ("documents_versions WHERE upload_state = 'reserved'", 1),
        ("documents_contents", 1),
        ("documents_grants", 1),
        ("documents_grants WHERE revoked_at IS NOT NULL", 0),
        ("documents_versions WHERE erasure_state <> 'none'", 0),
        ("documents_idempotency", 3),
    ] {
        let count: i64 = deployment
            .scalar(&format!("SELECT count(*) FROM {rows}"))
            .await;
        assert_eq!(count, expected, "{rows}");
    }

    let read = api
        .call(request(Method::GET, &path).body(Body::empty()).unwrap())
        .await;
    assert_eq!(read.status, 200);
    assert_eq!(read.json()["actions"], json!(["download"]));
}

#[tokio::test]
async fn party_request_never_serves_the_persons_own_documents() {
    let (deployment, signer, _register) = allowed_mandate_deployment().await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let content = pdf(512, 54);
    let (document, version) =
        ready_under(&prepared, &api, "named-share", CITIZEN.subject, &content).await;
    let personal = api.get(CITIZEN, "/v1/documents").await;
    assert_eq!(personal.status, 200);
    assert_eq!(personal.json()["items"][0]["id"], document);
    assert_eq!(api.read(CITIZEN, &document).await.status, 200);
    assert_eq!(
        api.download(CITIZEN, &document, &version).await.body,
        content
    );
    assert_party_hidden(&api, &signer, REGISTER, &document, &version).await;

    // A grant to the same subject is redeemable under its recipient profile only.
    let (shared, shared_version) = ready_under(
        &prepared,
        &api,
        "named-share",
        OTHER_CITIZEN.subject,
        &content,
    )
    .await;
    grant_to_reader(
        &api,
        OTHER_CITIZEN,
        &shared,
        &shared_version,
        CITIZEN_AS_READER,
    )
    .await;
    assert_eq!(
        api.download(CITIZEN_AS_READER, &shared, &shared_version)
            .await
            .body,
        content
    );
    assert_party_hidden(&api, &signer, REGISTER, &shared, &shared_version).await;
}

/// Apply `project` over the first package. A runtime started before this no
/// longer serves.
async fn activate_successor(deployment: &Deployment, project: &str) {
    let successor = deployment.path().join("successor");
    support::write_project_package(&successor, project);
    let runtime = std::fs::read_to_string(&deployment.runtime).unwrap();
    std::fs::write(
        &deployment.runtime,
        runtime.replace(
            deployment.path().join("package").to_str().unwrap(),
            successor.join("package").to_str().unwrap(),
        ),
    )
    .unwrap();
    deployment.migrate().await;
}

async fn activate_two_source_project(
    deployment: &Deployment,
    register: &MockServer,
    trusteeship: ResponseTemplate,
) {
    let project = with_representation(STARTER_PROJECT, "Citizen delivery", "guardianship");
    let project = with_representation(&project, "Institutional custody", "trusteeship");
    activate_successor(deployment, &project).await;
    Mock::given(method("POST"))
        .and(path(MANDATE_CHECK_PATH))
        .and(wiremock::matchers::body_partial_json(
            json!({"mandateSource": "trusteeship"}),
        ))
        .respond_with(trusteeship)
        .with_priority(1)
        .mount(register)
        .await;
}

#[tokio::test]
async fn policy_without_representation_hides_its_documents_from_a_representative() {
    let (deployment, signer, register) = allowed_mandate_deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready_for_party(&prepared, &api, PARTY, &pdf(512, 55)).await;
    drop(api);
    drop(prepared);

    // Keep the stored party intact. The successor accepts guardianship only
    // for citizen-delivery, and requires a different source for institutional custody.
    let refused = ResponseTemplate::new(200)
        .insert_header("cache-control", "no-store")
        .set_body_json(MandateCheckAnswer::Refused {});
    activate_two_source_project(&deployment, &register, refused).await;
    let (prepared, api) = start(&deployment, &verifier).await;
    let (other, other_version) = ready_for_party_under(
        &prepared,
        &api,
        "institutional-custody",
        PARTY,
        &pdf(512, 56),
    )
    .await;
    assert_eq!(api.read(APP, &document).await.json()["party"], PARTY);
    assert_party_hidden(&api, &signer, REGISTER, &document, &version).await;
    assert_party_hidden(&api, &signer, REGISTER, &other, &other_version).await;
    let checks = mandate_requests(&register).await;
    for operation in [
        MandateOperation::List,
        MandateOperation::Read,
        MandateOperation::Download,
    ] {
        assert!(checks
            .iter()
            .any(|check| check.operation == operation
                && check.mandate_source.as_str() == "trusteeship"));
    }
}

#[tokio::test]
async fn an_unavailable_source_overrides_an_allowed_mandate_on_all_party_reads() {
    let (deployment, signer, register) = allowed_mandate_deployment().await;
    activate_two_source_project(&deployment, &register, ResponseTemplate::new(502)).await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    // Guardianship alone would release this document.
    let (document, version) =
        ready_for_party_under(&prepared, &api, "citizen-delivery", PARTY, &pdf(512, 56)).await;
    let request = party_requests(&signer, OTHER_CITIZEN, REGISTER).await;
    for (operation, uri) in party_read_paths(&document, &version) {
        let answer = api
            .call(request(Method::GET, &uri).body(Body::empty()).unwrap())
            .await;
        assert_mandate_problem(&answer, ProblemCode::MandateUnavailable, operation);
    }

    // Only the allowance is cached per operation. The missing document
    // still requires a fresh trusteeship check before lookup.
    use MandateOperation::{Download, List, Read};
    let checks = mandate_requests(&register).await;
    let sources: Vec<_> = checks
        .iter()
        .map(|check| (check.operation, check.mandate_source.as_str()))
        .collect();
    assert_eq!(
        sources,
        [
            (List, "guardianship"),
            (List, "trusteeship"),
            (Read, "guardianship"),
            (Read, "trusteeship"),
            (Download, "guardianship"),
            (Download, "trusteeship"),
            (Read, "trusteeship"),
            (Download, "trusteeship"),
        ]
    );
}

#[tokio::test]
async fn document_reserved_under_another_register_stays_concealed() {
    let (deployment, signer, _register) = allowed_mandate_deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(512, 57);
    let (document, version) = ready_for_party(&prepared, &api, PARTY, &content).await;
    drop(api);
    drop(prepared);

    // Rebind the same policy to a different audience. A matching party UUID
    // and a valid mandate there do not transfer the earlier reservation.
    let other = "https://other.example.test";
    let runtime = std::fs::read_to_string(&deployment.runtime).unwrap();
    std::fs::write(&deployment.runtime, runtime.replace(REGISTER, other)).unwrap();
    let (_prepared, api) = start(&deployment, &verifier).await;
    assert_eq!(
        api.download(CITIZEN, &document, &version).await.body,
        content
    );
    assert_party_hidden(&api, &signer, other, &document, &version).await;
}

async fn revoke_guardianship(register: &MockServer) {
    Mock::given(method("POST"))
        .and(path(MANDATE_CHECK_PATH))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("cache-control", "no-store")
                .set_body_json(MandateCheckAnswer::Refused {}),
        )
        .with_priority(1)
        .mount(register)
        .await;
}

#[tokio::test]
async fn access_stops_within_60_seconds_of_a_revocation() {
    let (deployment, signer, register) = allowed_mandate_deployment().await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let (document, _) = ready_for_party(&prepared, &api, PARTY, &pdf(512, 60)).await;
    let uri = format!("/v1/documents/{document}");
    let read = async || {
        let request = party_requests(&signer, OTHER_CITIZEN, REGISTER).await;
        api.call(request(Method::GET, &uri).body(Body::empty()).unwrap())
            .await
    };
    let first = read().await;
    assert_eq!(first.status, 200);
    assert_eq!(first.json()["id"], document);
    assert_eq!(mandate_requests(&register).await.len(), 1);
    revoke_guardianship(&register).await;

    // A cached mandate still requires a context bound to this request's bearer.
    let request = party_requests(&signer, OTHER_CITIZEN, REGISTER).await;
    let mut unbound = request(Method::GET, &uri).body(Body::empty()).unwrap();
    unbound.headers_mut().insert(
        "authorization",
        format!("Bearer {}", support::token(CITIZEN))
            .parse()
            .unwrap(),
    );
    api.call(unbound)
        .await
        .assert_problem(ProblemCode::CallContextInvalid);

    // Advance only between requests. Each read carries a freshly signed context.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(30)).await;
    tokio::time::resume();
    let cached = read().await;
    assert_eq!(cached.status, 200);
    assert_eq!(cached.json()["id"], document);
    assert_eq!(mandate_requests(&register).await.len(), 1);
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(30)).await;
    tokio::time::resume();
    assert_mandate_problem(
        &read().await,
        ProblemCode::ResourceNotFound,
        MandateOperation::Read,
    );
    assert_eq!(mandate_requests(&register).await.len(), 2);
}

#[tokio::test]
async fn refused_mandate_is_403_on_list_and_concealed_404_on_read_and_download() {
    exercise_mandate_failure(
        ResponseTemplate::new(200)
            .insert_header("cache-control", "no-store")
            .set_body_json(MandateCheckAnswer::Refused {}),
        ProblemCode::MandateRefused,
        ProblemCode::ResourceNotFound,
    )
    .await;
}

#[tokio::test]
async fn unavailable_register_answers_503_for_an_existing_and_a_missing_document_alike() {
    exercise_mandate_failure(
        ResponseTemplate::new(502),
        ProblemCode::MandateUnavailable,
        ProblemCode::MandateUnavailable,
    )
    .await;
}

async fn observed_party_get(
    deployment: &Deployment,
    api: &Api,
    signer: &CallContextSigner,
    input: &CallContextSigningInput,
    uri: &str,
) -> (support::Answer, String) {
    let bearer = support::token(OTHER_CITIZEN);
    let signed = signer.sign(input, &bearer, 60).await.unwrap();
    let request = axum::http::Request::get(uri)
        .header("authorization", format!("Bearer {bearer}"))
        .header(ACTING_FOR_HEADER, PARTY)
        .header(TXN_TOKEN_HEADER, signed.as_str())
        .body(Body::empty())
        .unwrap();
    let logs = CapturedDiagnosticLogs::default();
    let answer = api.call(request).with_subscriber(logs.subscriber()).await;
    let text = logs.text();
    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    for raw in [
        PARTY,
        CITIZEN.subject,
        OTHER_CITIZEN.subject,
        OTHER_CITIZEN.client,
        support::TEST_ISSUER,
        &bearer,
        signed.as_str(),
        "synthetic-service",
    ] {
        assert!(
            !text.contains(raw) && !journal.contains(raw),
            "raw identity or credential in diagnostics or journal"
        );
    }
    (answer, text)
}

fn assert_party_audit(
    entries: &[serde_json::Value],
    input: &CallContextSigningInput,
    operation: MandateOperation,
    document: &str,
    outcome: &str,
) {
    let event = match operation {
        MandateOperation::List => "documents.document-list",
        MandateOperation::Read => "documents.document-read",
        MandateOperation::Download => "documents.content-download",
    };
    assert_eq!(entries.len(), 2, "{event}");
    for entry in entries {
        assert_eq!(entry["schema"], "registry-documents-audit/v1");
        assert_eq!(entry["record"]["event"], event);
    }
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert!(entries[0]["correlation"].is_string());
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    let request = &entries[0]["record"];
    let response = &entries[1]["record"];
    assert_eq!(response["outcome"], outcome);
    assert!(response.get("callContext").is_none());
    assert!(response.get("memberships").is_none());
    if outcome != "allowed" {
        assert!(request.get("memberships").is_none());
    }
    if operation == MandateOperation::List {
        assert!(request.get("documentId").is_none());
        assert_eq!(
            response["itemCount"],
            if outcome == "allowed" { 1 } else { 0 }
        );
    } else {
        assert_eq!(request["documentId"], document);
    }

    // The actor comes from the bearer even when the function names another person.
    let keys = AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
        support::TEST_AUDIT_KEY.as_bytes().to_vec(),
    ))
    .unwrap()
    .key_hasher();
    let actor = json!([
        support::TEST_ISSUER,
        OTHER_CITIZEN.subject,
        OTHER_CITIZEN.kind
    ]);
    let reference = keys
        .audit_reference_hash("documents-actor-v1", "", &actor.to_string())
        .unwrap();
    assert!(request["actor"] == reference, "wrong bearer actor");
    let (person, function) = match &input.call {
        CallContextCall::DirectPageParty { person, .. } => (person, None),
        CallContextCall::PersonFunction {
            person, function, ..
        } => (person, Some(function)),
        _ => panic!("a party requires a person"),
    };
    let mut context = json!({
        "callId": input.call_id,
        "callerKind": "person",
        "via": "page",
        "signIn": person.sign_in,
        "principalPseudonym": registry_platform_audit::derive_principal_pseudonym(
            &keys, &person.sign_in_issuer, &person.subject
        ).unwrap(),
        "actingForRegister": REGISTER,
        "actingForReference": registry_platform_audit::derive_acting_for_reference(
            &keys, REGISTER, PARTY
        ).unwrap(),
    });
    if let Some(function) = function {
        context["function"] = json!(function.function);
        context["declarationDigest"] = json!(function.declaration_digest);
    }
    assert!(
        request["callContext"] == context,
        "wrong verified party context"
    );
}

#[tokio::test]
async fn representative_list_read_and_download_audit_the_mandate_and_the_outcome() {
    let record_id = Uuid::new_v4();
    let (deployment, signer, register) = mandate_deployment(allowed_mandate(record_id, None)).await;
    Mock::given(method("POST"))
        .and(path(MANDATE_CHECK_PATH))
        .and(wiremock::matchers::body_partial_json(
            json!({"operation": "read"}),
        ))
        .respond_with(allowed_mandate(record_id, Some(17)))
        .with_priority(1)
        .mount(&register)
        .await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let content = pdf(512, 58);
    let (document, version) = ready_for_party(&prepared, &api, PARTY, &content).await;
    let mut page = party_context(OTHER_CITIZEN, REGISTER);
    let CallContextCall::PersonFunction {
        person,
        acting_for: Some(acting_for),
        ..
    } = page.call
    else {
        panic!("a page needs a chosen party");
    };
    page.call = CallContextCall::DirectPageParty { person, acting_for };
    let [list, read, download, ..] = party_read_paths(&document, &version);
    let mut reference = None;
    let raw_id = record_id.to_string();
    for ((operation, uri), input) in [
        (download.clone(), page),
        (list, party_context(CITIZEN, REGISTER)),
        (read, party_context(CITIZEN, REGISTER)),
        (download, party_context(CITIZEN, REGISTER)),
    ] {
        let before = deployment.audit_entries().len();
        let (answer, logs) = observed_party_get(&deployment, &api, &signer, &input, &uri).await;
        assert_eq!(answer.status, 200, "{operation:?}");
        if operation == MandateOperation::Download {
            assert!(answer.body == content);
        }
        let entries = deployment.audit_entries();
        let pair = &entries[before..];
        assert_party_audit(pair, &input, operation, &document, "allowed");
        let memberships = &pair[0]["record"]["memberships"];
        let keyed = memberships[0]["recordReference"].as_str().unwrap();
        assert!(keyed.strip_prefix("hmac-sha256:").is_some_and(
            |digest| digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        ));
        assert!(keyed == reference.get_or_insert_with(|| keyed.to_owned()).as_str());
        let mut membership = json!({
            "recordType": "guardianship",
            "recordReference": keyed,
            "recordRevision": 3,
        });
        if operation == MandateOperation::Read {
            membership["copyAgeSeconds"] = json!(17);
        }
        assert!(
            memberships == &json!([membership]),
            "wrong membership evidence"
        );
        assert!(!logs.contains(&raw_id));
        assert!(!serde_json::to_string(pair).unwrap().contains(&raw_id));
    }
}

#[tokio::test]
async fn guardian_reads_is_revoked_then_is_refused() {
    use MandateOperation::{Download, Read};

    let (deployment, signer, register) = allowed_mandate_deployment().await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let content = pdf(512, 61);
    let (document, version) = ready_for_party(&prepared, &api, PARTY, &content).await;
    let read = format!("/v1/documents/{document}");
    let download = format!("{read}/versions/{version}/content");
    let get = async |operation, uri: &str, outcome: &str| {
        let input = party_context(OTHER_CITIZEN, REGISTER);
        let before = deployment.audit_entries().len();
        let (answer, logs) = observed_party_get(&deployment, &api, &signer, &input, uri).await;
        let entries = deployment.audit_entries();
        let pair = &entries[before..];
        assert_party_audit(pair, &input, operation, &document, outcome);
        if outcome == "allowed" {
            assert_eq!(answer.status, 200);
            assert_eq!(
                pair[0]["record"]["memberships"][0]["recordType"],
                "guardianship"
            );
        } else {
            assert_mandate_problem(&answer, ProblemCode::ResourceNotFound, operation);
            assert_operator_note(&answer, &logs, "visibility", None);
        }
        answer
    };

    let view = get(Read, &read, "allowed").await.json();
    assert_eq!(view["id"], document);
    assert_eq!(view["version"]["id"], version);
    assert_eq!(view["party"], PARTY);
    assert_eq!(get(Download, &download, "allowed").await.body, content);

    revoke_guardianship(&register).await;
    // Let both cached permissions lapse before retrying the same document and version.
    tokio::time::pause();
    tokio::time::advance(std::time::Duration::from_secs(60)).await;
    tokio::time::resume();
    get(Read, &read, "refused").await;
    get(Download, &download, "refused").await;

    let checks = mandate_requests(&register).await;
    assert_eq!(checks.len(), 4);
    let mut contexts = BTreeSet::new();
    for (check, operation) in checks.iter().zip([Read, Download, Read, Download]) {
        assert_eq!(check.operation, operation);
        assert_eq!(check.mandate_source.as_str(), "guardianship");
        assert!(check.actor.issuer == support::TEST_ISSUER);
        assert!(check.actor.subject == OTHER_CITIZEN.subject);
        assert!(check.party == Uuid::parse_str(PARTY).unwrap());
        assert!(contexts.insert(check.context.as_deref().expect("signed context")));
    }
}

#[tokio::test]
async fn representative_reads_withhold_the_answer_when_either_audit_write_fails() {
    let (deployment, signer, _register) = allowed_mandate_deployment().await;
    let (mut prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let (document, version) = ready_for_party(&prepared, &api, PARTY, &pdf(512, 60)).await;
    let [list, read, download, ..] = party_read_paths(&document, &version);
    for (operation, uri) in [list, read, download] {
        let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
        for (stage, audit) in [
            ("audit request", failing_audit(Box::new(FailingSink))),
            (
                "audit response",
                failing_audit(Box::new(FirstLineSink { kept: kept.clone() })),
            ),
        ] {
            prepared = prepared.with_audit(audit);
            let input = party_context(OTHER_CITIZEN, REGISTER);
            let (answer, logs) =
                observed_party_get(&deployment, &Api::new(&prepared), &signer, &input, &uri).await;
            answer.assert_problem(ProblemCode::ServiceUnavailable);
            let problem: registry_documents_core::ProblemDocument =
                serde_json::from_slice(&answer.body).expect("only a problem may be returned");
            assert_eq!(problem.problem(), Some(ProblemCode::ServiceUnavailable));
            assert!(
                logs.lines().any(|line| {
                    let entry: serde_json::Value = serde_json::from_str(line).unwrap();
                    entry["level"] == "ERROR" && entry["fields"]["stage"] == stage
                }),
                "{operation:?}: missing {stage} failure"
            );
        }
        let entry: serde_json::Value = serde_json::from_slice(&kept.lock().unwrap()).unwrap();
        assert_eq!(entry["phase"], "request");
        assert!(entry["record"]["memberships"].is_array(), "{operation:?}");
    }
}

fn assert_operator_note(answer: &support::Answer, logs: &str, check: &str, reason: Option<&str>) {
    let note = answer.refusal.expect("a refusal note");
    assert_eq!(note.check.as_str(), check);
    assert!(note.remedy == reason, "wrong operator reason for {check}");
    let mut lines = logs.lines().filter(|line| line.contains("request refused"));
    let line: serde_json::Value =
        serde_json::from_str(lines.next().expect("a refusal line")).unwrap();
    assert!(lines.next().is_none());
    assert_eq!(line["fields"]["failed_check"], check);
    assert!(
        line["fields"]["remedy"].as_str() == reason,
        "wrong logged reason for {check}"
    );
    if let Some(reason) = reason {
        assert!(!std::str::from_utf8(&answer.body).unwrap().contains(reason));
    }
}

#[tokio::test]
async fn refused_and_unavailable_requests_audit_no_membership() {
    let other_party = Uuid::new_v4().to_string();
    for (response, outcome, party) in [
        (
            ResponseTemplate::new(200).set_body_json(MandateCheckAnswer::Refused {}),
            "refused",
            PARTY,
        ),
        (ResponseTemplate::new(502), "unavailable", PARTY),
        // Even a positive mandate must disappear when the document is concealed.
        (
            allowed_mandate(Uuid::new_v4(), None),
            "refused",
            other_party.as_str(),
        ),
    ] {
        let (deployment, signer, _register) = mandate_deployment(response).await;
        let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
        let (document, version) = ready_for_party(&prepared, &api, party, &pdf(512, 59)).await;
        let [list, read, download, ..] = party_read_paths(&document, &version);
        // A list for a different party succeeds with no items.
        let list = (party == PARTY).then_some(list);
        for (operation, uri) in list.into_iter().chain([read, download]) {
            let input = party_context(CITIZEN, REGISTER);
            let before = deployment.audit_entries().len();
            let (answer, logs) = observed_party_get(&deployment, &api, &signer, &input, &uri).await;
            let (code, check, reason) = if outcome == "unavailable" {
                (
                    ProblemCode::MandateUnavailable,
                    "mandate-check",
                    Some("register-error"),
                )
            } else if operation == MandateOperation::List {
                (ProblemCode::MandateRefused, "membership", None)
            } else {
                (ProblemCode::ResourceNotFound, "visibility", None)
            };
            assert_mandate_problem(&answer, code, operation);
            assert_party_audit(
                &deployment.audit_entries()[before..],
                &input,
                operation,
                &document,
                outcome,
            );
            assert_operator_note(&answer, &logs, check, reason);
            assert!(!logs.contains(&document) && !logs.contains(&version));
        }
    }
}

#[tokio::test]
async fn mandate_unavailable_note_names_the_reason_and_no_value() {
    let response =
        ResponseTemplate::new(400).set_body_json(json!({"error": "register-detail-canary"}));
    let (deployment, signer, _register) = mandate_deployment(response).await;
    let (_prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let input = party_context(CITIZEN, REGISTER);
    let (answer, logs) =
        observed_party_get(&deployment, &api, &signer, &input, "/v1/documents").await;
    assert_mandate_problem(
        &answer,
        ProblemCode::MandateUnavailable,
        MandateOperation::List,
    );
    assert_operator_note(
        &answer,
        &logs,
        "mandate-check",
        Some("register-rejected-request"),
    );
    for raw in [
        "register-detail-canary",
        REGISTER,
        "guardianship",
        &input.call_id,
    ] {
        assert!(
            !logs.contains(raw),
            "a mandate value reached the operator log"
        );
        assert!(!std::str::from_utf8(&answer.body).unwrap().contains(raw));
    }
}

#[tokio::test]
async fn txn_token_without_a_context_key_notes_the_missing_block() {
    let deployment = deployment().await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let (document, version) = ready(&prepared, &api, &pdf(512, 60)).await;
    let download = format!("/v1/documents/{document}/versions/{version}/content");
    let bearer = support::token(CITIZEN);
    let token = "unverified-context-canary";
    let request = || {
        axum::http::Request::get(download.as_str())
            .header("authorization", format!("Bearer {bearer}"))
            .header(TXN_TOKEN_HEADER, token)
    };
    let before = deployment.audit_entries().len();
    let logs = CapturedDiagnosticLogs::default();
    let party = request()
        .header(ACTING_FOR_HEADER, PARTY)
        .body(Body::empty())
        .unwrap();
    let answer = api.call(party).with_subscriber(logs.subscriber()).await;
    assert_mandate_problem(
        &answer,
        ProblemCode::CallContextRequired,
        MandateOperation::Download,
    );
    let text = logs.text();
    assert_operator_note(
        &answer,
        &text,
        "credential-missing",
        Some("call-context-key-not-configured"),
    );
    assert_eq!(deployment.audit_entries().len(), before);

    // Without a party, stage one ignores an unverifiable context and keeps personal access.
    let own = api
        .call(request().body(Body::empty()).unwrap())
        .with_subscriber(logs.subscriber())
        .await;
    assert_eq!(own.status, 200);
    let entries = deployment.audit_entries();
    assert_eq!(entries.len(), before + 2);
    assert_eq!(entries[before + 1]["record"]["outcome"], "released");
    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    assert!(!journal.contains("\"callContext\""));
    let text = logs.text();
    for raw in [token, PARTY, &bearer, CITIZEN.subject, CITIZEN.client] {
        assert!(
            !text.contains(raw) && !journal.contains(raw),
            "unverified data or identity recorded"
        );
    }
}

#[tokio::test]
async fn party_request_with_no_policy_for_the_caller_is_acting_for_unsupported() {
    // The same subject signed in as a reader has no representative profile.
    let context = party_context(CITIZEN_AS_READER, "https://register.example.test");
    assert_party_reads_refused(
        CITIZEN_AS_READER,
        Some(context),
        ProblemCode::ActingForUnsupported,
        None,
    )
    .await;
}

#[tokio::test]
async fn signed_register_the_store_does_not_bind_is_call_context_invalid() {
    // Register mismatch takes precedence over the same caller's missing policy.
    let context = party_context(CITIZEN_AS_READER, "https://other.example.test");
    assert_party_reads_refused(
        CITIZEN_AS_READER,
        Some(context),
        ProblemCode::CallContextInvalid,
        Some("acting-for-register-mismatch"),
    )
    .await;
}

#[tokio::test]
async fn documents_context_without_party_but_header_present_is_invalid() {
    assert_party_reads_refused(
        CITIZEN,
        Some(call_context(CITIZEN, "read-letter")),
        ProblemCode::CallContextInvalid,
        Some("unexpected-acting-for-header"),
    )
    .await;
}

#[tokio::test]
async fn documents_party_header_alone_requires_context_with_a_bound_register() {
    assert_party_reads_refused(CITIZEN, None, ProblemCode::CallContextRequired, None).await;
}

#[tokio::test]
async fn only_a_service_sets_a_party_at_reservation_and_only_under_a_policy_with_representation() {
    let (deployment, _) = representation_deployment().await;
    let (_prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;

    let digest = sha256(&pdf(512, 40));
    let mut body = signed_in_here(reservation_body(
        "named-share",
        CITIZEN.subject,
        &digest,
        512,
        PDF,
    ));
    for caller in [APP, CITIZEN] {
        let plain = api.reserve_body(caller, "without-party", &body).await;
        reservation(&plain);
        assert!(plain.json()["document"].get("party").is_none());
    }

    for (key, value) in [
        ("boolean", json!(false)),
        ("number", json!(42)),
        ("array", json!([])),
        ("object", json!({})),
        ("null", json!(null)),
    ] {
        body["party"] = value;
        api.reserve_body(APP, key, &body)
            .await
            .assert_problem(ProblemCode::RequestUnprocessable);
    }

    let party = "3f6c1a52-8b7e-4d0a-9c15-2e4b7a9d6f10";
    body["party"] = json!(party);
    api.reserve_body(CITIZEN, "person", &body)
        .await
        .assert_problem(ProblemCode::RequestInvalid);
    let mut disabled = body.clone();
    disabled["policyId"] = json!("citizen-delivery");
    api.reserve_body(APP, "without-representation", &disabled)
        .await
        .assert_problem(ProblemCode::RequestInvalid);
    for (key, invalid) in [
        ("malformed", "not-a-uuid".to_owned()),
        ("uppercase", party.to_uppercase()),
        ("unhyphenated", party.replace('-', "")),
    ] {
        let mut malformed = body.clone();
        malformed["party"] = json!(invalid);
        api.reserve_body(APP, key, &malformed)
            .await
            .assert_problem(ProblemCode::RequestInvalid);
    }

    let reserved = api.reserve_body(APP, "with-party", &body).await;
    let (document, _, _) = reservation(&reserved);
    assert_eq!(reserved.json()["document"]["party"], party);
    let placed = api.read(APP, &document).await;
    assert_eq!(placed.status, 200);
    assert_eq!(placed.json()["party"], party);
    let held = api.read(CITIZEN, &document).await;
    assert_eq!(held.status, 200);
    assert!(held.json().get("party").is_none());
    api.read(OTHER_APP, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
}

#[tokio::test]
async fn a_party_stays_bound_to_its_register_and_private_to_the_reserving_service() {
    let (deployment, _) = representation_deployment().await;
    let (prepared, api) = start(&deployment, &FakeVerifier::new("binding-a", APPROVE)).await;
    let content = pdf(512, 41);
    let party = Uuid::new_v4();
    let mut body = signed_in_here(reservation_body(
        "named-share",
        CITIZEN.subject,
        &sha256(&content),
        512,
        PDF,
    ));
    body["party"] = json!(party.to_string());
    let reserved = api.reserve_body(APP, "assigned", &body).await;
    let (document, version, path) = reservation(&reserved);
    let replayed = api.reserve_body(APP, "assigned", &body).await;
    assert_eq!(replayed.status, 201);
    assert_eq!(replayed.json(), reserved.json());
    body["party"] = json!(Uuid::new_v4().to_string());
    api.reserve_body(APP, "assigned", &body)
        .await
        .assert_problem(ProblemCode::IdempotencyKeyReused);

    let uploaded = api.put(APP, &path, PDF, Body::from(content)).await;
    assert_eq!(uploaded.status, 200);
    assert_eq!(uploaded.json()["party"], party.to_string());
    assert_eq!(prepared.verify_due().await, 1);
    let placed = api.get(APP, "/v1/documents").await;
    assert_eq!(placed.json()["items"][0]["party"], party.to_string());
    let held = api.get(CITIZEN, "/v1/documents").await;
    assert_eq!(held.json()["items"][0]["id"], document);
    assert!(held.json()["items"][0].get("party").is_none());
    grant_to_reader(&api, CITIZEN, &document, &version, READER).await;
    let shared = api.read(READER, &document).await;
    assert_eq!(shared.status, 200);
    assert!(shared.json().get("party").is_none());
    let removed = api.erase(CITIZEN, &document).await;
    assert_eq!(removed.status, 200);
    assert!(removed.json().get("party").is_none());
    assert_eq!(
        api.read(APP, &document).await.json()["party"],
        party.to_string()
    );
    let stored = deployment
        .admin
        .query_one(
            &format!(
                "SELECT party_register, party FROM {}.documents_documents",
                deployment.schema
            ),
            &[],
        )
        .await
        .unwrap();
    assert_eq!(stored.get::<_, String>(0), "https://register.example.test");
    assert_eq!(stored.get::<_, Uuid>(1), party);
    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    assert!(!journal.contains(&party.to_string()));
}

#[tokio::test]
async fn the_party_migration_leaves_existing_custody_unassigned() {
    let deployment = Deployment::new(DATABASE_STORAGE, DISABLED_VERIFIER).await;
    deployment
        .execute(include_str!("../migrations/0100_documents.sql"))
        .await;
    deployment
        .execute(include_str!("../migrations/0101_activation_posture.sql"))
        .await;
    deployment
        .execute(
            "INSERT INTO documents_documents
             (document_id, policy_id, policy_version, policy_digest, custodian_issuer,
              custodian_subject, custodian_kind, represented_principal_subject, created_at)
         VALUES (gen_random_uuid(), 'named-share', '1', 'sha256:' || repeat('a', 64),
                 'issuer', 'service', 'service', gen_random_uuid()::text, now())",
        )
        .await;
    deployment
        .execute(include_str!("../migrations/0102_document_party.sql"))
        .await;
    assert!(
        deployment
            .scalar::<bool>(
                "SELECT party_register IS NULL AND party IS NULL FROM documents_documents"
            )
            .await
    );
}

/// A person that omits the custodian member holds the document itself,
/// exactly as if it had named its own subject. A service must still say
/// whom it places a document for, and a body that names a custodian is
/// judged as ever.
#[tokio::test]
async fn a_person_omitting_the_custodian_holds_the_document_and_a_service_may_not_omit_it() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(512, 44);
    let named = reservation_body("named-share", CITIZEN.subject, &sha256(&content), 512, PDF);
    let mut omitted = named.clone();
    omitted.as_object_mut().unwrap().remove("custodian");

    let by_name = api.reserve_body(CITIZEN, "named", &named).await;
    assert_eq!(
        by_name.status,
        201,
        "{}",
        String::from_utf8_lossy(&by_name.body)
    );
    let by_default = api.reserve_body(CITIZEN, "omitted", &omitted).await;
    assert_eq!(
        by_default.status,
        201,
        "{}",
        String::from_utf8_lossy(&by_default.body)
    );
    let (named_document, _, _) = reservation(&by_name);
    let (default_document, _, _) = reservation(&by_default);
    assert_eq!(
        api.read(CITIZEN, &default_document).await.json()["custodian"],
        api.read(CITIZEN, &named_document).await.json()["custodian"]
    );
    let (documents, custodies): (i64, i64) = (
        deployment
            .scalar("SELECT count(*) FROM documents_documents")
            .await,
        deployment
            .scalar(
                "SELECT count(DISTINCT (custodian_issuer, custodian_kind, custodian_subject,
                                        represented_principal_subject))
                   FROM documents_documents",
            )
            .await,
    );
    assert_eq!((documents, custodies), (2, 1));

    // The replay of the omitted-member body answers the first reservation.
    let again = api.reserve_body(CITIZEN, "omitted", &omitted).await;
    assert_eq!(again.status, 201);
    assert_eq!(again.json()["document"]["id"], default_document.as_str());

    // A person naming another subject is refused as before.
    let mut other = named.clone();
    other["custodian"] = json!({"subject": OTHER_CITIZEN.subject});
    api.reserve_body(CITIZEN, "other", &other)
        .await
        .assert_problem(ProblemCode::CustodyNotPermitted);

    // A service naming a subject is unchanged under citizen-delivery, the only
    // policy these steps use.
    let service_named = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        512,
        PDF,
    );
    assert_eq!(
        api.reserve_body(APP, "service-named", &service_named)
            .await
            .status,
        201
    );
    // A service omitting it is refused under citizen-delivery.
    let mut service_omitted = service_named;
    service_omitted.as_object_mut().unwrap().remove("custodian");
    api.reserve_body(APP, "service-omitted", &service_omitted)
        .await
        .assert_problem(ProblemCode::RequestUnprocessable);

    let reserved: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(reserved, 3);
}

/// A released download is never sniffed into another type: it carries
/// `X-Content-Type-Options: nosniff` and is an attachment.
#[tokio::test]
async fn a_released_download_is_an_attachment_that_browsers_may_not_sniff() {
    let deployment = access_deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(600, 45);
    let (document, version) = ready_under(
        &prepared,
        &api,
        "citizen-delivery",
        CITIZEN.subject,
        &content,
    )
    .await;
    let released = api.download(CITIZEN, &document, &version).await;
    assert_eq!(released.status, 200);
    assert_eq!(released.body, content);
    assert_eq!(released.headers["x-content-type-options"], "nosniff");
    assert_eq!(released.headers["content-disposition"], "attachment");
}

/// A deployment of [`access_project`], migrated.
async fn access_deployment() -> Deployment {
    let deployment =
        Deployment::with_project(DATABASE_STORAGE, DISABLED_VERIFIER, &access_project()).await;
    deployment.migrate().await;
    deployment
}

fn reservation_under(policy: &str, named: &str, content: &[u8]) -> serde_json::Value {
    let body = reservation_body(policy, named, &sha256(content), content.len() as u64, PDF);
    if policy == "institutional-custody" {
        body
    } else {
        signed_in_here(body)
    }
}

/// Reserve `content` as the owning system under `policy` for `named`,
/// upload it, and let the verifier approve it.
async fn ready_under(
    prepared: &Prepared,
    api: &Api,
    policy: &str,
    named: &str,
    content: &[u8],
) -> (String, String) {
    let body = reservation_under(policy, named, content);
    let key = Uuid::new_v4().to_string();
    let reserved = api.reserve_body(APP, &key, &body).await;
    let (document, version, path) = reservation(&reserved);
    let put = api.put(APP, &path, PDF, Body::from(content.to_vec())).await;
    assert_eq!(put.status, 200, "{}", String::from_utf8_lossy(&put.body));
    assert_eq!(prepared.verify_due().await, 1);
    (document, version)
}

/// Under `institutional-custody` custody stays with the reserving system
/// for its institution: the person a document names is recorded as the
/// represented principal and has no standing on it. Only a grant releases
/// it to them. Under `citizen-delivery` that person is the custodian.
#[tokio::test]
async fn under_institutional_custody_the_named_person_has_no_standing_without_a_grant() {
    let deployment = access_deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(800, 60);
    let (document, version) = ready_under(
        &prepared,
        &api,
        "institutional-custody",
        CITIZEN.subject,
        &content,
    )
    .await;
    let (subject, kind, represented): (String, String, String) = (
        deployment
            .scalar("SELECT custodian_subject FROM documents_documents")
            .await,
        deployment
            .scalar("SELECT custodian_kind FROM documents_documents")
            .await,
        deployment
            .scalar("SELECT represented_principal_subject FROM documents_documents")
            .await,
    );
    assert_eq!(
        (subject.as_str(), kind.as_str(), represented.as_str()),
        (APP.subject, "service", CITIZEN.subject)
    );

    for person in [CITIZEN, CITIZEN_AS_READER] {
        api.read(person, &document)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        api.download(person, &document, &version)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        api.get(person, &format!("/v1/documents/{document}/grants"))
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
    }
    assert_eq!(
        api.get(CITIZEN, "/v1/documents").await.json()["items"],
        json!([])
    );
    // The institution holds it and releases it to itself.
    let held = api.read(APP, &document).await;
    assert_eq!(held.json()["custodian"]["subject"], APP.subject);
    assert_eq!(api.download(APP, &document, &version).await.body, content);

    grant_id(
        &api.grant(APP, &document, &version, CITIZEN.subject, None)
            .await,
    );
    let released = api.download(CITIZEN_AS_READER, &document, &version).await;
    assert_eq!(released.status, 200);
    assert_eq!(released.body, content);
    // The grant names a recipient profile; the person's represented
    // principal profile still has no standing.
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    // Under citizen-delivery the same reservation makes the person the
    // custodian.
    let delivered = pdf(700, 61);
    let (document, version) = ready_under(
        &prepared,
        &api,
        "citizen-delivery",
        CITIZEN.subject,
        &delivered,
    )
    .await;
    assert_eq!(
        api.read(CITIZEN, &document).await.json()["custodian"]["subject"],
        CITIZEN.subject
    );
    assert_eq!(
        api.download(CITIZEN, &document, &version).await.body,
        delivered
    );
}

/// Under `institutional-custody`, a custodian's grant releases only the
/// approved version to the named reader, recovers cleanly when the audit
/// response entry fails after commit, and ends access on revocation while
/// the custodian retains the approved bytes.
#[tokio::test]
async fn institutional_custody_recovers_one_grant_for_the_reviewed_copy() {
    let deployment = access_deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;

    let original_pdf = pdf(900, 71);
    let (original_doc, original_version) = ready_under(
        &prepared,
        &api,
        "institutional-custody",
        CITIZEN.subject,
        &original_pdf,
    )
    .await;
    let approved_pdf = pdf(1200, 72);
    let (approved_doc, approved_version) = ready_under(
        &prepared,
        &api,
        "institutional-custody",
        CITIZEN.subject,
        &approved_pdf,
    )
    .await;
    assert_ne!(original_pdf, approved_pdf);
    assert_ne!(original_doc, approved_doc);
    assert_ne!(original_version, approved_version);

    for caller in [READER, STRANGER, CITIZEN] {
        api.read(caller, &original_doc)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        api.download(caller, &original_doc, &original_version)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        api.read(caller, &approved_doc)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        api.download(caller, &approved_doc, &approved_version)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
    }
    for reader in [READER, STRANGER] {
        assert_eq!(
            api.get(reader, "/v1/document-grants").await.json()["items"],
            json!([])
        );
    }

    // Lose the response after commit by failing the second audit line.
    drop(api);
    let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
    let failing = prepared.with_audit(failing_audit(Box::new(FirstLineSink {
        kept: kept.clone(),
    })));
    Api::new(&failing)
        .grant_with_key(
            APP,
            "disclosure-grant-1",
            &approved_doc,
            &approved_version,
            READER.subject,
            None,
        )
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    drop(failing);

    let journal = String::from_utf8(kept.lock().unwrap().clone()).unwrap();
    let entries = journal.lines().collect::<Vec<_>>();
    assert_eq!(entries.len(), 1, "{journal}");
    let entry: serde_json::Value = serde_json::from_str(entries[0]).unwrap();
    assert_eq!(entry["record"]["event"], "documents.grant-issue");
    assert!(entry["record"]["outcome"].is_null(), "{entry}");
    let count: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(count, 1, "the committed grant stands");
    let committed_grant: String = deployment
        .scalar("SELECT grant_id::text FROM documents_grants")
        .await;

    let (_restarted, api) = start(&deployment, &verifier).await;
    let retried = api
        .grant_with_key(
            APP,
            "disclosure-grant-1",
            &approved_doc,
            &approved_version,
            READER.subject,
            None,
        )
        .await;
    assert_eq!(
        retried.status,
        201,
        "{}",
        String::from_utf8_lossy(&retried.body)
    );
    let view = retried.json();
    assert_eq!(view["id"], committed_grant.as_str());
    assert_eq!(view["state"], "active");
    assert_eq!(view["versionId"], approved_version.as_str());
    assert_eq!(view["grantee"]["subject"], READER.subject);
    assert_eq!(view["grantee"]["kind"], "human");
    let still: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(still, 1, "the retry made nothing new");

    api.grant_with_key(
        APP,
        "disclosure-grant-1",
        &approved_doc,
        &approved_version,
        STRANGER.subject,
        Some(2),
    )
    .await
    .assert_problem(ProblemCode::IdempotencyKeyReused);
    api.grant_with_key(
        OTHER_APP,
        "disclosure-grant-1",
        &approved_doc,
        &approved_version,
        READER.subject,
        None,
    )
    .await
    .assert_problem(ProblemCode::ResourceNotFound);

    // The named reader sees and downloads only the approved version.
    let listed = api.get(READER, "/v1/document-grants").await;
    assert_eq!(listed.status, 200);
    let items = listed.json()["items"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], committed_grant.as_str());
    assert_eq!(items[0]["documentId"], approved_doc.as_str());
    assert_eq!(items[0]["versionId"], approved_version.as_str());

    let seen = api.read(READER, &approved_doc).await;
    assert_eq!(seen.status, 200);
    assert_eq!(seen.json()["actions"], json!(["download"]));

    let released = api.download(READER, &approved_doc, &approved_version).await;
    assert_eq!(released.status, 200);
    assert_eq!(released.body, approved_pdf);
    assert_eq!(released.headers["content-type"], PDF);
    assert_eq!(released.headers["content-disposition"], "attachment");
    assert_eq!(released.headers["cache-control"], "no-store");

    api.read(READER, &original_doc)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(READER, &original_doc, &original_version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(READER, &approved_doc, &original_version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    api.read(STRANGER, &approved_doc)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(STRANGER, &approved_doc, &approved_version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    assert_eq!(
        api.get(STRANGER, "/v1/document-grants").await.json()["items"],
        json!([])
    );

    api.read(CITIZEN, &approved_doc)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(CITIZEN, &approved_doc, &approved_version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    // Revocation by the custodian ends the reader's access without
    // losing the custodian's own copy.
    api.revoke(READER, &committed_grant)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    let revoked = api.revoke(APP, &committed_grant).await;
    assert_eq!(
        revoked.status,
        200,
        "{}",
        String::from_utf8_lossy(&revoked.body)
    );
    assert_eq!(revoked.json()["state"], "revoked");
    let revoked_again = api.revoke(APP, &committed_grant).await;
    assert_eq!(revoked_again.status, 200);
    assert_eq!(revoked_again.json(), revoked.json());

    api.read(READER, &approved_doc)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(READER, &approved_doc, &approved_version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    assert_eq!(
        api.get(READER, "/v1/document-grants").await.json()["items"],
        json!([])
    );

    let replayed = api
        .grant_with_key(
            APP,
            "disclosure-grant-1",
            &approved_doc,
            &approved_version,
            READER.subject,
            None,
        )
        .await;
    assert_eq!(replayed.json()["id"], committed_grant.as_str());
    assert_eq!(replayed.json()["state"], "revoked");
    let after_revoke: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(after_revoke, 1);
    api.download(READER, &approved_doc, &approved_version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    let custodian_copy = api.download(APP, &approved_doc, &approved_version).await;
    assert_eq!(custodian_copy.status, 200);
    assert_eq!(custodian_copy.body, approved_pdf);
}

/// The reserving system sees a document it placed for a person but holds
/// no grant authority on it and is not released its content: it is answered
/// `profile.not-authorized`, never the not-found a stranger gets.
#[tokio::test]
async fn the_owning_system_that_is_not_the_custodian_is_refused_the_content_as_unauthorized() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(600, 62)).await;
    assert_eq!(api.read(APP, &document).await.status, 200);
    api.download(APP, &document, &version)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    api.download(OTHER_APP, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
}

/// A grant names its grantee's actor kind as well as its subject, and
/// releases to no caller of another kind at the same subject.
#[tokio::test]
async fn a_grant_releases_only_to_a_caller_of_the_actor_kind_it_names() {
    let deployment = access_deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(600, 63);
    let (document, version) =
        ready_under(&prepared, &api, "named-share", CITIZEN.subject, &content).await;

    let human = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    grant_id(&human);
    assert_eq!(human.json()["grantee"]["kind"], "human");
    assert_eq!(
        api.download(READER, &document, &version).await.body,
        content
    );
    api.read(PARTNER_SERVICE, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(PARTNER_SERVICE, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    assert_eq!(
        api.get(PARTNER_SERVICE, "/v1/document-grants").await.json()["items"],
        json!([])
    );

    let service = api
        .grant_kind(
            CITIZEN,
            &Uuid::new_v4().to_string(),
            &document,
            &version,
            PARTNER_SERVICE.subject,
            "service",
            None,
        )
        .await;
    let service_grant = grant_id(&service);
    assert_eq!(
        api.download(PARTNER_SERVICE, &document, &version)
            .await
            .body,
        content
    );
    let received = api.get(PARTNER_SERVICE, "/v1/document-grants").await.json();
    assert_eq!(received["items"].as_array().unwrap().len(), 1);
    assert_eq!(received["items"][0]["id"], service_grant.as_str());
    let kinds: String = deployment
        .scalar("SELECT string_agg(grantee_kind, ',' ORDER BY issued_at) FROM documents_grants")
        .await;
    assert_eq!(kinds, "human,service");

    api.grant_kind(
        CITIZEN,
        &Uuid::new_v4().to_string(),
        &document,
        &version,
        READER.subject,
        "organization",
        None,
    )
    .await
    .assert_problem(ProblemCode::RequestUnprocessable);
}

/// DD18: the issuing institution is the profile's, never the body's.
#[tokio::test]
async fn the_issuing_institution_comes_from_the_profile_and_a_differing_body_is_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(512, 41);
    let body = |institution: &str| {
        let mut body = reservation_body(
            "citizen-delivery",
            CITIZEN.subject,
            &sha256(&content),
            512,
            PDF,
        );
        body["issuingInstitution"] = json!(institution);
        body
    };

    api.reserve_body(APP, "other-institution", &body("another-ministry"))
        .await
        .assert_problem(ProblemCode::CustodyNotPermitted);
    // A profile with no institution names none.
    let mut own = reservation_body("named-share", CITIZEN.subject, &sha256(&content), 512, PDF);
    own["issuingInstitution"] = json!("civil-registry");
    api.reserve_body(CITIZEN, "citizen-institution", &own)
        .await
        .assert_problem(ProblemCode::CustodyNotPermitted);
    let reserved: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(reserved, 0);

    let same = api
        .reserve_body(APP, "same-institution", &body("civil-registry"))
        .await;
    assert_eq!(same.status, 201, "{}", String::from_utf8_lossy(&same.body));
    let institution: String = deployment
        .scalar("SELECT issuing_institution FROM documents_versions")
        .await;
    assert_eq!(institution, "civil-registry");
}

/// DD18: an idempotency key is bound to its first body. A retry with the
/// same body answers the same document; one with another digest is refused
/// and reserves nothing; a key past its retention is expired.
#[tokio::test]
async fn an_idempotency_key_replays_its_reservation_and_refuses_another_body() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(512, 42);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        512,
        PDF,
    );

    let first = api.reserve_body(APP, "reserve-1", &body).await;
    let (document, _, _) = reservation(&first);
    let again = api.reserve_body(APP, "reserve-1", &body).await;
    assert_eq!(again.status, 201);
    assert_eq!(again.json()["document"]["id"], document.as_str());

    let mut other = body.clone();
    other["expectedDigest"] = json!(sha256(&pdf(512, 43)));
    api.reserve_body(APP, "reserve-1", &other)
        .await
        .assert_problem(ProblemCode::IdempotencyKeyReused);
    let (documents, reserved): (i64, i64) = (
        deployment
            .scalar("SELECT count(*) FROM documents_documents")
            .await,
        deployment
            .scalar("SELECT coalesce(sum(length), 0)::bigint FROM documents_versions")
            .await,
    );
    assert_eq!((documents, reserved), (1, 512));

    // The key is the caller's own: another principal's same key is a new
    // reservation.
    let elsewhere = api.reserve_body(OTHER_APP, "reserve-1", &body).await;
    let (other_document, _, _) = reservation(&elsewhere);
    assert_ne!(other_document, document);

    deployment
        .execute("UPDATE documents_idempotency SET created_at = now() - interval '2 days', expires_at = now() - interval '1 second'")
        .await;
    api.reserve_body(APP, "reserve-1", &body)
        .await
        .assert_problem(ProblemCode::IdempotencyExpired);
    let documents: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(documents, 2);
}

/// A grant releases one exact version to one named recipient, until it
/// expires or is revoked. Everyone else, and every other version, is the
/// same not-found answer.
#[tokio::test]
async fn a_grant_releases_one_exact_version_to_its_named_recipient_until_expiry_or_revocation() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(1500, 44);
    let (document, version) = ready(&prepared, &api, &content).await;
    let (other_document, other_version) = ready(&prepared, &api, &pdf(700, 45)).await;

    // Before any grant the reader learns nothing.
    api.read(READER, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    let issued = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    let grant = grant_id(&issued);
    let view = issued.json();
    assert_eq!(view["state"], "active");
    assert_eq!(view["versionId"], version.as_str());
    assert_eq!(view["grantee"]["subject"], READER.subject);
    let hours: i64 = deployment
        .scalar("SELECT (extract(epoch FROM expires_at - issued_at) / 3600)::bigint FROM documents_grants")
        .await;
    assert_eq!(hours, 24, "the policy default, frozen at issue");

    let seen = api.read(READER, &document).await;
    assert_eq!(seen.status, 200);
    assert_eq!(seen.json()["actions"], json!(["download"]));
    let released = api.download(READER, &document, &version).await;
    assert_eq!(released.status, 200);
    assert_eq!(released.body, content);

    // The grant names one version: another document's version is not it.
    api.download(READER, &other_document, &other_version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(READER, &document, &other_version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    // Another recipient-profile holder is not the named one.
    api.download(STRANGER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    // A named subject under a profile the policy does not list as a
    // recipient is not released to either.
    grant_id(
        &api.grant(CITIZEN, &document, &version, STAFF.subject, None)
            .await,
    );
    api.download(STAFF, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    // An expired grant releases nothing.
    deployment
        .execute(&format!(
            "UPDATE documents_grants SET issued_at = now() - interval '2 hours', expires_at = now() - interval '1 second' WHERE grant_id = '{grant}'"
        ))
        .await;
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.read(READER, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    // Nor does a revoked one, and revoking twice is the same answer.
    let renewed = grant_id(
        &api.grant(CITIZEN, &document, &version, READER.subject, None)
            .await,
    );
    assert_eq!(api.download(READER, &document, &version).await.status, 200);
    let revoked = api.revoke(CITIZEN, &renewed).await;
    assert_eq!(
        revoked.status,
        200,
        "{}",
        String::from_utf8_lossy(&revoked.body)
    );
    assert_eq!(revoked.json()["state"], "revoked");
    assert_eq!(api.revoke(CITIZEN, &renewed).await.json(), revoked.json());
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    let entries = deployment.audit_entries();
    let count = |event: &str| {
        entries
            .iter()
            .filter(|entry| entry["record"]["event"] == event)
            .count()
    };
    assert!(count("documents.grant-issue") >= 6);
    assert!(count("documents.grant-revoke") >= 4);
    // The release refusals were journalled with the code answered and
    // nothing more.
    let refused = entries
        .iter()
        .filter(|entry| {
            entry["record"]["event"] == "documents.content-download"
                && entry["record"]["outcome"] == "refused"
        })
        .collect::<Vec<_>>();
    assert!(!refused.is_empty());
    for entry in refused {
        assert_eq!(entry["record"]["code"], "resource.not-found");
    }
}

/// A grant on a version that is not releasable now releases nothing, and
/// a releasable row approved under another verifier binding is suspended
/// for the custodian too.
#[tokio::test]
async fn a_version_approved_under_another_binding_is_released_to_nobody() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(900, 46)).await;
    grant_id(
        &api.grant(CITIZEN, &document, &version, READER.subject, None)
            .await,
    );
    assert_eq!(api.download(READER, &document, &version).await.status, 200);

    deployment
        .execute(&format!(
            "UPDATE documents_versions SET verification_binding_digest = 'binding-b', verified_binding_digest = 'binding-b' WHERE version_id = '{version}'"
        ))
        .await;
    let eligibility: String = deployment
        .scalar("SELECT eligibility FROM documents_versions")
        .await;
    assert_eq!(eligibility, "releasable");

    assert_eq!(status(&api.read(CITIZEN, &document).await), "suspended");
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    api.download(APP, &document, &version)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.grant(CITIZEN, &document, &version, READER.subject, None)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
}

/// Only the custodian issues, revokes, or lists grants, and a probe of an unknown id is the answer a stranger
/// gets for a known one.
#[tokio::test]
async fn grant_authority_and_unknown_ids_answer_without_disclosing_a_document() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(600, 47)).await;
    let unknown = Uuid::new_v4().to_string();

    // A reader without a grant does not see the document at all.
    api.grant(READER, &document, &version, READER.subject, None)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    // The reserving system sees the document but holds no grant authority
    // over a document delivered to the citizen.
    api.grant(APP, &document, &version, READER.subject, None)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    // An expiry past the policy maximum is refused.
    api.grant(CITIZEN, &document, &version, READER.subject, Some(25))
        .await
        .assert_problem(ProblemCode::DocumentGrantExpiryOutOfRange);
    // A version that is not this document's is not found.
    api.grant(CITIZEN, &document, &unknown, READER.subject, None)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    let grants: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(grants, 0);

    let grant = grant_id(
        &api.grant(CITIZEN, &document, &version, READER.subject, Some(2))
            .await,
    );
    // A caller that does not see the document learns nothing of its grants;
    // the grantee and the reserving system see it but manage no grant here,
    // and the reserving system never learns whom the citizen shared with.
    api.revoke(STRANGER, &grant)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.get(STRANGER, &format!("/v1/documents/{document}/grants"))
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    for seeing in [READER, APP] {
        api.revoke(seeing, &grant)
            .await
            .assert_problem(ProblemCode::ProfileNotAuthorized);
    }
    for seeing in [READER, APP] {
        api.get(seeing, &format!("/v1/documents/{document}/grants"))
            .await
            .assert_problem(ProblemCode::ProfileNotAuthorized);
    }
    let listed = api
        .get(CITIZEN, &format!("/v1/documents/{document}/grants"))
        .await;
    assert_eq!(listed.status, 200);
    assert_eq!(listed.json()["items"][0]["id"], grant.as_str());
    api.revoke(CITIZEN, &unknown)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    let active: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants WHERE revoked_at IS NULL")
        .await;
    assert_eq!(active, 1);

    for principal in [APP, CITIZEN, READER, STRANGER, STAFF] {
        let known_to_stranger = api.read(STRANGER, &document).await;
        let probe = api.read(principal, &unknown).await;
        probe.assert_problem(ProblemCode::ResourceNotFound);
        assert_eq!(probe.json()["detail"], known_to_stranger.json()["detail"]);
        api.download(principal, &unknown, &version)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        api.download(principal, &document, &unknown)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        api.get(principal, &format!("/v1/documents/{unknown}/grants"))
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
    }
}

/// A grant retry under its idempotency key re-checks authority and never
/// revives a revoked grant.
#[tokio::test]
async fn an_idempotent_grant_retry_after_revocation_releases_nothing() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(600, 48)).await;

    let issued = api
        .grant_with_key(
            CITIZEN,
            "share-1",
            &document,
            &version,
            READER.subject,
            None,
        )
        .await;
    let grant = grant_id(&issued);
    api.revoke(CITIZEN, &grant).await;

    let retried = api
        .grant_with_key(
            CITIZEN,
            "share-1",
            &document,
            &version,
            READER.subject,
            None,
        )
        .await;
    assert_eq!(retried.json()["id"], grant.as_str());
    assert_eq!(retried.json()["state"], "revoked");
    let grants: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(grants, 1);
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    // A retry under the key by a caller without the authority is that
    // caller's own refusal, never the cached success.
    api.grant_with_key(APP, "share-1", &document, &version, READER.subject, None)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    let mut other =
        json!({"versionId": version, "grantee": {"subject": STAFF.subject, "kind": "human"}});
    other["expiryHours"] = json!(2);
    api.send_json(
        CITIZEN,
        axum::http::Method::POST,
        &format!("/v1/documents/{document}/grants"),
        Some("share-1"),
        &other,
    )
    .await
    .assert_problem(ProblemCode::IdempotencyKeyReused);
}

/// A download admitted before a revocation completes; the next one is
/// refused.
#[tokio::test]
async fn a_transfer_admitted_before_a_revocation_completes() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(200_000, 49);
    let (document, version) = ready(&prepared, &api, &content).await;
    let grant = grant_id(
        &api.grant(CITIZEN, &document, &version, READER.subject, None)
            .await,
    );

    let response = api
        .respond(
            support::request(
                READER,
                axum::http::Method::GET,
                &format!("/v1/documents/{document}/versions/{version}/content"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(response.status(), 200);
    assert_eq!(api.revoke(CITIZEN, &grant).await.status, 200);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(body.as_ref(), content.as_slice());
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
}

/// Lists keep a stable order, page by an opaque cursor, and refuse a page
/// size above the hard cap.
#[tokio::test]
async fn grant_and_document_lists_page_in_a_stable_order() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(600, 50)).await;
    let mut issued = Vec::new();
    for _ in 0..3 {
        issued.push(grant_id(
            &api.grant(CITIZEN, &document, &version, READER.subject, None)
                .await,
        ));
    }
    api.revoke(CITIZEN, &issued[0]).await;

    let path = format!("/v1/documents/{document}/grants");
    let first = api.get(CITIZEN, &format!("{path}?limit=2")).await;
    assert_eq!(
        first.status,
        200,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    let cursor = first.json()["nextCursor"].as_str().unwrap().to_owned();
    let second = api
        .get(CITIZEN, &format!("{path}?limit=2&cursor={cursor}"))
        .await;
    assert_eq!(second.status, 200);
    assert!(second.json()["nextCursor"].is_null());
    let mut listed = first.json()["items"].as_array().unwrap().clone();
    listed.extend(second.json()["items"].as_array().unwrap().clone());
    let ids = listed
        .iter()
        .map(|grant| grant["id"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let mut expected = issued.clone();
    expected.sort();
    let mut sorted = ids.clone();
    sorted.sort();
    assert_eq!(sorted, expected);
    assert_eq!(api.get(CITIZEN, &path).await.json()["items"], json!(listed));
    // The reserving system is refused the list, page or not.
    api.get(APP, &path)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);

    // The recipient's own list shows its active grants only.
    let received = api.get(READER, "/v1/document-grants").await;
    assert_eq!(received.status, 200);
    let received = received.json()["items"].as_array().unwrap().clone();
    assert_eq!(received.len(), 2);
    assert!(received.iter().all(|grant| grant["state"] == "active"));
    assert_eq!(
        api.get(STRANGER, "/v1/document-grants").await.json()["items"],
        json!([])
    );

    for refused in [
        "?limit=0",
        "?limit=101",
        "?cursor=not-a-cursor",
        "?unknown=1",
    ] {
        api.get(APP, &format!("{path}{refused}"))
            .await
            .assert_problem(ProblemCode::RequestInvalid);
    }

    // Documents: the custodian and the reserving system see it; a stranger
    // sees an empty page.
    for principal in [CITIZEN, APP] {
        let page = api.get(principal, "/v1/documents").await;
        assert_eq!(page.status, 200);
        assert_eq!(page.json()["items"][0]["id"], document.as_str());
    }
    assert_eq!(
        api.get(STRANGER, "/v1/documents").await.json()["items"],
        json!([])
    );
}

/// A recipient's own grant list holds only grants it may redeem now, and
/// filters before its limit: a page is short only at the end of the list.
#[tokio::test]
async fn a_recipient_s_grant_list_pages_only_grants_it_may_redeem() {
    let deployment = access_deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    // Staff is no recipient under citizen-delivery: these grants name it
    // but release nothing to it.
    let (delivered, delivered_version) = ready(&prepared, &api, &pdf(500, 66)).await;
    for _ in 0..2 {
        grant_id(
            &api.grant(CITIZEN, &delivered, &delivered_version, STAFF.subject, None)
                .await,
        );
    }
    // A grant on a version that is no longer releasable.
    let (suspended, suspended_version) = ready_under(
        &prepared,
        &api,
        "named-share",
        CITIZEN.subject,
        &pdf(500, 67),
    )
    .await;
    grant_id(
        &api.grant(CITIZEN, &suspended, &suspended_version, STAFF.subject, None)
            .await,
    );
    deployment
        .execute(&format!(
            "UPDATE documents_versions SET eligibility = 'suspended' WHERE version_id = '{suspended_version}'"
        ))
        .await;
    let (shared, shared_version) = ready_under(
        &prepared,
        &api,
        "named-share",
        CITIZEN.subject,
        &pdf(500, 68),
    )
    .await;
    let redeemable = grant_id(
        &api.grant(CITIZEN, &shared, &shared_version, STAFF.subject, None)
            .await,
    );

    let page = api.get(STAFF, "/v1/document-grants?limit=1").await;
    assert_eq!(page.status, 200, "{}", String::from_utf8_lossy(&page.body));
    let page = page.json();
    assert_eq!(page["items"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["items"][0]["id"], redeemable.as_str());
    assert!(page["nextCursor"].is_null(), "{page}");
}

/// The placeable policies are read with the bounds a caller needs before
/// it reserves.
#[tokio::test]
async fn the_policies_a_caller_may_place_are_read_with_their_bounds() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;

    let app = api.get(APP, "/v1/document-policies").await;
    assert_eq!(app.status, 200);
    let ids = app.json()["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|policy| policy["id"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        ["citizen-delivery", "institutional-custody", "named-share"]
    );
    let delivery = &app.json()["items"][0];
    assert_eq!(delivery["maximumDocumentBytes"], 16_777_216);
    assert_eq!(delivery["allowedContentTypes"], json!([PDF]));
    assert_eq!(delivery["grantExpiryHours"], 24);
    assert_eq!(delivery["maximumGrantExpiryHours"], 24);

    let citizen = api.get(CITIZEN, "/v1/document-policies").await;
    assert_eq!(citizen.json()["items"][0]["id"], "named-share");
    assert_eq!(citizen.json()["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        api.get(READER, "/v1/document-policies").await.json()["items"],
        json!([])
    );
}

/// A label is stored and returned as given, bounded, and never decides
/// anything.
#[tokio::test]
async fn a_label_is_bounded_and_returned_untouched() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(300, 51);
    let mut body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        300,
        PDF,
    );
    body["label"] = json!("x".repeat(257));
    api.reserve_body(APP, "label-long", &body)
        .await
        .assert_problem(ProblemCode::RequestUnprocessable);

    body["label"] = json!("Birth certificate <b>copy</b>");
    let (document, _, _) = reservation(&api.reserve_body(APP, "label-ok", &body).await);
    assert_eq!(
        api.read(CITIZEN, &document).await.json()["label"],
        "Birth certificate <b>copy</b>"
    );
    api.read(STRANGER, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
}

/// Uploads and downloads draw on one in-flight byte budget: with none left,
/// both are refused as unavailable before any content moves.
#[tokio::test]
async fn an_exhausted_transfer_budget_refuses_uploads_and_downloads() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(800, 52)).await;
    let content = pdf(800, 53);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );

    let service = prepared.service();
    let budget = service.budget();
    let held = budget
        .try_reserve(budget.available_bytes())
        .expect("the whole budget");
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    api.put(APP, &path, PDF, Body::from(content.clone()))
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    let stored: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(stored, 1);

    drop(held);
    assert_eq!(api.download(CITIZEN, &document, &version).await.status, 200);
    assert_eq!(
        api.put(APP, &path, PDF, Body::from(content)).await.status,
        200
    );
}

/// An upload body that stalls past its transfer deadline is answered as
/// unavailable and keeps nothing.
#[tokio::test]
async fn a_stalled_upload_is_cut_off_at_its_deadline() {
    let mut deployment = deployment().await;
    deployment
        .configure("transfers:\n  minimumDeadlineSeconds: 1\n  mebibyteAllowanceSeconds: 1\n");
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(1000, 54);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );
    let head = Bytes::copy_from_slice(&content[..10]);
    let stalled = futures::stream::once(async move { Ok::<_, std::io::Error>(head) })
        .chain(futures::stream::pending());
    let started = std::time::Instant::now();
    api.put(APP, &path, PDF, Body::from_stream(stalled))
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    let stored: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(stored, 0);
}

/// A download whose body is not read before its deadline ends in an error
/// rather than holding its bytes.
#[tokio::test]
async fn a_download_not_read_before_its_deadline_ends_in_an_error() {
    let mut deployment = deployment().await;
    deployment
        .configure("transfers:\n  minimumDeadlineSeconds: 1\n  mebibyteAllowanceSeconds: 1\n");
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(800, 55)).await;
    let service = prepared.service();
    let budget = service.budget();
    let response = api
        .respond(
            support::request(
                CITIZEN,
                axum::http::Method::GET,
                &format!("/v1/documents/{document}/versions/{version}/content"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await;
    assert_eq!(response.status(), 200);
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        while budget.available_bytes() != budget.total_bytes() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the deadline gives the unread bytes back to the budget");
    assert!(axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .is_err());
}

/// A request whose audit entry cannot be written is refused as unavailable,
/// on upload and on download.
#[tokio::test]
async fn a_request_audit_failure_refuses_the_upload_and_the_download() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let content = pdf(800, 57);
    let (document, version, path) = {
        let (prepared, api) = start(&deployment, &verifier).await;
        let (document, version) = ready(&prepared, &api, &pdf(800, 56)).await;
        let (_, _, path) = reservation(
            &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
                .await,
        );
        (document, version, path)
    };

    let failing =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
            .await
            .expect("the runtime prepares again")
            .with_audit(failing_audit(Box::new(FailingSink)));
    let refused = Api::new(&failing);
    refused
        .download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    refused
        .put(APP, &path, PDF, Body::from(content))
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    let stored: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(stored, 1);
}

fn failing_audit(sink: Box<dyn std::io::Write + Send>) -> DocumentsAudit {
    DocumentsAudit::new(
        AuditWriter::from_line_sink(sink, support::TEST_POSTURE.posture),
        AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
            b"documents-test-audit-key-not-a-secret".to_vec(),
        ))
        .unwrap()
        .key_hasher(),
    )
}

/// A request body that records whether anything read it.
fn watched_body(polled: &Arc<AtomicBool>) -> Body {
    let polled = polled.clone();
    Body::from_stream(futures::stream::once(async move {
        polled.store(true, Ordering::SeqCst);
        Ok::<_, std::io::Error>(Bytes::from_static(b"{}"))
    }))
}

#[tokio::test]
async fn a_json_body_is_not_read_before_the_caller_is_authenticated() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("none", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let document = Uuid::new_v4();
    for path in [
        "/v1/documents".to_owned(),
        format!("/v1/documents/{document}/grants"),
    ] {
        for authorization in [None, Some("Bearer not-a-token")] {
            let polled = Arc::new(AtomicBool::new(false));
            let mut request = axum::http::Request::builder()
                .method("POST")
                .uri(&path)
                .header("content-type", "application/json")
                .header("idempotency-key", "unauthenticated-body");
            if let Some(value) = authorization {
                request = request.header("authorization", value);
            }
            let answer = api.call(request.body(watched_body(&polled)).unwrap()).await;
            answer.assert_problem(ProblemCode::AuthenticationRefused);
            assert!(
                !polled.load(Ordering::SeqCst),
                "{path} read the body of an unauthenticated request"
            );
        }
    }
}

#[tokio::test]
async fn an_authenticated_json_body_over_the_limit_is_refused_as_too_large() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("none", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let chunk = Bytes::from(vec![b' '; 64 * 1024]);
    let body = Body::from_stream(futures::stream::iter(
        (0..17).map(move |_| Ok::<_, std::io::Error>(chunk.clone())),
    ));
    let answer = api
        .call(
            support::request(APP, axum::http::Method::POST, "/v1/documents")
                .header("content-type", "application/json")
                .header("idempotency-key", "oversized-body")
                .body(body)
                .unwrap(),
        )
        .await;
    answer.assert_problem(ProblemCode::RequestBodyTooLarge);
}

#[tokio::test]
async fn an_upload_to_an_unknown_or_another_caller_s_reservation_is_journalled() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(128, 15);
    let (_, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );
    let unknown = "00000000-0000-4000-8000-000000000000";
    api.put(STRANGER, &path, PDF, Body::from(content.clone()))
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.put(
        APP,
        &format!("/v1/uploads/{unknown}/content"),
        PDF,
        Body::from(content),
    )
    .await
    .assert_problem(ProblemCode::ResourceNotFound);

    let entries = deployment.audit_entries();
    let content_entries = entries
        .iter()
        .filter(|entry| entry["record"]["event"] == "documents.upload-content")
        .collect::<Vec<_>>();
    assert_eq!(content_entries.len(), 4, "{content_entries:#?}");
    let reserved = path
        .trim_start_matches("/v1/uploads/")
        .trim_end_matches("/content");
    assert_eq!(content_entries[0]["record"]["uploadId"], reserved);
    assert_eq!(content_entries[2]["record"]["uploadId"], unknown);
    for refusal in [content_entries[1], content_entries[3]] {
        assert_eq!(refusal["record"]["outcome"], "refused");
        assert_eq!(refusal["record"]["code"], "resource.not-found");
    }
}

#[tokio::test]
async fn the_journal_records_no_unchecked_text_from_a_request() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let oversized = "X".repeat(64 * 1024);
    let content = pdf(256, 16);
    api.reserve_body(
        APP,
        "oversized-policy",
        &reservation_body(&oversized, CITIZEN.subject, &sha256(&content), 256, PDF),
    )
    .await
    .assert_problem(ProblemCode::DocumentPolicyUnknown);
    api.reserve_body(
        APP,
        "oversized-media-type",
        &reservation_body(
            "citizen-delivery",
            CITIZEN.subject,
            &sha256(&content),
            256,
            &oversized,
        ),
    )
    .await
    .assert_problem(ProblemCode::DocumentContentTypeNotAllowed);
    let (document, _) = ready(&prepared, &api, &content).await;
    api.send_json(
        CITIZEN,
        axum::http::Method::POST,
        &format!("/v1/documents/{document}/grants"),
        Some("oversized-version"),
        &json!({"versionId": oversized, "grantee": {"subject": READER.subject, "kind": "human"}}),
    )
    .await
    .assert_problem(ProblemCode::ResourceNotFound);

    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    assert!(
        !journal.contains("XXXX"),
        "the journal recorded an unchecked request value"
    );
    let entries = deployment.audit_entries();
    let begun = |event: &str, field: &str| {
        entries
            .iter()
            .filter(|entry| entry["record"]["event"] == event)
            .filter_map(|entry| entry["record"][field].as_str().map(str::to_owned))
            .collect::<Vec<_>>()
    };
    let policies = begun("documents.upload-reservation", "policyId");
    assert_eq!(policies[0], "unparsed");
    assert_eq!(policies[1], "citizen-delivery");
    let media_types = begun("documents.upload-reservation", "mediaType");
    assert_eq!(media_types[0], PDF);
    assert_eq!(media_types[1], "unparsed");
    assert_eq!(
        begun("documents.grant-issue", "versionId").last().unwrap(),
        "unparsed"
    );
}

/// An audit sink that keeps its first line and refuses every write after
/// it, so a request entry is written and its response entry is not.
struct FirstLineSink {
    kept: Arc<std::sync::Mutex<Vec<u8>>>,
}

impl std::io::Write for FirstLineSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let mut kept = self.kept.lock().unwrap();
        if kept.contains(&b'\n') {
            return Err(std::io::Error::other("the audit sink refuses"));
        }
        kept.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// SEC-30: an audit response entry that cannot be written after the
/// operation committed answers `service.unavailable`; the committed state
/// stands, the request entry is in the journal, and a retry under the
/// same idempotency key answers the committed result.
#[tokio::test]
async fn a_response_audit_failure_after_commit_answers_unavailable_and_the_retry_answers_the_commit(
) {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let content = pdf(512, 58);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        512,
        PDF,
    );
    let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
    let failing =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
            .await
            .expect("the runtime prepares")
            .with_audit(failing_audit(Box::new(FirstLineSink {
                kept: kept.clone(),
            })));
    Api::new(&failing)
        .reserve_body(APP, "committed-before-the-journal-failed", &body)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    drop(failing);

    let journal = String::from_utf8(kept.lock().unwrap().clone()).unwrap();
    let entries = journal.lines().collect::<Vec<_>>();
    assert_eq!(entries.len(), 1, "{journal}");
    let entry: serde_json::Value = serde_json::from_str(entries[0]).unwrap();
    assert_eq!(entry["record"]["event"], "documents.upload-reservation");
    assert!(entry["record"]["outcome"].is_null(), "{entry}");
    let committed: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(committed, 1, "the committed reservation stands");

    let (_prepared, api) = start(&deployment, &verifier).await;
    let retried = api
        .reserve_body(APP, "committed-before-the-journal-failed", &body)
        .await;
    assert_eq!(
        retried.status,
        201,
        "{}",
        String::from_utf8_lossy(&retried.body)
    );
    let document: String = deployment
        .scalar("SELECT document_id::text FROM documents_documents")
        .await;
    assert_eq!(retried.json()["document"]["id"], document.as_str());
    let still: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(still, 1, "the retry made nothing new");
}

/// SEC-28: verification waits for transfer budget only within its attempt
/// timeout. While every byte of the budget is held, an attempt ends as a
/// transient failure once its attempt deadline passes, without asking the
/// verifier, so a job never holds its lease past that deadline.
#[tokio::test]
async fn a_verification_attempt_waits_for_transfer_budget_only_within_its_attempt_timeout() {
    use registry_documents::verification::{job_part, verification_policy, VerificationJob};
    use registry_platform_dispatch::postgres::{DispatchTransport as _, JobKey, LeasedJob};
    use registry_platform_dispatch::SendOutcome;

    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let config =
        RuntimeConfig::load_with_posture(&deployment.runtime, support::TEST_POSTURE).unwrap();
    let secrets = Arc::new(config.secret_resolver().unwrap());
    let store = registry_documents::runtime::activated_store_for_test(&config)
        .await
        .unwrap();
    let storage = Arc::new(
        ContentStorage::activate(
            &config.storage,
            "registry-documents-test",
            secrets,
            config.peer_policy(),
        )
        .await
        .unwrap(),
    );
    let budget = TransferBudget::new(1_048_576);
    let held = budget
        .try_reserve(budget.total_bytes())
        .expect("the whole budget is free");
    assert_eq!(budget.available_bytes(), 0);
    let transport = VerificationTransport::new(store, storage, verifier.clone(), budget);

    let version_id = Uuid::new_v4();
    let binding = verifier.binding_digest().to_owned();
    let attempt_timeout = std::time::Duration::from_millis(300);
    let job = LeasedJob {
        key: JobKey::new(version_id, job_part(version_id, &binding)).unwrap(),
        generation: 1,
        attempt: 1,
        attempt_started_at: std::time::SystemTime::now(),
        claimed_at: std::time::Instant::now(),
        lease_token: Uuid::new_v4(),
        policy: registry_platform_dispatch::JobPolicy {
            attempt_timeout,
            ..verification_policy()
        },
        job: VerificationJob {
            version_id,
            media_type: PDF.to_owned(),
            computed_digest: sha256(b"held"),
            length: 4096,
            object_id: None,
            binding,
        },
    };

    let sent = tokio::time::timeout(std::time::Duration::from_secs(30), transport.send(&job))
        .await
        .expect("the attempt ends within its own timeout, not when the budget frees")
        .expect("the attempt answers an outcome");
    let waited = job.claimed_at.elapsed();
    assert!(
        matches!(sent.outcome, SendOutcome::Transient { .. }),
        "{:?}",
        sent.outcome
    );
    assert!(waited >= attempt_timeout, "{waited:?}");
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 0);
    drop(held);
}

/// The constraint that refused `sql`, run in its own rolled-back
/// transaction, or `None` when the write was accepted.
async fn refusing_constraint(deployment: &Deployment, sql: &str) -> Option<String> {
    let outcome = deployment
        .admin
        .batch_execute(&format!(
            "BEGIN; SET LOCAL search_path TO {}; {sql}; ROLLBACK",
            deployment.schema
        ))
        .await;
    match outcome {
        Ok(()) => None,
        Err(error) => {
            deployment
                .admin
                .batch_execute("ROLLBACK")
                .await
                .expect("rolls back the refused write");
            Some(
                error
                    .as_db_error()
                    .and_then(|error| error.constraint())
                    .unwrap_or("<no constraint>")
                    .to_owned(),
            )
        }
    }
}

fn count_events(deployment: &Deployment, event: &str, outcome: &str) -> usize {
    deployment
        .audit_entries()
        .iter()
        .filter(|entry| entry["record"]["event"] == event && entry["record"]["outcome"] == outcome)
        .count()
}

/// Every erasure state carries exactly the timestamps it names, and each
/// nullable comparison is guarded, so no writer can record an erasure that
/// has no request, no due time, or an erasure before its request.
#[tokio::test]
async fn the_database_refuses_an_erasure_state_without_its_timestamps() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = upload(&api, &pdf(300, 60)).await;
    let set = |assignments: &str| {
        format!("UPDATE documents_versions SET {assignments} WHERE version_id = '{version}'")
    };
    for refused in [
        "erasure_state = 'pending'",
        "erasure_state = 'pending', erasure_requested_at = now()",
        "erasure_state = 'pending', erasure_due_at = now()",
        "erasure_state = 'pending', erasure_requested_at = now(), \
         erasure_due_at = now() - interval '1 hour'",
        "erasure_state = 'pending', erasure_requested_at = now(), erasure_due_at = now(), \
         erased_at = now()",
        "erasure_state = 'erased'",
        "erasure_state = 'erased', erasure_requested_at = now(), erasure_due_at = now()",
        "erasure_state = 'erased', erasure_requested_at = now(), erasure_due_at = now(), \
         erased_at = now() - interval '1 hour'",
        "erasure_requested_at = now()",
        "erasure_due_at = now()",
        "erased_at = now()",
    ] {
        assert_eq!(
            refusing_constraint(&deployment, &set(refused))
                .await
                .as_deref(),
            Some("documents_versions_erasure_shape"),
            "{refused}"
        );
    }
    // An unknown state matches no branch of the shape check either, and
    // PostgreSQL names whichever refusing constraint it checks first.
    let unknown = refusing_constraint(&deployment, &set("erasure_state = 'gone'")).await;
    assert!(
        matches!(
            unknown.as_deref(),
            Some("documents_versions_erasure_state_check" | "documents_versions_erasure_shape")
        ),
        "{unknown:?}"
    );
    for accepted in [
        "erasure_state = 'pending', erasure_requested_at = now(), erasure_due_at = now()",
        "erasure_state = 'erased', erasure_requested_at = now(), erasure_due_at = now(), \
         erased_at = now()",
    ] {
        assert_eq!(
            refusing_constraint(&deployment, &set(accepted)).await,
            None,
            "{accepted}"
        );
    }
}

/// An erasing or erased version is never releasable, whichever writer
/// tries to make it so.
#[tokio::test]
async fn the_database_refuses_a_releasable_version_under_erasure() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = ready(&prepared, &api, &pdf(300, 61)).await;
    for erasure in [
        "erasure_state = 'pending', erasure_requested_at = now(), erasure_due_at = now()",
        "erasure_state = 'erased', erasure_requested_at = now(), erasure_due_at = now(), \
         erased_at = now()",
    ] {
        assert_eq!(
            refusing_constraint(
                &deployment,
                &format!("UPDATE documents_versions SET {erasure} WHERE version_id = '{version}'")
            )
            .await
            .as_deref(),
            Some("documents_versions_release_shape"),
            "{erasure}"
        );
    }
}

/// The custodian removes a document: release stops at once, every active
/// grant on it is revoked, and the sweep erases the bytes once the
/// policy's grace has passed. The document stays as a tombstone its
/// custodian can read.
#[tokio::test]
async fn a_custodian_erasure_request_stops_release_and_the_sweep_erases_the_bytes() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(900, 62);
    let (document, version) = ready(&prepared, &api, &content).await;
    let grant = grant_id(
        &api.grant(CITIZEN, &document, &version, READER.subject, None)
            .await,
    );
    assert_eq!(api.download(READER, &document, &version).await.status, 200);
    assert!(api.read(CITIZEN, &document).await.json()["actions"]
        .as_array()
        .unwrap()
        .contains(&json!("request-erasure")));

    // Only the custodian removes a document; a caller that does not see it
    // learns nothing.
    api.erase(APP, &document)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    api.erase(STRANGER, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.erase(CITIZEN, "00000000-0000-4000-8000-000000000000")
        .await
        .assert_problem(ProblemCode::ResourceNotFound);

    let requested = api.erase(CITIZEN, &document).await;
    assert_eq!(
        requested.status,
        200,
        "{}",
        String::from_utf8_lossy(&requested.body)
    );
    assert_eq!(status(&requested), "erasure-pending");
    assert_eq!(requested.json()["actions"], json!(["list-shares"]));
    // Asking again changes nothing.
    assert_eq!(api.erase(CITIZEN, &document).await.json(), requested.json());

    let revoked = api
        .get(CITIZEN, &format!("/v1/documents/{document}/grants"))
        .await;
    assert_eq!(revoked.json()["items"][0]["id"], grant.as_str());
    assert_eq!(revoked.json()["items"][0]["state"], "revoked");
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    api.grant(CITIZEN, &document, &version, READER.subject, None)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);

    // The starter policy holds removed bytes for its grace period.
    prepared.sweep_due().await;
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(held, 1, "nothing is erased before the grace has passed");

    deployment
        .execute(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'",
        )
        .await;
    prepared.sweep_due().await;
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(held, 0, "the bytes are gone");
    assert_eq!(status(&api.read(CITIZEN, &document).await), "erased");
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    let erased_at: Option<chrono::DateTime<chrono::Utc>> = deployment
        .scalar("SELECT erased_at FROM documents_versions")
        .await;
    assert!(erased_at.is_some());

    // A further pass erases nothing twice.
    prepared.sweep_due().await;
    let again: Option<chrono::DateTime<chrono::Utc>> = deployment
        .scalar("SELECT erased_at FROM documents_versions")
        .await;
    assert_eq!(again, erased_at);
    assert_eq!(
        count_events(
            &deployment,
            "documents.erasure-request",
            "erasure-requested"
        ),
        2
    );
    assert_eq!(count_events(&deployment, "documents.erasure", "erased"), 1);
}

/// Removal ends every active grant on the document whatever its version's
/// state. A version rejected under a later verifier binding already has its
/// erasure armed, yet a grant issued while it was approved is still listed
/// as active; the custodian's first removal revokes it, and a second removal
/// is a repeat that changes nothing.
#[tokio::test]
async fn removing_a_rejected_document_revokes_its_grants() {
    let deployment = deployment().await;
    let first = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &first).await;
    let (document, version) = ready(&prepared, &api, &pdf(900, 96)).await;
    let grant = grant_id(
        &api.grant(CITIZEN, &document, &version, READER.subject, None)
            .await,
    );
    drop((prepared, api));

    let second = FakeVerifier::new("binding-b", REJECT);
    let (restarted, api) = start(&deployment, &second).await;
    deployment
        .execute(
            "UPDATE documents_verification_jobs SET next_attempt_at = now()
              WHERE state = 'pending'",
        )
        .await;
    restarted.verify_due().await;
    assert_eq!(status(&api.read(CITIZEN, &document).await), "rejected");
    let listed = api
        .get(CITIZEN, &format!("/v1/documents/{document}/grants"))
        .await;
    assert_eq!(listed.json()["items"][0]["state"], "active");

    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    let listed = api
        .get(CITIZEN, &format!("/v1/documents/{document}/grants"))
        .await;
    assert_eq!(listed.json()["items"][0]["id"], grant.as_str());
    assert_eq!(listed.json()["items"][0]["state"], "revoked");
    assert_eq!(
        api.get(READER, "/v1/documents").await.json()["items"],
        json!([])
    );
    let entries = deployment.audit_entries();
    let first_removal = entries
        .iter()
        .rfind(|entry| entry["record"]["event"] == "documents.erasure-request")
        .unwrap();
    assert_eq!(first_removal["record"]["repeated"], false);
    assert_eq!(first_removal["record"]["revokedGrants"], 1);

    let before: (
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
    ) = (
        deployment
            .scalar("SELECT revoked_at FROM documents_grants")
            .await,
        deployment
            .scalar("SELECT erasure_due_at FROM documents_versions")
            .await,
    );
    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    let after: (
        Option<chrono::DateTime<chrono::Utc>>,
        chrono::DateTime<chrono::Utc>,
    ) = (
        deployment
            .scalar("SELECT revoked_at FROM documents_grants")
            .await,
        deployment
            .scalar("SELECT erasure_due_at FROM documents_versions")
            .await,
    );
    assert_eq!(after, before, "a repeated removal changes nothing");
    let entries = deployment.audit_entries();
    let repeat = entries
        .iter()
        .rfind(|entry| entry["record"]["event"] == "documents.erasure-request")
        .unwrap();
    assert_eq!(repeat["record"]["repeated"], true);
    assert_eq!(repeat["record"]["revokedGrants"], 0);
}

/// A removed document whose upload never finished takes no content: the
/// reserved upload answers as expired.
#[tokio::test]
async fn an_upload_to_a_removed_document_is_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(400, 63);
    let (document, _, path) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &content, PDF)
            .await,
    );
    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    api.put(APP, &path, PDF, Body::from(content))
        .await
        .assert_problem(ProblemCode::UploadExpired);
    let state: String = deployment
        .scalar("SELECT upload_state FROM documents_versions")
        .await;
    assert_eq!(state, "reserved");
}

/// A paused deployment still records removals and expires uploads, but
/// erases nothing until erasure is active again.
#[tokio::test]
async fn a_paused_deployment_erases_nothing() {
    let mut deployment = deployment().await;
    deployment.set_erasure("paused");
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = ready(&prepared, &api, &pdf(500, 64)).await;
    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    deployment
        .execute(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'",
        )
        .await;
    prepared.sweep_due().await;
    prepared.sweep_due().await;
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(held, 1, "a paused sweep erases nothing");
    let jobs: i64 = deployment
        .scalar("SELECT count(*) FROM documents_erasure_jobs")
        .await;
    assert_eq!(jobs, 0);
    assert_eq!(
        status(&api.read(CITIZEN, &document).await),
        "erasure-pending"
    );
    drop(api);
    drop(prepared);

    deployment.set_erasure("active");
    let (resumed, api) = start(&deployment, &verifier).await;
    resumed.sweep_due().await;
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(held, 0);
    assert_eq!(status(&api.read(CITIZEN, &document).await), "erased");
}

/// An erasure job already armed when the deployment is paused is not run:
/// a paused runtime starts no erasure worker, so the job waits and the
/// bytes stay.
#[tokio::test]
async fn a_job_armed_before_a_pause_erases_nothing() {
    let mut deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = ready(&prepared, &api, &pdf(500, 91)).await;
    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    drop(api);
    drop(prepared);
    deployment
        .execute(&format!(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second';
             INSERT INTO documents_erasure_jobs
                 (version_id, part, generation, state, attempt, next_attempt_at)
             SELECT version_id, '{}', 1, 'pending', 0, now() FROM documents_versions",
            registry_documents::erasure::JOB_PART
        ))
        .await;
    deployment.set_erasure("paused");
    let (paused, api) = start(&deployment, &verifier).await;
    paused.sweep_due().await;
    paused.sweep_due().await;
    let (held, job): (i64, String) = (
        deployment
            .scalar("SELECT count(*) FROM documents_contents")
            .await,
        deployment
            .scalar("SELECT state FROM documents_erasure_jobs")
            .await,
    );
    assert_eq!(held, 1, "a paused runtime runs no armed erasure");
    assert_eq!(job, "pending");
    assert_eq!(
        status(&api.read(CITIZEN, &document).await),
        "erasure-pending"
    );
}

/// The erasure status counts the versions awaiting their grace, the ones
/// past it and not yet erased, and the dead-lettered erasure jobs.
#[tokio::test]
async fn the_erasure_status_counts_grace_due_and_dead_lettered() {
    use registry_documents::config::Erasure;
    use registry_documents::erasure::{erasure_status, ErasureStatus};

    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let mut documents = Vec::new();
    for seed in 92..95 {
        let (document, _) = ready(&prepared, &api, &pdf(500, seed)).await;
        assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
        documents.push(document);
    }
    deployment
        .execute(&format!(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'
              WHERE document_id IN ('{}', '{}');
             INSERT INTO documents_erasure_jobs
                 (version_id, part, generation, state, attempt, next_attempt_at)
             SELECT version_id, '{}', 1, 'pending', 0, now() FROM documents_versions
              WHERE document_id = '{}'",
            documents[1],
            documents[2],
            registry_documents::erasure::JOB_PART,
            documents[2],
        ))
        .await;
    let config =
        RuntimeConfig::load_with_posture(&deployment.runtime, support::TEST_POSTURE).unwrap();
    let secrets = Arc::new(config.secret_resolver().unwrap());
    let store = PostgresStore::connect_runtime(
        &config.database.as_database_config(),
        config.database.pool.as_ref(),
        &secrets,
    )
    .unwrap();
    assert_eq!(
        erasure_status(&store, Erasure::Paused).await.unwrap(),
        ErasureStatus {
            erasure: Erasure::Paused,
            awaiting_grace: 1,
            due: 2,
            dead_lettered: 0,
        }
    );
    // The third version's job spent its attempts.
    deployment
        .execute(&format!(
            "UPDATE documents_erasure_jobs
                SET state = 'dead-lettered', attempt = {}, next_attempt_at = NULL,
                    dead_lettered_at = now()",
            registry_documents::erasure::MAXIMUM_ATTEMPTS
        ))
        .await;
    assert_eq!(
        erasure_status(&store, Erasure::Active).await.unwrap(),
        ErasureStatus {
            erasure: Erasure::Active,
            awaiting_grace: 1,
            due: 2,
            dead_lettered: 1,
        }
    );
}

/// The grant clock and the custody clock are distinct: a grant that
/// expires or is revoked stops releasing and erases nothing in custody.
#[tokio::test]
async fn grant_expiry_and_revocation_erase_nothing_held_in_custody() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(800, 65);
    let (document, version) = ready(&prepared, &api, &content).await;
    let expiring = grant_id(
        &api.grant(CITIZEN, &document, &version, READER.subject, None)
            .await,
    );
    let revoked = grant_id(
        &api.grant(CITIZEN, &document, &version, STRANGER.subject, None)
            .await,
    );
    deployment
        .execute(&format!(
            "UPDATE documents_grants
                SET issued_at = now() - interval '30 days',
                    expires_at = now() - interval '29 days'
              WHERE grant_id = '{expiring}'"
        ))
        .await;
    assert_eq!(api.revoke(CITIZEN, &revoked).await.status, 200);
    deployment
        .execute(
            "UPDATE documents_grants
                SET issued_at = now() - interval '30 days',
                    expires_at = now() - interval '29 days',
                    revoked_at = now() - interval '29 days' - interval '1 hour'
              WHERE revoked_at IS NOT NULL",
        )
        .await;
    prepared.sweep_due().await;
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(held, 1);
    assert_eq!(status(&api.read(CITIZEN, &document).await), "ready");
    let released = api.download(CITIZEN, &document, &version).await;
    assert_eq!(released.body, content);
    api.download(READER, &document, &version)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
}

/// An upload left unfinished past its deadline is expired by the sweep,
/// paused or not, in an audited batch, and its bytes stop counting
/// against the custodian's quota.
#[tokio::test]
async fn an_unfinished_upload_past_its_deadline_is_expired_by_the_sweep() {
    let mut deployment = deployment().await;
    deployment.set_erasure("paused");
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, lapsed, _) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &pdf(200, 66), PDF)
            .await,
    );
    let (_, live, _) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &pdf(200, 67), PDF)
            .await,
    );
    deployment
        .execute(&format!(
            "UPDATE documents_versions
                SET reserved_at = reserved_at - interval '2 days',
                    upload_expires_at = now() - interval '1 second'
              WHERE version_id = '{lapsed}'"
        ))
        .await;
    prepared.sweep_due().await;
    let state = |version: String| {
        let deployment = &deployment;
        async move {
            deployment
                .scalar::<String>(&format!(
                    "SELECT upload_state FROM documents_versions WHERE version_id = '{version}'"
                ))
                .await
        }
    };
    assert_eq!(state(lapsed.clone()).await, "expired");
    assert_eq!(state(live).await, "reserved");
    let batches = deployment
        .audit_entries()
        .into_iter()
        .filter(|entry| {
            entry["record"]["event"] == "documents.upload-expiry"
                && entry["record"]["outcome"] == "expired"
        })
        .collect::<Vec<_>>();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0]["record"]["versionIds"], json!([lapsed]));
}

/// Fault injection: an upload expiry batch whose commit fails finishes its
/// audit entry as failed before the pass reports the error, so no entry is
/// left unfinished, and the reservation stays for the next pass.
#[tokio::test]
async fn a_failed_upload_expiry_commit_is_audited_as_failed() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, lapsed, _) = reservation(
        &api.reserve(APP, "citizen-delivery", CITIZEN.subject, &pdf(200, 68), PDF)
            .await,
    );
    deployment
        .execute(&format!(
            "UPDATE documents_versions
                SET reserved_at = reserved_at - interval '2 days',
                    upload_expires_at = now() - interval '1 second'
              WHERE version_id = '{lapsed}';
             CREATE FUNCTION refuse_expiry() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'the expiry commit failed'; END $$;
             CREATE CONSTRAINT TRIGGER refuse_expiry AFTER UPDATE ON documents_versions
                DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW WHEN (NEW.upload_state = 'expired')
                EXECUTE FUNCTION refuse_expiry();"
        ))
        .await;
    assert!(prepared.cleanup_pass().await.is_err());
    let upload: String = deployment
        .scalar(&format!(
            "SELECT upload_state FROM documents_versions WHERE version_id = '{lapsed}'"
        ))
        .await;
    assert_eq!(upload, "reserved");
    let outcomes = deployment
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["record"]["event"] == "documents.upload-expiry")
        .map(|entry| entry["record"]["outcome"].clone())
        .collect::<Vec<_>>();
    assert_eq!(outcomes, [json!(null), json!("failed")]);
}

/// Fault injection: a sweep interrupted mid-batch, with one version's
/// recording transaction failing, erases the others, and the next pass
/// finishes the interrupted one. No version is erased twice and none is
/// left pending.
#[tokio::test]
async fn an_interrupted_erasure_batch_resumes_without_double_erasure() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let mut versions = Vec::new();
    for seed in 70..73 {
        let (document, version) = ready(&prepared, &api, &pdf(300, seed)).await;
        assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
        versions.push(version);
    }
    deployment
        .execute(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'",
        )
        .await;
    let interrupted = &versions[1];
    deployment
        .execute(&format!(
            "CREATE FUNCTION interrupt_erasure() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'the erasure was interrupted'; END $$;
             CREATE TRIGGER interrupt_erasure BEFORE UPDATE ON documents_versions
                FOR EACH ROW WHEN (NEW.erasure_state = 'erased'
                                   AND OLD.version_id = '{interrupted}')
                EXECUTE FUNCTION interrupt_erasure();"
        ))
        .await;
    prepared.sweep_due().await;
    let states = || async {
        let mut states = Vec::new();
        for version in &versions {
            states.push(
                deployment
                    .scalar::<String>(&format!(
                        "SELECT erasure_state FROM documents_versions
                          WHERE version_id = '{version}'"
                    ))
                    .await,
            );
        }
        states
    };
    assert_eq!(states().await, ["erased", "pending", "erased"]);
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(
        held, 1,
        "the interrupted version keeps its bytes until recorded"
    );
    let first_erased: String = deployment
        .scalar(&format!(
            "SELECT erased_at::text FROM documents_versions WHERE version_id = '{}'",
            versions[0]
        ))
        .await;

    deployment
        .execute(
            "DROP TRIGGER interrupt_erasure ON documents_versions;
             DROP FUNCTION interrupt_erasure();
             UPDATE documents_erasure_jobs
                SET attempt_started_at = now() - interval '2 hours',
                    lease_expires_at = now() - interval '1 hour'
              WHERE state = 'leased';",
        )
        .await;
    for _ in 0..3 {
        deployment
            .execute(
                "UPDATE documents_erasure_jobs SET next_attempt_at = now()
                  WHERE state = 'pending'",
            )
            .await;
        prepared.sweep_due().await;
    }
    assert_eq!(states().await, ["erased", "erased", "erased"]);
    let held: i64 = deployment
        .scalar("SELECT count(*) FROM documents_contents")
        .await;
    assert_eq!(held, 0);
    let unfinished: i64 = deployment
        .scalar("SELECT count(*) FROM documents_erasure_jobs WHERE state <> 'delivered'")
        .await;
    assert_eq!(unfinished, 0, "no erasure job is stranded");
    let again: String = deployment
        .scalar(&format!(
            "SELECT erased_at::text FROM documents_versions WHERE version_id = '{}'",
            versions[0]
        ))
        .await;
    assert_eq!(again, first_erased, "a recorded erasure is never repeated");
    for version in &versions {
        let erased = deployment
            .audit_entries()
            .iter()
            .filter(|entry| {
                entry["record"]["event"] == "documents.erasure"
                    && entry["record"]["outcome"] == "erased"
                    && entry["record"]["versionId"] == version.as_str()
            })
            .count();
        assert_eq!(erased, 1, "{version}");
    }
}

/// Erasure deletes bytes, never records: every foreign key in the schema
/// refuses a delete of the row it names, so no delete can cascade through
/// a grant, a job, or a version the audit trail names, and an erased
/// version keeps every row that referenced it.
#[tokio::test]
async fn no_delete_cascades_through_custody_records() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(300, 74)).await;
    let granted = api
        .grant(CITIZEN, &document, &version, READER.subject, None)
        .await;
    assert_eq!(granted.status, 201);
    assert_eq!(api.erase(CITIZEN, &document).await.status, 200);
    deployment
        .execute(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'",
        )
        .await;
    prepared.sweep_due().await;
    assert_eq!(status(&api.read(CITIZEN, &document).await), "erased");

    let actions: Vec<String> = deployment
        .admin
        .query(
            "SELECT confdeltype::text FROM pg_constraint
              WHERE contype = 'f' AND connamespace = $1::text::regnamespace",
            &[&deployment.schema],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    assert!(!actions.is_empty());
    assert!(
        actions.iter().all(|action| action == "r"),
        "every foreign key is ON DELETE RESTRICT: {actions:?}"
    );
    for refused in [
        format!("DELETE FROM documents_versions WHERE version_id = '{version}'"),
        format!("DELETE FROM documents_documents WHERE document_id = '{document}'"),
    ] {
        assert!(
            refusing_constraint(&deployment, &refused).await.is_some(),
            "{refused}"
        );
    }
    for (table, kept) in [
        ("documents_grants", 1_i64),
        ("documents_verification_jobs", 1),
        ("documents_erasure_jobs", 1),
    ] {
        let rows: i64 = deployment
            .scalar(&format!("SELECT count(*) FROM {table}"))
            .await;
        assert_eq!(rows, kept, "{table}");
    }
}

/// A document whose policy the deployed package no longer declares is
/// seen by nobody, so even its custodian cannot ask for its removal; its
/// bytes stay until the policy is declared again.
#[tokio::test]
async fn a_document_under_an_undeclared_policy_cannot_be_removed() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = ready(&prepared, &api, &pdf(300, 75)).await;
    deployment
        .execute("UPDATE documents_documents SET policy_id = 'retired-policy'")
        .await;
    api.erase(CITIZEN, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    let state: String = deployment
        .scalar("SELECT erasure_state FROM documents_versions")
        .await;
    assert_eq!(state, "none");
}

/// A verifier that sees the version's removal requested while it decides.
struct RemovedWhileVerifying {
    client: tokio_postgres::Client,
    schema: String,
}

#[async_trait::async_trait]
impl VerdictSource for RemovedWhileVerifying {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn verdict(&self, _: &str, _: &str, _: Vec<u8>) -> Result<Verdict, VerifierError> {
        self.client
            .batch_execute(&format!(
                "UPDATE {}.documents_versions
                    SET erasure_state = 'pending', erasure_requested_at = now(),
                        erasure_due_at = now() + interval '1 day'",
                self.schema
            ))
            .await
            .expect("the removal is recorded under the verifier");
        Ok(Verdict::Approved)
    }
}

/// An approval that arrives after the custodian asked for removal is not
/// recorded, and the job is delivered rather than retried: the version
/// stays suspended and is never released.
#[tokio::test]
async fn an_approval_after_a_removal_request_releases_nothing() {
    let deployment = deployment().await;
    let (client, connection) =
        tokio_postgres::connect(&support::database_url(), tokio_postgres::NoTls)
            .await
            .unwrap();
    tokio::spawn(async move { connection.await.expect("the removing connection") });
    let verifier = Arc::new(RemovedWhileVerifying {
        client,
        schema: deployment.schema.clone(),
    });
    let prepared = prepare_with_verifier(&deployment.runtime, verifier, support::TEST_POSTURE)
        .await
        .expect("the runtime prepares");
    let api = Api::new(&prepared);
    let (document, version) = upload(&api, &pdf(300, 76)).await;
    prepared.verify_due().await;
    let (job, eligibility): (String, String) = (
        deployment
            .scalar("SELECT state FROM documents_verification_jobs")
            .await,
        deployment
            .scalar("SELECT eligibility FROM documents_versions")
            .await,
    );
    assert_eq!(job, "delivered");
    assert_eq!(eligibility, "suspended");
    assert_eq!(
        status(&api.read(CITIZEN, &document).await),
        "erasure-pending"
    );
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
}

/// A verifier that sees the version's removal requested while it decides,
/// and then cannot answer.
struct RemovedThenUnavailable {
    client: tokio_postgres::Client,
    schema: String,
    calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl VerdictSource for RemovedThenUnavailable {
    fn binding_digest(&self) -> &str {
        "binding-a"
    }

    async fn verdict(&self, _: &str, _: &str, _: Vec<u8>) -> Result<Verdict, VerifierError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.client
            .batch_execute(&format!(
                "UPDATE {}.documents_versions
                    SET erasure_state = 'pending', eligibility = 'suspended',
                        erasure_requested_at = now(),
                        erasure_due_at = now() + interval '1 day'",
                self.schema
            ))
            .await
            .expect("the removal is recorded under the verifier");
        Err(VerifierError::Unavailable)
    }
}

/// A removal that commits while a verification job is leased cancels
/// nothing, since only a pending job is cancelled. The job's next attempt
/// ends it without reading the bytes or asking the verifier again.
#[tokio::test]
async fn a_verification_job_leased_across_a_removal_is_set_aside() {
    let deployment = deployment().await;
    let (client, connection) =
        tokio_postgres::connect(&support::database_url(), tokio_postgres::NoTls)
            .await
            .unwrap();
    tokio::spawn(async move { connection.await.expect("the removing connection") });
    let verifier = Arc::new(RemovedThenUnavailable {
        client,
        schema: deployment.schema.clone(),
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let prepared = prepare_with_verifier(
        &deployment.runtime,
        Arc::clone(&verifier) as _,
        support::TEST_POSTURE,
    )
    .await
    .expect("the runtime prepares");
    let api = Api::new(&prepared);
    upload(&api, &pdf(300, 77)).await;
    prepared.verify_due().await;
    let retrying: String = deployment
        .scalar("SELECT state FROM documents_verification_jobs")
        .await;
    assert_eq!(retrying, "pending");
    deployment
        .execute("UPDATE documents_verification_jobs SET next_attempt_at = now()")
        .await;
    prepared.verify_due().await;
    assert_eq!(verifier.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let (job, verification): (String, String) = (
        deployment
            .scalar("SELECT state FROM documents_verification_jobs")
            .await,
        deployment
            .scalar("SELECT verification_state FROM documents_versions")
            .await,
    );
    assert!(
        !matches!(job.as_str(), "pending" | "leased"),
        "the job is set aside, not {job}"
    );
    assert_eq!(verification, "pending");
}

/// Under `institutional-custody` the institution is the custodian, so it
/// alone may remove the document; the person the document names has no
/// standing and is answered as if the document did not exist.
#[tokio::test]
async fn under_institutional_custody_only_the_institution_may_remove() {
    let deployment = access_deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, _) = ready_under(
        &prepared,
        &api,
        "institutional-custody",
        CITIZEN.subject,
        &pdf(800, 61),
    )
    .await;
    for person in [CITIZEN, CITIZEN_AS_READER] {
        api.erase(person, &document)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
    }
    let pending: String = deployment
        .scalar("SELECT erasure_state FROM documents_versions")
        .await;
    assert_eq!(pending, "none");
    let removed = api.erase(APP, &document).await;
    assert_eq!(
        removed.status,
        200,
        "{}",
        String::from_utf8_lossy(&removed.body)
    );
    assert_eq!(status(&api.read(APP, &document).await), "erasure-pending");
}

/// An unauthenticated probe of `path`.
async fn probe(api: &Api, path: &str) -> support::Answer {
    api.call(axum::http::Request::get(path).body(Body::empty()).unwrap())
        .await
}

/// `/ready` answers only while the ledger names the package this runtime
/// serves active; once an operator applies another one it answers
/// unavailable until the runtime restarts onto it. `/health` is liveness
/// and keeps answering.
#[tokio::test]
async fn the_runtime_is_ready_only_while_the_ledger_names_its_package_active() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let ready = probe(&api, "/ready").await;
    assert_eq!(
        ready.status,
        200,
        "{}",
        String::from_utf8_lossy(&ready.body)
    );
    assert_eq!(ready.json()["posture"], "development");
    assert_eq!(ready.json()["status"], "ready");

    deployment
        .execute(&format!(
            "INSERT INTO documents_activations \
               (activation_id, apply_order, package_digest, predecessor_package_digest, \
                database_id, plan_kind, applied_at, role_mode, posture) \
             SELECT gen_random_uuid(), apply_order + 1, 'sha256:{}', package_digest, \
                    database_id, 'successor', now(), role_mode, posture \
               FROM documents_activations ORDER BY apply_order DESC LIMIT 1",
            "0".repeat(64)
        ))
        .await;
    probe(&api, "/ready")
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    assert_eq!(probe(&api, "/health").await.status, 200);
}

/// A database that lost the deployment's schema is not ready, and the
/// answer is the closed vocabulary's problem with nothing about the cause.
#[tokio::test]
async fn the_runtime_is_not_ready_once_its_database_schema_is_gone() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    assert_eq!(probe(&api, "/ready").await.status, 200);

    deployment
        .execute(&format!("DROP SCHEMA {} CASCADE", deployment.schema))
        .await;
    let refused = probe(&api, "/ready").await;
    refused.assert_problem(ProblemCode::ServiceUnavailable);
    let body = String::from_utf8_lossy(&refused.body);
    for leaked in [
        deployment.schema.as_str(),
        "documents_activations",
        "SELECT",
    ] {
        assert!(!body.contains(leaked), "{leaked} in {body}");
    }
    assert_eq!(probe(&api, "/health").await.status, 200);
}

/// An audit file that is no longer the one the runtime opened cannot take
/// the journal, so the runtime is not ready.
#[tokio::test]
async fn the_runtime_is_not_ready_while_its_audit_file_is_unwritable() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    assert_eq!(probe(&api, "/ready").await.status, 200);

    std::fs::remove_file(deployment.audit_path()).unwrap();
    let refused = probe(&api, "/ready").await;
    refused.assert_problem(ProblemCode::ServiceUnavailable);
    let body = String::from_utf8_lossy(&refused.body);
    assert!(!body.contains("audit.ndjson"), "{body}");
    assert_eq!(probe(&api, "/health").await.status, 200);
}

/// Pinned policy digest schema label kept unchanged across the v1alpha1 to
/// v1alpha2 project rename.
const PINNED_POLICY_DIGEST_SCHEMA: &str = "registry-documents-document-policy/v1";

/// Tagged v0.59.0 (`v1alpha1`) and renamed (`v1alpha2`) RFC 8785 canonical
/// policy envelopes for both `citizen-delivery` (person custody) and
/// `institutional-custody` (institution custody), keeping the same policy id
/// and version `"1"`. These four envelopes are the sole policy fixtures and
/// pin every serialized top-level and nested member of `DocumentPolicy`.
const STARTER_POLICY_CANONICAL_FIXTURES: [(&str, &str, &str, &str); 2] = [
    (
        "citizen-delivery",
        "1",
        r#"{"id":"citizen-delivery","policy":{"custodian":"represented-principal","custodyProfiles":["custodian-app"],"grantingProfiles":[],"label":"Citizen delivery","mandatoryRestrictions":{"allowedContentTypes":["application/pdf"],"cleanupGraceHours":24,"grantExpiryHours":24,"maximumCustodianBytes":1073741824,"maximumDocumentBytes":16777216,"maximumGrantExpiryHours":24},"operatorProfiles":["operations"],"recipientProfiles":["reader"],"recoveryProfiles":["operations"],"representedPrincipalGrants":"permitted","representedPrincipalProfile":"citizen","version":"1"},"schema":"registry-documents-document-policy/v1"}"#,
        r#"{"id":"citizen-delivery","policy":{"custodian":"person","custodyProfiles":["custodian-app"],"grantingProfiles":[],"label":"Citizen delivery","mandatoryRestrictions":{"allowedContentTypes":["application/pdf"],"cleanupGraceHours":24,"grantExpiryHours":24,"maximumCustodianBytes":1073741824,"maximumDocumentBytes":16777216,"maximumGrantExpiryHours":24},"operatorProfiles":["operations"],"personGrants":"permitted","personProfile":"citizen","recipientProfiles":["reader"],"recoveryProfiles":["operations"],"version":"1"},"schema":"registry-documents-document-policy/v1"}"#,
    ),
    (
        "institutional-custody",
        "1",
        r#"{"id":"institutional-custody","policy":{"custodian":"institution","custodyProfiles":["custodian-app"],"grantingProfiles":["custodian-app"],"label":"Institutional custody","mandatoryRestrictions":{"allowedContentTypes":["application/pdf","image/jpeg","image/png"],"cleanupGraceHours":24,"grantExpiryHours":24,"maximumCustodianBytes":107374182400,"maximumDocumentBytes":16777216,"maximumGrantExpiryHours":168},"operatorProfiles":["operations"],"recipientProfiles":["staff"],"recoveryProfiles":["operations"],"representedPrincipalGrants":"refused","representedPrincipalProfile":"citizen","version":"1"},"schema":"registry-documents-document-policy/v1"}"#,
        r#"{"id":"institutional-custody","policy":{"custodian":"institution","custodyProfiles":["custodian-app"],"grantingProfiles":["custodian-app"],"label":"Institutional custody","mandatoryRestrictions":{"allowedContentTypes":["application/pdf","image/jpeg","image/png"],"cleanupGraceHours":24,"grantExpiryHours":24,"maximumCustodianBytes":107374182400,"maximumDocumentBytes":16777216,"maximumGrantExpiryHours":168},"operatorProfiles":["operations"],"personGrants":"refused","personProfile":"citizen","recipientProfiles":["staff"],"recoveryProfiles":["operations"],"version":"1"},"schema":"registry-documents-document-policy/v1"}"#,
    ),
];

struct StarterPolicyDigestCase {
    id: &'static str,
    version: &'static str,
    old_canonical: &'static str,
    new_canonical: &'static str,
    new_envelope: serde_json::Value,
    old_digest: String,
    new_digest: String,
}

impl StarterPolicyDigestCase {
    fn binding_json(&self, digest: &str) -> serde_json::Value {
        json!({
            "id": self.id,
            "version": self.version,
            "digest": digest,
        })
    }
}

/// Parse a pinned canonical envelope, assert its schema, id, version, and
/// exact RFC 8785 byte form, and compute its `sha256:` digest independently of
/// `DocumentPolicy::binding`.
fn validate_canonical_policy_envelope(
    id: &str,
    version: &str,
    pinned_canonical: &str,
) -> (serde_json::Value, String) {
    let envelope: serde_json::Value =
        serde_json::from_str(pinned_canonical).expect("pinned policy envelope parses as JSON");
    assert_eq!(envelope["schema"], PINNED_POLICY_DIGEST_SCHEMA, "{id}");
    assert_eq!(envelope["id"], id, "{id}");
    assert_eq!(envelope["policy"]["version"], version, "{id}");
    let canonical = registry_platform_canonical_json::canonicalize_json(&envelope)
        .expect("policy envelope has RFC 8785 canonical JSON form");
    assert_eq!(
        canonical.as_slice(),
        pinned_canonical.as_bytes(),
        "pinned fixture for {id} must be exact RFC 8785 canonical JSON"
    );
    let digest = sha256(&canonical);
    (envelope, digest)
}

fn starter_policy_digest_cases() -> [StarterPolicyDigestCase; 2] {
    STARTER_POLICY_CANONICAL_FIXTURES.map(|(id, version, old_canonical, new_canonical)| {
        let (_, old_digest) = validate_canonical_policy_envelope(id, version, old_canonical);
        let (new_envelope, new_digest) =
            validate_canonical_policy_envelope(id, version, new_canonical);
        StarterPolicyDigestCase {
            id,
            version,
            old_canonical,
            new_canonical,
            new_envelope,
            old_digest,
            new_digest,
        }
    })
}

/// Both `citizen-delivery` and `institutional-custody` change their policy
/// digest under the v1alpha2 rename with the pinned `v1` digest label and the
/// same id and version, all four digests differ, and the renamed canonical
/// bodies match the starter's full serialized policy (pinning every top-level
/// and nested member so unset future party fields cannot alter digests) and
/// `DocumentPolicy::binding` today.
#[test]
fn v059_rename_changes_policy_digests_and_pins_serialized_members() {
    assert_eq!(DOCUMENT_POLICY_DIGEST_SCHEMA, PINNED_POLICY_DIGEST_SCHEMA);

    let project = DocumentsProject::decode("documents.yaml", STARTER_PROJECT.as_bytes())
        .expect("starter project decodes")
        .value;
    let cases = starter_policy_digest_cases();
    let mut all_digests = BTreeSet::new();

    for case in &cases {
        assert_ne!(case.old_canonical, case.new_canonical, "{}", case.id);
        assert_ne!(case.old_digest, case.new_digest, "{}", case.id);
        assert!(all_digests.insert(case.old_digest.as_str()), "{}", case.id);
        assert!(all_digests.insert(case.new_digest.as_str()), "{}", case.id);

        let id = LocalId::new(case.id).unwrap();
        let policy = &project.document_policies[&id];
        let serialized = serde_json::to_value(policy).expect("DocumentPolicy serializes");
        assert_eq!(serialized, case.new_envelope["policy"], "{}", case.id);

        let actual_canonical = registry_platform_canonical_json::canonicalize_json(&json!({
            "schema": PINNED_POLICY_DIGEST_SCHEMA,
            "id": case.id,
            "policy": serialized,
        }))
        .expect("actual policy envelope canonicalizes");
        assert_eq!(
            actual_canonical.as_slice(),
            case.new_canonical.as_bytes(),
            "{}",
            case.id
        );

        let binding = policy
            .binding(&id)
            .expect("DocumentPolicy::binding succeeds");
        assert_eq!(binding.id, id);
        assert_eq!(binding.version, case.version);
        assert_eq!(binding.digest.as_str(), case.new_digest);
        assert_ne!(binding.digest.as_str(), case.old_digest);
    }

    assert_eq!(all_digests.len(), 4);
}

/// Synthetic pre-migration documents whose frozen `policy_digest` was stored
/// under v0.59.0 (`v1alpha1`) return that stored digest byte for byte after
/// the project moves to `v1alpha2`, distinct from new reservations under the
/// same policy id and version, while personal (`citizen-delivery`) and
/// institutional (`institutional-custody`) custody and access rules stay intact.
#[tokio::test]
async fn pre_migration_frozen_policy_digests_survive_rename_on_read() {
    let [citizen_case, institution_case] = starter_policy_digest_cases();
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;

    let citizen_content = pdf(640, 81);
    let (pre_citizen_doc, pre_citizen_ver) = ready_under(
        &prepared,
        &api,
        citizen_case.id,
        CITIZEN.subject,
        &citizen_content,
    )
    .await;
    let institution_content = pdf(768, 82);
    let (pre_institution_doc, pre_institution_ver) = ready_under(
        &prepared,
        &api,
        institution_case.id,
        CITIZEN.subject,
        &institution_content,
    )
    .await;

    // Seed synthetic pre-migration frozen digests on those two rows only,
    // inside the isolated test schema (not a production migration).
    for (document_id, pre_migration_digest) in [
        (&pre_citizen_doc, &citizen_case.old_digest),
        (&pre_institution_doc, &institution_case.old_digest),
    ] {
        let updated = deployment
            .admin
            .execute(
                &format!(
                    "UPDATE {}.documents_documents SET policy_digest = $1 WHERE document_id = $2",
                    deployment.schema
                ),
                &[
                    &pre_migration_digest.as_str(),
                    &Uuid::parse_str(document_id).unwrap(),
                ],
            )
            .await
            .expect("seed synthetic pre-migration policy_digest");
        assert_eq!(updated, 1);
    }

    // Fresh reservations under the renamed starter freeze the new digests under
    // the same policy id and version; reading pre-migration rows returns their
    // stored v0.59.0 digests byte for byte, distinct from the new reservations.
    let mut fresh_docs = Vec::with_capacity(2);
    for (case, pre_doc, custodian, seed) in [
        (&citizen_case, &pre_citizen_doc, CITIZEN, 83_u8),
        (&institution_case, &pre_institution_doc, APP, 84_u8),
    ] {
        let fresh = api
            .reserve(APP, case.id, CITIZEN.subject, &pdf(512, seed), PDF)
            .await;
        let (fresh_doc, _, _) = reservation(&fresh);
        let new_binding = case.binding_json(&case.new_digest);
        let old_binding = case.binding_json(&case.old_digest);
        assert_eq!(fresh.json()["document"]["policy"], new_binding);

        let pre_read = api.read(custodian, pre_doc).await;
        assert_eq!(pre_read.status, 200);
        assert_eq!(pre_read.json()["policy"], old_binding);

        let fresh_read = api.read(custodian, &fresh_doc).await;
        assert_eq!(fresh_read.status, 200);
        assert_eq!(fresh_read.json()["policy"], new_binding);
        assert_ne!(
            pre_read.json()["policy"]["digest"],
            fresh_read.json()["policy"]["digest"]
        );
        fresh_docs.push(fresh_doc);
    }
    let [fresh_citizen_doc, fresh_institution_doc]: [String; 2] = fresh_docs.try_into().unwrap();

    // The reserving service still sees metadata and the frozen pre-migration
    // digest on `citizen-delivery`, with no actions.
    let app_citizen_read = api.read(APP, &pre_citizen_doc).await;
    assert_eq!(app_citizen_read.status, 200);
    assert_eq!(
        app_citizen_read.json()["policy"],
        citizen_case.binding_json(&citizen_case.old_digest)
    );
    assert_eq!(app_citizen_read.json()["actions"], json!([]));

    // Document listings return both pre-migration and post-migration digests
    // side by side without recomputing stored values.
    let digests_by_id = |page: &serde_json::Value| -> BTreeMap<String, String> {
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                (
                    item["id"].as_str().unwrap().to_owned(),
                    item["policy"]["digest"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    };
    let citizen_list = api.get(CITIZEN, "/v1/documents").await;
    assert_eq!(citizen_list.status, 200);
    assert_eq!(
        digests_by_id(&citizen_list.json()),
        BTreeMap::from([
            (pre_citizen_doc.clone(), citizen_case.old_digest.clone()),
            (fresh_citizen_doc.clone(), citizen_case.new_digest.clone()),
        ])
    );
    let app_list = api.get(APP, "/v1/documents").await;
    assert_eq!(app_list.status, 200);
    assert_eq!(
        digests_by_id(&app_list.json()),
        BTreeMap::from([
            (pre_citizen_doc.clone(), citizen_case.old_digest.clone()),
            (fresh_citizen_doc, citizen_case.new_digest),
            (
                pre_institution_doc.clone(),
                institution_case.old_digest.clone(),
            ),
            (fresh_institution_doc, institution_case.new_digest),
        ])
    );

    // Personal and institutional custody and access rules stay unchanged on the
    // pre-migration rows.
    let citizen_download = api
        .download(CITIZEN, &pre_citizen_doc, &pre_citizen_ver)
        .await;
    assert_eq!(citizen_download.status, 200);
    assert_eq!(citizen_download.body, citizen_content);
    api.download(APP, &pre_citizen_doc, &pre_citizen_ver)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    grant_id(
        &api.grant(
            CITIZEN,
            &pre_citizen_doc,
            &pre_citizen_ver,
            READER.subject,
            None,
        )
        .await,
    );
    let reader_download = api
        .download(READER, &pre_citizen_doc, &pre_citizen_ver)
        .await;
    assert_eq!(reader_download.status, 200);
    assert_eq!(reader_download.body, citizen_content);

    api.read(CITIZEN, &pre_institution_doc)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    api.download(CITIZEN, &pre_institution_doc, &pre_institution_ver)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    let app_download = api
        .download(APP, &pre_institution_doc, &pre_institution_ver)
        .await;
    assert_eq!(app_download.status, 200);
    assert_eq!(app_download.body, institution_content);
    grant_id(
        &api.grant(
            APP,
            &pre_institution_doc,
            &pre_institution_ver,
            STAFF.subject,
            None,
        )
        .await,
    );
    let staff_download = api
        .download(STAFF, &pre_institution_doc, &pre_institution_ver)
        .await;
    assert_eq!(staff_download.status, 200);
    assert_eq!(staff_download.body, institution_content);

    // Re-reading after grants and downloads still returns the frozen digests.
    assert_eq!(
        api.read(CITIZEN, &pre_citizen_doc).await.json()["policy"]["digest"],
        citizen_case.old_digest
    );
    assert_eq!(
        api.read(APP, &pre_institution_doc).await.json()["policy"]["digest"],
        institution_case.old_digest
    );
}

/// Regression test (DOC-1): `VerificationTransport::send` must reuse its open
/// fenced transaction for `under_removal` and `ContentStorage::read_in` rather
/// than checking out a nested connection from the same pool. On a single-connection
/// pool (`max_size = 1`), any nested checkout would deadlock until the pool wait
/// timeout expires.
#[tokio::test]
async fn verification_transport_does_not_deadlock_on_a_single_connection_pool() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-single-conn", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(2048, 41);
    let (document, _version) = upload(&api, &content).await;

    let config =
        RuntimeConfig::load_with_posture(&deployment.runtime, support::TEST_POSTURE).unwrap();
    let secrets = Arc::new(config.secret_resolver().unwrap());
    let store = registry_documents::runtime::activated_store_with_pool_size_for_test(&config, 1)
        .await
        .unwrap();
    let storage = Arc::new(
        ContentStorage::activate(
            &config.storage,
            "registry-documents-test",
            secrets,
            config.peer_policy(),
        )
        .await
        .unwrap(),
    );
    let disp = dispatcher(VerificationStore::new(
        store.clone(),
        deployment.schema.clone(),
        support::worker_audit(),
        Graces::default(),
        registry_documents::runtime::activated_hooks(&config, deployment.schema.clone()).unwrap(),
    ))
    .unwrap();
    let transport = VerificationTransport::new(
        store,
        storage,
        verifier.clone(),
        TransferBudget::new(16_777_216),
    );

    let outcome = disp
        .dispatch_once(&transport)
        .await
        .expect("verification attempt succeeds on a single-connection pool without deadlocking");
    assert_eq!(
        outcome,
        registry_platform_dispatch::postgres::DispatchOutcome::Delivered
    );
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
    assert_eq!(status(&api.read(CITIZEN, &document).await), "ready");
}

#[tokio::test]
async fn receipt_reads_never_reserve_or_grant_and_recheck_authority_and_body() {
    const POST: axum::http::Method = axum::http::Method::POST;
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(4096, 8);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        4096,
        PDF,
    );
    let look = "/v1/document-reservation-receipts";
    let key = "reserve-key";
    for _ in 0..2 {
        let missing = api.send_json(APP, POST, look, Some(key), &body).await;
        assert_eq!(missing.status, 200);
        assert_eq!(missing.json(), json!({"status":"absent"}));
    }
    let made = api.reserve_body(APP, key, &body).await;
    let (document, version, upload) = reservation(&made);
    let exact = api.send_json(APP, POST, look, Some(key), &body).await;
    assert_eq!(exact.json(), json!({"status":"found","value":made.json()}));
    let mut changed = body.clone();
    changed["length"] = json!(4097);
    api.send_json(APP, POST, look, Some(key), &changed)
        .await
        .assert_problem(ProblemCode::IdempotencyKeyReused);
    assert_ne!(
        api.send_json(OTHER_APP, POST, look, Some(key), &body)
            .await
            .json()["status"],
        "found"
    );
    assert_eq!(
        api.put(APP, &upload, PDF, Body::from(content)).await.status,
        200
    );
    assert_eq!(prepared.verify_due().await, 1);
    let grants = format!("/v1/documents/{document}/grant-receipts");
    let issue = json!({"versionId":version,"grantee":{"subject":READER.subject,"kind":"human"}});
    let key = "grant-key";
    assert_eq!(
        api.send_json(CITIZEN, POST, &grants, Some(key), &issue)
            .await
            .json(),
        json!({"status":"absent"})
    );
    assert_ne!(
        api.send_json(APP, POST, &grants, Some(key), &issue)
            .await
            .status,
        200
    );
    let grant = api
        .grant_with_key(CITIZEN, key, &document, &version, READER.subject, None)
        .await;
    assert_eq!(grant.status, 201);
    assert_eq!(
        api.send_json(CITIZEN, POST, &grants, Some(key), &issue)
            .await
            .json(),
        json!({"status":"found","value":grant.json()})
    );
    assert_ne!(
        api.send_json(OTHER_CITIZEN, POST, &grants, Some(key), &issue)
            .await
            .status,
        200
    );
    let mut changed = issue;
    changed["grantee"]["subject"] = json!(OTHER_CITIZEN.subject);
    api.send_json(CITIZEN, POST, &grants, Some(key), &changed)
        .await
        .assert_problem(ProblemCode::IdempotencyKeyReused);
}

const SETTLE_RESERVATION: &str = "/v1/document-reservation-settlements";

/// A lost answer is settled by the original key: the same request again gives
/// the one document, and closing the key afterwards answers with it.
#[tokio::test]
async fn a_repeat_after_a_lost_answer_gives_one_document_and_one_grant() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(4096, 8);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        4096,
        PDF,
    );
    let made = api.reserve_body(APP, "reserve-key", &body).await;
    let (document, version, upload) = reservation(&made);
    let again = api.reserve_body(APP, "reserve-key", &body).await;
    assert_eq!(again.json(), made.json());
    let settled = api
        .send_json(
            APP,
            Method::POST,
            SETTLE_RESERVATION,
            Some("reserve-key"),
            &body,
        )
        .await;
    assert_eq!(settled.status, 200);
    assert_eq!(
        settled.json(),
        json!({"status":"found","value":made.json()})
    );
    // Closing a key that made something changes nothing about it.
    assert_eq!(
        api.put(APP, &upload, PDF, Body::from(content)).await.status,
        200
    );
    assert_eq!(prepared.verify_due().await, 1);

    let settle = format!("/v1/documents/{document}/grant-settlements");
    let issue = json!({"versionId":version,"grantee":{"subject":READER.subject,"kind":"human"}});
    let grant = api
        .grant_with_key(
            CITIZEN,
            "grant-key",
            &document,
            &version,
            READER.subject,
            None,
        )
        .await;
    assert_eq!(grant.status, 201);
    let again = api
        .grant_with_key(
            CITIZEN,
            "grant-key",
            &document,
            &version,
            READER.subject,
            None,
        )
        .await;
    assert_eq!(again.json(), grant.json());
    let settled = api
        .send_json(CITIZEN, Method::POST, &settle, Some("grant-key"), &issue)
        .await;
    assert_eq!(settled.status, 200);
    assert_eq!(
        settled.json(),
        json!({"status":"found","value":grant.json()})
    );
    let counts: (i64, i64) = (
        deployment
            .scalar("SELECT count(*) FROM documents_documents")
            .await,
        deployment
            .scalar("SELECT count(*) FROM documents_grants")
            .await,
    );
    assert_eq!(counts, (1, 1));
    assert_eq!(api.read(READER, &document).await.status, 200);
}

/// The first request is still on its way while its key is unknown here. The
/// repeat and the late first one make one document, and so do both uploads.
#[tokio::test]
async fn a_first_request_that_arrives_beside_its_repeat_makes_one_document() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(4096, 8);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        4096,
        PDF,
    );
    let looked = api
        .send_json(
            APP,
            Method::POST,
            "/v1/document-reservation-receipts",
            Some("reserve-key"),
            &body,
        )
        .await;
    assert_eq!(looked.json(), json!({"status":"absent"}));
    let (repeat, first) = tokio::join!(
        api.reserve_body(APP, "reserve-key", &body),
        api.reserve_body(APP, "reserve-key", &body)
    );
    let made = reservation(&repeat);
    assert_eq!(reservation(&first), made);
    let (document, version, upload) = made;
    let (repeat, first) = tokio::join!(
        api.put(APP, &upload, PDF, Body::from(content.clone())),
        api.put(APP, &upload, PDF, Body::from(content.clone()))
    );
    assert!(
        repeat.status == 200 || first.status == 200,
        "{} {}",
        repeat.status,
        first.status
    );
    assert_eq!(prepared.verify_due().await, 1);
    // Long after the document is ready, the first request changes nothing.
    let late = api.reserve_body(APP, "reserve-key", &body).await;
    assert_eq!(reservation(&late).0, document);
    let documents: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(documents, 1);
    let kept = api.download(CITIZEN, &document, &version).await;
    assert_eq!((kept.status, &kept.body[..]), (200, &content[..]));
}

/// Send two requests that meet inside the Document Store: `hold` takes a lock
/// that both need, and it is released only once both wait for it.
async fn at_one_moment<T>(
    deployment: &Deployment,
    hold: &str,
    first: impl std::future::Future<Output = T>,
    second: impl std::future::Future<Output = T>,
) -> (T, T) {
    // One request can wait for the other, which waits for this session.
    const WAITING: &str = "WITH RECURSIVE waiting(pid) AS (
             SELECT pg_backend_pid()
              UNION
             SELECT lock.pid FROM pg_locks AS lock
               JOIN waiting ON waiting.pid = ANY(pg_blocking_pids(lock.pid))
              WHERE NOT lock.granted)
         SELECT count(*) - 1 FROM waiting";
    deployment.execute(&format!("BEGIN; {hold}")).await;
    let release = async {
        for _ in 0..1000 {
            if deployment.scalar::<i64>(WAITING).await == 2 {
                deployment.execute("COMMIT").await;
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the two requests never waited together");
    };
    let (first, second, ()) = tokio::join!(first, second, release);
    (first, second)
}

/// Two workers with one key at the same moment make one document. Both learn
/// the same one, and both may send its content.
#[tokio::test]
async fn two_uploads_with_one_key_at_the_same_moment_make_one_document() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(4096, 8);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        4096,
        PDF,
    );
    let (one, other) = at_one_moment(
        &deployment,
        "LOCK TABLE documents_idempotency IN ACCESS EXCLUSIVE MODE",
        api.reserve_body(APP, "two-uploads-at-once", &body),
        api.reserve_body(APP, "two-uploads-at-once", &body),
    )
    .await;
    let (document, version, upload) = reservation(&one);
    assert_eq!((other.status, other.json()), (one.status, one.json()));

    let (one, other) = at_one_moment(
        &deployment,
        "SELECT 1 FROM documents_versions FOR UPDATE",
        api.put(APP, &upload, PDF, Body::from(content.clone())),
        api.put(APP, &upload, PDF, Body::from(content.clone())),
    )
    .await;
    assert_eq!((one.status, other.status), (200, 200));
    assert_eq!(one.json(), other.json());
    assert_eq!(one.json()["id"], document);

    for table in [
        "documents_documents",
        "documents_versions",
        "documents_contents",
        "documents_idempotency",
        "documents_verification_jobs",
    ] {
        let rows: i64 = deployment
            .scalar(&format!("SELECT count(*) FROM {table}"))
            .await;
        assert_eq!(rows, 1, "{table}");
    }
    assert_eq!(prepared.verify_due().await, 1);
    let kept = api.download(CITIZEN, &document, &version).await;
    assert_eq!((kept.status, &kept.body[..]), (200, &content[..]));
}

/// Two workers with one key at the same moment give one access, and both
/// learn the same one. Taking it back leaves no second one open.
#[tokio::test]
async fn two_grants_with_one_key_at_the_same_moment_give_one_access() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(700, 45)).await;
    let grant = || {
        api.grant_with_key(
            CITIZEN,
            "two-grants-at-once",
            &document,
            &version,
            READER.subject,
            None,
        )
    };
    let (one, other) = at_one_moment(
        &deployment,
        "LOCK TABLE documents_idempotency IN ACCESS EXCLUSIVE MODE",
        grant(),
        grant(),
    )
    .await;
    assert_eq!((one.status, other.status), (201, 201));
    assert_eq!(one.json(), other.json());
    let grants: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(grants, 1);
    assert_eq!(api.read(READER, &document).await.status, 200);

    let revoked = api.revoke(CITIZEN, &grant_id(&one)).await;
    assert_eq!(revoked.status, 200);
    api.read(READER, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
}

/// A closed key never creates anything again, at any time and in any order of
/// arrival. Another caller's same key stays usable.
#[tokio::test]
async fn a_closed_key_refuses_every_later_reservation_and_grant() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(4096, 8);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        4096,
        PDF,
    );
    let settle = |key: &'static str, body: serde_json::Value| {
        let api = &api;
        async move {
            api.send_json(APP, Method::POST, SETTLE_RESERVATION, Some(key), &body)
                .await
        }
    };
    for _ in 0..2 {
        let closed = settle("reserve-key", body.clone()).await;
        assert_eq!(closed.status, 200);
        assert_eq!(closed.json(), json!({"status":"closed"}));
    }
    // The retention period of the row does not open the key again.
    for _ in 0..2 {
        api.reserve_body(APP, "reserve-key", &body)
            .await
            .assert_problem(ProblemCode::IdempotencyExpired);
        api.send_json(
            APP,
            Method::POST,
            "/v1/document-reservation-receipts",
            Some("reserve-key"),
            &body,
        )
        .await
        .assert_problem(ProblemCode::IdempotencyExpired);
        deployment
            .execute("UPDATE documents_idempotency SET created_at = now() - interval '2 days', expires_at = now() - interval '1 second'")
            .await;
        assert_eq!(
            settle("reserve-key", body.clone()).await.json(),
            json!({"status":"closed"})
        );
    }
    let mut changed = body.clone();
    changed["length"] = json!(4097);
    settle("reserve-key", changed)
        .await
        .assert_problem(ProblemCode::IdempotencyKeyReused);
    let documents: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(documents, 0);
    assert_eq!(
        api.reserve_body(OTHER_APP, "reserve-key", &body)
            .await
            .status,
        201
    );

    let (document, version) = ready(&prepared, &api, &pdf(700, 45)).await;
    let path = format!("/v1/documents/{document}/grant-settlements");
    let issue = json!({"versionId":version,"grantee":{"subject":READER.subject,"kind":"human"}});
    let closed = api
        .send_json(CITIZEN, Method::POST, &path, Some("grant-key"), &issue)
        .await;
    assert_eq!(closed.status, 200);
    assert_eq!(closed.json(), json!({"status":"closed"}));
    api.grant_with_key(
        CITIZEN,
        "grant-key",
        &document,
        &version,
        READER.subject,
        None,
    )
    .await
    .assert_problem(ProblemCode::IdempotencyExpired);
    let mut changed = issue;
    changed["grantee"]["subject"] = json!(STAFF.subject);
    api.send_json(CITIZEN, Method::POST, &path, Some("grant-key"), &changed)
        .await
        .assert_problem(ProblemCode::IdempotencyKeyReused);
    let grants: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(grants, 0);
    api.read(READER, &document)
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    let journal = deployment.audit_entries();
    assert!(journal
        .iter()
        .any(|entry| entry.to_string().contains("\"key-closed\"")));
}

/// Closed keys stay for ever, so one caller cannot write them without end. The
/// refusal leaves the key open and hides nothing that a key already did.
#[tokio::test]
async fn a_caller_that_closes_too_many_keys_waits_and_no_key_is_closed_by_the_refusal() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(512, 9);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        512,
        PDF,
    );
    let closed = json!({"status":"closed"});
    let settle = |caller: support::Principal, key: String| {
        let (api, body) = (&api, &body);
        async move {
            api.send_json(caller, Method::POST, SETTLE_RESERVATION, Some(&key), body)
                .await
        }
    };
    let made = api.reserve_body(APP, "made", &body).await;
    assert_eq!(made.status, 201);
    for number in 0..99 {
        let answer = settle(APP, format!("cancelled-{number}")).await;
        assert_eq!(answer.json(), closed, "{number}");
    }
    // Two closings that arrive together share the last place.
    let (one, other) = at_one_moment(
        &deployment,
        "LOCK TABLE documents_idempotency IN ACCESS EXCLUSIVE MODE",
        settle(APP, "last-place-one".to_owned()),
        settle(APP, "last-place-other".to_owned()),
    )
    .await;
    let mut answers = [one.status, other.status];
    answers.sort_unstable();
    assert_eq!(answers, [200, 429]);

    let refused = settle(APP, "refused".to_owned()).await;
    refused.assert_problem(ProblemCode::IdempotencyClosingLimitExceeded);
    assert_eq!(refused.headers.get("retry-after").unwrap(), "60");
    let rows: i64 = deployment
        .scalar("SELECT count(*) FROM documents_idempotency WHERE resource_id IS NULL")
        .await;
    assert_eq!(rows, 100);
    // The refused key still works, and other answers do not change.
    assert_eq!(api.reserve_body(APP, "refused", &body).await.status, 201);
    for key in ["made", "refused"] {
        let found = settle(APP, key.to_owned()).await;
        assert_eq!(found.json()["status"], "found", "{key}");
    }
    let again = settle(APP, "cancelled-0".to_owned()).await;
    assert_eq!(again.json(), closed);
    let neighbour = settle(OTHER_APP, "cancelled-0".to_owned()).await;
    assert_eq!(neighbour.json(), closed);

    deployment
        .execute("UPDATE documents_idempotency SET created_at = created_at - interval '1 minute'")
        .await;
    let later = settle(APP, "later".to_owned()).await;
    assert_eq!(later.json(), closed);
}

/// The first of a write and a closing of the same key wins, never both.
#[tokio::test]
async fn a_write_and_a_closing_of_one_key_agree_on_one_outcome() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(512, 9);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        512,
        PDF,
    );
    let mut made = 0;
    for round in 0..12 {
        let key = format!("race-{round}");
        let (written, settled) = tokio::join!(
            api.reserve_body(APP, &key, &body),
            api.send_json(APP, Method::POST, SETTLE_RESERVATION, Some(&key), &body)
        );
        assert_eq!(settled.status, 200);
        if written.status == 201 {
            made += 1;
            assert_eq!(settled.json()["status"], "found");
        } else {
            written.assert_problem(ProblemCode::IdempotencyExpired);
            assert_eq!(settled.json(), json!({"status":"closed"}));
        }
    }
    let documents: i64 = deployment
        .scalar("SELECT count(*) FROM documents_documents")
        .await;
    assert_eq!(documents, made);
}

/// Closing asks the key, its caller and the request. A policy that no longer
/// admits the request cannot keep a cancelled run open.
#[tokio::test]
async fn a_request_the_policy_does_not_admit_can_still_be_closed() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (_prepared, api) = start(&deployment, &verifier).await;
    let body = reservation_body(
        "withdrawn-policy",
        CITIZEN.subject,
        &sha256(b"content"),
        512,
        PDF,
    );
    api.reserve_body(APP, "reserve-key", &body)
        .await
        .assert_problem(ProblemCode::DocumentPolicyUnknown);
    let closed = api
        .send_json(
            APP,
            Method::POST,
            SETTLE_RESERVATION,
            Some("reserve-key"),
            &body,
        )
        .await;
    assert_eq!(closed.json(), json!({"status":"closed"}));
}

/// A stricter policy refuses the same request and its receipt. The caller can
/// still learn what its own key made, so a cancel finds the document.
#[tokio::test]
async fn a_document_made_under_an_earlier_policy_is_still_found_on_closing() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let content = pdf(4096, 8);
    let body = reservation_body(
        "citizen-delivery",
        CITIZEN.subject,
        &sha256(&content),
        4096,
        PDF,
    );
    let made = api.reserve_body(APP, "reserve-key", &body).await;
    assert_eq!(made.status, 201);
    drop(api);
    drop(prepared);

    let stricter = STARTER_PROJECT.replace(
        "maximumDocumentBytes: 16777216",
        "maximumDocumentBytes: 1024",
    );
    assert_ne!(stricter, STARTER_PROJECT);
    activate_successor(&deployment, &stricter).await;
    let (_prepared, api) = start(&deployment, &verifier).await;
    let look = "/v1/document-reservation-receipts";
    api.send_json(APP, Method::POST, look, Some("reserve-key"), &body)
        .await
        .assert_problem(ProblemCode::DocumentTooLarge);
    let settled = api
        .send_json(
            APP,
            Method::POST,
            SETTLE_RESERVATION,
            Some("reserve-key"),
            &body,
        )
        .await;
    assert_eq!(settled.status, 200);
    assert_eq!(settled.json()["status"], "found");
    let document = &made.json()["document"]["id"];
    assert!(document.is_string());
    assert_eq!(&settled.json()["value"]["document"]["id"], document);
}

/// A grant on its way and the closing of its key take one lock, as a
/// reservation does. No round may give access under a key that was closed.
#[tokio::test]
async fn a_grant_and_the_closing_of_its_key_agree_on_one_outcome() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(700, 45)).await;
    let settle = format!("/v1/documents/{document}/grant-settlements");
    let issue = json!({"versionId":version,"grantee":{"subject":READER.subject,"kind":"human"}});
    let mut given = 0;
    for round in 0..12 {
        let key = format!("race-{round}");
        let (granted, settled) = tokio::join!(
            api.grant_with_key(CITIZEN, &key, &document, &version, READER.subject, None),
            api.send_json(CITIZEN, Method::POST, &settle, Some(&key), &issue)
        );
        assert_eq!(settled.status, 200);
        if granted.status == 201 {
            given += 1;
            assert_eq!(
                settled.json(),
                json!({"status":"found","value":granted.json()})
            );
        } else {
            granted.assert_problem(ProblemCode::IdempotencyExpired);
            assert_eq!(settled.json(), json!({"status":"closed"}));
        }
    }
    let grants: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(grants, given);
}

/// A grant can name a person of another sign-in issuer. The same subject at
/// the caller's own issuer is somebody else and opens nothing.
#[tokio::test]
async fn a_grant_that_names_an_issuer_opens_for_that_issuer_alone() {
    let mut deployment = Deployment::with_project(
        DATABASE_STORAGE,
        DISABLED_VERIFIER,
        &support::two_portal_project(),
    )
    .await;
    deployment.accept_partner_issuer();
    deployment.migrate().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(700, 45)).await;
    let path = format!("/v1/documents/{document}/grants");
    let issue = |issuer: &str| {
        json!({"versionId":version,
            "grantee":{"issuer":issuer,"subject":READER.subject,"kind":"human"}})
    };
    let content = format!("/v1/documents/{document}/versions/{version}/content");
    let open = |bearer: String| {
        api.call(
            axum::http::Request::get(content.as_str())
                .header("authorization", format!("Bearer {bearer}"))
                .body(Body::empty())
                .unwrap(),
        )
    };
    let partner = support::token_with(READER, json!({"iss":support::PARTNER_ISSUER}));
    let namesake = support::token(support::NAMESAKE);
    let elsewhere = api
        .send_json(
            CITIZEN,
            Method::POST,
            &path,
            Some("grant-1"),
            &issue(support::PARTNER_ISSUER),
        )
        .await;
    assert_eq!(elsewhere.status, 201);
    assert_eq!(
        elsewhere.json()["grantee"]["issuer"],
        support::PARTNER_ISSUER
    );
    assert_eq!(open(partner.clone()).await.status, 200);
    open(namesake.clone())
        .await
        .assert_problem(ProblemCode::ResourceNotFound);
    let named = api
        .send_json(
            CITIZEN,
            Method::POST,
            &path,
            Some("grant-2"),
            &issue(support::TEST_ISSUER),
        )
        .await;
    assert_eq!(named.status, 201);
    assert_eq!(open(namesake).await.status, 200);
}

/// The issuer is compared as an access token states it, so one more slash is
/// another issuer. The refusal spends no key.
#[tokio::test]
async fn a_grant_to_an_issuer_nobody_signs_in_from_is_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = ready(&prepared, &api, &pdf(700, 46)).await;
    let path = format!("/v1/documents/{document}/grants");
    let issue = async |issuer: &str| {
        api.send_json(
            CITIZEN,
            Method::POST,
            &path,
            Some("grant-1"),
            &json!({"versionId":version,
                "grantee":{"issuer":issuer,"subject":READER.subject,"kind":"human"}}),
        )
        .await
    };
    for issuer in [
        support::PARTNER_ISSUER,
        &format!("{}/", support::TEST_ISSUER),
    ] {
        issue(issuer)
            .await
            .assert_problem(ProblemCode::DocumentGrantIssuerUnknown);
    }
    let grants: i64 = deployment
        .scalar("SELECT count(*) FROM documents_grants")
        .await;
    assert_eq!(grants, 0);
    assert_eq!(issue(support::TEST_ISSUER).await.status, 201);
}

// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL proofs for the fixed GovStack Write over the BReg pack: a
//! failed replay keeps exact response custody while journaling the canonical
//! Problem identity for every attempt, a redeploy never resends an
//! interrupted write, a completed Update replays ahead of its guard only to
//! the caller that earned it, a retry under a guard that no longer opens is
//! answered in flight while its first attempt runs, a bodyless Update does
//! not negotiate `Accept`, and an Update stays a flat merge patch whatever
//! its input schema admits.
#![cfg(feature = "postgres-test")]

#[allow(dead_code)]
#[path = "support/served/mod.rs"]
mod served_harness;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use registry_platform_httpsec::{response_trace_id, TraceId};
use registry_platform_oidc::call_context::{
    CallContextCall, CallContextFunction, CallContextService, CallContextSigner,
    CallContextSigningInput, TXN_TOKEN_HEADER,
};
use serde_json::{json, Value};
use served_harness::upstream::{Response, UpstreamDouble};
use served_harness::{Served, SECOND_CLIENT, SUBJECT};

const CREATE_PATH: &str = "/govstack/registries/v1/collections/contacts/records";
const INVALID_CONTENT: &str = "https://govstack.global/problems/digital-registries/invalid-content";

fn repository_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn post(served: &Served, token: &str, key: &str, traceparent: &str, body: &Value) -> RawResponse {
    post_with_headers(served, token, key, &[("traceparent", traceparent)], body)
}

fn post_with_headers(
    served: &Served,
    token: &str,
    key: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> RawResponse {
    let body = body.to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", served.port)).expect("connect to facade");
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("set facade timeout");
    let mut request = format!(
        "POST {CREATE_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nContent-Type: application/json\r\nIdempotency-Key: {key}\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(&body);
    stream.write_all(request.as_bytes()).expect("send write");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).expect("read facade reply");
    RawResponse::parse(bytes)
}

#[derive(Debug)]
struct RawResponse {
    status: u16,
    body: Vec<u8>,
    traceparent: String,
}

fn trace_id(traceparent: &str) -> TraceId {
    let mut headers = http::HeaderMap::new();
    headers.insert("traceparent", traceparent.parse().expect("trace header"));
    response_trace_id(&headers).expect("valid response traceparent")
}

impl RawResponse {
    fn trace_id(&self) -> TraceId {
        trace_id(&self.traceparent)
    }

    fn parse(bytes: Vec<u8>) -> Self {
        let head_end = bytes
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("facade reply has a header block");
        let head = std::str::from_utf8(&bytes[..head_end]).expect("facade headers are text");
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u16>().ok())
            .expect("facade status");
        let traceparent = head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(':'))
            .find_map(|(name, value)| {
                name.eq_ignore_ascii_case("traceparent")
                    .then(|| value.trim().to_owned())
            })
            .expect("facade response carries trace context");
        Self {
            status,
            body: bytes[head_end + 4..].to_vec(),
            traceparent,
        }
    }
}

#[tokio::test]
async fn govstack_exchange_created_records_the_response_trace() {
    let upstream = UpstreamDouble::start();
    upstream.respond_with(vec![batch_receipt("create", "1", "\"breg-1\"")]);
    let served = Served::start_with_pack_endpoint_and_credential(
        &upstream.url(""),
        &repository_path("products/adapter/examples/breg-govstack"),
        &repository_path("products/adapter/packs/breg-records/pack.yaml"),
        "registry",
        CREDENTIAL,
    )
    .await;
    let response = post_with_headers(
        &served,
        &served.token("records.write"),
        r#""generated-trace""#,
        &[],
        &json!({"data": {"name": "Ada", "email": "ada@example.test"}}),
    );
    assert_eq!(response.status, 201);
    let created = served.journal_details("exchangeCreated").await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["traceId"], response.trace_id().as_str());
    assert!(created[0].get("callContext").is_none());
    assert_eq!(
        served.journal_text().await.matches("\"traceId\"").count(),
        1
    );
}

fn service_call() -> CallContextSigningInput {
    CallContextSigningInput {
        call_id: uuid::Uuid::new_v4().simple().to_string(),
        audience: served_harness::AUDIENCE.to_owned(),
        call: CallContextCall::ServiceFunction {
            service: CallContextService::Machine {
                client: "synthetic-client".to_owned(),
                caller_role: None,
            },
            function: CallContextFunction {
                service: "portal".to_owned(),
                function: "create".to_owned(),
                declaration_digest: served_harness::digest_of(b"synthetic create"),
            },
            service_role: None,
        },
    }
}

async fn govstack_with_context(upstream: &UpstreamDouble) -> (Served, CallContextSigner) {
    let project = repository_path("products/adapter/examples/breg-govstack");
    let pack = repository_path("products/adapter/packs/breg-records/pack.yaml");
    Served::start_with_pack_and_call_context(
        &upstream.url(""),
        &project,
        Some(&pack),
        "registry",
        CREDENTIAL,
        None,
    )
    .await
}

#[tokio::test]
async fn govstack_capabilities_record_the_effective_trace_and_context_only_on_creation() {
    let upstream = UpstreamDouble::start();
    let (served, signer) = govstack_with_context(&upstream).await;
    let token = served.token("records.read");
    let input = service_call();
    let context = signer.sign(&input, &token, 60).await.expect("sign context");
    let request = |accept| {
        served.request(
            "GET",
            "/govstack/registries/v1/capabilities",
            Some(&token),
            &[
                ("accept", accept),
                ("traceparent", "invalid-trace"),
                ("tracestate", "vendor=private"),
                (TXN_TOKEN_HEADER, context.as_str()),
            ],
            b"",
        )
    };
    let (status, head, body) = request("application/json");
    assert_eq!(status, 200);
    let trace = trace_id(header(&head, "traceparent").expect("effective trace"));
    assert!(header(&head, "tracestate").is_none());
    assert!(body.get("traceId").is_none() && body.get("callContext").is_none());
    let created = served.journal_details("exchangeCreated").await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["traceId"], trace.as_str());
    assert!(created[0]["callContext"]["callId"] == input.call_id);

    assert_eq!(request("text/plain").0, 406);
    let refused = served.journal_details("callRefused").await;
    assert_eq!(refused.len(), 1);
    assert!(refused[0].get("callContext").is_none() && refused[0].get("traceId").is_none());
    let details = served.journal_text().await;
    assert_eq!(details.matches("\"traceId\"").count(), 1);
    assert_eq!(details.matches("\"callContext\"").count(), 1);
    for private in ["invalid-trace", "vendor=private", context.as_str(), &token] {
        assert!(!details.contains(private), "private data in journal");
    }
    assert_eq!(upstream.request_count(), 0);
}

#[tokio::test]
async fn generic_profile_rows_record_no_trace() {
    let upstream = UpstreamDouble::start();
    let (served, signer) = Served::start_with_call_context(&upstream.url(""), None).await;
    let token = served.token("records.read");
    let input = service_call();
    let context = signer.sign(&input, &token, 60).await.expect("sign context");
    let (status, head, body) = served.request(
        "GET",
        "/v1/records/person/EeBJ3Sn9uLg?undeclared=value",
        Some(&token),
        &[
            (
                "traceparent",
                "00-11111111111111111111111111111111-1111111111111111-01",
            ),
            (TXN_TOKEN_HEADER, context.as_str()),
        ],
        b"",
    );
    assert_eq!(status, 400);
    assert!(header(&head, "traceparent").is_none());
    assert!(body.get("traceId").is_none());
    let created = served.journal_details("exchangeCreated").await;
    assert_eq!(created.len(), 1);
    assert!(created[0]["callContext"]["callId"] == input.call_id);
    assert!(!served.journal_text().await.contains("\"traceId\""));
    assert_eq!(upstream.request_count(), 0);
}

#[tokio::test]
async fn govstack_replay_records_the_current_attempt_trace_and_keeps_the_original_body() {
    let upstream = UpstreamDouble::start();
    upstream.respond_with(vec![Response::json(
        422,
        &json!({"status": 422, "code": "action.refused"}).to_string(),
    )]);
    let (served, signer) = govstack_with_context(&upstream).await;
    let token = served.token("records.write");
    let key = r#""failed-create-audit""#;
    let body = json!({"data": {"name": "Ada", "email": "ada@example.test"}});

    let attempt = async |traceparent: &str| {
        let input = service_call();
        let context = signer.sign(&input, &token, 60).await.expect("sign context");
        let response = post_with_headers(
            &served,
            &token,
            key,
            &[
                ("traceparent", traceparent),
                (TXN_TOKEN_HEADER, context.as_str()),
            ],
            &body,
        );
        (response, input.call_id)
    };
    let (first, first_call) =
        attempt("00-11111111111111111111111111111111-1111111111111111-01").await;
    let (replay, replay_call) =
        attempt("00-22222222222222222222222222222222-2222222222222222-01").await;

    assert_eq!(first.status, 422);
    assert_eq!(replay.status, first.status);
    assert!(
        replay.body == first.body,
        "the stored Problem body replays exactly"
    );
    assert_ne!(
        replay.traceparent, first.traceparent,
        "each physical attempt keeps its effective trace header"
    );
    assert_eq!(
        upstream.request_count(),
        1,
        "replay performs no source send"
    );

    let first_trace = first.trace_id();
    let replay_trace = replay.trace_id();
    assert_eq!(first_trace.as_str(), "11111111111111111111111111111111");
    assert_eq!(replay_trace.as_str(), "22222222222222222222222222222222");
    let problem: Value = serde_json::from_slice(&replay.body).expect("stored Problem");
    assert_eq!(problem["traceId"], first_trace.as_str());

    let created = served.journal_details("exchangeCreated").await;
    assert_eq!(created.len(), 2);
    let details = served.journal_text().await;
    for (row, trace, call_id) in [
        (&created[0], first_trace, first_call),
        (&created[1], replay_trace, replay_call),
    ] {
        assert_eq!(row["traceId"], trace.as_str());
        assert!(row["callContext"]["callId"] == call_id);
        assert_eq!(details.matches(&call_id).count(), 1);
    }
    assert_eq!(details.matches("\"traceId\"").count(), 2);
    assert_eq!(details.matches("\"callContext\"").count(), 2);

    let failures = served.journal_details("exchangeFailed").await;
    assert_eq!(
        failures.len(),
        2,
        "the original and replay are both terminal attempts"
    );
    for failure in failures {
        assert_eq!(failure["problemCode"], INVALID_CONTENT);
        assert_eq!(failure["status"], 422);
    }
}

#[tokio::test]
async fn a_bare_idempotency_key_is_refused_with_a_hint_to_quote_it() {
    let upstream = UpstreamDouble::start();
    let project = repository_path("products/adapter/examples/breg-govstack");
    let pack = repository_path("products/adapter/packs/breg-records/pack.yaml");
    let served = Served::start_with_pack_endpoint_and_credential(
        &upstream.url(""),
        &project,
        &pack,
        "registry",
        CREDENTIAL,
    )
    .await;
    let token = served.token("records.write");
    let body = json!({"data": {"name": "Ada", "email": "ada@example.test"}});

    let refused = post(
        &served,
        &token,
        "8a6e0804-2bd0-4672-b79d-d97027f9071a",
        "00-33333333333333333333333333333333-3333333333333333-01",
        &body,
    );

    assert_eq!(
        refused.status,
        400,
        "{}",
        String::from_utf8_lossy(&refused.body)
    );
    let problem: Value = serde_json::from_slice(&refused.body).expect("problem body is JSON");
    let openapi: Value = serde_json::from_slice(
        &std::fs::read(project.join("generated/openapi.json")).expect("read GovStack OpenAPI"),
    )
    .expect("GovStack OpenAPI is JSON");
    let schema = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&openapi["components"]["schemas"]["Problem"])
        .expect("the GovStack Problem schema compiles");
    assert!(
        schema.is_valid(&problem),
        "the key refusal must satisfy the closed GovStack Problem schema: {problem}"
    );
    assert_eq!(problem["status"], refused.status);
    assert_eq!(problem["traceId"], refused.trace_id().as_str());
    let created = served.journal_details("exchangeCreated").await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["traceId"], refused.trace_id().as_str());
    let detail = problem["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("quoted") && !detail.contains("8a6e0804"),
        "the detail tells the caller to quote the key without echoing it: {problem}"
    );
    assert_eq!(upstream.request_count(), 0, "a refused key sends nothing");
}

const CREDENTIAL: &str =
    "      type: static-authorization\n      tokenRef: secret:env/TEST_UPSTREAM_PASSWORD\n";

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create the project copy");
    for entry in std::fs::read_dir(from).expect("read the project tree") {
        let entry = entry.expect("a project entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("entry type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).expect("copy a project file");
        }
    }
}

#[tokio::test]
async fn a_redeploy_activates_past_an_interrupted_write_and_never_resends_it() {
    let pack = repository_path("products/adapter/packs/breg-records/pack.yaml");
    let project = repository_path("products/adapter/examples/breg-govstack");
    let first_source = UpstreamDouble::start();
    first_source.respond_with(vec![Response::json(503, "{}")]);
    let first = Served::start_with_pack_endpoint_and_credential(
        &first_source.url(""),
        &project,
        &pack,
        "registry",
        CREDENTIAL,
    )
    .await;
    let token = first.token("records.write");
    let key = r#""interrupted-create""#;
    let body = json!({"data": {"name": "Ada", "email": "ada@example.test"}});
    let interrupted = post(
        &first,
        &token,
        key,
        "00-33333333333333333333333333333333-3333333333333333-01",
        &body,
    );
    // An ambiguous source failure leaves the single write resumable.
    assert_eq!(
        interrupted.status,
        409,
        "{}",
        String::from_utf8_lossy(&interrupted.body)
    );
    assert_eq!(first_source.request_count(), 1);
    let database = first.database.clone();
    drop(first);

    // A changed project is a changed artifact, and the changed endpoint
    // base is a changed source origin the artifact digest does not cover.
    let changed = tempfile::tempdir().expect("a project copy");
    copy_tree(&project, changed.path());
    let project_path = changed.path().join("project.yaml");
    let mut changed_project = std::fs::read_to_string(&project_path).expect("read the project");
    changed_project.push_str("# a redeployed artifact\n");
    std::fs::write(&project_path, changed_project).expect("write the changed project");
    let second_source = UpstreamDouble::start();
    second_source.respond_with(vec![Response::json(
        422,
        &json!({"status": 422, "code": "action.refused"}).to_string(),
    )]);
    let second = Served::start_with_pack_endpoint_credential_and_database(
        &second_source.url(""),
        changed.path(),
        &pack,
        "registry",
        CREDENTIAL,
        &database,
    )
    .await;
    let token = second.token("records.write");
    // The database is shared with the first instance, so count only the
    // conflicts this retry adds.
    let conflicts_before = conflict_failures(&second).await;

    let retry = post(
        &second,
        &token,
        key,
        "00-44444444444444444444444444444444-4444444444444444-01",
        &body,
    );
    assert_eq!(
        retry.status,
        409,
        "{}",
        String::from_utf8_lossy(&retry.body)
    );
    assert_eq!(
        second_source.request_count(),
        0,
        "a possibly sent write is never resent across a redeploy"
    );
    let fresh = post(
        &second,
        &token,
        r#""fresh-create""#,
        "00-55555555555555555555555555555555-5555555555555555-01",
        &body,
    );
    assert_eq!(
        fresh.status,
        422,
        "{}",
        String::from_utf8_lossy(&fresh.body)
    );
    assert_eq!(second_source.request_count(), 1);
    assert_eq!(
        conflict_failures(&second).await,
        conflicts_before + 1,
        "the retry's effect-unknown answer is journaled once"
    );
}

async fn conflict_failures(served: &Served) -> usize {
    served
        .journal_details("exchangeFailed")
        .await
        .iter()
        .filter(|failure| failure["class"] == "facade.conflict")
        .count()
}

const RECORD_ID: &str = "00000000-0000-4000-8000-000000000001";

/// One successful one-item BReg batch answer for `operation`.
fn batch_receipt(operation: &str, revision: &str, etag: &str) -> Response {
    Response::json(
        200,
        &json!({
            "snapshot": "breg1_00000000-0000-4000-8000-000000000001",
            "results": [{
                "operation": operation,
                "etag": etag,
                "record": {
                    "recordId": RECORD_ID,
                    "revisionId": revision,
                    "domainData": {"name": "Ada", "email": "ada@example.test", "jurisdiction": "zone-a"}
                }
            }]
        })
        .to_string(),
    )
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn record_path() -> String {
    format!("{CREATE_PATH}/{RECORD_ID}")
}

/// Create the synthetic contact and return its public ETag.
fn create_contact(served: &Served, token: &str, key: &str) -> String {
    let (status, head, body) = served.request(
        "POST",
        CREATE_PATH,
        Some(token),
        &[
            ("Content-Type", "application/json"),
            ("Idempotency-Key", key),
        ],
        json!({"data": {"name": "Ada", "email": "ada@example.test"}})
            .to_string()
            .as_bytes(),
    );
    assert_eq!(status, 201, "{body}\n{}", served.stderr_text());
    header(&head, "etag")
        .expect("a created record carries its ETag")
        .to_owned()
}

fn patch(
    served: &Served,
    token: &str,
    key: &str,
    if_match: &str,
    extra: &[(&str, &str)],
    data: &Value,
) -> (u16, String, Value) {
    let mut headers = vec![
        ("Content-Type", "application/merge-patch+json"),
        ("Idempotency-Key", key),
        ("If-Match", if_match),
    ];
    headers.extend_from_slice(extra);
    served.request(
        "PATCH",
        &record_path(),
        Some(token),
        &headers,
        json!({"data": data}).to_string().as_bytes(),
    )
}

#[tokio::test]
async fn a_completed_update_replays_after_its_validator_closure_changes() {
    let pack = repository_path("products/adapter/packs/breg-records/pack.yaml");
    let project = repository_path("products/adapter/examples/breg-govstack");
    let first_source = UpstreamDouble::start();
    first_source.respond_with(vec![
        batch_receipt("create", "1", "\"breg-1\""),
        batch_receipt("patch", "2", "\"breg-2\""),
    ]);
    let first = Served::start_with_pack_endpoint_and_credential(
        &first_source.url(""),
        &project,
        &pack,
        "registry",
        CREDENTIAL,
    )
    .await;
    let token = first.token("records.write");
    let created = create_contact(&first, &token, r#""closure-create""#);
    let key = r#""closure-update""#;
    let data = json!({"name": "Augusta Ada King"});
    let (status, head, body) = patch(&first, &token, key, &created, &[], &data);
    assert_eq!(status, 204, "{body}\n{}", first.stderr_text());
    let updated = header(&head, "etag")
        .expect("the update carries its new ETag")
        .to_owned();
    assert_eq!(first_source.request_count(), 2);
    let database = first.database.clone();
    drop(first);

    // The configured source origin is part of the validator closure, so the
    // redeployed facade can no longer open the guard the client sent.
    let second_source = UpstreamDouble::start();
    let second = Served::start_with_pack_endpoint_credential_and_database(
        &second_source.url(""),
        &project,
        &pack,
        "registry",
        CREDENTIAL,
        &database,
    )
    .await;
    let token = second.token("records.write");
    // The database is shared with the first instance, so count only the
    // rows the replay adds.
    let kinds_before = second.journal_kinds().await;

    let (status, head, body) = patch(&second, &token, key, &created, &[], &data);
    assert_eq!(
        status,
        204,
        "the completed Update replays before its guard is evaluated: {body}\n{}",
        second.stderr_text()
    );
    assert_eq!(header(&head, "etag"), Some(updated.as_str()));
    assert_eq!(second_source.request_count(), 0, "a replay sends nothing");
    let kinds_after = second.journal_kinds().await;
    for kind in ["exchangeCreated", "exchangeCompleted"] {
        assert_eq!(
            kind_count(&kinds_after, kind),
            kind_count(&kinds_before, kind) + 1,
            "the replay journals one {kind}: {kinds_after:?}"
        );
    }
    assert_eq!(
        kind_count(&kinds_after, "exchangeFailed"),
        kind_count(&kinds_before, "exchangeFailed"),
        "{kinds_after:?}"
    );

    // The stored answer belongs to the caller namespace that earned it: the
    // same key, body and guard from another client or subject finds nothing.
    let other_client = second.token_with(
        SUBJECT,
        "records.write",
        json!({"client_id": SECOND_CLIENT}),
    );
    let other_subject = second.token_for("synthetic-other-caller", "records.write");
    for (who, token) in [("client", &other_client), ("subject", &other_subject)] {
        let (status, _, problem) = patch(&second, token, key, &created, &[], &data);
        assert_eq!(
            status, 412,
            "another {who} gets no replay of this caller's answer: {problem}"
        );
        assert_eq!(
            problem["type"],
            "https://govstack.global/problems/digital-registries/precondition-failed"
        );
    }
    assert_eq!(second_source.request_count(), 0);

    let (status, _, problem) = patch(
        &second,
        &token,
        r#""closure-update-fresh""#,
        &created,
        &[],
        &data,
    );
    assert_eq!(status, 412, "{problem}");
    assert_eq!(
        problem["type"],
        "https://govstack.global/problems/digital-registries/precondition-failed"
    );
    let (status, _, problem) = patch(
        &second,
        &token,
        key,
        &created,
        &[],
        &json!({"name": "Changed"}),
    );
    assert_eq!(
        status, 412,
        "only an identical completed request replays ahead of its guard: {problem}"
    );
    assert_eq!(second_source.request_count(), 0);
}

fn kind_count(kinds: &[String], kind: &str) -> usize {
    kinds.iter().filter(|seen| *seen == kind).count()
}

const IN_FLIGHT: &str = "https://govstack.global/problems/digital-registries/idempotency-in-flight";

#[tokio::test]
async fn a_retry_under_a_stale_guard_is_answered_in_flight_while_its_update_runs() {
    let pack = repository_path("products/adapter/packs/breg-records/pack.yaml");
    let project = repository_path("products/adapter/examples/breg-govstack");
    let first_source = UpstreamDouble::start();
    first_source.respond_with(vec![
        batch_receipt("create", "1", "\"breg-1\""),
        batch_receipt("patch", "2", "\"breg-2\""),
    ]);
    let first = Served::start_with_pack_endpoint_and_credential(
        &first_source.url(""),
        &project,
        &pack,
        "registry",
        CREDENTIAL,
    )
    .await;
    let token = first.token("records.write");
    let created = create_contact(&first, &token, r#""in-flight-create""#);
    // A second instance on the same database with another source origin
    // cannot open the guard the first instance minted.
    let second_source = UpstreamDouble::start();
    let second = Served::start_with_pack_endpoint_credential_and_database(
        &second_source.url(""),
        &project,
        &pack,
        "registry",
        CREDENTIAL,
        &first.database,
    )
    .await;
    let second_token = second.token("records.write");
    let key = r#""in-flight-update""#;
    let data = json!({"name": "Augusta Ada King"});
    first_source.delay_answers(Duration::from_secs(4));

    std::thread::scope(|scope| {
        let running = scope.spawn(|| patch(&first, &token, key, &created, &[], &data));
        let started = std::time::Instant::now();
        while first_source.request_count() < 2 {
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "the first Update never reached its source"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let (status, head, problem) = patch(&second, &second_token, key, &created, &[], &data);
        assert_eq!(
            status,
            409,
            "the normal path's in-flight answer: {problem}\n{}",
            second.stderr_text()
        );
        assert_eq!(problem["type"], IN_FLIGHT, "{problem}");
        assert_eq!(header(&head, "retry-after"), Some("5"));

        let (status, _, body) = running.join().expect("the first Update");
        assert_eq!(status, 204, "{body}\n{}", first.stderr_text());
    });
    assert_eq!(
        second_source.request_count(),
        0,
        "the stale retry sends nothing"
    );
    let in_flight: Vec<_> = second
        .journal_details("exchangeFailed")
        .await
        .into_iter()
        .filter(|failure| failure["problemCode"] == IN_FLIGHT)
        .collect();
    assert_eq!(in_flight.len(), 1, "{in_flight:?}");
    assert_eq!(in_flight[0]["class"], "facade.conflict");
    assert_eq!(in_flight[0]["status"], 409);

    // Once the first attempt settles, the same retry replays its answer.
    let (status, _, body) = patch(&second, &second_token, key, &created, &[], &data);
    assert_eq!(status, 204, "{body}\n{}", second.stderr_text());
    assert_eq!(second_source.request_count(), 0);
}

#[tokio::test]
async fn a_stale_guard_whose_custody_cannot_be_read_is_journaled_as_internal() {
    let pack = repository_path("products/adapter/packs/breg-records/pack.yaml");
    let project = repository_path("products/adapter/examples/breg-govstack");
    let source = UpstreamDouble::start();
    let served = Served::start_with_pack_endpoint_and_credential(
        &source.url(""),
        &project,
        &pack,
        "registry",
        CREDENTIAL,
    )
    .await;
    let token = served.token("records.write");
    // A strong validator this deployment never sealed takes the stale-guard
    // path. The test role is a superuser, so the custody table is moved
    // aside rather than withdrawn to make the lookup fail.
    served
        .execute_sql("ALTER TABLE adapter_idempotency_entries RENAME TO unreadable_custody")
        .await;

    let (status, head, problem) = patch(
        &served,
        &token,
        r#""unreadable-custody""#,
        "\"never-sealed\"",
        &[],
        &json!({"name": "Ada"}),
    );
    served
        .execute_sql("ALTER TABLE unreadable_custody RENAME TO adapter_idempotency_entries")
        .await;

    assert_eq!(status, 500, "{problem}\n{}", served.stderr_text());
    let internal = "https://govstack.global/problems/digital-registries/internal-error";
    assert_eq!(problem["type"], internal, "{problem}");
    let trace = trace_id(header(&head, "traceparent").expect("effective trace"));
    assert_eq!(
        served.journal_details("exchangeCreated").await[0]["traceId"],
        trace.as_str()
    );
    let kinds = served.journal_kinds().await;
    assert_eq!(kind_count(&kinds, "exchangeCreated"), 1, "{kinds:?}");
    let failures = served.journal_details("exchangeFailed").await;
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["class"], "facade", "{failures:?}");
    assert_eq!(failures[0]["problemCode"], internal, "{failures:?}");
    assert_eq!(failures[0]["status"], 500, "{failures:?}");
    assert_eq!(source.request_count(), 0);
}

#[tokio::test]
async fn a_bodyless_update_does_not_negotiate_accept_but_create_still_does() {
    let pack = repository_path("products/adapter/packs/breg-records/pack.yaml");
    let project = repository_path("products/adapter/examples/breg-govstack");
    let source = UpstreamDouble::start();
    source.respond_with(vec![
        batch_receipt("create", "1", "\"breg-1\""),
        batch_receipt("patch", "2", "\"breg-2\""),
        batch_receipt("patch", "3", "\"breg-3\""),
    ]);
    let served = Served::start_with_pack_endpoint_and_credential(
        &source.url(""),
        &project,
        &pack,
        "registry",
        CREDENTIAL,
    )
    .await;
    let token = served.token("records.write");

    let (status, _, body) = served.request(
        "POST",
        CREATE_PATH,
        Some(&token),
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/problem+json"),
            ("Idempotency-Key", r#""accept-create-refused""#),
        ],
        json!({"data": {"name": "Ada", "email": "ada@example.test"}})
            .to_string()
            .as_bytes(),
    );
    assert_eq!(status, 406, "a Create receipt is JSON: {body}");
    assert_eq!(source.request_count(), 0);

    let created = create_contact(&served, &token, r#""accept-create""#);
    let (status, head, body) = patch(
        &served,
        &token,
        r#""accept-update-problem""#,
        &created,
        &[("Accept", "application/problem+json")],
        &json!({"name": "Augusta Ada King"}),
    );
    assert_eq!(status, 204, "{body}\n{}", served.stderr_text());
    let updated = header(&head, "etag").expect("new ETag").to_owned();

    let (status, _, body) = patch(
        &served,
        &token,
        r#""accept-update-other""#,
        &updated,
        &[("Accept", "text/html")],
        &json!({"name": "Ada King"}),
    );
    assert_eq!(status, 204, "an Update never fails on Accept alone: {body}");
    assert_eq!(source.request_count(), 3);
}

#[tokio::test]
async fn an_update_refuses_a_nested_object_member_even_when_its_schema_admits_one() {
    let pack = repository_path("products/adapter/packs/breg-records/pack.yaml");
    let original = repository_path("products/adapter/examples/breg-govstack");
    let changed = tempfile::tempdir().expect("a project copy");
    copy_tree(&original, changed.path());
    // Widen the Update input schema to admit an object member.
    let schema_path = changed.path().join("schemas/contact-update.schema.json");
    let old_schema = std::fs::read(&schema_path).expect("read the update schema");
    let mut schema: Value = serde_json::from_slice(&old_schema).expect("schema JSON");
    schema["properties"]["address"] = json!({
        "type": "object", "additionalProperties": false,
        "properties": {"city": {"type": "string"}}
    });
    let new_schema = serde_json::to_vec_pretty(&schema).expect("schema bytes");
    std::fs::write(&schema_path, &new_schema).expect("write the widened schema");
    let project_path = changed.path().join("project.yaml");
    let project_text = std::fs::read_to_string(&project_path).expect("read the project");
    let old_pin = served_harness::digest_of(&old_schema);
    assert!(
        project_text.contains(&old_pin),
        "the project pins the schema"
    );
    std::fs::write(
        &project_path,
        project_text.replace(&old_pin, &served_harness::digest_of(&new_schema)),
    )
    .expect("re-pin the widened schema");

    let source = UpstreamDouble::start();
    source.respond_with(vec![batch_receipt("create", "1", "\"breg-1\"")]);
    let served = Served::start_with_pack_endpoint_and_credential(
        &source.url(""),
        changed.path(),
        &pack,
        "registry",
        CREDENTIAL,
    )
    .await;
    let token = served.token("records.write");
    let created = create_contact(&served, &token, r#""nested-create""#);

    let (status, _, problem) = patch(
        &served,
        &token,
        r#""nested-update""#,
        &created,
        &[],
        &json!({"name": "Ada", "address": {"city": "London"}}),
    );
    assert_eq!(status, 422, "{problem}\n{}", served.stderr_text());
    assert_eq!(problem["type"], INVALID_CONTENT);
    assert_eq!(
        problem["errors"][0]["pointer"], "/data/address",
        "{problem}"
    );
    assert_eq!(
        problem["errors"].as_array().map(Vec::len),
        Some(1),
        "{problem}"
    );
    assert_eq!(
        source.request_count(),
        1,
        "the refused Update sends nothing"
    );
}

#[tokio::test]
async fn govstack_contract_pin_mismatch_returns_a_traced_problem() {
    use registry_adapter::engine::effective_contract::{
        PIN_HEADER, PIN_PROBLEM_CODE, WELL_KNOWN_PATH,
    };

    let upstream = UpstreamDouble::start();
    let (served, signer) = govstack_with_context(&upstream).await;
    let token = served.token("records.write");
    let (status, _, contract) = served.get(WELL_KNOWN_PATH, Some(&token));
    assert_eq!(status, 200);
    let schema = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&contract["contract"]["protocolProblems"]["schema"])
        .expect("the effective contract protocol problem schema compiles");

    // Create has no If-Match guard, so only the contract pin can produce a 412.
    let wrong_pin = served_harness::digest_of(b"another effective contract");
    let context = signer
        .sign(&service_call(), &token, 60)
        .await
        .expect("sign context");
    let (status, head, problem) = served.request(
        "POST",
        CREATE_PATH,
        Some(&token),
        &[
            ("Accept", "application/json"),
            ("Content-Type", "application/json"),
            ("Idempotency-Key", r#""contract-pin-mismatch""#),
            (PIN_HEADER, &wrong_pin),
            (TXN_TOKEN_HEADER, context.as_str()),
        ],
        json!({"data": {"name": "Ada", "email": "ada@example.test"}})
            .to_string()
            .as_bytes(),
    );
    assert_eq!(status, 412);
    assert_eq!(upstream.request_count(), 0);
    trace_id(header(&head, "traceparent").expect("effective trace"));
    assert!(
        schema.is_valid(&problem),
        "the pin refusal must satisfy the effective contract protocol problem schema: {problem}"
    );
    assert_eq!(problem["status"], status);
    assert_eq!(problem["code"], PIN_PROBLEM_CODE);
    assert_eq!(
        problem["requestId"],
        header(&head, "x-registry-request-id").expect("request id")
    );

    let refused = served.journal_details("callRefused").await;
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0]["code"], PIN_PROBLEM_CODE);
    assert_eq!(refused[0]["status"], status);
    assert!(refused[0].get("callContext").is_none());
}

// SPDX-License-Identifier: Apache-2.0

//! The operator commands of the built `documentsctl` binary over HTTP,
//! against a scripted Document Store stand-in: the request each command
//! sends through the Rust client, the report it writes, the exit class of
//! each refusal, the idempotency key it generates and prints, and the
//! choice between the database and the HTTP mode.

use std::collections::VecDeque;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

const TOKEN: &str = "operator-access-token-not-a-secret-7c1e";
const TRACE_ID: &str = "0af7651916cd43dd8448eb211c80319c";
const TRACEPARENT: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
const PREFIX: &str = "/store";
const VERSION_ID: &str = "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
const DOCUMENT_ID: &str = "6f1c2a51-6d3e-4b7a-9c10-2e5f7a8b9c0d";
const EVENT_ID: &str = "1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
const DELIVERY_ID: &str = "document-ready";
const REASON_CODE: &str = "dependency-restored";
const OPERATOR_REFERENCE: &str = "OPS-1042";

#[derive(Clone, Debug)]
struct Captured {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
}

/// One scripted answer: a status, a content type, a body, and whether the
/// answer declares the development posture.
#[derive(Clone)]
struct Answer {
    status: StatusCode,
    content_type: &'static str,
    body: String,
    development: bool,
}

impl Answer {
    fn json(body: Value) -> Self {
        Self {
            status: StatusCode::OK,
            content_type: "application/json",
            body: body.to_string(),
            development: false,
        }
    }

    /// The exact problem the runtime renders for `code`.
    fn problem(status: u16, code: &str, title: &str, detail: &str) -> Self {
        Self {
            status: StatusCode::from_u16(status).unwrap(),
            content_type: "application/problem+json",
            body: json!({
                "type": format!("https://id.registrystack.org/problems/registry-documents/{}", code.replacen('.', "/", 1)),
                "title": title,
                "status": status,
                "detail": detail,
                "code": code,
                "traceId": TRACE_ID,
            })
            .to_string(),
            development: false,
        }
    }
}

#[derive(Clone, Default)]
struct Script {
    seen: Arc<Mutex<Vec<Captured>>>,
    answers: Arc<Mutex<VecDeque<Answer>>>,
}

async fn answer(
    State(script): State<Script>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    script.seen.lock().unwrap().push(Captured {
        method,
        uri,
        headers,
        body,
    });
    let Some(next) = script.answers.lock().unwrap().pop_front() else {
        return StatusCode::IM_A_TEAPOT.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert("content-type", HeaderValue::from_static(next.content_type));
    headers.insert("traceparent", HeaderValue::from_static(TRACEPARENT));
    if next.development {
        headers.insert("registry-posture", HeaderValue::from_static("development"));
    }
    (next.status, headers, next.body).into_response()
}

/// A stand-in serving `answers` in order, and a scratch directory holding
/// the operator's token file.
struct StandIn {
    url: String,
    script: Script,
    server: tokio::task::JoinHandle<()>,
    directory: tempfile::TempDir,
}

impl StandIn {
    async fn new(answers: Vec<Answer>) -> Self {
        let script = Script {
            seen: Arc::default(),
            answers: Arc::new(Mutex::new(answers.into())),
        };
        let app = axum::Router::new()
            .fallback(answer)
            .with_state(script.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
        let token = directory.path().join("token");
        std::fs::write(&token, format!("{TOKEN}\n")).unwrap();
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            url: format!("http://{address}{PREFIX}/"),
            script,
            server,
            directory,
        }
    }

    fn token_file(&self) -> String {
        self.directory.path().join("token").display().to_string()
    }

    /// The connection options every HTTP command takes.
    fn connection(&self) -> Vec<String> {
        vec![
            "--url".to_owned(),
            self.url.clone(),
            "--token-file".to_owned(),
            self.token_file(),
        ]
    }

    fn seen(&self) -> Vec<Captured> {
        self.script.seen.lock().unwrap().clone()
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Run the built binary with `arguments` off the async runtime, and return
/// its exit code, standard output, and standard error.
async fn run(arguments: Vec<String>) -> (i32, String, String) {
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_documentsctl"))
            .args(&arguments)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let (stdout, stderr) = (
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    );
    assert!(
        !stdout.contains(TOKEN) && !stderr.contains(TOKEN),
        "the token is never printed"
    );
    (output.status.code().unwrap(), stdout, stderr)
}

/// Run `command` with `--format json` and the stand-in's connection, and
/// return the exit code and the report.
async fn json_report(stand_in: &StandIn, command: &[&str]) -> (i32, Value) {
    let mut arguments = vec!["--format".to_owned(), "json".to_owned()];
    arguments.extend(command.iter().map(|argument| (*argument).to_owned()));
    arguments.extend(stand_in.connection());
    let (code, stdout, stderr) = run(arguments).await;
    assert!(stderr.is_empty(), "{stderr}");
    (code, serde_json::from_str(&stdout).unwrap())
}

fn job(state: &str, generation: u64) -> Value {
    let mut job = json!({
        "versionId": VERSION_ID,
        "documentId": DOCUMENT_ID,
        "policyId": "citizen-delivery",
        "state": state,
        "generation": generation,
        "attempt": 8,
        "updatedAt": "2026-12-09T08:10:00Z",
    });
    if state == "dead-lettered" {
        job["failureClass"] = "attempts-exhausted".into();
        job["deadLetteredAt"] = "2026-12-09T08:10:00Z".into();
    }
    job
}

fn delivery(state: &str) -> Value {
    json!({
        "eventId": EVENT_ID,
        "deliveryId": DELIVERY_ID,
        "hookId": DELIVERY_ID,
        "trigger": "document-version.ready",
        "destinationId": "owning-system-events",
        "policyId": "citizen-delivery",
        "state": state,
        "generation": 1,
        "attempt": 2,
        "createdAt": "2026-12-09T08:05:00Z",
        "updatedAt": "2026-12-09T08:10:00Z",
    })
}

fn assert_bearer(sent: &Captured) {
    assert_eq!(sent.headers["authorization"], format!("Bearer {TOKEN}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_over_http_reads_one_filtered_page_and_reports_its_cursor() {
    let stand_in = StandIn::new(vec![Answer::json(
        json!({"items": [job("dead-lettered", 2)], "nextCursor": "next-1"}),
    )])
    .await;
    let (code, report) = json_report(
        &stand_in,
        &[
            "verification",
            "list",
            "--state",
            "dead-lettered",
            "--limit",
            "25",
            "--cursor",
            "opaque-cursor",
        ],
    )
    .await;
    assert_eq!(code, 0, "{report:#}");
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "verification list");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["kind"], "DocumentsCtlReport");
    assert_eq!(report["items"], json!([job("dead-lettered", 2)]));
    assert_eq!(report["nextCursor"], "next-1");
    assert_eq!(report["traceId"], TRACE_ID);
    assert!(
        !report.to_string().contains(&stand_in.url),
        "the service URL is not repeated"
    );
    let sent = stand_in.seen();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].method, Method::GET);
    assert_eq!(
        sent[0].uri.path(),
        format!("{PREFIX}/v1/operator/verification-jobs")
    );
    assert_eq!(
        sent[0].uri.query(),
        Some("cursor=opaque-cursor&limit=25&state=dead-lettered")
    );
    assert_bearer(&sent[0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn show_reads_one_item_of_each_family() {
    let stand_in = StandIn::new(vec![
        Answer::json(job("pending", 3)),
        Answer::json(job("dead-lettered", 1)),
        Answer::json(delivery("expired")),
    ])
    .await;
    for (command, expected) in [
        (
            vec!["verification", "show", "--version-id", VERSION_ID],
            job("pending", 3),
        ),
        (
            vec!["erasure", "show", "--version-id", VERSION_ID],
            job("dead-lettered", 1),
        ),
        (
            vec![
                "hook",
                "show",
                "--event-id",
                EVENT_ID,
                "--delivery-id",
                DELIVERY_ID,
            ],
            delivery("expired"),
        ),
    ] {
        let (code, report) = json_report(&stand_in, &command).await;
        assert_eq!(code, 0, "{report:#}");
        assert_eq!(report["command"], command[..2].join(" "));
        assert_eq!(report["item"], expected);
    }
    let paths = stand_in
        .seen()
        .iter()
        .map(|sent| sent.uri.path().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            format!("{PREFIX}/v1/operator/verification-jobs/{VERSION_ID}"),
            format!("{PREFIX}/v1/operator/erasure-jobs/{VERSION_ID}"),
            format!("{PREFIX}/v1/operator/hook-deliveries/{EVENT_ID}/{DELIVERY_ID}"),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_action_without_a_key_generates_one_and_reports_it_for_a_retry() {
    let stand_in = StandIn::new(vec![Answer::json(job("expired", 3))]).await;
    let (code, report) = json_report(
        &stand_in,
        &[
            "verification",
            "discard",
            "--version-id",
            VERSION_ID,
            "--expected-generation",
            "2",
            "--reason-code",
            REASON_CODE,
            "--operator-reference",
            OPERATOR_REFERENCE,
        ],
    )
    .await;
    assert_eq!(code, 0, "{report:#}");
    assert_eq!(report["command"], "verification discard");
    assert_eq!(report["action"], "discard");
    assert_eq!(report["item"], job("expired", 3));
    assert_eq!(report["idempotencyKeyGenerated"], true);
    let key = report["idempotencyKey"].as_str().unwrap();
    assert!(uuid::Uuid::parse_str(key).is_ok(), "{key}");

    let sent = &stand_in.seen()[0];
    assert_eq!(sent.method, Method::POST);
    assert_eq!(
        sent.uri.path(),
        format!("{PREFIX}/v1/operator/verification-jobs/{VERSION_ID}/discard")
    );
    assert_bearer(sent);
    assert_eq!(sent.headers["idempotency-key"], key);
    assert_eq!(
        serde_json::from_slice::<Value>(&sent.body).unwrap(),
        json!({"expectedGeneration": 2, "reasonCode": REASON_CODE, "operatorReference": OPERATOR_REFERENCE})
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_given_key_is_sent_and_each_family_acts_on_its_own_route() {
    let stand_in = StandIn::new(vec![
        Answer::json(job("pending", 2)),
        Answer::json(job("pending", 2)),
        Answer::json(delivery("pending")),
        Answer::json(delivery("expired")),
    ])
    .await;
    let key = "retry-2026-12-09-0001";
    let item = ["--version-id", VERSION_ID];
    let delivery_item = ["--event-id", EVENT_ID, "--delivery-id", DELIVERY_ID];
    for (family, action, item) in [
        ("verification", "replay", &item[..]),
        ("erasure", "replay", &item[..]),
        ("hook", "replay", &delivery_item[..]),
        ("hook", "discard", &delivery_item[..]),
    ] {
        let mut command = vec![family, action];
        command.extend_from_slice(item);
        command.extend([
            "--expected-generation",
            "1",
            "--reason-code",
            REASON_CODE,
            "--operator-reference",
            OPERATOR_REFERENCE,
            "--idempotency-key",
            key,
        ]);
        let (code, report) = json_report(&stand_in, &command).await;
        assert_eq!(code, 0, "{command:?}: {report:#}");
        assert_eq!(report["idempotencyKey"], key);
        assert_eq!(report["idempotencyKeyGenerated"], false);
    }
    let sent = stand_in.seen();
    let routes = sent
        .iter()
        .map(|sent| (sent.method.clone(), sent.uri.path().to_owned()))
        .collect::<Vec<_>>();
    assert_eq!(
        routes,
        [
            (
                Method::POST,
                format!("{PREFIX}/v1/operator/verification-jobs/{VERSION_ID}/replay")
            ),
            (
                Method::POST,
                format!("{PREFIX}/v1/operator/erasure-jobs/{VERSION_ID}/replay")
            ),
            (
                Method::POST,
                format!("{PREFIX}/v1/operator/hook-deliveries/{EVENT_ID}/{DELIVERY_ID}/replay")
            ),
            (
                Method::POST,
                format!("{PREFIX}/v1/operator/hook-deliveries/{EVENT_ID}/{DELIVERY_ID}/discard")
            ),
        ]
    );
    assert!(sent
        .iter()
        .all(|sent| sent.headers["idempotency-key"] == key));
}

fn mismatch(current: u64) -> Answer {
    let mut answer = Answer::problem(
        409,
        "operator.generation-mismatch",
        "Generation mismatch",
        "The item is no longer at the generation the request names. Read the item, then act on its currentGeneration if it still needs it.",
    );
    let mut body: Value = serde_json::from_str(&answer.body).unwrap();
    body["currentGeneration"] = current.into();
    answer.body = body.to_string();
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stale_generation_is_a_domain_refusal_naming_the_current_one_and_the_key() {
    let stand_in = StandIn::new(vec![mismatch(4)]).await;
    let (code, report) = json_report(
        &stand_in,
        &[
            "verification",
            "replay",
            "--version-id",
            VERSION_ID,
            "--expected-generation",
            "3",
            "--reason-code",
            REASON_CODE,
            "--operator-reference",
            OPERATOR_REFERENCE,
        ],
    )
    .await;
    assert_eq!(code, 1, "{report:#}");
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["currentGeneration"], 4);
    assert!(report["idempotencyKey"].is_string(), "{report:#}");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "operator.generation-mismatch");
    assert!(
        diagnostic["message"]
            .as_str()
            .unwrap()
            .contains("generation 4"),
        "{diagnostic:#}"
    );
    assert!(diagnostic["suggestedAction"].is_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_erasure_discard_is_refused_and_named_as_such() {
    let stand_in = StandIn::new(vec![Answer::problem(
        409,
        "operator.erasure-discard-refused",
        "Erasure discard refused",
        "An owed erasure is never abandoned, so an erasure job cannot be discarded. Replay the job once the storage answers, or pause erasure while it does not.",
    )])
    .await;
    let (code, report) = json_report(
        &stand_in,
        &[
            "erasure",
            "discard",
            "--version-id",
            VERSION_ID,
            "--expected-generation",
            "1",
            "--reason-code",
            REASON_CODE,
            "--operator-reference",
            OPERATOR_REFERENCE,
        ],
    )
    .await;
    assert_eq!(code, 1, "{report:#}");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "operator.erasure-discard-refused"
    );
    assert!(report.get("currentGeneration").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_outcome_is_an_operational_failure_that_names_the_key_to_retry_with() {
    let stand_in = StandIn::new(vec![Answer::problem(
        503,
        "service.unavailable",
        "Service unavailable",
        "The service cannot answer right now. Retry later.",
    )])
    .await;
    let (code, report) = json_report(
        &stand_in,
        &[
            "hook",
            "discard",
            "--event-id",
            EVENT_ID,
            "--delivery-id",
            DELIVERY_ID,
            "--expected-generation",
            "1",
            "--reason-code",
            REASON_CODE,
            "--operator-reference",
            OPERATOR_REFERENCE,
        ],
    )
    .await;
    assert_eq!(code, 3, "{report:#}");
    assert_eq!(report["status"], "operational-failure");
    assert_eq!(report["outcomeUnknown"], true);
    let key = report["idempotencyKey"].as_str().unwrap();
    let action = report["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap();
    assert!(
        action.contains(&format!("--idempotency-key {key}")),
        "{action}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_development_service_is_refused_unless_the_posture_declares_it() {
    let development = || Answer {
        development: true,
        ..Answer::json(json!({"items": []}))
    };
    let stand_in = StandIn::new(vec![development(), development()]).await;
    let (code, report) = json_report(&stand_in, &["hook", "list"]).await;
    assert_eq!(code, 1, "{report:#}");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "documentsctl.service.development-peer"
    );
    let (code, report) =
        json_report(&stand_in, &["hook", "list", "--posture", "development"]).await;
    assert_eq!(code, 0, "{report:#}");
    assert_eq!(report["items"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn human_output_prints_each_item_and_the_key_to_retry_with() {
    let stand_in = StandIn::new(vec![
        Answer::json(json!({"items": [job("dead-lettered", 2)], "nextCursor": "next-1"})),
        Answer::json(job("pending", 3)),
    ])
    .await;
    let mut list = vec!["verification".to_owned(), "list".to_owned()];
    list.extend(stand_in.connection());
    let (code, stdout, stderr) = run(list).await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        stdout,
        format!(
            "{VERSION_ID}  dead-lettered  generation 2  attempt 8  dead-lettered 2026-12-09T08:10:00Z\nnext page: --cursor next-1\n"
        )
    );
    let mut replay = [
        "erasure",
        "replay",
        "--version-id",
        VERSION_ID,
        "--expected-generation",
        "2",
        "--reason-code",
        REASON_CODE,
        "--operator-reference",
        OPERATOR_REFERENCE,
        "--idempotency-key",
        "retry-0001",
    ]
    .map(str::to_owned)
    .to_vec();
    replay.extend(stand_in.connection());
    let (code, stdout, stderr) = run(replay).await;
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        stdout,
        format!("replayed: {VERSION_ID} is pending at generation 3\nidempotency key: retry-0001\n")
    );
}

/// The usage refusals of the mode choice: exactly one of the database and
/// the HTTP mode, and the HTTP options only with `--url`.
#[tokio::test(flavor = "multi_thread")]
async fn a_command_takes_exactly_one_mode_and_each_option_only_in_its_mode() {
    let stand_in = StandIn::new(vec![]).await;
    let runtime = stand_in.directory.path().join("runtime.yaml");
    let runtime = runtime.display().to_string();
    let token = stand_in.token_file();
    let url = stand_in.url.clone();
    let item = ["--version-id", VERSION_ID, "--expected-generation", "1"];
    let refused: Vec<Vec<&str>> = vec![
        // Both modes, and neither.
        vec![
            "verification",
            "list",
            "--runtime-config",
            &runtime,
            "--url",
            &url,
            "--token-file",
            &token,
        ],
        vec!["erasure", "list"],
        // An HTTP option in the database mode.
        vec![
            "verification",
            "list",
            "--runtime-config",
            &runtime,
            "--state",
            "pending",
        ],
        vec![
            "erasure",
            "list",
            "--runtime-config",
            &runtime,
            "--cursor",
            "c",
        ],
        // A database replay names its reason code too.
        [
            &["verification", "replay", "--runtime-config", &runtime][..],
            &item,
        ]
        .concat(),
        [
            &[
                "erasure",
                "replay",
                "--runtime-config",
                &runtime,
                "--idempotency-key",
                "k",
            ][..],
            &item,
        ]
        .concat(),
        // The HTTP mode without its token or reason, or past its page size.
        vec!["verification", "list", "--url", &url],
        [
            &[
                "verification",
                "replay",
                "--url",
                &url,
                "--token-file",
                &token,
            ][..],
            &item,
        ]
        .concat(),
        vec![
            "hook",
            "list",
            "--url",
            &url,
            "--token-file",
            &token,
            "--limit",
            "101",
        ],
        // HTTP-only commands need the HTTP mode.
        vec!["hook", "list", "--runtime-config", &runtime],
        vec!["verification", "show", "--version-id", VERSION_ID],
        // Values the service would refuse, refused before any request.
        [
            &[
                "verification",
                "discard",
                "--url",
                &url,
                "--token-file",
                &token,
                "--reason-code",
                "because",
            ][..],
            &item,
        ]
        .concat(),
        // The codes other and incident name an operator reference.
        [
            &[
                "verification",
                "discard",
                "--url",
                &url,
                "--token-file",
                &token,
                "--reason-code",
                "other",
            ][..],
            &item,
        ]
        .concat(),
        [
            &[
                "verification",
                "discard",
                "--url",
                &url,
                "--token-file",
                &token,
                "--reason-code",
                "incident",
            ][..],
            &item,
        ]
        .concat(),
        // An operator reference is an identifier, never a sentence.
        [
            &[
                "verification",
                "discard",
                "--url",
                &url,
                "--token-file",
                &token,
                "--reason-code",
                "other",
                "--operator-reference",
                "Jane Doe called",
            ][..],
            &item,
        ]
        .concat(),
        // The free-text reason is gone.
        [
            &[
                "verification",
                "discard",
                "--url",
                &url,
                "--token-file",
                &token,
                "--reason-code",
                REASON_CODE,
                "--reason",
                "the verifier answers again",
            ][..],
            &item,
        ]
        .concat(),
        [&[
            "hook",
            "discard",
            "--url",
            &url,
            "--token-file",
            &token,
            "--reason-code",
            REASON_CODE,
            "--operator-reference",
            OPERATOR_REFERENCE,
            "--idempotency-key",
            "has space",
            "--expected-generation",
            "1",
            "--event-id",
            EVENT_ID,
            "--delivery-id",
            "Not-A-Hook",
        ][..]]
        .concat(),
    ];
    for command in refused {
        let mut arguments = vec!["--format".to_owned(), "json".to_owned()];
        arguments.extend(command.iter().map(|argument| (*argument).to_owned()));
        let (code, stdout, stderr) = run(arguments).await;
        assert_eq!(code, 2, "{command:?}: {stdout}{stderr}");
        let report: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(report["status"], "usage-error", "{command:?}");
        assert!(
            !stdout.contains("Jane") && !stderr.contains("Jane"),
            "{stdout}{stderr}"
        );
    }
    assert!(
        stand_in.seen().is_empty(),
        "no refused command reached the service"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreadable_token_file_is_an_operational_failure_before_any_request() {
    let stand_in = StandIn::new(vec![]).await;
    let missing: PathBuf = stand_in.directory.path().join("missing-token");
    let mut arguments = vec![
        "--format",
        "json",
        "hook",
        "list",
        "--url",
        &stand_in.url,
        "--token-file",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    arguments.push(missing.display().to_string());
    let (code, stdout, _) = run(arguments).await;
    assert_eq!(code, 3, "{stdout}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"],
        "documentsctl.token.unreadable"
    );
    assert!(stand_in.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_help_names_what_a_discard_does_and_that_an_erasure_discard_is_refused() {
    let help = |command: &'static [&'static str]| async move {
        let mut arguments = command
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>();
        arguments.push("--help".to_owned());
        let (code, stdout, _) = run(arguments).await;
        assert_eq!(code, 0);
        stdout
    };
    let discard = help(&["verification", "discard"]).await;
    assert!(discard.contains("never"), "{discard}");
    let refused = help(&["erasure", "discard"]).await;
    assert!(refused.contains("refused"), "{refused}");
    let replay = help(&["verification", "replay"]).await;
    assert!(replay.contains("--idempotency-key"), "{replay}");
    assert!(replay.contains("retry"), "{replay}");
    // Every action lists each reason code and takes an operator reference,
    // never a free-text reason.
    for command in [
        &["verification", "replay"][..],
        &["verification", "discard"],
        &["erasure", "replay"],
        &["hook", "replay"],
        &["hook", "discard"],
    ] {
        let text = help(command).await;
        for code in registry_documents_core::OperatorReasonCode::ALL {
            assert!(text.contains(code.as_str()), "{command:?} {code}: {text}");
        }
        assert!(text.contains("--operator-reference <REFERENCE>"), "{text}");
        assert!(!text.contains("--reason <"), "{text}");
    }
}

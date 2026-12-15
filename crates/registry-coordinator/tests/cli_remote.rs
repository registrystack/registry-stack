// SPDX-License-Identifier: Apache-2.0
//! Public remote CLI reports distinguish receiver outages from domain refusals.
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};
use wiremock::{
    matchers::{body_json, header, method, path},
    Mock, MockServer, ResponseTemplate,
};

// A syntactically valid compact token for the loopback response fixture only.
const TOKEN: &str = "e30.e30.AQ";
const KEY: &str = "original-admission-key";

async fn start(server: &MockServer, root: &Path) -> std::process::Output {
    start_as(server, root, &["--format", "json"]).await
}

async fn start_as(server: &MockServer, root: &Path, format: &[&str]) -> std::process::Output {
    let token = root.join("token");
    let key = root.join("key");
    let input = root.join("input.json");
    fs::write(&token, TOKEN).unwrap();
    fs::write(&key, KEY).unwrap();
    fs::write(&input, r#"{"applicationId":"synthetic"}"#).unwrap();
    let origin = server.uri();
    let format = format
        .iter()
        .map(|argument| argument.to_string())
        .collect::<Vec<_>>();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(format)
            .args([
                "start",
                "--workflow",
                "follow-up",
                "--workflow-revision",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                "--input",
            ])
            .arg(input)
            .arg("--key-file")
            .arg(key)
            .args(["--url", &origin, "--token-file"])
            .arg(token)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

async fn production_probe(server: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/v1/doctor"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(server)
        .await;
}

async fn receiver(server: &MockServer, response: ResponseTemplate) {
    production_probe(server).await;
    Mock::given(method("POST"))
        .and(path("/v1/runs"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .and(header("idempotency-key", KEY))
        .and(body_json(json!({
            "workflow":"follow-up","workflowRevision":"sha256:0000000000000000000000000000000000000000000000000000000000000000", "input":{"applicationId":"synthetic"}
        })))
        .respond_with(response)
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
async fn list_reaches_the_configured_origin_in_a_proxy_environment() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let token = root.path().join("token");
    fs::write(&token, TOKEN).unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"runs":[]})))
        .expect(1)
        .mount(&server)
        .await;
    let origin = server.uri();
    let output = tokio::task::spawn_blocking(move || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
        for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
            command.env(name, "http://127.0.0.1:0");
        }
        command
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .args(["--format", "json", "list", "--url", &origin, "--token-file"])
            .arg(token)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["runs"], json!([]));
}

#[tokio::test]
async fn list_forwards_the_opaque_cursor_and_state_and_attention_filters() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let token = root.path().join("token");
    fs::write(&token, TOKEN).unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"runs":[]})))
        .expect(2)
        .mount(&server)
        .await;
    for attention in ["true", "false"] {
        let origin = server.uri();
        let token = token.clone();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
                .args([
                    "--format",
                    "json",
                    "list",
                    "--limit",
                    "1",
                    "--cursor",
                    "opaque_cursor",
                    "--state",
                    "attention",
                    "--attention",
                    attention,
                    "--url",
                    &origin,
                    "--token-file",
                ])
                .arg(token)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    let requests = server.received_requests().await.unwrap();
    for (request, attention) in requests.iter().zip(["true", "false"]) {
        let expected =
            format!("limit=1&cursor=opaque_cursor&state=attention&attention={attention}");
        assert_eq!(request.url.query(), Some(expected.as_str()));
    }
}

#[tokio::test]
async fn list_forwards_the_proposal_and_turn_filters() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let token = root.path().join("token");
    fs::write(&token, TOKEN).unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"runs":[]})))
        .expect(3)
        .mount(&server)
        .await;
    let proposal = "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
    for turn in ["party", "official", "nobody"] {
        let origin = server.uri();
        let token = token.clone();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
                .args([
                    "--format",
                    "json",
                    "list",
                    "--proposal",
                    proposal,
                    "--turn",
                    turn,
                    "--url",
                    &origin,
                    "--token-file",
                ])
                .arg(token)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let requests = server.received_requests().await.unwrap();
    for (request, turn) in requests.iter().zip(["party", "official", "nobody"]) {
        let expected = format!("limit=20&proposal={proposal}&turn={turn}");
        assert_eq!(request.url.query(), Some(expected.as_str()));
    }
    for (flag, value) in [("--turn", "anyone"), ("--proposal", "not-a-uuid")] {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["list", flag, value, "--url", &server.uri(), "--token-file"])
            .arg(&token)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{flag} {value}");
    }
}

#[tokio::test]
async fn list_forwards_the_outcome_filter_and_refuses_a_name_no_workflow_could_declare() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let token = root.path().join("token");
    fs::write(&token, TOKEN).unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"runs":[]})))
        .expect(1)
        .mount(&server)
        .await;
    let origin = server.uri();
    let sent = token.clone();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args([
                "--format",
                "json",
                "list",
                "--state",
                "finished",
                "--outcome",
                "needs_review-2",
                "--url",
                &origin,
                "--token-file",
            ])
            .arg(sent)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let requests = server.received_requests().await.unwrap();
    assert_eq!(
        requests[0].url.query(),
        Some("limit=20&state=finished&outcome=needs_review-2")
    );
    for value in ["", "a.b", "has space", &"a".repeat(65)] {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args([
                "list",
                "--outcome",
                value,
                "--url",
                &server.uri(),
                "--token-file",
            ])
            .arg(&token)
            .output()
            .unwrap();
        assert!(!output.status.success(), "--outcome {value:?}");
    }
}

#[tokio::test]
async fn remote_admission_reports_outages_separately_without_repeating_the_request() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let guidance =
        "Inspect the original run and use its same-command recovery; never substitute a fresh key.";
    for (status, exit, classification, code) in [
        (503, 3, "operational-failure", "service-unavailable"),
        (500, 3, "operational-failure", "service-unavailable"),
        (502, 3, "operational-failure", "service-unavailable"),
        (504, 3, "operational-failure", "service-unavailable"),
        (401, 1, "domain-refusal", "service-refused"),
        (403, 1, "domain-refusal", "service-refused"),
        (409, 1, "domain-refusal", "service-refused"),
    ] {
        receiver(
            &server,
            ResponseTemplate::new(status).set_body_json(json!({
                "detail":"the requested operation could not complete",
                "suggestedAction":guidance
            })),
        )
        .await;
        let output = start(&server, root.path()).await;
        assert_eq!(output.status.code(), Some(exit), "HTTP {status}");
        assert!(output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["kind"], "CoordinatorCtlReport");
        assert_eq!(report["command"], "start");
        assert_eq!(report["ok"], false);
        assert_eq!(report["status"], classification);
        assert_eq!(
            report["diagnostics"][0]["code"],
            format!("coordinator.command.{code}")
        );
        // The CLI never repeats the service's own suggested action.
        assert!(!String::from_utf8_lossy(&output.stdout).contains(guidance));
        assert!(!String::from_utf8_lossy(&output.stdout).contains(TOKEN));
        server.verify().await;
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
        server.reset().await;
    }
    // A receiver without structured guidance must not turn an outage into
    // advice to repair caller policy or start another admission.
    receiver(&server, ResponseTemplate::new(503).set_body_json(json!({}))).await;
    let output = start(&server, root.path()).await;
    assert_eq!(output.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let action = report["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap();
    assert!(action.contains("original run"));
    assert!(action.contains("same-command"));
    server.verify().await;
}

#[tokio::test]
async fn a_known_refusal_code_gets_its_own_advice_and_never_the_service_text() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let marker = "service-supplied-advice-marker";
    for (status, code, reported, wanted) in [
        (
            400,
            Some("request.acting-for-invalid"),
            "service-refused",
            "--input",
        ),
        (
            409,
            Some("workflow.revision-mismatch"),
            "service-refused",
            "original workflow revision",
        ),
        (
            403,
            Some("operation.not-authorized"),
            "service-refused",
            "actsAs: requester or operator",
        ),
        (
            401,
            Some("authentication.refused"),
            "service-refused",
            "--token-file",
        ),
        (
            404,
            Some("workflow.not-served"),
            "service-refused",
            "deployment-status",
        ),
        (
            409,
            Some("admission.held"),
            "service-refused",
            "release-admission-hold",
        ),
        (
            409,
            Some("execution.held"),
            "service-refused",
            "release-restore-hold",
        ),
        (
            409,
            Some("restore.lease-incompatible"),
            "service-refused",
            "complete-execution-recovery",
        ),
        (
            409,
            Some("run.definition-incompatible"),
            "service-refused",
            "pinned definition",
        ),
        (
            409,
            Some("idempotency.key-reused"),
            "service-refused",
            "original input",
        ),
        (
            409,
            Some("deployment.refused"),
            "service-refused",
            "deployment-status",
        ),
        (
            503,
            Some("service.unavailable"),
            "service-unavailable",
            "database connectivity",
        ),
        // An unknown or absent code keeps the generic advice, and so does
        // an internal spelling the service never answers.
        (
            409,
            Some("unknown-refusal"),
            "service-refused",
            "caller policy",
        ),
        (
            409,
            Some("workflow-revision-mismatch"),
            "service-refused",
            "caller policy",
        ),
        (409, None, "service-refused", "caller policy"),
        (
            503,
            Some("unknown-outage"),
            "service-unavailable",
            "same-command",
        ),
        (
            503,
            Some("store-unavailable"),
            "service-unavailable",
            "same-command",
        ),
    ] {
        let mut body = json!({
            "detail":"the requested operation could not complete",
            "suggestedAction":format!("{marker} private-subject private-party")
        });
        if let Some(code) = code {
            body["code"] = json!(code);
        }
        receiver(&server, ResponseTemplate::new(status).set_body_json(body)).await;
        let output = start(&server, root.path()).await;
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], format!("coordinator.command.{reported}"));
        assert!(finding["message"]
            .as_str()
            .unwrap()
            .starts_with("the requested operation could not complete"));
        let action = finding["suggestedAction"].as_str().unwrap();
        assert!(action.contains(wanted), "{code:?}: {action}");
        assert!(!format!("{report}").contains(marker), "{code:?}: {report}");
        if matches!(
            code,
            Some("request.acting-for-invalid" | "idempotency.key-reused")
        ) {
            for stream in [&output.stdout, &output.stderr] {
                let shown = String::from_utf8_lossy(stream);
                for value in [marker, "private-", TOKEN, KEY, "synthetic"] {
                    assert!(!shown.contains(value), "{code:?} echoed a private value");
                }
            }
            assert!(!action.contains("the requested operation could not complete"));
            if code == Some("request.acting-for-invalid") {
                assert!(action.contains("UUID") && action.contains("sub"));
            } else {
                assert!(action.contains("revision") && action.contains("party"));
            }
        }
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn a_refusal_names_its_problem_code_and_trace_for_the_operator() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let detail = "the requested operation could not complete";
    let trace = "4bf92f3577b34da6a3ce929d0e0e4736";
    for (status, body, wanted) in [
        (
            404,
            json!({"detail":detail, "code":"run.not-visible", "traceId":trace}),
            format!("{detail} (problem run.not-visible, trace {trace})"),
        ),
        (
            409,
            json!({"detail":detail, "code":"workflow.revision-mismatch"}),
            format!("{detail} (problem workflow.revision-mismatch)"),
        ),
        (
            503,
            json!({"detail":detail, "traceId":trace}),
            format!("{detail} (trace {trace})"),
        ),
        // Only a code from the closed vocabulary and a well-formed trace
        // identifier are echoed; any other value the service sends is not.
        (
            409,
            json!({"detail":detail, "code":"unknown-refusal", "traceId":"\u{1b}[2J"}),
            detail.to_owned(),
        ),
        (
            409,
            json!({"detail":detail, "traceId":"00000000000000000000000000000000"}),
            detail.to_owned(),
        ),
    ] {
        receiver(&server, ResponseTemplate::new(status).set_body_json(body)).await;
        let output = start(&server, root.path()).await;
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["diagnostics"][0]["message"], wanted);
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn a_refusal_message_reaches_the_terminal_without_its_control_characters() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    // C0 (ESC, BEL), DEL and C1 (CSI) could each drive a terminal.
    let hostile = "\u{1b}[31mred\u{7}\u{7f}\u{9b}2J";
    let escaped = r"\u{1b}[31mred\u{7}\u{7f}\u{9b}2J";
    let generic = "the authenticated service refused the operation";
    // Escaping can lengthen a message past the echo bound; the bound holds.
    let lengthened = format!("{}{}", "x".repeat(200), "\u{1b}".repeat(10));
    for (message, wanted) in [(hostile.to_owned(), escaped), (lengthened, generic)] {
        for format in [&["--format", "json"][..], &[][..]] {
            receiver(
                &server,
                ResponseTemplate::new(409).set_body_json(json!({ "detail": message })),
            )
            .await;
            let output = start_as(&server, root.path(), format).await;
            assert_eq!(output.status.code(), Some(1), "{format:?}");
            for stream in [&output.stdout, &output.stderr] {
                let shown = String::from_utf8(stream.clone()).unwrap();
                assert!(
                    !shown.chars().any(|c| c.is_control() && c != '\n'),
                    "{format:?}: {shown:?}"
                );
            }
            if format.is_empty() {
                let shown = String::from_utf8_lossy(&output.stderr);
                assert!(shown.contains(wanted), "{shown:?}");
            } else {
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["diagnostics"][0]["message"], wanted);
            }
            server.verify().await;
            server.reset().await;
        }
    }
}

#[tokio::test]
async fn remote_responses_remain_bounded_and_unambiguous_before_status_classification() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (response, message) in [
        (
            ResponseTemplate::new(200)
                .set_body_raw(r#"{"run":"first","run":"other"}"#, "application/json"),
            "the service response was not bounded JSON",
        ),
        (
            ResponseTemplate::new(503).set_body_json(json!({"detail":"x".repeat(1_048_576)})),
            "the service response exceeded its bound",
        ),
    ] {
        receiver(&server, response).await;
        let output = start(&server, root.path()).await;
        assert_eq!(output.status.code(), Some(3));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["status"], "operational-failure");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "coordinator.command.service-unavailable"
        );
        assert_eq!(report["diagnostics"][0]["message"], message);
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn a_relative_token_file_is_read_from_the_current_directory() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("token"), TOKEN).unwrap();
    fs::write(root.path().join("key"), KEY).unwrap();
    fs::write(
        root.path().join("input.json"),
        r#"{"applicationId":"synthetic"}"#,
    )
    .unwrap();
    receiver(
        &server,
        ResponseTemplate::new(503).set_body_json(json!({
            "detail":"the requested operation could not complete"
        })),
    )
    .await;
    let origin = server.uri();
    let directory = root.path().to_path_buf();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .current_dir(directory)
            .args(["--format", "json", "start", "--workflow", "follow-up"])
            .args([
                "--workflow-revision",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ])
            .args(["--input", "input.json", "--key-file", "key"])
            .args(["--url", &origin, "--token-file", "token"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"], "coordinator.command.service-unavailable",
        "{report}"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains(TOKEN));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(TOKEN));
    server.verify().await;
}

#[cfg(unix)]
#[test]
fn token_file_refuses_symlinks_and_fifos_without_blocking() {
    use std::{
        os::unix::fs::symlink,
        process::Stdio,
        thread,
        time::{Duration, Instant},
    };

    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("token-target");
    let link = root.path().join("token-link");
    let fifo = root.path().join("token-fifo");
    fs::write(&target, TOKEN).unwrap();
    symlink(&target, &link).unwrap();
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());

    for path in [link, fifo] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args([
                "--format",
                "json",
                "status",
                "--run",
                "00000000-0000-4000-8000-000000000001",
                "--url",
                "http://127.0.0.1:9",
                "--token-file",
            ])
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("--token-file blocked while opening {}", path.display());
            }
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(status.code(), Some(1), "{}", path.display());
        let output = child.wait_with_output().unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["diagnostics"][0]["code"],
            "coordinator.command.input-invalid",
            "{}: {report}",
            path.display()
        );
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!rendered.contains(TOKEN), "{}", path.display());
    }
}

#[test]
fn a_service_command_names_the_service_argument_it_still_needs() {
    let root = tempfile::tempdir().unwrap();
    let token = root.path().join("token");
    fs::write(&token, "not-a-token").unwrap();
    let run = "00000000-0000-4000-8000-000000000001";
    for (arguments, code, wanted) in [
        (
            vec!["status", "--run", run],
            "service-required",
            "Add --url",
        ),
        (
            vec!["status", "--run", run, "--url", "https://127.0.0.1/path"],
            "service-invalid",
            "origin",
        ),
        (
            vec!["status", "--run", run, "--url", "https://127.0.0.1"],
            "token-file-required",
            "Add --token-file",
        ),
        (
            vec![
                "status",
                "--run",
                run,
                "--url",
                "https://127.0.0.1",
                "--token-file",
                token.to_str().unwrap(),
            ],
            "token-invalid",
            "compact access token",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["--format", "json"])
            .args(&arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{arguments:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], format!("coordinator.command.{code}"));
        let action = finding["suggestedAction"].as_str().unwrap();
        assert!(action.contains(wanted), "{code}: {action}");
        assert!(
            !action.contains("Inspect the command inputs"),
            "{code}: {action}"
        );
        assert!(!format!("{report}").contains("not-a-token"));
    }
}

#[tokio::test]
async fn an_accepted_admission_prints_readable_fields_by_default() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    receiver(
        &server,
        ResponseTemplate::new(202).set_body_json(json!({
            "run": "0190f3a2-7b8c-7d4e-9f00-000000000001",
            "status": "waiting"
        })),
    )
    .await;
    let output = start_as(&server, root.path(), &[]).await;
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.trim_start().starts_with('{'), "{text}");
    assert!(text.lines().any(|line| line == "run:"), "{text}");
    assert!(
        text.lines().any(|line| line == "  status: waiting"),
        "{text}"
    );
    assert!(!text.contains(TOKEN));
    server.verify().await;
}

const RUN: &str = "6f1d4c1e-2b7a-4c55-9a3e-1d2c3b4a5f60";

async fn remote_json(
    server: &MockServer,
    root: &Path,
    command: &'static str,
    arguments: &[&str],
) -> std::process::Output {
    let token = root.join("token");
    fs::write(&token, TOKEN).unwrap();
    let origin = server.uri();
    let arguments = arguments
        .iter()
        .map(|argument| argument.to_string())
        .collect::<Vec<_>>();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--format", "json", command])
            .args(arguments)
            .args(["--url", &origin, "--token-file"])
            .arg(token)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

async fn run_report(command: &'static str, answer: &Value) -> Value {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let response = ResponseTemplate::new(200).set_body_json(answer);
    let output = if command == "start" {
        receiver(&server, response).await;
        start(&server, root.path()).await
    } else {
        let mut arguments = vec!["--run", RUN];
        let request = if command == "status" {
            Mock::given(method("GET")).and(path(format!("/v1/runs/{RUN}")))
        } else {
            production_probe(&server).await;
            arguments.extend(["--reason-code", "incident"]);
            Mock::given(method("POST")).and(path(format!("/v1/runs/{RUN}/{command}")))
        };
        request
            .respond_with(response)
            .expect(1)
            .mount(&server)
            .await;
        remote_json(&server, root.path(), command, &arguments).await
    };
    server.verify().await;
    assert!(output.status.success(), "{command}");
    assert!(output.stderr.is_empty(), "{command}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"], command);
    assert_eq!(report["status"], "complete", "{command}");
    report
}

#[tokio::test]
async fn a_run_read_carries_the_run_under_run_with_its_own_state_and_outcome() {
    for (state, outcome) in [("running", None), ("finished", Some("notified"))] {
        let run = json!({
            "runId": RUN,
            "workflow": "follow-up",
            "workflowRevision": format!("sha256:{}", "0".repeat(64)),
            "bindingDigest": format!("sha256:{}", "1".repeat(64)),
            "step": "notify",
            "state": state,
            "outcome": outcome,
            "admittedAt": "2026-10-30T10:00:00Z",
            "deadlineAt": "2026-10-31T10:00:00Z",
            "uncertain": false,
            "cancelRequested": false,
            "authoredCancelRequested": false,
            "restoreReviewRequired": false
        });
        for command in ["status", "start", "cancel"] {
            let report = run_report(command, &run).await;
            assert_eq!(report["run"], run, "{command} {state}");
            for key in run.as_object().unwrap().keys() {
                assert!(report.get(key).is_none(), "{command} {state}: flat {key}");
            }
        }
    }
}

#[tokio::test]
async fn retry_same_reports_retry_scheduled_as_its_outcome() {
    let answer = json!({"runId": RUN, "status": "retry-scheduled"});
    let report = run_report("retry-same", &answer).await;
    assert_eq!(report["runId"], RUN);
    assert_eq!(report["outcome"], "retry-scheduled");
}

async fn check_now(server: &MockServer, root: &Path, arguments: &[&str]) -> std::process::Output {
    remote_json(server, root, "check-now", arguments).await
}

#[tokio::test]
async fn check_now_posts_the_step_to_the_run_and_reports_the_answer() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let answer = json!({
        "runId": RUN,
        "step": "decided",
        "nextObservationAt": "2026-10-30T10:00:30Z",
        "observations": 3,
        "observationLimit": 121
    });
    production_probe(&server).await;
    Mock::given(method("POST"))
        .and(path(format!("/v1/runs/{RUN}/check")))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .and(body_json(json!({"step": "decided"})))
        .respond_with(ResponseTemplate::new(200).set_body_json(&answer))
        .expect(1)
        .mount(&server)
        .await;
    let output = check_now(&server, root.path(), &["--run", RUN, "--step", "decided"]).await;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"], "check-now");
    assert_eq!(report["ok"], true);
    let text = report.to_string();
    for shown in ["decided", "2026-10-30T10:00:30Z", "121"] {
        assert!(text.contains(shown), "{shown} is missing from {report}");
    }
    assert!(!text.contains(TOKEN));
    server.verify().await;
}

#[tokio::test]
async fn check_now_names_the_fix_for_a_step_that_is_not_waiting_and_a_run_not_visible() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (status, code, wanted) in [
        (409, "check.not-waiting", "coordinatorctl inspect"),
        (404, "run.not-visible", "--run"),
    ] {
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/check")))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "detail": "the requested operation could not complete",
                "code": code,
                "suggestedAction": "service-supplied-advice-marker"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let output = check_now(&server, root.path(), &["--run", RUN, "--step", "decided"]).await;
        assert_eq!(output.status.code(), Some(1), "{code}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.command.service-refused");
        assert!(finding["message"].as_str().unwrap().contains(code));
        let action = finding["suggestedAction"].as_str().unwrap();
        assert!(action.contains(wanted), "{code}: {action}");
        assert!(!report
            .to_string()
            .contains("service-supplied-advice-marker"));
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn check_now_needs_a_run_and_a_step_and_calls_no_service_without_them() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (arguments, missing) in [
        (vec!["--run", RUN], "--step"),
        (vec!["--step", "decided"], "--run"),
    ] {
        let output = check_now(&server, root.path(), &arguments).await;
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.cli.usage");
        assert!(
            finding["message"].as_str().unwrap().contains(missing),
            "{finding}"
        );
    }
    let output = check_now(
        &server,
        root.path(),
        &["--run", "not-a-uuid", "--step", "x"],
    )
    .await;
    assert_eq!(output.status.code(), Some(2));
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// Every typed command reads through the declared posture, so a development
/// peer is refused under production and accepted under development, with the
/// same refusal as `doctor`.
#[tokio::test]
async fn typed_commands_refuse_a_development_peer_only_in_production() {
    let status_path = format!("/v1/runs/{RUN}");
    let cancel_path = format!("/v1/runs/{RUN}/cancel");
    let cases: [(&[&str], &str, &str); 4] = [
        (&["doctor"], "GET", "/v1/doctor"),
        (&["status", "--run", RUN], "GET", status_path.as_str()),
        (&["list", "--limit", "1"], "GET", "/v1/runs"),
        (
            &[
                "cancel",
                "--run",
                RUN,
                "--reason-code",
                "incident",
                "--operator-reference",
                "INC-1",
            ],
            "POST",
            &cancel_path,
        ),
    ];
    for (arguments, verb, route) in cases {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let token = root.path().join("token");
        fs::write(&token, TOKEN).unwrap();
        if verb == "POST" {
            Mock::given(method("GET"))
                .and(path("/v1/doctor"))
                .respond_with(
                    ResponseTemplate::new(200).insert_header("Registry-Posture", "development"),
                )
                .expect(2)
                .mount(&server)
                .await;
        }
        Mock::given(method(verb))
            .and(path(route))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Registry-Posture", "development")
                    .set_body_json(json!({"activationReady":true,"state":{}})),
            )
            .expect(if verb == "POST" { 1 } else { 2 })
            .mount(&server)
            .await;
        for (posture, success) in [("production", false), ("development", true)] {
            let origin = server.uri();
            let token = token.clone();
            let command_arguments = arguments.to_vec();
            let output = tokio::task::spawn_blocking(move || {
                Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
                    .env_remove("REGISTRY_STACK_POSTURE")
                    .args(["--format", "json", "--posture", posture])
                    .args(command_arguments)
                    .args(["--url", &origin, "--token-file"])
                    .arg(token)
                    .output()
                    .unwrap()
            })
            .await
            .unwrap();
            if verb == "POST" && !success {
                let requests = server.received_requests().await.unwrap();
                assert_eq!(requests.len(), 1, "production must only probe");
                assert_eq!(requests[0].url.path(), "/v1/doctor");
                assert!(!requests[0].headers.contains_key("authorization"));
            }
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.success(), success, "{arguments:?} {report}");
            if success {
                let answer = match arguments[0] {
                    "status" | "cancel" => &report["run"],
                    _ => &report,
                };
                assert_eq!(answer["activationReady"], true, "{arguments:?}");
            } else {
                let diagnostic = &report["diagnostics"][0];
                assert_eq!(
                    diagnostic["code"], "coordinator.command.development-peer",
                    "{arguments:?}"
                );
                assert!(diagnostic["message"]
                    .as_str()
                    .unwrap()
                    .contains("declared development"));
                assert!(diagnostic["suggestedAction"]
                    .as_str()
                    .unwrap()
                    .contains("--posture development"));
                assert!(diagnostic["suggestedAction"]
                    .as_str()
                    .unwrap()
                    .contains("production Coordinator"));
            }
        }
        server.verify().await;
    }
}

#[tokio::test]
async fn production_mutation_requires_a_valid_probe_on_the_api_routes() {
    for (status, marks, mutations, diagnostic) in [
        (Some(404), &[][..], 0, "service-unavailable"),
        (Some(500), &[][..], 0, "service-unavailable"),
        (Some(204), &[][..], 0, "service-unavailable"),
        (
            Some(401),
            &["production", "production"][..],
            0,
            "probe-posture-invalid",
        ),
        (Some(401), &["invalid"][..], 0, "probe-posture-invalid"),
        (Some(401), &["development"][..], 0, "development-peer"),
        (Some(200), &[][..], 1, ""),
        (Some(401), &[][..], 1, ""),
        (None, &[][..], 0, "service-unavailable"),
    ] {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let token = root.path().join("token");
        fs::write(&token, TOKEN).unwrap();
        let origin = server.uri();
        let mut probe = ResponseTemplate::new(status.unwrap_or(401));
        if status.is_none() {
            probe = probe.set_delay(std::time::Duration::from_secs(31));
        }
        for mark in marks {
            probe = probe.append_header("Registry-Posture", *mark);
        }
        Mock::given(method("GET"))
            .and(path("/v1/doctor"))
            .respond_with(probe)
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/cancel")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state":{}})))
            .expect(mutations)
            .mount(&server)
            .await;
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
                .env_remove("REGISTRY_STACK_POSTURE")
                .args([
                    "--format",
                    "json",
                    "cancel",
                    "--run",
                    RUN,
                    "--reason-code",
                    "incident",
                    "--operator-reference",
                    "INC-1",
                ])
                .args(["--url", &origin, "--token-file"])
                .arg(token)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        server.verify().await;
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1 + usize::try_from(mutations).unwrap());
        assert_eq!(requests[0].url.path(), "/v1/doctor");
        assert!(!requests[0].headers.contains_key("authorization"));
        assert_eq!(output.status.success(), mutations == 1, "{report}");
        if mutations == 0 {
            assert_eq!(
                report["diagnostics"][0]["code"],
                format!("coordinator.command.{diagnostic}")
            );
            assert_eq!(report["diagnostics"][0]["path"], "/--url");
        }
    }
}

#[tokio::test]
async fn a_development_mutation_answer_warns_the_request_may_already_be_applied() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    receiver(
        &server,
        ResponseTemplate::new(200)
            .insert_header("Registry-Posture", "development")
            .set_body_json(json!({})),
    )
    .await;
    let output = start(&server, root.path()).await;
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(!output.status.success(), "{report}");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "coordinator.command.development-peer");
    assert!(diagnostic["message"]
        .as_str()
        .unwrap()
        .contains("may already have applied"));
    assert!(diagnostic["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("Inspect the run before repeating"));
    server.verify().await;
}

const RETAIN_BEFORE: &str = "2026-07-01T00:00:00Z";
const RETAIN_APPLY_BODY: &[u8] = br#"{"before":"2026-07-01T00:00:00Z","limit":10}"#;
const RETAIN_PREVIEW_NOTICE: &str = "Preview only. Nothing was erased. Pass --apply to erase.";
const RETAIN_PREVIEW_UNSUPPORTED_ADVICE: &str =
    "This Coordinator does not support a retention preview. Nothing was erased. Upgrade the server, or pass --apply to erase.";

fn retain_request_body(apply: bool) -> Value {
    if apply {
        json!({"before": RETAIN_BEFORE, "limit": 10})
    } else {
        json!({"before": RETAIN_BEFORE, "limit": 10, "dryRun": true})
    }
}

fn retain_success_fixture(apply: bool) -> (Value, &'static str, &'static str) {
    if apply {
        (json!({"erased": 3}), "erased", "eligible")
    } else {
        (json!({"dryRun": true, "eligible": 3}), "eligible", "erased")
    }
}

async fn retain_as(
    server: &MockServer,
    root: &Path,
    json_format: bool,
    apply: bool,
) -> std::process::Output {
    let token = root.join("token");
    fs::write(&token, TOKEN).unwrap();
    let origin = server.uri();
    tokio::task::spawn_blocking(move || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
        command.env_remove("REGISTRY_STACK_POSTURE");
        if json_format {
            command.args(["--format", "json"]);
        }
        command.args(["retain", "--before", RETAIN_BEFORE, "--limit", "10"]);
        if apply {
            command.arg("--apply");
        }
        command
            .args(["--url", &origin, "--token-file"])
            .arg(token)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

async fn retain_receiver(server: &MockServer, apply: bool, response: ResponseTemplate) {
    production_probe(server).await;
    Mock::given(method("POST"))
        .and(path("/v1/retention"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .and(body_json(retain_request_body(apply)))
        .respond_with(response)
        .expect(1)
        .mount(server)
        .await;
}

async fn assert_single_retention_after_probe(server: &MockServer, apply: bool) {
    server.verify().await;
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2, "expected probe then one retention POST");
    assert_eq!(requests[0].method.as_str(), "GET");
    assert_eq!(requests[0].url.path(), "/v1/doctor");
    assert!(!requests[0].headers.contains_key("authorization"));
    assert_eq!(requests[1].method.as_str(), "POST");
    assert_eq!(requests[1].url.path(), "/v1/retention");
    let sent: Value =
        serde_json::from_slice(&requests[1].body).expect("retention POST body must be valid JSON");
    if apply {
        assert!(
            requests[1].body.as_slice() == RETAIN_APPLY_BODY,
            "apply=true request body must match exact bytes"
        );
        assert!(
            sent.get("dryRun").is_none(),
            "apply=true request body must omit dryRun"
        );
    } else {
        assert!(
            sent == retain_request_body(false),
            "apply=false request body must match preview payload"
        );
    }
}

fn assert_retain_envelope(report: &Value, ok: bool, status: &str, context: &str) {
    assert_eq!(
        report["apiVersion"], "id.registrystack.org/formats/coordinator/ctl-report/v1alpha1",
        "{context}"
    );
    assert_eq!(report["kind"], "CoordinatorCtlReport", "{context}");
    assert_eq!(report["command"], "retain", "{context}");
    assert_eq!(report["ok"], ok, "{context}");
    assert_eq!(report["status"], status, "{context}");
    assert_eq!(report["posture"]["value"], "production", "{context}");
}

struct RetainFailureCheck<'a> {
    json_format: bool,
    expected_exit: i32,
    expected_status: &'a str,
    expected_code: &'a str,
    forbidden: &'a [&'a str],
}

fn assert_retain_failure(
    output: &std::process::Output,
    check: &RetainFailureCheck<'_>,
    context: &str,
) -> (String, String, Option<Value>) {
    assert_eq!(output.status.code(), Some(check.expected_exit), "{context}");
    let stdout = String::from_utf8(output.stdout.clone()).expect(context);
    let stderr = String::from_utf8(output.stderr.clone()).expect(context);
    for forbidden in [TOKEN, RETAIN_PREVIEW_NOTICE]
        .into_iter()
        .chain(check.forbidden.iter().copied())
    {
        assert!(
            !stdout.contains(forbidden),
            "{context}: unexpected forbidden text on stdout"
        );
        assert!(
            !stderr.contains(forbidden),
            "{context}: unexpected forbidden text on stderr"
        );
    }
    if check.json_format {
        assert!(
            stderr.is_empty(),
            "{context}: expected empty stderr in json mode"
        );
        let report: Value = serde_json::from_str(&stdout).expect(context);
        assert_retain_envelope(&report, false, check.expected_status, context);
        assert!(
            report.get("applied").is_none(),
            "{context}: failure report must omit applied"
        );
        assert!(
            report.get("eligible").is_none(),
            "{context}: failure report must omit eligible"
        );
        assert!(
            report.get("erased").is_none(),
            "{context}: failure report must omit erased"
        );
        let finding = report["diagnostics"][0].clone();
        assert_eq!(finding["code"], check.expected_code, "{context}");
        (stdout, stderr, Some(finding))
    } else {
        assert!(
            stdout.is_empty(),
            "{context}: expected empty stdout on human failure"
        );
        (stdout, stderr, None)
    }
}

#[tokio::test]
async fn retain_previews_by_default_and_applies_with_exact_body_in_json() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for apply in [false, true] {
        let context = format!("apply={apply}");
        let (response_body, count_field, absent_count_field) = retain_success_fixture(apply);
        retain_receiver(
            &server,
            apply,
            ResponseTemplate::new(200).set_body_json(response_body),
        )
        .await;
        let output = retain_as(&server, root.path(), true, apply).await;
        assert_eq!(output.status.code(), Some(0), "{context}");
        assert!(
            output.stderr.is_empty(),
            "{context}: expected empty stderr in json mode"
        );
        let stdout = String::from_utf8(output.stdout).expect(&context);
        assert!(!stdout.contains(TOKEN), "{context}: token leaked");
        let report: Value = serde_json::from_str(&stdout).expect(&context);
        assert_retain_envelope(&report, true, "complete", &context);
        assert_eq!(report["diagnostics"], json!([]), "{context}");
        assert_eq!(report["applied"], json!(apply), "{context}");
        assert_eq!(report[count_field], json!(3), "{context}");
        assert!(
            report.get(absent_count_field).is_none(),
            "{context}: unexpected {absent_count_field} field"
        );
        if apply {
            assert!(
                report.get("dryRun").is_none(),
                "{context}: apply report must omit dryRun"
            );
        } else {
            assert_eq!(report["dryRun"], json!(true), "{context}");
        }
        assert_single_retention_after_probe(&server, apply).await;
        server.reset().await;
    }
}

#[tokio::test]
async fn retain_human_format_prints_preview_notice_only_without_apply() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for apply in [false, true] {
        let context = format!("apply={apply}");
        let (response_body, keyword, _) = retain_success_fixture(apply);
        retain_receiver(
            &server,
            apply,
            ResponseTemplate::new(200).set_body_json(response_body),
        )
        .await;
        let output = retain_as(&server, root.path(), false, apply).await;
        assert_eq!(output.status.code(), Some(0), "{context}");
        let stdout = String::from_utf8(output.stdout).expect(&context);
        let stderr = String::from_utf8(output.stderr).expect(&context);
        assert!(
            !stdout.trim_start().starts_with('{'),
            "{context}: human output must not be JSON"
        );
        assert!(stdout.contains('3'), "{context}: missing count on stdout");
        assert!(
            stdout.to_ascii_lowercase().contains(keyword),
            "{context}: missing {keyword} label on stdout"
        );
        assert!(
            !stdout.contains(TOKEN) && !stderr.contains(TOKEN),
            "{context}: token leaked"
        );
        assert!(
            !stdout.contains(RETAIN_PREVIEW_NOTICE),
            "{context}: preview notice must never appear on stdout"
        );
        if apply {
            assert!(
                stderr.is_empty(),
                "{context}: expected empty stderr for apply"
            );
        } else {
            assert_eq!(
                stderr.lines().last(),
                Some(RETAIN_PREVIEW_NOTICE),
                "{context}: missing exact final preview notice line on stderr"
            );
        }
        assert_single_retention_after_probe(&server, apply).await;
        server.reset().await;
    }
}

#[tokio::test]
async fn retain_preview_refusal_on_older_server_keeps_verbatim_advice_without_retry_or_raw_text() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let raw_title = "raw-older-server-title-marker";
    let raw_detail = "raw-older-server-detail-marker";
    let raw_action = "service-supplied-advice-marker";
    let response_body = json!({
        "title": raw_title,
        "detail": raw_detail,
        "code": "request.invalid",
        "suggestedAction": raw_action
    });
    for json_format in [true, false] {
        let context = format!("json={json_format}");
        retain_receiver(
            &server,
            false,
            ResponseTemplate::new(400).set_body_json(&response_body),
        )
        .await;
        let output = retain_as(&server, root.path(), json_format, false).await;
        let (_, stderr, finding) = assert_retain_failure(
            &output,
            &RetainFailureCheck {
                json_format,
                expected_exit: 1,
                expected_status: "domain-refusal",
                expected_code: "coordinator.command.service-refused",
                forbidden: &[raw_title, raw_detail, raw_action],
            },
            &context,
        );
        if let Some(finding) = finding {
            let message = finding["message"].as_str().unwrap_or_default();
            let action = finding["suggestedAction"].as_str().unwrap_or_default();
            assert!(
                message == RETAIN_PREVIEW_UNSUPPORTED_ADVICE
                    || action == RETAIN_PREVIEW_UNSUPPORTED_ADVICE,
                "{context}: missing verbatim older-server advice"
            );
        } else {
            assert!(
                stderr.contains(RETAIN_PREVIEW_UNSUPPORTED_ADVICE),
                "{context}: missing verbatim older-server advice on stderr"
            );
        }
        assert_single_retention_after_probe(&server, false).await;
        server.reset().await;
    }
}

#[tokio::test]
async fn retain_refusals_preserve_retention_invalid_hint_and_never_mix_refusal_with_preview() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let raw_action = "service-supplied-advice-marker";
    let retention_hint = "Choose a --before cutoff in the past.";
    for (apply, json_format, http_status, problem_code, expected_hint) in [
        (
            false,
            true,
            400,
            Some("request.retention-invalid"),
            Some(retention_hint),
        ),
        (
            false,
            false,
            400,
            Some("request.retention-invalid"),
            Some(retention_hint),
        ),
        (
            true,
            true,
            400,
            Some("request.retention-invalid"),
            Some(retention_hint),
        ),
        (true, true, 400, Some("request.invalid"), None),
        (false, true, 409, Some("request.invalid"), None),
        (false, true, 400, None, None),
        (
            false,
            true,
            403,
            Some("operation.not-authorized"),
            Some("recoveryProfiles"),
        ),
        (
            false,
            true,
            503,
            Some("service.unavailable"),
            Some("database connectivity"),
        ),
    ] {
        let context = format!(
            "apply={apply} json={json_format} http={http_status} problem={}",
            problem_code.unwrap_or("none")
        );
        let (expected_exit, expected_status, expected_code) = if http_status >= 500 {
            (
                3,
                "operational-failure",
                "coordinator.command.service-unavailable",
            )
        } else {
            (1, "domain-refusal", "coordinator.command.service-refused")
        };
        let mut body = json!({
            "detail": "the requested operation could not complete",
            "suggestedAction": raw_action
        });
        if let Some(code) = problem_code {
            body["code"] = json!(code);
        }
        retain_receiver(
            &server,
            apply,
            ResponseTemplate::new(http_status).set_body_json(body),
        )
        .await;
        let output = retain_as(&server, root.path(), json_format, apply).await;
        let (_, stderr, finding) = assert_retain_failure(
            &output,
            &RetainFailureCheck {
                json_format,
                expected_exit,
                expected_status,
                expected_code,
                forbidden: &[raw_action, "does not support a retention preview"],
            },
            &context,
        );
        if let Some(finding) = finding {
            if let Some(code) = problem_code {
                assert!(
                    finding["message"]
                        .as_str()
                        .unwrap_or_default()
                        .contains(code),
                    "{context}: missing problem code in message"
                );
            }
            if let Some(hint) = expected_hint {
                assert!(
                    finding["suggestedAction"]
                        .as_str()
                        .unwrap_or_default()
                        .contains(hint),
                    "{context}: missing expected suggestedAction"
                );
            }
        } else {
            if let Some(code) = problem_code {
                assert!(
                    stderr.contains(code),
                    "{context}: missing problem code on stderr"
                );
            }
            if let Some(hint) = expected_hint {
                assert!(stderr.contains(hint), "{context}: missing hint on stderr");
            }
        }
        assert_single_retention_after_probe(&server, apply).await;
        server.reset().await;
    }
}

#[tokio::test]
async fn retain_rejects_mismatched_or_malformed_success_responses_without_claiming_erasure() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (case, apply, json_format, response_body) in [
        ("preview-got-apply-json", false, true, json!({"erased": 3})),
        (
            "preview-got-apply-human",
            false,
            false,
            json!({"erased": 3}),
        ),
        (
            "preview-dry-run-false",
            false,
            true,
            json!({"dryRun": false, "eligible": 3}),
        ),
        (
            "preview-mixed-fields",
            false,
            true,
            json!({"dryRun": true, "eligible": 3, "erased": 3}),
        ),
        (
            "preview-missing-dry-run",
            false,
            true,
            json!({"eligible": 3}),
        ),
        (
            "preview-missing-eligible",
            false,
            true,
            json!({"dryRun": true}),
        ),
        (
            "preview-non-integer-eligible",
            false,
            true,
            json!({"dryRun": true, "eligible": "3"}),
        ),
        (
            "preview-float-eligible",
            false,
            true,
            json!({"dryRun": true, "eligible": 3.5}),
        ),
        (
            "preview-negative-eligible",
            false,
            true,
            json!({"dryRun": true, "eligible": -1}),
        ),
        (
            "preview-extra-field",
            false,
            true,
            json!({"dryRun": true, "eligible": 3, "extra": "raw-response-marker"}),
        ),
        ("preview-non-object", false, true, json!([3])),
        (
            "apply-got-preview-json",
            true,
            true,
            json!({"dryRun": true, "eligible": 3}),
        ),
        (
            "apply-got-preview-human",
            true,
            false,
            json!({"dryRun": true, "eligible": 3}),
        ),
        (
            "apply-mixed-eligible",
            true,
            true,
            json!({"erased": 3, "eligible": 3}),
        ),
        (
            "apply-mixed-dry-run",
            true,
            true,
            json!({"erased": 3, "dryRun": false}),
        ),
        ("apply-missing-erased", true, true, json!({})),
        (
            "apply-non-integer-erased",
            true,
            true,
            json!({"erased": "3"}),
        ),
        ("apply-negative-erased", true, true, json!({"erased": -1})),
    ] {
        retain_receiver(
            &server,
            apply,
            ResponseTemplate::new(200).set_body_json(response_body),
        )
        .await;
        let output = retain_as(&server, root.path(), json_format, apply).await;
        let _ = assert_retain_failure(
            &output,
            &RetainFailureCheck {
                json_format,
                expected_exit: 3,
                expected_status: "operational-failure",
                expected_code: "coordinator.command.service-unavailable",
                forbidden: &[
                    "Nothing was erased",
                    "raw-response-marker",
                    "does not support a retention preview",
                ],
            },
            case,
        );
        assert_single_retention_after_probe(&server, apply).await;
        server.reset().await;
    }
}

#[tokio::test]
async fn retain_preview_refuses_development_peer_at_posture_probe_before_posting() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/doctor"))
        .respond_with(ResponseTemplate::new(200).insert_header("Registry-Posture", "development"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/retention"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"dryRun": true, "eligible": 0})),
        )
        .expect(0)
        .mount(&server)
        .await;
    let output = retain_as(&server, root.path(), true, false).await;
    let _ = assert_retain_failure(
        &output,
        &RetainFailureCheck {
            json_format: true,
            expected_exit: 1,
            expected_status: "domain-refusal",
            expected_code: "coordinator.command.development-peer",
            forbidden: &["does not support a retention preview"],
        },
        "retain-preview-development-peer",
    );
    server.verify().await;
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "production preview must stop at probe");
    assert_eq!(requests[0].url.path(), "/v1/doctor");
    assert!(!requests[0].headers.contains_key("authorization"));
}

#[test]
fn retain_help_describes_preview_default_and_apply_flag() {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["retain", "--help"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("--before"), "help must document --before");
    assert!(help.contains("--limit"), "help must document --limit");
    assert!(help.contains("--apply"), "help must document --apply");
    assert!(
        help.to_ascii_lowercase().contains("preview"),
        "help must describe preview-by-default behavior"
    );
}

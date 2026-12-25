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
async fn list_can_select_runs_with_unknown_reminders_independently_of_run_state() {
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
        Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args([
                "--format",
                "json",
                "list",
                "--unknown-reminders",
                "--limit",
                "5",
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
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests[0].url.query(), Some("limit=5&reminder=unknown"));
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
    remote(server, root, "json", command, arguments).await
}

async fn remote(
    server: &MockServer,
    root: &Path,
    format: &'static str,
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
            .args(["--format", format, command])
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

const REMINDER_STEP: &str = "await-review";

async fn reconcile_reminder(
    server: &MockServer,
    root: &Path,
    arguments: &[&str],
) -> std::process::Output {
    remote_json(server, root, "reconcile-reminder", arguments).await
}

/// One probe without credentials, then exactly one authenticated request.
async fn assert_one_reminder_lookup(server: &MockServer) {
    assert_one_run_request(server, "reconcile-reminder").await;
}

/// One probe without credentials, then exactly one authenticated request.
async fn assert_one_run_request(server: &MockServer, action: &str) {
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2, "{action} must be sent exactly once");
    assert_eq!(requests[0].url.path(), "/v1/doctor");
    assert!(!requests[0].headers.contains_key("authorization"));
    assert_eq!(requests[1].url.path(), format!("/v1/runs/{RUN}/{action}"));
}

#[tokio::test]
async fn reconcile_reminder_posts_one_lookup_with_the_step_visit_and_reason() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let answer = json!({
        "run": {"runId": RUN, "state": "finished"},
        "steps": [],
        "reminders": [{
            "step": REMINDER_STEP,
            "visit": 2,
            "state": "accepted",
            "recordedAt": "2026-10-30T10:00:00Z"
        }]
    });
    for (reason, body) in [
        (
            vec!["--reason-code", "other", "--operator-reference", "INC-1"],
            json!({
                "reasonCode": "other",
                "operatorReference": "INC-1",
                "step": REMINDER_STEP,
                "visit": 2
            }),
        ),
        // Without a reference the member is absent, never null or empty.
        (
            vec!["--reason-code", "response-lost"],
            json!({"reasonCode": "response-lost", "step": REMINDER_STEP, "visit": 2}),
        ),
    ] {
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/reconcile-reminder")))
            .and(header("authorization", format!("Bearer {TOKEN}")))
            .and(body_json(&body))
            .respond_with(ResponseTemplate::new(200).set_body_json(&answer))
            .expect(1)
            .mount(&server)
            .await;
        let mut arguments = vec!["--run", RUN, "--step", REMINDER_STEP, "--visit", "2"];
        arguments.extend(reason);
        let output = reconcile_reminder(&server, root.path(), &arguments).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(output.stderr.is_empty());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["command"], "reconcile-reminder");
        assert_eq!(report["ok"], true);
        assert_eq!(report["reminders"], answer["reminders"]);
        assert!(!report.to_string().contains(TOKEN));
        assert_one_reminder_lookup(&server).await;
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn reconcile_reminder_names_the_fix_for_a_refusal_and_never_repeats_the_lookup() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (status, code, wanted) in [
        (409, "reconcile.refused", "--step and --visit"),
        (
            409,
            "reconcile.raced",
            "coordinatorctl inspect for the run again",
        ),
        (409, "binding.conflict", "original connection settings"),
        (404, "run.not-visible", "--run"),
        (403, "operation.not-authorized", "recoveryProfiles"),
        (400, "request.reason-invalid", "--reason-code"),
    ] {
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/reconcile-reminder")))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "detail": "the requested operation could not complete",
                "code": code,
                "suggestedAction": "service-supplied-advice-marker"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let output = reconcile_reminder(
            &server,
            root.path(),
            &[
                "--run",
                RUN,
                "--step",
                REMINDER_STEP,
                "--visit",
                "1",
                "--reason-code",
                "incident",
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(1), "{code}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["command"], "reconcile-reminder");
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.command.service-refused");
        assert!(finding["message"].as_str().unwrap().contains(code));
        let action = finding["suggestedAction"].as_str().unwrap();
        assert!(action.contains(wanted), "{code}: {action}");
        if code.starts_with("reconcile.") {
            // The advice for a held mutation would send the operator to the wrong command.
            assert!(action.contains("coordinatorctl inspect"), "{action}");
            assert_names_no_other_action(action);
        }
        assert!(!report
            .to_string()
            .contains("service-supplied-advice-marker"));
        assert_one_reminder_lookup(&server).await;
        server.verify().await;
        server.reset().await;
    }
}

/// Advice after a refusal never sends the reader to repeat, stop or resend.
fn assert_names_no_other_action(action: &str) {
    let lowered = action.to_lowercase();
    for refused in ["cancel", "retry", "resend", "send again", "same-command"] {
        assert!(!lowered.contains(refused), "{action}");
    }
}

/// One reminder as inspection reports it.
fn reminder(step: &str, visit: Value, state: &str) -> Value {
    json!({"step": step, "visit": visit, "state": state, "recordedAt": "2026-10-30T10:00:00Z"})
}

/// The statement goes out once. Only an answer that shows this message as
/// closed, or as accepted by a receipt, counts.
#[tokio::test]
async fn settle_reminder_sends_one_statement_and_checks_the_message_it_names() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (state, by, closed) in [
        ("unknown", Some("person"), true),
        ("accepted", None, true),
        ("unknown", None, false),
        ("rejected", None, false),
    ] {
        production_probe(&server).await;
        let mut message = reminder(REMINDER_STEP, json!(2), state);
        if let Some(by) = by {
            message["resolvedBy"] = json!(by);
        }
        let answer = json!({"run": {"runId": RUN, "state": "finished"}, "steps": [],
            "reminders": [message]});
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/settle-reminder")))
            .and(body_json(json!({"step": REMINDER_STEP, "visit": 2,
                "reasonCode": "settled-out-of-band", "operatorReference": "INC-1"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(&answer))
            .expect(1)
            .mount(&server)
            .await;
        let arguments = [
            "--run",
            RUN,
            "--step",
            REMINDER_STEP,
            "--visit",
            "2",
            "--operator-reference",
            "INC-1",
        ];
        let output = remote_json(&server, root.path(), "settle-reminder", &arguments).await;
        assert_eq!(output.status.success(), closed, "{state}, {by:?}");
        assert_one_run_request(&server, "settle-reminder").await;
        server.verify().await;
        server.reset().await;
    }
}

/// A refusal closed nothing. An outage can also hide that the message was
/// closed, so its advice claims nothing and names the repeat, which is safe.
#[tokio::test]
async fn settle_reminder_says_what_a_refusal_and_an_outage_mean() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (status, code, wanted) in [
        (
            409,
            "reconcile.refused",
            ["without resolvedBy", "review after a restore"],
        ),
        (
            503,
            "service.unavailable",
            ["could not confirm", "run the same command again"],
        ),
    ] {
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/settle-reminder")))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "detail": "the requested operation could not complete", "code": code
            })))
            .expect(1)
            .mount(&server)
            .await;
        let arguments = [
            "--run",
            RUN,
            "--step",
            REMINDER_STEP,
            "--visit",
            "2",
            "--operator-reference",
            "INC-1",
        ];
        let output = remote_json(&server, root.path(), "settle-reminder", &arguments).await;
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let action = report["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap();
        for phrase in wanted {
            assert!(action.contains(phrase), "{code}: {action}");
        }
        let closed_nothing = action.contains("Nothing was closed");
        assert_eq!(closed_nothing, status == 409, "{code}: {action}");
        server.verify().await;
        server.reset().await;
    }
}

/// A success that does not show this run's reminder as accepted confirms
/// nothing, so it is reported as a failure that sends the operator to inspect.
#[tokio::test]
async fn reconcile_reminder_refuses_a_success_that_does_not_show_the_reminder_accepted() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let other_run = "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";
    for (case, run, reminders) in [
        (
            "another run",
            other_run,
            Some(vec![reminder(REMINDER_STEP, json!(2), "accepted")]),
        ),
        ("no reminders", RUN, None),
        (
            "conflicting records for one visit",
            RUN,
            Some(vec![
                reminder(REMINDER_STEP, json!(2), "accepted"),
                reminder(REMINDER_STEP, json!(2), "unknown"),
            ]),
        ),
        (
            "still unknown",
            RUN,
            Some(vec![reminder(REMINDER_STEP, json!(2), "unknown")]),
        ),
        (
            "rejected",
            RUN,
            Some(vec![reminder(REMINDER_STEP, json!(2), "rejected")]),
        ),
        (
            "another visit",
            RUN,
            Some(vec![
                reminder(REMINDER_STEP, json!(1), "accepted"),
                reminder(REMINDER_STEP, json!(2), "unknown"),
            ]),
        ),
        (
            "another step",
            RUN,
            Some(vec![reminder("await-payment", json!(2), "accepted")]),
        ),
        (
            "a visit that is not a number",
            RUN,
            Some(vec![reminder(REMINDER_STEP, json!("2"), "accepted")]),
        ),
    ] {
        let mut answer = json!({"run": {"runId": run, "state": "finished"}, "steps": []});
        if let Some(reminders) = reminders {
            answer["reminders"] = Value::Array(reminders);
        }
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/reconcile-reminder")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&answer))
            .expect(1)
            .mount(&server)
            .await;
        let output = reconcile_reminder(
            &server,
            root.path(),
            &[
                "--run",
                RUN,
                "--step",
                REMINDER_STEP,
                "--visit",
                "2",
                "--reason-code",
                "incident",
            ],
        )
        .await;
        assert_eq!(output.status.code(), Some(1), "{case}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["command"], "reconcile-reminder");
        assert_eq!(report["ok"], false, "{case}");
        assert!(report.get("reminders").is_none(), "{case}");
        let finding = &report["diagnostics"][0];
        assert_eq!(
            finding["code"], "coordinator.command.reminder-unconfirmed",
            "{case}"
        );
        let action = finding["suggestedAction"].as_str().unwrap();
        assert!(
            action.contains("coordinatorctl inspect for the run again"),
            "{case}: {action}"
        );
        assert_names_no_other_action(action);
        assert_one_reminder_lookup(&server).await;
        server.verify().await;
        server.reset().await;
    }
}

/// One lookup proves only what it confirmed. A receipt can expire, a read can
/// fail and a worker can settle the reminder meanwhile, so the advice states
/// what this lookup could not confirm and sends the operator back to inspect.
#[tokio::test]
async fn reconcile_reminder_says_what_the_lookup_could_not_confirm_and_to_inspect_again() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (status, code, reported, wanted) in [
        (
            409,
            "mutation.uncertain",
            "service-refused",
            "Messaging accepted the reminder",
        ),
        (
            503,
            "service.unavailable",
            "service-unavailable",
            "Messaging is available",
        ),
    ] {
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/reconcile-reminder")))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "detail": "the requested operation could not complete",
                "code": code,
                "suggestedAction": "service-supplied-advice-marker"
            })))
            .expect(1)
            .mount(&server)
            .await;
        let output = reconcile_reminder(
            &server,
            root.path(),
            &[
                "--run",
                RUN,
                "--step",
                REMINDER_STEP,
                "--visit",
                "1",
                "--reason-code",
                "incident",
            ],
        )
        .await;
        // An outage exits 3, as every service-unavailable report does.
        let exit = if status == 503 { 3 } else { 1 };
        assert_eq!(output.status.code(), Some(exit), "{code}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["command"], "reconcile-reminder");
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], format!("coordinator.command.{reported}"));
        assert!(finding["message"].as_str().unwrap().contains(code));
        let action = finding["suggestedAction"].as_str().unwrap();
        for phrase in [
            "This lookup could not confirm",
            wanted,
            "coordinatorctl inspect for the run again",
        ] {
            assert!(action.contains(phrase), "{code}: {action}");
        }
        // Nothing here may be cancelled, retried or sent a second time, and
        // one lookup cannot say what Messaging holds or what the state will be.
        let lowered = action.to_lowercase();
        for refused in [
            "cancel",
            "retry",
            "resend",
            "send again",
            "same-command",
            "stays unknown",
            "holds no",
            "no accepted receipt",
        ] {
            assert!(!lowered.contains(refused), "{code}: {action}");
        }
        assert!(!report
            .to_string()
            .contains("service-supplied-advice-marker"));
        assert_one_reminder_lookup(&server).await;
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn reconcile_reminder_checks_its_arguments_and_calls_no_service_without_them() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let complete = [
        ("--run", RUN),
        ("--step", REMINDER_STEP),
        ("--visit", "1"),
        ("--reason-code", "incident"),
    ];
    for (missing, _) in complete {
        let arguments = complete
            .iter()
            .filter(|(name, _)| *name != missing)
            .flat_map(|(name, value)| [*name, *value])
            .collect::<Vec<_>>();
        let output = reconcile_reminder(&server, root.path(), &arguments).await;
        assert_eq!(output.status.code(), Some(2), "without {missing}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.cli.usage");
        assert!(
            finding["message"].as_str().unwrap().contains(missing),
            "{finding}"
        );
    }
    let long_step = "s".repeat(65);
    for (refused, value) in [
        ("--visit", "0"),
        ("--visit", "257"),
        ("--visit", "first"),
        ("--step", ""),
        ("--step", "await review"),
        ("--step", "await.review"),
        ("--step", long_step.as_str()),
        ("--run", "not-a-uuid"),
        ("--reason-code", "because"),
    ] {
        let arguments = complete
            .iter()
            .flat_map(|(name, kept)| [*name, if *name == refused { value } else { *kept }])
            .collect::<Vec<_>>();
        let output = reconcile_reminder(&server, root.path(), &arguments).await;
        assert_eq!(output.status.code(), Some(2), "{refused} {value:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.cli.usage");
        assert_eq!(
            finding["message"],
            format!("invalid value for {refused}"),
            "{value:?}"
        );
    }
    // The closed reason rule is checked here, as for reconcile.
    let output = reconcile_reminder(
        &server,
        root.path(),
        &[
            "--run",
            RUN,
            "--step",
            REMINDER_STEP,
            "--visit",
            "256",
            "--reason-code",
            "other",
        ],
    )
    .await;
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"],
        "coordinator.command.reason-reference-required"
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn list_searches_one_case_by_a_header_and_never_by_the_address() {
    const REFERENCE: &str = "AP/2026-17#a";
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let shown = |label: &str, value: Value| json!({"runId": RUN, "caseReference": {"label": label, "value": value}});
    let search = ["--case-reference", REFERENCE];
    let answered = async |run: Value| {
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/v1/runs"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"runs": [run]})))
            .expect(1)
            .mount(&server)
            .await;
        let output = remote_json(&server, root.path(), "list", &search).await;
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests[0].url.query(), Some("limit=20"));
        let sent: Vec<_> = requests[0]
            .headers
            .get_all("registry-case-reference")
            .iter()
            .collect();
        assert_eq!(sent, [REFERENCE]);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.success(), report)
    };
    let found = shown("Application number", json!(REFERENCE));
    let (success, report) = answered(found.clone()).await;
    assert!(success, "{report}");
    assert!(report.to_string().contains(REFERENCE), "{report}");

    // Without the header the list is not filtered. It is never shown as found.
    for run in [
        shown("Application number", Value::Null),
        shown("Application number", json!("AP/2026-17")),
    ] {
        let (success, report) = answered(run).await;
        assert!(!success, "{report}");
        let finding = &report["diagnostics"][0];
        assert_eq!(
            finding["code"],
            "coordinator.command.case-reference-unanswered"
        );
        assert!(!report.to_string().contains(REFERENCE), "{report}");
    }

    // What a service says of a case reaches the console without its controls.
    server.reset().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({"runs": [shown("Number\u{1b}[2J", json!("17\u{1b}]0;x\u{7}"))]}),
            ),
        )
        .mount(&server)
        .await;
    let output = remote(&server, root.path(), "human", "list", &[]).await;
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{text}");
    assert!(text.contains("17"), "{text}");
    for control in ['\u{1b}', '\u{7}'] {
        assert!(!text.contains(control), "{text:?}");
    }

    server.reset().await;
    let too_long = "9".repeat(65);
    for reference in ["", "Ada Lovelace", "AP-17\n", "é", &too_long] {
        let arguments = ["--case-reference", reference];
        let output = remote_json(&server, root.path(), "list", &arguments).await;
        assert_eq!(output.status.code(), Some(2), "{reference:?}");
        let said = [output.stdout, output.stderr].concat();
        let said = String::from_utf8(said).unwrap();
        assert!(
            said.contains("invalid value for --case-reference"),
            "{said}"
        );
        assert!(
            reference.is_empty() || !said.contains(reference.trim()),
            "{said}"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn list_forwards_the_place_doubt_and_time_filters_and_the_order() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"runs":[]})))
        .expect(2)
        .mount(&server)
        .await;
    let revision = format!("sha256:{}", "0a".repeat(32));
    for (arguments, query) in [
        (
            vec![
                "--workflow",
                "permit",
                "--workflow-revision",
                revision.as_str(),
                "--step",
                "await-review",
                "--failure-code",
                "none",
                "--uncertain",
                "false",
                "--current",
            ],
            format!("limit=20&workflow=permit&workflowRevision={revision}&step=await-review&failureCode=none&uncertain=false&current=true"),
        ),
        (
            vec![
                "--waiting",
                "--deadline-before",
                "2026-10-10T14:00:00+02:00",
                "--wait-ends-before",
                "2026-10-11T12:00:00Z",
                "--open-work",
                "--order",
                "deadline",
                "--workflow",
                "permit",
                "--ran-out",
                "wait",
                "--ran-out-step",
                "await-payment",
                "--ran-out-after",
                "2026-10-01T14:00:00+02:00",
                "--ran-out-before",
                "2026-10-08T12:00:00Z",
            ],
            "limit=20&workflow=permit&waiting=true&deadlineBefore=2026-10-10T12:00:00Z&waitEndsBefore=2026-10-11T12:00:00Z&ranOut=wait&ranOutStep=await-payment&ranOutAfter=2026-10-01T12:00:00Z&ranOutBefore=2026-10-08T12:00:00Z&openWork=true&order=deadline".to_owned(),
        ),
    ] {
        let output = remote_json(&server, root.path(), "list", &arguments).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.last().unwrap().url.query(), Some(query.as_str()));
    }
    for refused in [
        vec!["--step", "await-review"],
        vec!["--workflow-revision", revision.as_str()],
        vec!["--workflow", "permit", "--workflow-revision", "sha256:00"],
        vec!["--deadline-before", "tomorrow"],
        vec!["--order", "newest"],
        vec!["--ran-out", "wait"],
        vec!["--ran-out-after", "2026-10-01T12:00:00Z"],
        vec!["--workflow", "permit", "--ran-out-step", "await-payment"],
    ] {
        let output = remote_json(&server, root.path(), "list", &refused).await;
        assert_eq!(output.status.code(), Some(2), "{refused:?}");
    }
    server.verify().await;
}

#[tokio::test]
async fn counts_forward_their_workflow_and_times() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/run-counts"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"groups":[]})))
        .expect(2)
        .mount(&server)
        .await;
    for (arguments, query) in [
        (vec![], None),
        (
            vec![
                "--workflow",
                "permit",
                "--deadline-before",
                "2026-10-10T14:00:00+02:00",
                "--wait-ends-before",
                "2026-10-11T12:00:00Z",
                "--ran-out-after",
                "2026-10-01T12:00:00Z",
                "--ran-out-before",
                "2026-10-08T12:00:00Z",
            ],
            Some("workflow=permit&deadlineBefore=2026-10-10T12:00:00Z&waitEndsBefore=2026-10-11T12:00:00Z&ranOutAfter=2026-10-01T12:00:00Z&ranOutBefore=2026-10-08T12:00:00Z"),
        ),
    ] {
        let output = remote_json(&server, root.path(), "counts", &arguments).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.last().unwrap().url.query(), query);
    }
    for refused in [
        ["--workflow", "a.b"],
        ["--ran-out-after", "2026-10-01T12:00:00Z"],
    ] {
        let output = remote_json(&server, root.path(), "counts", &refused).await;
        assert_eq!(output.status.code(), Some(2), "{refused:?}");
    }
    server.verify().await;
}

#[tokio::test]
async fn history_forwards_its_run_limit_and_cursor() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .and(path(format!("/v1/runs/{RUN}/history")))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"items":[]})))
        .expect(2)
        .mount(&server)
        .await;
    for (arguments, query) in [
        (vec!["--run", RUN], "limit=20"),
        (
            vec!["--run", RUN, "--limit", "5", "--cursor", "opaque-next"],
            "limit=5&cursor=opaque-next",
        ),
    ] {
        let output = remote_json(&server, root.path(), "history", &arguments).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.last().unwrap().url.query(), Some(query));
    }
    for arguments in [vec!["--run", RUN, "--limit", "101"], vec!["--limit", "5"]] {
        let output = remote_json(&server, root.path(), "history", &arguments).await;
        assert_eq!(output.status.code(), Some(2));
    }
    server.verify().await;
}

#[tokio::test]
async fn list_forwards_the_office_filter_beside_the_others_and_refuses_an_invalid_name() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    Mock::given(method("GET"))
        .and(path("/v1/runs"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"runs":[]})))
        .expect(2)
        .mount(&server)
        .await;
    for (arguments, query) in [
        (
            vec!["--office", "permits_2-a"],
            "limit=20&office=permits_2-a",
        ),
        (
            vec![
                "--limit",
                "5",
                "--cursor",
                "opaque_cursor",
                "--state",
                "finished",
                "--attention",
                "false",
                "--office",
                "permits",
                "--unknown-reminders",
                "--outcome",
                "refused",
            ],
            "limit=5&cursor=opaque_cursor&state=finished&attention=false&office=permits&reminder=unknown&outcome=refused",
        ),
    ] {
        let output = remote_json(&server, root.path(), "list", &arguments).await;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.last().unwrap().url.query(), Some(query));
    }
    let long_office = "o".repeat(65);
    for value in ["", "per.mits", "permit office", long_office.as_str()] {
        let output = remote_json(&server, root.path(), "list", &["--office", value]).await;
        assert_eq!(output.status.code(), Some(2), "--office {value:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.cli.usage");
        assert_eq!(
            finding["message"], "invalid value for --office",
            "{value:?}"
        );
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
    server.verify().await;
}

const LINKED_RUN: &str = "0b1c2d3e-4f50-4a6b-8c7d-9e0f1a2b3c4d";

/// Each office command with complete arguments and the one body it sends.
fn office_commands() -> [(&'static str, Vec<&'static str>, Value); 3] {
    [
        (
            "resolve-follow-up",
            vec!["--run", RUN, "--operator-reference", "TKT-7"],
            json!({"reasonCode": "settled-out-of-band", "operatorReference": "TKT-7"}),
        ),
        (
            "accept-late-decision",
            vec!["--run", RUN, "--operator-reference", "DISP-3"],
            json!({"reasonCode": "other", "operatorReference": "DISP-3"}),
        ),
        (
            "resolve-late-decision",
            vec![
                "--run",
                RUN,
                "--outcome-reference",
                "DISP-3",
                "--notice-reference",
                "NOTE-4",
            ],
            json!({"outcomeReference": "DISP-3", "noticeReference": "NOTE-4"}),
        ),
    ]
}

#[tokio::test]
async fn office_commands_post_one_request_with_the_fixed_reason_and_references() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let handover = json!({
        "run": {"runId": RUN, "state": "finished"},
        "steps": [],
        "followUp": {
            "office": "permits",
            "work": "decide-late",
            "resolution": "recorded-reference",
            "recordedAt": "2026-10-30T10:00:00Z",
            "resolvedAt": "2026-10-31T10:00:00Z",
            "resolvedBy": "person"
        }
    });
    let linked = json!({"runId": LINKED_RUN, "state": "running", "step": "apply-decision"});
    for (command, arguments, body) in office_commands() {
        let accepts = command == "accept-late-decision";
        let mut handover = handover.clone();
        if command == "resolve-late-decision" {
            handover["followUp"]["resolution"] = json!("source-confirmation-required");
        }
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/{command}")))
            .and(header("authorization", format!("Bearer {TOKEN}")))
            .and(body_json(&body))
            .respond_with(ResponseTemplate::new(200).set_body_json(if accepts {
                &linked
            } else {
                &handover
            }))
            .expect(1)
            .mount(&server)
            .await;
        let output = remote_json(&server, root.path(), command, &arguments).await;
        assert!(
            output.status.success(),
            "{command}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(output.stderr.is_empty(), "{command}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["command"], command);
        assert_eq!(report["ok"], true, "{command}");
        if accepts {
            // The linked run sits under run, as a started run does, so its
            // state never reads as the state of this command or of --run.
            assert_eq!(report["run"], linked);
            assert_ne!(report["run"]["runId"], RUN);
            for key in linked.as_object().unwrap().keys() {
                assert!(report.get(key).is_none(), "flat {key}");
            }
        } else {
            assert_eq!(report["run"], handover["run"], "{command}");
            assert_eq!(report["followUp"], handover["followUp"], "{command}");
        }
        assert!(!report.to_string().contains(TOKEN));
        assert_one_run_request(&server, command).await;
        server.verify().await;
        server.reset().await;
    }
}

/// The text form also tells a recorded reference from a service's confirmation.
#[tokio::test]
async fn a_closed_handover_shows_who_closed_it() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (command, option, by) in [
        ("resolve-follow-up", "--operator-reference", "person"),
        ("confirm-follow-up", "--reason-code", "service"),
    ] {
        let value = if by == "person" {
            "TKT-7"
        } else {
            "settled-out-of-band"
        };
        let resolution = if by == "person" {
            "recorded-reference"
        } else {
            "source-confirmation-required"
        };
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/{command}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "run": {"runId": RUN, "state": "finished"},
                "steps": [],
                "followUp": {
                    "office": "permits",
                    "work": "Check the case.",
                    "resolution": resolution,
                    "recordedAt": "2026-10-30T10:00:00Z",
                    "resolvedAt": "2026-10-31T10:00:00Z",
                    "resolvedBy": by
                }
            })))
            .expect(1)
            .mount(&server)
            .await;
        let arguments = ["--run", RUN, option, value];
        let output = remote(&server, root.path(), "human", command, &arguments).await;
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{command}: {text}");
        assert!(text.contains(&format!("resolvedBy: {by}")), "{text}");
        server.verify().await;
        server.reset().await;
    }
}

/// A source confirmation sends its reason code alone, and reports success only
/// when the answer shows the selected handover closed.
#[tokio::test]
async fn confirm_follow_up_sends_no_evidence_and_requires_a_closed_handover() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let arguments = ["--run", RUN, "--reason-code", "settled-out-of-band"];
    for (resolved_at, code) in [(json!("2026-10-31T10:00:00Z"), 0), (Value::Null, 1)] {
        let answer = json!({"run": {"runId": RUN, "state": "finished"}, "steps": [],
            "followUp": {"resolution": "source-confirmation-required", "resolvedAt": resolved_at}});
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/confirm-follow-up")))
            .and(body_json(json!({"reasonCode": "settled-out-of-band"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(&answer))
            .expect(1)
            .mount(&server)
            .await;
        let output = remote_json(&server, root.path(), "confirm-follow-up", &arguments).await;
        assert_eq!(output.status.code(), Some(code), "{answer}");
        assert_one_run_request(&server, "confirm-follow-up").await;
        server.verify().await;
        server.reset().await;
    }
    let mut referenced = arguments.to_vec();
    referenced.extend(["--operator-reference", "TKT-7"]);
    let output = remote_json(&server, root.path(), "confirm-follow-up", &referenced).await;
    assert_eq!(output.status.code(), Some(2));
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// A continuation is a new run. An answer that names none, or names the
/// original run, gives the office nothing it can follow.
#[tokio::test]
async fn accept_late_decision_refuses_a_success_without_a_distinct_linked_run() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for answer in [
        json!({"runId": RUN, "state": "finished"}),
        json!({"runId": "invalid", "state": "running"}),
        json!({"runId": "00000000-0000-0000-0000-000000000000", "state": "running"}),
        json!({"state": "running"}),
        json!({"runId": null, "state": "running"}),
        json!({"run": {"runId": LINKED_RUN}}),
    ] {
        production_probe(&server).await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/accept-late-decision")))
            .respond_with(ResponseTemplate::new(200).set_body_json(&answer))
            .expect(1)
            .mount(&server)
            .await;
        let output = remote_json(
            &server,
            root.path(),
            "accept-late-decision",
            &["--run", RUN, "--operator-reference", "DISP-3"],
        )
        .await;
        assert_eq!(output.status.code(), Some(1), "{answer}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["command"], "accept-late-decision");
        assert_eq!(report["ok"], false, "{answer}");
        assert!(report.get("run").is_none(), "{answer}");
        let finding = &report["diagnostics"][0];
        assert_eq!(
            finding["code"], "coordinator.command.continuation-unconfirmed",
            "{answer}"
        );
        let action = finding["suggestedAction"].as_str().unwrap();
        for phrase in ["coordinatorctl inspect", "followUp.continuation"] {
            assert!(action.contains(phrase), "{answer}: {action}");
        }
        assert_names_no_other_action(action);
        assert_one_run_request(&server, "accept-late-decision").await;
        server.verify().await;
        server.reset().await;
    }
}

/// A handover is closed only when inspection of the selected run shows it
/// resolved with no notice still due.
#[tokio::test]
async fn resolutions_refuse_a_success_that_does_not_show_the_handover_closed() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (command, arguments, _) in office_commands() {
        let (expected, wrong) = match command {
            "resolve-follow-up" => ("recorded-reference", "source-confirmation-required"),
            "resolve-late-decision" => ("source-confirmation-required", "recorded-reference"),
            _ => continue,
        };
        let closed = json!({"office": "permits", "resolution": expected, "resolvedAt": "2026-10-31T10:00:00Z"});
        let mut open = closed.clone();
        open["resolvedAt"] = Value::Null;
        let mut due = closed.clone();
        due["noticeRequired"] = json!(true);
        let missing_time = json!({"resolution":expected,"resolvedAt": ""});
        let unclear_notice = json!({"resolution":expected,"resolvedAt":"2026-10-31T10:00:00Z","noticeRequired":"true"});
        let wrong_duty = json!({"resolution":wrong,"resolvedAt":"2026-10-31T10:00:00Z"});
        for (case, run, follow_up) in [
            ("another run", LINKED_RUN, Some(&closed)),
            ("no handover", RUN, None),
            ("still open", RUN, Some(&open)),
            ("notice still due", RUN, Some(&due)),
            ("missing timestamp", RUN, Some(&missing_time)),
            ("invalid notice status", RUN, Some(&unclear_notice)),
            ("different duty", RUN, Some(&wrong_duty)),
        ] {
            let mut answer = json!({"run": {"runId": run, "state": "finished"}, "steps": []});
            if let Some(follow_up) = follow_up {
                answer["followUp"] = follow_up.clone();
            }
            production_probe(&server).await;
            Mock::given(method("POST"))
                .and(path(format!("/v1/runs/{RUN}/{command}")))
                .respond_with(ResponseTemplate::new(200).set_body_json(&answer))
                .expect(1)
                .mount(&server)
                .await;
            let output = remote_json(&server, root.path(), command, &arguments).await;
            assert_eq!(output.status.code(), Some(1), "{command} {case}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["command"], command);
            assert_eq!(report["ok"], false, "{command} {case}");
            assert!(report.get("followUp").is_none(), "{command} {case}");
            let finding = &report["diagnostics"][0];
            assert_eq!(
                finding["code"], "coordinator.command.resolution-unconfirmed",
                "{command} {case}"
            );
            let action = finding["suggestedAction"].as_str().unwrap();
            assert!(action.contains("coordinatorctl inspect"), "{action}");
            assert_names_no_other_action(action);
            assert_one_run_request(&server, command).await;
            server.verify().await;
            server.reset().await;
        }
    }
}

/// Each refusal is answered for the command that met it. A recovery operator
/// records a reference and the officer a late decision policy names decides,
/// so neither is sent to the other's command or to a run recovery action.
#[tokio::test]
async fn office_commands_name_their_own_fix_for_a_refusal_and_never_another_duty() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    for (command, arguments, _) in office_commands() {
        let late = command != "resolve-follow-up";
        let references = if command == "resolve-late-decision" {
            vec!["--outcome-reference", "--notice-reference"]
        } else {
            vec!["--operator-reference"]
        };
        let mut cases = vec![
            (
                409,
                "reconcile.refused",
                vec!["coordinatorctl inspect", "followUp"],
            ),
            (
                403,
                "operation.not-authorized",
                if late {
                    vec!["lateDecisionPolicies"]
                } else {
                    vec!["recoveryProfiles"]
                },
            ),
            (400, "request.reason-invalid", references.clone()),
            // The shared advice still answers what is no office matter.
            (404, "run.not-visible", vec!["--run"]),
            (409, "execution.held", vec!["release-restore-hold"]),
        ];
        if late {
            cases.push((409, "admission.recovery-only", vec!["serving deployment"]));
        }
        if command == "resolve-late-decision" {
            cases.push((400, "request.invalid", references));
        }
        for (status, code, wanted) in cases {
            production_probe(&server).await;
            Mock::given(method("POST"))
                .and(path(format!("/v1/runs/{RUN}/{command}")))
                .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                    "detail": "the requested operation could not complete",
                    "code": code,
                    "suggestedAction": "service-supplied-advice-marker"
                })))
                .expect(1)
                .mount(&server)
                .await;
            let output = remote_json(&server, root.path(), command, &arguments).await;
            assert_eq!(output.status.code(), Some(1), "{command} {code}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["command"], command);
            let finding = &report["diagnostics"][0];
            assert_eq!(finding["code"], "coordinator.command.service-refused");
            assert!(finding["message"].as_str().unwrap().contains(code));
            let action = finding["suggestedAction"].as_str().unwrap();
            for phrase in wanted {
                assert!(action.contains(phrase), "{command} {code}: {action}");
            }
            assert_names_no_other_action(action);
            for wrong in match code {
                "reconcile.refused" => vec!["held mutation", "prepared command"],
                "operation.not-authorized" => vec!["startingProfiles", "requester"],
                "admission.recovery-only" => vec!["starts"],
                "request.reason-invalid" | "request.invalid" => vec!["--reason-code"],
                _ => vec![],
            } {
                assert!(!action.contains(wrong), "{command} {code}: {action}");
            }
            assert!(!report
                .to_string()
                .contains("service-supplied-advice-marker"));
            assert_one_run_request(&server, command).await;
            server.verify().await;
            server.reset().await;
        }
    }
}

#[tokio::test]
async fn office_commands_check_their_arguments_and_call_no_service_without_them() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let long_reference = "r".repeat(65);
    for (command, arguments, _) in office_commands() {
        let complete = arguments
            .chunks(2)
            .map(|pair| (pair[0], pair[1]))
            .collect::<Vec<_>>();
        for (missing, _) in &complete {
            let arguments = complete
                .iter()
                .filter(|(name, _)| name != missing)
                .flat_map(|(name, value)| [*name, *value])
                .collect::<Vec<_>>();
            let output = remote_json(&server, root.path(), command, &arguments).await;
            assert_eq!(output.status.code(), Some(2), "{command} without {missing}");
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let finding = &report["diagnostics"][0];
            assert_eq!(finding["code"], "coordinator.cli.usage");
            assert!(
                finding["message"].as_str().unwrap().contains(missing),
                "{command}: {finding}"
            );
        }
        for (refused, _) in &complete {
            let values = if *refused == "--run" {
                vec!["not-a-uuid"]
            } else {
                vec!["", "has space", "tkt?7", long_reference.as_str()]
            };
            for value in values {
                let arguments = complete
                    .iter()
                    .flat_map(|(name, kept)| [*name, if name == refused { value } else { *kept }])
                    .collect::<Vec<_>>();
                let output = remote_json(&server, root.path(), command, &arguments).await;
                assert_eq!(
                    output.status.code(),
                    Some(2),
                    "{command} {refused} {value:?}"
                );
                let report: Value = serde_json::from_slice(&output.stdout).unwrap();
                let finding = &report["diagnostics"][0];
                assert_eq!(finding["code"], "coordinator.cli.usage");
                assert_eq!(
                    finding["message"],
                    format!("invalid value for {refused}"),
                    "{command} {value:?}"
                );
            }
        }
        // The reason code is fixed for each office command, so none is taken.
        let mut reasoned = arguments.clone();
        reasoned.extend(["--reason-code", "incident"]);
        let output = remote_json(&server, root.path(), command, &reasoned).await;
        assert_eq!(output.status.code(), Some(2), "{command} --reason-code");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], "coordinator.cli.usage");
        assert!(
            finding["message"]
                .as_str()
                .unwrap()
                .contains("--reason-code"),
            "{command}: {finding}"
        );
    }
    // One ticket cannot stand for both the outcome and the notice.
    let output = remote_json(
        &server,
        root.path(),
        "resolve-late-decision",
        &[
            "--run",
            RUN,
            "--outcome-reference",
            "DISP-3",
            "--notice-reference",
            "DISP-3",
        ],
    )
    .await;
    assert_eq!(output.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.command.usage");
    for flag in ["--outcome-reference", "--notice-reference"] {
        assert!(
            finding["message"].as_str().unwrap().contains(flag),
            "{finding}"
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[test]
fn office_command_help_states_each_duty_and_its_arguments() {
    for (command, wanted) in [
        ("list", vec!["--office"]),
        (
            "resolve-follow-up",
            vec!["--run", "--operator-reference", "settled-out-of-band"],
        ),
        (
            "accept-late-decision",
            vec!["--run", "--operator-reference", "linked run"],
        ),
        (
            "resolve-late-decision",
            vec!["--run", "--outcome-reference", "--notice-reference"],
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args([command, "--help"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{command}");
        assert!(output.stderr.is_empty(), "{command}");
        // Help wraps to the terminal, so phrases are matched on single spaces.
        let help = String::from_utf8(output.stdout)
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        for phrase in wanted {
            assert!(help.contains(phrase), "{command} help lacks {phrase:?}");
        }
        if command != "list" {
            // The reason code is fixed, so help offers no flag for it.
            assert!(!help.contains("--reason-code"), "{command}");
        }
    }
}

/// A cancel sends what the operator inspected, and only when they give it.
#[tokio::test]
async fn cancel_can_confirm_what_was_inspected() {
    let base = ["cancel", "--run", RUN, "--reason-code", "incident"];
    let inspected = ["--expected-step", "notify", "--expected-generation", "2"];
    let looked = ["--operator-reference", "INC-2026-10-12"];
    let attempt = ["--expected-attempt", "3"];
    for (more, expected) in [
        (vec![], None),
        (
            inspected.to_vec(),
            Some(json!({"step":"notify","generation":2,"held":false})),
        ),
        (
            [&inspected[..], &["--expected-held"]].concat(),
            Some(json!({"step":"notify","generation":2,"held":true})),
        ),
        (
            [
                &inspected[..],
                &attempt,
                &looked,
                &["--checked", "receiver"],
            ]
            .concat(),
            Some(
                json!({"step":"notify","generation":2,"held":false,"checked":"receiver","attempt":3}),
            ),
        ),
        (
            [
                &inspected[..],
                &attempt,
                &looked,
                &["--checked", "payment-provider"],
            ]
            .concat(),
            Some(
                json!({"step":"notify","generation":2,"held":false,"checked":"payment-provider","attempt":3}),
            ),
        ),
    ] {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let token = root.path().join("token");
        fs::write(&token, TOKEN).unwrap();
        Mock::given(method("GET"))
            .and(path("/v1/doctor"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/cancel")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state":"cancelled"})))
            .expect(1)
            .mount(&server)
            .await;
        let origin = server.uri();
        let arguments: Vec<&str> = [&base[..], &more[..]].concat();
        let arguments: Vec<String> = arguments.into_iter().map(str::to_owned).collect();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
                .env_remove("REGISTRY_STACK_POSTURE")
                .args(["--format", "json"])
                .args(arguments)
                .args(["--url", &origin, "--token-file"])
                .arg(token)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(output.status.success(), "{output:?}");
        let requests = server.received_requests().await.unwrap();
        let sent: Value = serde_json::from_slice(&requests.last().unwrap().body).unwrap();
        assert_eq!(sent["reasonCode"], "incident");
        assert_eq!(sent.get("expected"), expected.as_ref());
    }
    for half in [
        &["--expected-step", "notify"][..],
        &["--expected-generation", "2"],
        &["--expected-held"],
        &["--expected-step", "notify", "--expected-generation", "0"],
        &[&inspected[..], &attempt, &["--checked", "receiver"]].concat(),
        &[&looked[..], &attempt, &["--checked", "receiver"]].concat(),
        &[&inspected[..], &looked, &["--checked", "receiver"]].concat(),
        &[&inspected[..], &looked, &attempt].concat(),
        &[
            &inspected[..],
            &attempt,
            &looked,
            &["--checked", "nobody-can-tell"],
        ]
        .concat(),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(base)
            .args(half)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{half:?}");
    }
}

/// A retry sends the step, its generation and the code that the operator names,
/// and only when they give them.
#[tokio::test]
async fn retry_same_can_name_what_was_inspected() {
    let base = ["retry-same", "--run", RUN, "--reason-code", "incident"];
    let inspected = ["--expected-step", "notify", "--expected-generation", "2"];
    let named = [&inspected[..], &["--expected-code", "caller-changed"]].concat();
    for (more, expected) in [
        (vec![], None),
        (
            inspected.to_vec(),
            Some(json!({"step":"notify","generation":2})),
        ),
        (
            named,
            Some(json!({"step":"notify","generation":2,"code":"caller-changed"})),
        ),
    ] {
        let server = MockServer::start().await;
        let root = tempfile::tempdir().unwrap();
        let token = root.path().join("token");
        fs::write(&token, TOKEN).unwrap();
        Mock::given(method("GET"))
            .and(path("/v1/doctor"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/runs/{RUN}/retry-same")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"runId":RUN,"status":"retry-scheduled"})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let origin = server.uri();
        let arguments: Vec<&str> = [&base[..], &more[..]].concat();
        let arguments: Vec<String> = arguments.into_iter().map(str::to_owned).collect();
        let output = tokio::task::spawn_blocking(move || {
            Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
                .env_remove("REGISTRY_STACK_POSTURE")
                .args(["--format", "json"])
                .args(arguments)
                .args(["--url", &origin, "--token-file"])
                .arg(token)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(output.status.success(), "{output:?}");
        let requests = server.received_requests().await.unwrap();
        let sent: Value = serde_json::from_slice(&requests.last().unwrap().body).unwrap();
        assert_eq!(sent.get("expected"), expected.as_ref());
    }
    for half in [
        &["--expected-code", "caller-changed"][..],
        &["--expected-step", "notify"],
        &["--expected-generation", "2"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(base)
            .args(half)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{half:?}");
    }
}

/// Every typed command reads through the declared posture, so a development
/// peer is refused under production and accepted under development, with the
/// same refusal as `doctor`.
#[tokio::test]
async fn typed_commands_refuse_a_development_peer_only_in_production() {
    let status_path = format!("/v1/runs/{RUN}");
    let cancel_path = format!("/v1/runs/{RUN}/cancel");
    let cases: [(&[&str], &str, &str); 5] = [
        (&["doctor"], "GET", "/v1/doctor"),
        (&["counts"], "GET", "/v1/run-counts"),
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
    // A failure never suggests erasing, nor says what was erased.
    for forbidden in [
        TOKEN,
        RETAIN_PREVIEW_NOTICE,
        "--apply",
        "Nothing was erased",
    ]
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
async fn retain_refusals_give_fixed_advice_without_retry_or_service_text() {
    let server = MockServer::start().await;
    let root = tempfile::tempdir().unwrap();
    let service_text = [
        "service-supplied-title-marker",
        "service-supplied-detail-marker",
        "service-supplied-advice-marker",
    ];
    let retention_hint = "Choose a --before cutoff in the past.";
    let service_hint = "Check that --url names a matching Coordinator service";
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
        (
            false,
            true,
            400,
            Some("request.invalid"),
            Some(service_hint),
        ),
        (
            false,
            false,
            400,
            Some("request.invalid"),
            Some(service_hint),
        ),
        (true, true, 400, Some("request.invalid"), Some(service_hint)),
        (
            true,
            false,
            400,
            Some("request.invalid"),
            Some(service_hint),
        ),
        (
            false,
            true,
            409,
            Some("request.invalid"),
            Some(service_hint),
        ),
        (false, true, 400, None, Some(service_hint)),
        (false, true, 502, None, Some(service_hint)),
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
            "title": service_text[0],
            "detail": service_text[1],
            "suggestedAction": service_text[2]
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
                forbidden: &service_text,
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
                forbidden: &["raw-response-marker"],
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
            forbidden: &[],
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

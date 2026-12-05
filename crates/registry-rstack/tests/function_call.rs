// SPDX-License-Identifier: Apache-2.0

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const BEARER: &str = "synthetic-function-token-canary";

fn caller_file(root: &Path, origin: &str) -> std::path::PathBuf {
    let deployment = root.join("identity-deployment.yaml");
    std::fs::write(
        &deployment,
        r#"apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit: {handle: default, name: Registry}
publicOrigin: https://service.example.test
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("service.yaml"),
        r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {publicService: permits, manifest: manifest.yaml}
roles:
  reader:
    actorKind: service
    accessProfiles: {breg: [case-read]}
functions:
  draft-notice:
    callers: {machine: {}}
"#,
    )
    .unwrap();
    let facts = root.join("facts.yaml");
    std::fs::write(
        &facts,
        include_bytes!("../../registry-thunderid-tooling/fixtures/identity/facts-breg.yaml"),
    )
    .unwrap();
    let generated = root.join("identity");
    registry_thunderid_tooling::identity_generate::generate_to_directory(
        &deployment,
        &[facts],
        &generated,
    )
    .unwrap();
    let file = generated.join("secrets/function-caller.yaml");
    let caller = std::fs::read_to_string(&file)
        .unwrap()
        .replace("https://service.example.test", origin)
        .replace("https://id.registry.example", origin);
    std::fs::write(&file, caller).unwrap();
    file
}

fn next_request(listener: &TcpListener) -> (std::net::TcpStream, String, Vec<u8>) {
    let (socket, _) = listener.accept().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(socket);
    let mut headers = String::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        assert!(reader.read_line(&mut line).unwrap() > 0);
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse().unwrap();
        }
        headers.push_str(&line);
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (reader.into_inner(), headers, body)
}

fn reply(mut socket: std::net::TcpStream, status: &str, body: &str) {
    write!(socket,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ).unwrap();
}

#[test]
fn missing_caller_file_names_the_flag_and_environment_variable() {
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["function", "call", "draft-notice"])
        .env_remove("RSTACK_FUNCTION_CALLER")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--caller"), "{error}");
    assert!(error.contains("RSTACK_FUNCTION_CALLER"), "{error}");
}

#[test]
fn preview_role_has_an_explicit_release_boundary() {
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["function", "call", "draft-notice", "--as", "scheduler"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("preview issuer"), "{error}");
}

#[test]
fn invocation_uses_the_generated_credential_and_reports_only_the_function_answer() {
    for (status, expected, reflected) in [
        ("200 OK", 0, false),
        ("403 Forbidden", 1, false),
        ("503 Service Unavailable", 3, false),
        ("200 OK", 3, true),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let scratch = tempfile::tempdir().unwrap();
        let file = caller_file(scratch.path(), &origin);
        let input = scratch.path().join("request.json");
        std::fs::write(&input, r#"{"reference":"example"}"#).unwrap();
        let server = std::thread::spawn(move || {
            let (socket, headers, body) = next_request(&listener);
            assert!(headers.starts_with("POST /oauth2/token HTTP/1.1\r\n"));
            let form = std::str::from_utf8(&body).unwrap();
            assert!(form.contains("grant_type=client_credentials"));
            assert!(form.contains("client_id=permits-functions-caller"));
            assert!(form.contains("resource=urn%3Aregistry%3Aservice%3Apermits%3Afunctions"));
            assert!(form.contains("scope=function%3Adraft-notice"));
            reply(
                socket,
                "200 OK",
                &format!(r#"{{"access_token":"{BEARER}","token_type":"Bearer","expires_in":300}}"#),
            );
            let (socket, headers, body) = next_request(&listener);
            assert!(headers
                .starts_with("PATCH /api/machine/functions/draft-notice/suffix HTTP/1.1\r\n"));
            assert!(headers.contains(&format!("authorization: Bearer {BEARER}\r\n")));
            assert!(headers.contains("idempotency-key: nightly-2026-01-01\r\n"));
            assert_eq!(body, br#"{"reference":"example"}"#);
            reply(
                socket,
                status,
                if reflected {
                    BEARER
                } else {
                    r#"{"answer":"ready"}"#
                },
            );
        });
        let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
        command
            .args([
                "function",
                "call",
                "draft-notice",
                "--path",
                "/suffix",
                "--method",
                "PATCH",
                "--key",
                "nightly-2026-01-01",
                "--body",
            ])
            .arg(&input);
        if expected == 0 {
            command
                .env("RSTACK_FUNCTION_CALLER", "unused")
                .arg("--caller")
                .arg(&file);
        } else {
            command.env("RSTACK_FUNCTION_CALLER", &file);
        }
        let output = command.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(expected),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if reflected {
            assert!(output.stdout.is_empty());
        } else {
            assert_eq!(output.stdout, br#"{"answer":"ready"}"#);
        }
        assert!(!String::from_utf8_lossy(&output.stderr).contains(BEARER));
        server.join().unwrap();
    }
}

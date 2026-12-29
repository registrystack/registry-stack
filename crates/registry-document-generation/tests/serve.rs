//! End-to-end serve tests: the real `registry-document-generation` binary serving real
//! requests, spawning real supervised workers, writing a real audit file
//! through the platform audit writer. They cover the render route end to end:
//! authentication, the PDF and JSON answers, the paired audit entries,
//! package verification at startup and per render, body limits, bounded
//! problems and pathological renders.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::{answers_render_health, reserved_port, reserved_port_on, server_output};

/// How long a test waits for an answer, past every render deadline used here.
const ANSWER_LIMIT: Duration = Duration::from_secs(360);

const API_KEY: &str = "test-key-0123456789abcdef0123456789abcdef";

/// No render of these tests may meet its deadline: on a loaded machine a worker
/// has taken longer than 20 seconds to start and render.
const DEFAULT_LIMITS: &str = "limits:\n  renderTimeoutSeconds: 300\n  maximumOutputBytes: 8388608\n  maximumRequestBytes: 8388608\n  maximumConcurrentRenders: 2\n";

struct Server {
    child: Child,
    stderr: File,
    port: u16,
    #[allow(dead_code)]
    home: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Secret files must be owner-only: the config crate refuses anything else.
fn write_secret(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("crate sits at crates/registry-document-generation")
        .to_path_buf()
}

fn physical_tempdir() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().canonicalize().expect("physical tempdir path");
    (dir, path)
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap().path();
        let target = to.join(entry.file_name().unwrap());
        if entry.is_dir() {
            copy_dir(&entry, &target);
        } else {
            std::fs::copy(&entry, &target).unwrap();
        }
    }
}

/// Build a deployment home: verified Document Generation package, key file, audit dir,
/// runtime.yaml. Returns (home, runtime_path, port).
fn deployment(limits: &str, bundle_source: &Path) -> (PathBuf, PathBuf, u16) {
    let (home_guard, home) = physical_tempdir();
    let bundle = home.join("bundle");
    copy_dir(bundle_source, &bundle);
    write_secret(&home.join("api.key"), API_KEY);
    std::fs::create_dir(home.join("audit")).unwrap();
    let port = reserved_port();
    let runtime = format!(
        "apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1\nkind: DocumentGenerationRuntimeConfig\nlistener:\n  bind: 127.0.0.1:{port}\n  shutdownGraceMilliseconds: 5000\npackage:\n  root: {}\nsecretProviders:\n  file:\n    root: {}\nauthentication:\n  apiKeyRef: secret:file/api.key\n{limits}audit:\n  path: {}\n  retentionDays: 90\n",
        bundle.display(),
        home.display(),
        audit_file(&home).display()
    );
    let runtime_path = home.join("runtime.yaml");
    std::fs::write(&runtime_path, runtime).unwrap();
    let _ = home_guard.keep();
    (home, runtime_path, port)
}

#[test]
fn shared_key_requires_explicit_loopback_development() {
    let (home, runtime, port) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let original = std::fs::read_to_string(&runtime).unwrap();
    let with_bind = |address: &str| {
        original.replace(
            &format!("127.0.0.1:{port}"),
            &format!("\"{address}:{port}\""),
        )
    };
    // A missing file must not replace the posture or bind diagnostic.
    std::fs::remove_file(home.join("api.key")).unwrap();
    for (posture, bind, code) in [
        (
            None,
            "127.0.0.1",
            "document-generation.posture.shared-api-key",
        ),
        (
            Some("production"),
            "127.0.0.1",
            "document-generation.posture.shared-api-key",
        ),
        (
            Some("development"),
            "10.0.0.7",
            "document-generation.runtime.shared-key-requires-loopback",
        ),
        (
            Some("development"),
            "0.0.0.0",
            "document-generation.runtime.shared-key-requires-loopback",
        ),
        (
            Some("development"),
            "[::]",
            "document-generation.runtime.shared-key-requires-loopback",
        ),
        (
            Some("development"),
            "[::ffff:127.0.0.1]",
            "document-generation.runtime.public-bind",
        ),
    ] {
        let mut text = with_bind(bind);
        if matches!(bind, "0.0.0.0" | "[::]") {
            text = text.replace(
                "listener:\n",
                "listener:\n  networkExposure: container-private\n",
            );
        }
        std::fs::write(&runtime, text).unwrap();
        for action in ["check", "serve"] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"));
            command
                .env_remove("REGISTRY_STACK_POSTURE")
                .arg(action)
                .arg("--runtime-config")
                .arg(&runtime);
            if let Some(posture) = posture {
                command.args(["--posture", posture]);
            }
            let output = command.output().unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(!output.status.success());
            assert!(
                stderr.contains(code) || stdout.contains(code),
                "{action}: {stderr}{stdout}"
            );
        }
    }

    std::fs::write(&runtime, &original).unwrap();
    let bundle = home.join("bundle");
    let facts = home.join("identity-facts.json");
    for action in [
        vec!["healthcheck"],
        vec![
            "generate",
            "identity-facts",
            bundle.to_str().unwrap(),
            "--output",
            facts.to_str().unwrap(),
        ],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(&action)
            .arg("--runtime-config")
            .arg(&runtime)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("document-generation.posture.shared-api-key"),
            "{action:?}: {stderr}"
        );
    }
    assert!(!facts.exists());

    let ipv6_port = reserved_port_on(std::net::Ipv6Addr::LOCALHOST.into());
    let on_ipv6 = original.replace(
        &format!("127.0.0.1:{port}"),
        &format!("\"[::1]:{ipv6_port}\""),
    );
    std::fs::write(&runtime, on_ipv6).unwrap();
    let ipv6 = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env("REGISTRY_STACK_POSTURE", "development")
        .args(["check", "--runtime-config"])
        .arg(&runtime)
        .output()
        .unwrap();
    assert!(ipv6.status.success(), "{ipv6:?}");
    assert!(String::from_utf8_lossy(&ipv6.stdout)
        .contains("warning[document-generation.posture.shared-api-key]"));

    write_secret(&home.join("api.key"), API_KEY);
    drop(start_development_server(&runtime));
    std::fs::write(&runtime, original).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["check", "--posture", "development", "--runtime-config"])
        .arg(&runtime)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout)
        .contains("warning[document-generation.posture.shared-api-key]"));
    let server = start_development_server(&runtime);
    let startup = server_output(&server.stderr);
    assert!(
        startup
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .any(|entry| entry["fields"]["message"] == "posture declared"
                && entry["fields"]["posture"] == "development"
                && entry["fields"]["development_settings"] == 1),
        "{startup}"
    );
    assert_eq!(
        startup
            .lines()
            .filter(|line| line.contains("development-only setting in use")
                && line.contains("document-generation.posture.shared-api-key"))
            .count(),
        1,
        "{startup}"
    );
    let response = request(server.port, "GET", "/ready", &[], None);
    let ready: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(
        ready["developmentSettings"],
        serde_json::json!([{"code": "document-generation.posture.shared-api-key", "pointer": "/authentication/apiKeyRef"}])
    );
    let response = request(
        server.port,
        "GET",
        "/v1/document-types",
        &[("Authorization", &format!("Bearer {API_KEY}"))],
        None,
    );
    assert_eq!(response.status, 200);
}

#[test]
fn production_shared_key_refusal_precedes_package_loading() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let text = std::fs::read_to_string(&runtime).unwrap().replace(
        &format!("root: {}", home.join("bundle").display()),
        &format!("root: {}", home.join("missing-package").display()),
    );
    std::fs::write(&runtime, text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["serve", "--runtime-config"])
        .arg(&runtime)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("document-generation.posture.shared-api-key"),
        "{stderr}"
    );
}

fn audit_file(home: &Path) -> PathBuf {
    home.join("audit").join("render.jsonl")
}

/// Point a deployment's audit at standard output instead of its file.
fn audit_to_stdout(home: &Path, runtime_path: &Path) {
    let text = std::fs::read_to_string(runtime_path).unwrap();
    let text = text.replace(
        &format!(
            "  path: {}\n  retentionDays: 90\n",
            audit_file(home).display()
        ),
        "  destination: stdout\n",
    );
    assert!(text.contains("destination: stdout"), "{text}");
    std::fs::write(runtime_path, text).unwrap();
}

fn start_development_server(runtime_path: &Path) -> Server {
    spawn_server(runtime_path, None, "development", Stdio::null())
}

/// The audit stream of a `stdout` destination: a socket pair whose server end
/// is the server's standard output and whose other end the test reads.
struct AuditStream {
    reader: BufReader<UnixStream>,
    server_end: UnixStream,
}

impl AuditStream {
    /// Refuse every later audit write. Shutting the server's end down breaks
    /// the stream for the server whatever else still holds the reading end
    /// open (a concurrently forked child keeps a closed pipe's reader alive
    /// until it execs), so the refusal does not depend on timing.
    fn refuse(&self) {
        self.server_end
            .shutdown(Shutdown::Both)
            .expect("shut down the server's audit stream");
    }
}

/// Start a server whose standard output the test reads: the audit stream
/// of a `stdout` destination.
fn start_server_with_stdout(runtime_path: &Path) -> (Server, AuditStream) {
    let (reading_end, server_end) = UnixStream::pair().expect("audit stream pair");
    reading_end
        .set_read_timeout(Some(ANSWER_LIMIT))
        .expect("audit stream read timeout");
    let stdout = OwnedFd::from(server_end.try_clone().expect("server audit stream handle"));
    let server = spawn_server(runtime_path, None, "development", stdout.into());
    let audit = AuditStream {
        reader: BufReader::new(reading_end),
        server_end,
    };
    (server, audit)
}

/// The fixture listener, accepting quoted IPv6 and bare IPv4 socket addresses.
fn listener_address(text: &str) -> SocketAddr {
    listener_bind(text)
        .trim_start()
        .strip_prefix("bind:")
        .expect("listener bind key")
        .trim()
        .trim_matches('"')
        .parse()
        .expect("listener socket address")
}

fn listener_bind(text: &str) -> &str {
    text.lines()
        .find(|line| line.trim_start().starts_with("bind:"))
        .expect("listener bind")
}

fn spawn_server(
    runtime_path: &Path,
    current_dir: Option<&Path>,
    posture: &str,
    stdout: Stdio,
) -> Server {
    let stderr = tempfile::tempfile().expect("server stderr file");
    let mut command = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"));
    command.env_remove("REGISTRY_STACK_POSTURE");
    command
        .arg("serve")
        .arg("--runtime-config")
        .arg(runtime_path)
        .stdout(stdout)
        .stderr(stderr.try_clone().expect("server stderr handle"));
    if let Some(dir) = current_dir {
        command.current_dir(dir);
    }
    command.args(["--posture", posture]);
    let mut child = command
        .spawn()
        .expect("spawn registry-document-generation serve");
    let address = listener_address(&std::fs::read_to_string(runtime_path).unwrap());
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(status) = child.try_wait().expect("server status") {
            panic!(
                "server exited early with {status}:\n{}",
                server_output(&stderr)
            );
        }
        if answers_render_health(address) {
            return Server {
                child,
                stderr,
                port: address.port(),
                home: PathBuf::from("/tmp"),
            };
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("server did not become healthy in 30s");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn request(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream.set_read_timeout(Some(ANSWER_LIMIT)).unwrap();
    let mut wire =
        format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (name, value) in headers {
        wire.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(body) = body {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    wire.push_str("\r\n");
    stream.write_all(wire.as_bytes()).unwrap();
    if let Some(body) = body {
        stream.write_all(body.as_bytes()).unwrap();
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("status");
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Reply {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

fn receipt_body() -> String {
    let fixture =
        repo_root().join("products/document-generation/bundles/receipt/fixtures/data.json");
    let data = std::fs::read_to_string(&fixture).unwrap();
    format!(r#"{{"issuedAt":"2026-09-16T10:32:00Z","data":{data}}}"#)
}

fn golden_receipt_sha() -> String {
    let golden: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("products/document-generation/golden.json"))
            .unwrap(),
    )
    .unwrap();
    golden["documents"]["receipt"]["pdfSha256"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn audit_lines(home: &Path) -> Vec<String> {
    std::fs::read_dir(home.join("audit"))
        .expect("audit dir")
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name.ends_with(".jsonl") {
                std::fs::read_to_string(&path)
                    .unwrap_or_default()
                    .lines()
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned)
                    .collect()
            } else {
                Vec::new()
            }
        })
        .collect()
}

#[test]
fn serve_health_and_ready() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let digest = registry_platform_config::sha256_uri(
        &std::fs::read(home.join("bundle/SHA256SUMS")).unwrap(),
    );
    let text = std::fs::read_to_string(&runtime).unwrap();
    std::fs::write(
        &runtime,
        text.replace(
            "package:\n",
            &format!("package:\n  expectedDigest: {digest}\n"),
        ),
    )
    .unwrap();
    let server = start_development_server(&runtime);
    let health = request(server.port, "GET", "/health", &[], None);
    assert_eq!(health.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&health.body).expect("health json");
    assert_eq!(body["status"], "ok");
    assert_eq!(
        body["projectVersion"], "1",
        "health reports the served project version: {body}"
    );
    assert!(
        body["rendererVersion"]
            .as_str()
            .is_some_and(|v| v.contains("typst")),
        "health reports the renderer version plus pin: {body}"
    );
    assert_eq!(
        body["bundleHash"].as_str().map(|h| h.len()),
        Some(64),
        "health reports the served bundle hash: {body}"
    );
    let ready = request(server.port, "GET", "/ready", &[], None);
    assert_eq!(ready.status, 200);
    let inventory = request(
        server.port,
        "GET",
        "/v1/document-types",
        &[("Authorization", &format!("Bearer {API_KEY}"))],
        None,
    );
    assert_eq!(inventory.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&inventory.body).unwrap();
    assert_eq!(body["documentTypes"][0]["id"], "receipt");
    assert_eq!(body["projectVersion"], "1");
    assert!(body.get("documents").is_none());
    assert_eq!(
        request(server.port, "GET", "/v1/documents", &[], None).status,
        404
    );
    drop(server);
    let _ = home;
}

/// `/metrics` is served on the metricsListener socket and nowhere else. A
/// refused render is counted by result, and the API listener answers the
/// metrics path with the same not-found as any unknown route.
#[test]
fn the_metrics_listener_serves_the_series_and_the_api_listener_does_not() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let metrics_port = reserved_port();
    let text = std::fs::read_to_string(&runtime).unwrap();
    std::fs::write(
        &runtime,
        text.replace(
            "package:\n",
            &format!("metricsListener:\n  bind: 127.0.0.1:{metrics_port}\npackage:\n"),
        ),
    )
    .unwrap();
    let server = start_development_server(&runtime);
    let refused = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[("Content-Type", "application/json")],
        Some("{}"),
    );
    assert_eq!(refused.status, 401);
    let scraped = request(metrics_port, "GET", "/metrics", &[], None);
    assert_eq!(scraped.status, 200);
    let body = String::from_utf8(scraped.body).expect("text exposition");
    assert!(
        body.contains(
            "document_generation_documents_total{operation=\"render\",result=\"refused\"} 1"
        ),
        "{body}"
    );
    assert!(
        body.contains("document_generation_request_refusals_total{check=\"credential-missing\"} 1"),
        "{body}"
    );
    assert!(
        body.contains("\ndocument_generation_audit_write_failures_total 0\n"),
        "{body}"
    );
    assert!(body.contains("# TYPE document_generation_seal_certificate_expiry_seconds gauge"));
    let on_the_api = request(server.port, "GET", "/metrics", &[], None);
    assert_eq!(on_the_api.status, 404);
    drop(server);
    let _ = home;
}

/// `serve` marks itself non-dumpable before it reads any secret, so another
/// process of the serving user, a render worker included, cannot read its
/// environment. Removing the mark from `serve` fails this test; the control
/// shows the same user reads an unmarked process. A process with
/// `CAP_SYS_PTRACE`, such as root, reads both, so run it as an ordinary user.
#[cfg(target_os = "linux")]
#[test]
fn another_process_of_the_serving_user_cannot_read_the_serving_environment() {
    let mut control = Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("start the control process");
    let control_read = std::fs::read(format!("/proc/{}/environ", control.id()));
    let _ = control.kill();
    let _ = control.wait();
    control_read.expect("the same user reads an unmarked process's environment");

    let (_home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    // Startup has finished, and with it the mark, once health answers.
    assert_eq!(
        request(server.port, "GET", "/health", &[], None).status,
        200
    );
    let error = std::fs::read(format!("/proc/{}/environ", server.child.id()))
        .expect_err("another process of the serving user read its environment");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "{error}"
    );
}

#[test]
fn the_runtime_file_serves_the_same_from_any_working_directory() {
    // The natural deployment layout: runtime file and key files together in
    // deploy/, bundle and audit as siblings one level up. Every path in the
    // runtime file is absolute and the key files resolve under the declared
    // secretProviders.file.root, so the working directory never matters.
    let (_home_guard, home) = physical_tempdir();
    let bundle = home.join("bundle");
    copy_dir(
        &repo_root().join("products/document-generation/bundles/receipt"),
        &bundle,
    );
    let deploy = home.join("deploy");
    std::fs::create_dir_all(&deploy).unwrap();
    write_secret(&deploy.join("api.key"), API_KEY);
    std::fs::create_dir(home.join("audit")).unwrap();
    let port = reserved_port();
    std::fs::write(
        deploy.join("runtime.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/document-generation/runtime/v1alpha1\nkind: DocumentGenerationRuntimeConfig\nlistener:\n  bind: 127.0.0.1:{port}\npackage:\n  root: {bundle}\nsecretProviders:\n  file:\n    root: {deploy}\nauthentication:\n  apiKeyRef: secret:file/api.key\n{DEFAULT_LIMITS}audit:\n  path: {audit}\n  retentionDays: 90\n",
            bundle = bundle.display(),
            deploy = deploy.display(),
            audit = home.join("audit/render.jsonl").display(),
        ),
    )
    .unwrap();
    let elsewhere = tempfile::tempdir().expect("unrelated working directory");
    let server = spawn_server(
        &deploy.join("runtime.yaml"),
        Some(elsewhere.path()),
        "development",
        Stdio::null(),
    );
    let health = request(server.port, "GET", "/health", &[], None);
    assert_eq!(health.status, 200);
    let reply = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(&receipt_body()),
    );
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    drop(server);
    let lines = audit_lines(&home);
    assert!(
        lines.iter().any(|l| l.contains("\"outcome\":\"rendered\"")),
        "the render was audited into the configured audit file: {lines:?}"
    );
}

#[test]
fn api_key_file_with_one_trailing_newline_is_trimmed() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    // Key files written by an editor or `echo` end with one line ending;
    // serve must trim it, not arm a key nobody can present. Both endings
    // count: bare LF is what a Linux deployment writes.
    for ending in ["\n", "\r\n"] {
        write_secret(&home.join("api.key"), &format!("{API_KEY}{ending}"));
        let server = start_development_server(&runtime);
        let reply = request(
            server.port,
            "POST",
            "/v1/render/receipt",
            &[
                ("Authorization", &format!("Bearer {API_KEY}")),
                ("Content-Type", "application/json"),
            ],
            Some(&receipt_body()),
        );
        assert_eq!(
            reply.status,
            200,
            "key file ending in {ending:?}: {}",
            String::from_utf8_lossy(&reply.body)
        );
    }
}

#[test]
fn api_key_with_stray_whitespace_is_refused_at_startup() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    // Anything beyond one trailing line ending (here: a leading space) is a
    // startup error, not a silent permanent 401 with /health green.
    write_secret(&home.join("api.key"), &format!(" {API_KEY}"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args([
            "serve",
            "--posture",
            "development",
            "--runtime-config",
            runtime.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let code = wait_for_exit(&mut child);
    assert_eq!(
        code,
        registry_document_generation::ProblemKind::RuntimeInvalid.exit_code(),
        "stray whitespace in the key file must refuse startup"
    );
}

#[test]
fn problem_details_are_bounded() {
    let (_home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    // HTTP remediation is fixed and value-free even when the refused locale
    // is large. Detailed diagnostics remain with local operator commands.
    let locale = "x".repeat(50_000);
    let data = std::fs::read_to_string(
        repo_root().join("products/document-generation/bundles/receipt/fixtures/data.json"),
    )
    .unwrap();
    let reply = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(&format!(
            r#"{{"locale":"{locale}","issuedAt":"2026-09-16T10:32:00Z","data":{data}}}"#
        )),
    );
    let body = String::from_utf8_lossy(&reply.body).into_owned();
    assert_eq!(reply.status, 400, "{body}");
    let problem: serde_json::Value = serde_json::from_str(&body).expect("problem json");
    let detail = problem["detail"].as_str().expect("detail");
    assert!(
        detail.chars().count() <= 2_048,
        "the detail is capped, found {} characters",
        detail.chars().count()
    );
    assert!(
        !detail.contains(&locale[..64]) && !detail.contains("[truncated]"),
        "fixed remediation carries no caller-controlled locale: {detail}"
    );
}

#[test]
fn a_refused_bind_is_caught_before_startup_touches_the_filesystem() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    // A public bind is refused. The refusal must land before the startup
    // steps with side effects, so a misconfigured deployment leaves no
    // half-made state behind: here, a created audit directory.
    let audit = home.join("audit-elsewhere");
    let text = std::fs::read_to_string(&runtime).unwrap();
    let text = text.replace("bind: 127.0.0.1:", "bind: 0.0.0.0:").replace(
        &format!("path: {}", audit_file(&home).display()),
        &format!("path: {}", audit.join("render.jsonl").display()),
    );
    std::fs::write(&runtime, text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args([
            "serve",
            "--posture",
            "development",
            "--runtime-config",
            runtime.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "a public bind must refuse startup"
    );
    assert!(
        !audit.exists(),
        "startup must not create the audit directory before the bind is accepted"
    );
    // The operator reads the refusal in the shared diagnostic shape
    // (CFG-DIAG-2), positioned at the member, on standard error.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "error[document-generation.runtime.public-bind] {}:4:9 /listener/bind\n",
            runtime.display()
        )),
        "{stderr}"
    );
    assert!(stderr.contains("\n  next: "), "{stderr}");
}

#[test]
fn serve_startup_package_digest_mismatch_uses_common_expected_and_found_shape() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let audit = home.join("audit-elsewhere");
    let expected = format!("sha256:{}", "0".repeat(64));
    let found = registry_platform_config::sha256_uri(
        &std::fs::read(home.join("bundle/SHA256SUMS")).unwrap(),
    );
    let text = std::fs::read_to_string(&runtime).unwrap();
    let text = text
        .replace(
            "package:\n",
            &format!("package:\n  expectedDigest: {expected}\n"),
        )
        .replace(
            &format!("path: {}", audit_file(&home).display()),
            &format!("path: {}", audit.join("render.jsonl").display()),
        );
    std::fs::write(&runtime, text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args([
            "serve",
            "--posture",
            "development",
            "--runtime-config",
            runtime.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(registry_document_generation::ProblemKind::RuntimeInvalid.exit_code()),
        "a pinned digest naming another bundle must refuse startup"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!(
            "package.expectedDigest is {expected} but the package at package.root is {found}"
        )),
        "{stderr}"
    );
    assert!(
        !audit.exists(),
        "the refusal lands before the audit directory opens"
    );
}

fn wait_for_exit(child: &mut Child) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match child.try_wait().expect("wait") {
            Some(status) => return status.code().unwrap_or(-1),
            None if Instant::now() > deadline => {
                let _ = child.kill();
                panic!("server did not exit");
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

#[test]
fn unauthorized_requests_are_refused_and_audited() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let body = receipt_body();
    let no_key = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[("Content-Type", "application/json")],
        Some(&body),
    );
    assert_eq!(no_key.status, 401);
    assert!(String::from_utf8_lossy(&no_key.body).contains("unauthorized"));
    let wrong = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            (
                "Authorization",
                "Bearer wrong-key-0000000000000000000000000",
            ),
            ("Content-Type", "application/json"),
        ],
        Some(&body),
    );
    assert_eq!(wrong.status, 401);
    // The two indistinguishable 401s leave exactly the same audit shape.
    drop(server);
    let lines = audit_lines(&home);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("unauthorized") && l.contains("refused"))
            .count(),
        2,
        "both 401 attempts are audited: {lines:?}"
    );
}

#[test]
fn render_returns_pdf_with_hash_headers_matching_golden() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let body = receipt_body();
    let reply = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(&body),
    );
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let header = |name: &str| {
        reply
            .headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    assert!(header("content-type").starts_with("application/pdf"));
    assert_eq!(
        header("x-registry-pdf-digest"),
        format!("sha256:{}", golden_receipt_sha())
    );
    assert_eq!(
        header("x-registry-request-digest"),
        format!("sha256:{}", sha256_hex(body.as_bytes()))
    );
    assert!(header("x-registry-package-digest").starts_with("sha256:"));
    assert!(header("x-registry-data-digest")
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64));
    assert_eq!(header("x-registry-document-version"), "receipt v3");
    assert_eq!(header("x-registry-warning-count"), "0");
    assert_eq!(header("idempotency-key"), "");
    // The served bytes are the golden bytes: cross-process determinism.
    let sha = sha256_hex(&reply.body);
    assert_eq!(sha, golden_receipt_sha());
    drop(server);
    // The audit file recorded the render, value-free.
    let lines = audit_lines(&home);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"outcome\":\"rendered\"")
                && l.contains(&golden_receipt_sha()[..16]))
    );
}

#[test]
fn json_variant_serves_openfn_clients() {
    let (_home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let body = receipt_body();
    let reply = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ],
        Some(&body),
    );
    assert_eq!(reply.status, 200);
    let json: serde_json::Value = serde_json::from_slice(&reply.body).expect("json body");
    let b64 = json["pdfBase64"].as_str().unwrap();
    let bytes = base64_decode(b64);
    assert_eq!(sha256_hex(&bytes), golden_receipt_sha());
    assert_eq!(json["documentVersion"].as_str().unwrap(), "receipt v3");
    assert_eq!(
        json["pdfDigest"].as_str().unwrap(),
        format!("sha256:{}", golden_receipt_sha())
    );
    assert_eq!(
        json["requestDigest"],
        format!("sha256:{}", sha256_hex(body.as_bytes()))
    );
    assert!(json["packageDigest"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert!(json["dataDigest"]
        .as_str()
        .unwrap()
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64));
}

/// The OpenAPI document declares the routes, media, and inventory the server
/// exposes, and exactly the headers and JSON members the render route answers with.
#[test]
fn the_openapi_document_declares_what_the_render_route_answers() {
    let (_home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let body = receipt_body();
    let render = |accept: &str| {
        request(
            server.port,
            "POST",
            "/v1/render/receipt",
            &[
                ("Authorization", &format!("Bearer {API_KEY}")),
                ("Content-Type", "application/json"),
                ("Accept", accept),
            ],
            Some(&body),
        )
    };
    let pdf = render("application/pdf");
    assert_eq!(pdf.status, 200);
    let json = render("application/json");
    assert_eq!(json.status, 200);
    let document = request(server.port, "GET", "/openapi.json", &[], None);
    assert_eq!(document.status, 200);
    let openapi: serde_json::Value = serde_json::from_slice(&document.body).expect("openapi json");
    let bearer = openapi["components"]["securitySchemes"]["bearerAuth"]["description"]
        .as_str()
        .expect("bearer authentication description");
    assert!(bearer.contains("shared API key"));
    assert!(bearer.contains("authentication.apiKeyRef"));
    fn media(reply: &Reply) -> &str {
        reply
            .headers
            .iter()
            .find(|(name, _)| name == "content-type")
            .map(|(_, value)| value.as_str())
            .expect("content type")
    }
    let health = request(server.port, "GET", "/health", &[], None);
    let health_content = &openapi["paths"]["/health"]["get"]["responses"]["200"]["content"];
    assert!(health_content.get(media(&health)).is_some());
    let document_content = &openapi["paths"]["/openapi.json"]["get"]["responses"]["200"]["content"];
    assert!(document_content.get(media(&document)).is_some());
    let inventory = &openapi["paths"]["/v1/document-types"]["get"]["responses"];
    let refused_inventory = request(server.port, "GET", "/v1/document-types", &[], None);
    assert_eq!(refused_inventory.status, 401);
    assert!(inventory["401"]["content"]
        .get(media(&refused_inventory))
        .is_some());
    let accepted_inventory = request(
        server.port,
        "GET",
        "/v1/document-types",
        &[("Authorization", &format!("Bearer {API_KEY}"))],
        None,
    );
    assert_eq!(accepted_inventory.status, 200);
    let inventory_content = &inventory["200"]["content"][media(&accepted_inventory)];
    let properties = inventory_content["schema"]["properties"]["documentTypes"]["items"]
        ["properties"]
        .as_object()
        .expect("declared inventory fields");
    let observed: serde_json::Value =
        serde_json::from_slice(&accepted_inventory.body).expect("document types JSON");
    for item in observed["documentTypes"]
        .as_array()
        .expect("document types")
    {
        for member in item.as_object().expect("document type").keys() {
            assert!(properties.contains_key(member), "missing field {member}");
        }
    }
    let operation = &openapi["paths"]["/v1/render/{documentType}"]["post"];
    assert!(operation["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|parameter| {
            parameter["name"] == "documentType"
                && parameter["in"] == "path"
                && parameter["required"] == true
        }));
    let refused = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[("Content-Type", "application/json")],
        Some(&body),
    );
    assert_eq!(refused.status, 401);
    assert!(operation["responses"]["401"]["content"]
        .get(media(&refused))
        .is_some());
    let answer = &operation["responses"]["200"];

    let declared: BTreeMap<String, bool> = answer["headers"]
        .as_object()
        .expect("declared headers")
        .iter()
        .map(|(name, header)| (name.to_ascii_lowercase(), header["deprecated"] == true))
        .collect();
    let sent: BTreeSet<String> = pdf
        .headers
        .iter()
        .map(|(name, _)| name.clone())
        .filter(|name| name.starts_with("x-registry-"))
        .collect();
    assert_eq!(
        declared.keys().cloned().collect::<BTreeSet<_>>(),
        sent,
        "the PDF answer's headers"
    );
    let deprecated: BTreeSet<&str> = declared
        .iter()
        .filter(|(_, deprecated)| **deprecated)
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(deprecated.is_empty(), "{deprecated:?}");

    let schema = &answer["content"]["application/json"]["schema"];
    let properties = schema["properties"].as_object().expect("declared members");
    let json: serde_json::Value = serde_json::from_slice(&json.body).expect("json body");
    let members: BTreeSet<String> = json
        .as_object()
        .expect("json object")
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        properties.keys().cloned().collect::<BTreeSet<_>>(),
        members,
        "the JSON answer's members"
    );
    let deprecated: BTreeSet<&str> = properties
        .iter()
        .filter(|(_, property)| property["deprecated"] == true)
        .map(|(name, _)| name.as_str())
        .collect();
    assert!(deprecated.is_empty(), "{deprecated:?}");
}

#[test]
fn a_render_with_warnings_reports_the_same_count_in_pdf_and_json() {
    let (_scratch, bundle) = physical_tempdir();
    std::fs::write(bundle.join("document-generation.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: warning\n    version: 1\n    entryFile: warning.typ\n").unwrap();
    std::fs::write(
        bundle.join("warning.typ"),
        "#set text(font: \"canary nonexistent font\")\nA document with a rendering warning.\n",
    )
    .unwrap();
    registry_platform_config::package::write_sum_file(
        &bundle,
        None,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .unwrap();
    let (_home, runtime, _) = deployment(DEFAULT_LIMITS, &bundle);
    let server = start_development_server(&runtime);
    let body = r#"{"issuedAt":"2026-01-01T00:00:00Z","data":{}}"#;
    let mut replies = Vec::new();
    for accept in ["application/pdf", "application/json"] {
        let reply = request(
            server.port,
            "POST",
            "/v1/render/warning",
            &[
                ("Authorization", &format!("Bearer {API_KEY}")),
                ("Content-Type", "application/json"),
                ("Accept", accept),
            ],
            Some(body),
        );
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        replies.push(reply);
    }
    let count = replies[0]
        .headers
        .iter()
        .find(|(name, _)| name == "x-registry-warning-count")
        .expect("PDF warning count")
        .1
        .parse::<usize>()
        .unwrap();
    assert!(
        count > 0,
        "the synthetic missing font must produce a warning"
    );
    let json: serde_json::Value = serde_json::from_slice(&replies[1].body).unwrap();
    assert_eq!(count, json["warnings"].as_array().unwrap().len());
    assert!(replies[0].body.starts_with(b"%PDF"));
}

#[test]
fn missing_issued_at_and_bad_data_are_named_problems() {
    let (_home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let missing = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(r#"{"data":{"reference":"R"}}"#),
    );
    assert_eq!(missing.status, 400);
    let text = String::from_utf8_lossy(&missing.body);
    assert!(text.contains("issued-at-missing"), "{text}");

    let bad_data = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(r#"{"issuedAt":"2026-09-16T10:32:00Z","data":{"reference":"R","junk":true}}"#),
    );
    assert_eq!(bad_data.status, 400);
    let text = String::from_utf8_lossy(&bad_data.body);
    assert!(text.contains("data-invalid"), "{text}");
    assert!(text.contains("/data"), "pointers reach the caller: {text}");
}

#[test]
fn a_render_writes_a_request_entry_then_a_response_entry_sharing_correlation() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let body = receipt_body();
    for key in [Some("effect-1234"), None] {
        let bearer = format!("Bearer {API_KEY}");
        let mut headers = vec![
            ("Authorization", bearer.as_str()),
            ("Content-Type", "application/json"),
        ];
        if let Some(key) = key {
            headers.push(("Idempotency-Key", key));
        }
        let reply = request(
            server.port,
            "POST",
            "/v1/render/receipt",
            &headers,
            Some(&body),
        );
        assert_eq!(
            reply.status,
            200,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
    }
    drop(server);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(audit_file(&home))
            .expect("audit file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the audit file is owner-only");
    }
    let entries: Vec<serde_json::Value> = audit_lines(&home)
        .iter()
        .map(|line| serde_json::from_str(line).expect("one JSON entry per line"))
        .collect();
    assert_eq!(entries.len(), 4, "{entries:?}");
    for pair in entries.chunks(2) {
        let (request, response) = (&pair[0], &pair[1]);
        for entry in pair {
            assert_eq!(entry["schema"], "render.registrystack.org/audit/v1");
            let fields: Vec<&str> = entry
                .as_object()
                .expect("envelope object")
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                fields,
                [
                    "correlation",
                    "eventId",
                    "phase",
                    "posture",
                    "record",
                    "schema",
                    "time"
                ],
                "the shared envelope and nothing else: {entry}"
            );
        }
        assert_eq!(request["phase"], "request");
        assert!(
            request["record"].get("outcome").is_none(),
            "the request entry is written before any outcome exists: {request}"
        );
        assert_eq!(response["phase"], "response");
        assert_eq!(response["record"]["outcome"], "rendered");
        assert_eq!(
            response["record"]["pdfDigest"],
            format!("sha256:{}", golden_receipt_sha())
        );
        assert_eq!(
            request["correlation"], response["correlation"],
            "the response carries its request's correlation"
        );
        for field in [
            "documentId",
            "documentVersion",
            "projectVersion",
            "bundleHash",
            "caller",
        ] {
            assert_eq!(
                request["record"][field], response["record"][field],
                "{field}"
            );
        }
    }
    // The pairing correlation is always drawn by the server; correlation-only
    // Idempotency-Key headers are no longer recorded on the audit entry.
    let drawn = entries[0]["correlation"].as_str().expect("correlation");
    assert_eq!(drawn.len(), 36, "a drawn random id: {drawn}");
    assert!(entries[0]["record"].get("correlationId").is_none());
    let drawn = entries[2]["correlation"].as_str().expect("correlation");
    assert_eq!(drawn.len(), 36, "a drawn random id: {drawn}");
    assert!(
        entries[2]["record"].get("correlationId").is_none(),
        "a drawn correlation stays in the envelope: {}",
        entries[2]
    );
}

/// Read one audit line from a `stdout` destination.
fn next_audit_entry(reader: &mut BufReader<UnixStream>) -> serde_json::Value {
    let mut line = String::new();
    reader.read_line(&mut line).expect("audit line");
    serde_json::from_str(&line).unwrap_or_else(|err| panic!("audit entry {line:?}: {err}"))
}

#[test]
fn a_refused_response_entry_withholds_the_pdf() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    audit_to_stdout(&home, &runtime);
    let (server, mut audit) = start_server_with_stdout(&runtime);
    let port = server.port;
    let body = receipt_body();
    let render = std::thread::spawn(move || {
        request(
            port,
            "POST",
            "/v1/render/receipt",
            &[
                ("Authorization", &format!("Bearer {API_KEY}")),
                ("Content-Type", "application/json"),
            ],
            Some(&body),
        )
    });
    // The request entry arrives before the render; refusing the stream then
    // makes the response entry the write that fails.
    let entry = next_audit_entry(&mut audit.reader);
    assert_eq!(entry["phase"], "request", "{entry}");
    audit.refuse();
    let reply = render.join().expect("render thread");
    let text = String::from_utf8_lossy(&reply.body);
    assert_eq!(reply.status, 503, "{text}");
    assert!(text.contains("audit-failed"), "{text}");
    assert!(
        !reply.body.windows(5).any(|w| w == b"%PDF-"),
        "no document leaves without an accepted response entry"
    );
    assert!(
        !reply
            .headers
            .iter()
            .any(|(name, _)| name == "x-registry-pdf-digest"),
        "no document metadata leaves either"
    );
    let ready = request(port, "GET", "/ready", &[], None);
    assert_eq!(ready.status, 503, "a stopped audit stream is not ready");
    let openapi = request(port, "GET", "/openapi.json", &[], None);
    let openapi: serde_json::Value = serde_json::from_slice(&openapi.body).expect("openapi json");
    let content = &openapi["paths"]["/ready"]["get"]["responses"]["503"]["content"];
    let media = ready
        .headers
        .iter()
        .find(|(name, _)| name == "content-type");
    assert!(content
        .get(media.expect("readiness media type").1.as_str())
        .is_some());
}

#[test]
fn a_refused_request_entry_prevents_the_render() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    audit_to_stdout(&home, &runtime);
    let (server, audit) = start_server_with_stdout(&runtime);
    let ready = request(server.port, "GET", "/ready", &[], None);
    assert_eq!(ready.status, 200);
    // The audit stream refuses every write: the request entry fails.
    audit.refuse();
    let reply = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(&receipt_body()),
    );
    let text = String::from_utf8_lossy(&reply.body);
    assert_eq!(reply.status, 503, "{text}");
    assert!(text.contains("audit-failed"), "{text}");
    assert!(!reply.body.windows(5).any(|w| w == b"%PDF-"));
}

#[test]
fn audit_events_are_value_free() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    // Canary in the data must never reach the audit, even though the
    // rendered document itself carries it.
    let body = receipt_body().replace("RCP-2026-W03-000123", "CANARY-DO-NOT-LOG");
    let reply = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(&body),
    );
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    // The canary is inside the (compressed) document by construction: it
    // replaced the reference field of the fixture that the template prints.
    drop(server);
    let text = audit_lines(&home).join("\n");
    assert!(
        !text.contains("CANARY-DO-NOT-LOG"),
        "audit must be value-free"
    );
    assert!(
        !text.contains(API_KEY),
        "audit must never contain the API key"
    );
    assert!(
        text.contains("\"outcome\":\"rendered\""),
        "the render is audited: {text}"
    );
}

#[test]
fn package_changed_missing_and_extra_files_refuse_startup_by_name() {
    for (label, mutate, path) in [
        ("changed", "changed", "labels/ar.yaml"),
        ("missing", "missing", "labels/ar.yaml"),
        ("extra", "extra", "unexpected.txt"),
    ] {
        let (home, runtime, _) = deployment(
            DEFAULT_LIMITS,
            &repo_root().join("products/document-generation/bundles/receipt"),
        );
        match mutate {
            "changed" => {
                let file = home.join("bundle").join(path);
                let mut text = std::fs::read_to_string(&file).unwrap();
                text.push_str("extra: tampered\n");
                std::fs::write(file, text).unwrap();
            }
            "missing" => std::fs::remove_file(home.join("bundle").join(path)).unwrap(),
            "extra" => std::fs::write(home.join("bundle").join(path), "extra").unwrap(),
            _ => unreachable!(),
        }
        let output = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args([
                "serve",
                "--posture",
                "development",
                "--runtime-config",
                runtime.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(registry_document_generation::ProblemKind::BundleTampered.exit_code()),
            "{label}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(label) && stderr.contains(path),
            "{label}: {stderr}"
        );
    }
}

#[test]
fn bundle_drift_after_serve_starts_is_refused_per_render() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let bearer = format!("Bearer {API_KEY}");
    let auth = [
        ("Authorization", bearer.as_str()),
        ("Content-Type", "application/json"),
    ];

    // Content drift after startup: the per-request package check catches it.
    let labels = home.join("bundle/labels/ar.yaml");
    let mut text = std::fs::read_to_string(&labels).unwrap();
    text.push_str("extra: tampered\n");
    std::fs::write(&labels, text).unwrap();
    let tampered = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &auth,
        Some(&receipt_body()),
    );
    assert_eq!(
        tampered.status,
        400,
        "{}",
        String::from_utf8_lossy(&tampered.body)
    );
    assert!(
        String::from_utf8_lossy(&tampered.body).contains("bundle-tampered"),
        "{}",
        String::from_utf8_lossy(&tampered.body)
    );

    // A package-load failure that names a path (here: a symlink the package
    // walk refuses) reaches the caller as a problem, so the bundle
    // root must be redacted the way render diagnostics already are.
    #[cfg(unix)]
    {
        let escape = home.join("bundle/escape");
        std::os::unix::fs::symlink(home.join("api.key"), &escape).unwrap();
        let symlinked = request(
            server.port,
            "POST",
            "/v1/render/receipt",
            &auth,
            Some(&receipt_body()),
        );
        std::fs::remove_file(&escape).unwrap();
        let body = String::from_utf8_lossy(&symlinked.body).into_owned();
        assert_eq!(symlinked.status, 400, "{body}");
        assert!(body.contains("bundle-tampered"), "{body}");
        assert!(
            !body.contains("escape") && !body.contains("symbolic link"),
            "HTTP problems carry no package entry names: {body}"
        );
        for root in [
            home.to_string_lossy().into_owned(),
            std::fs::canonicalize(&home)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        ] {
            assert!(
                !body.contains(&root),
                "host paths must not reach the caller: {body}"
            );
        }
    }

    // Removing the envelope after startup is refused by every worker.
    std::fs::remove_file(home.join("bundle/SHA256SUMS")).unwrap();
    let unpackaged = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &auth,
        Some(&receipt_body()),
    );
    assert_eq!(
        unpackaged.status,
        400,
        "{}",
        String::from_utf8_lossy(&unpackaged.body)
    );
    let refusal = String::from_utf8_lossy(&unpackaged.body);
    assert!(
        refusal.contains("document-generation.package-checksums-missing")
            && !refusal.contains("unsealed"),
        "the worker must refuse a directory without SHA256SUMS per request: {refusal}"
    );
}

#[test]
fn oversized_bodies_are_refused_after_auth_as_problems() {
    let (home, runtime, _) = deployment(
        "limits:\n  renderTimeoutSeconds: 20\n  maximumOutputBytes: 8388608\n  maximumRequestBytes: 1024\n  maximumConcurrentRenders: 2\n",
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let oversized = "x".repeat(2048);
    // Unauthenticated oversized bodies are 401s: auth runs first, and no
    // unauthenticated body is ever buffered.
    let anonymous = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[("Content-Type", "application/json")],
        Some(&oversized),
    );
    assert_eq!(anonymous.status, 401);
    // Authenticated: an RFC 9457 problem naming the ceiling.
    let refused = request(
        server.port,
        "POST",
        "/v1/render/receipt",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(&oversized),
    );
    assert_eq!(refused.status, 413);
    let text = String::from_utf8_lossy(&refused.body);
    assert!(text.contains("body-too-large"), "{text}");
    assert!(text.contains("Reduce the request body"), "{text}");
    let mut problem: serde_json::Value = serde_json::from_slice(&refused.body).unwrap();
    // Opaque correlation IDs may contain the same digits as a configured limit.
    // Operator-only values must stay out of the diagnostic fields.
    let trace = problem
        .as_object_mut()
        .unwrap()
        .remove("traceId")
        .expect("the problem carries a trace ID");
    assert!(trace.as_str().is_some_and(|id| !id.is_empty()));
    let diagnostic = problem.to_string();
    assert!(
        !diagnostic.contains("1024"),
        "configured values stay with the operator: {diagnostic}"
    );
    // The refusal is audited like every other.
    drop(server);
    let lines = audit_lines(&home);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("body-too-large") && l.contains("refused")),
        "the 413 refusal is audited: {lines:?}"
    );
}

#[test]
fn chunked_bodies_are_refused_upfront_as_problems() {
    let (home, runtime, _) = deployment(
        "limits:\n  renderTimeoutSeconds: 20\n  maximumOutputBytes: 8388608\n  maximumRequestBytes: 1024\n  maximumConcurrentRenders: 2\n",
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    // Chunked framing, oversized payload: once a chunked stream trips the
    // limit mid-body the connection is broken and NO response can be
    // delivered, so chunked must be refused up front — as an audited
    // problem document on a healthy connection.
    let body = "x".repeat(2048);
    let mut stream = TcpStream::connect(("127.0.0.1", server.port)).expect("connect");
    stream.set_read_timeout(Some(ANSWER_LIMIT)).unwrap();
    // The whole request goes in one write. The server refuses on the head
    // and closes, so a body sent in a later write could arrive at a closed
    // socket, draw a reset and fail the write before the answer is read.
    let request = format!(
        "POST /v1/render/receipt HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {API_KEY}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 400"),
        "chunked must be refused with a problem, not a plain or missing response: {text}"
    );
    assert!(
        text.contains("invalid-argument") && text.contains("Content-Length"),
        "chunked refusal names the fix: {text}"
    );
    drop(server);
    let lines = audit_lines(&home);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("invalid-argument") && l.contains("refused")),
        "the chunked refusal is audited: {lines:?}"
    );
}

#[test]
fn wrong_method_on_render_is_a_problem_and_audited() {
    let (home, runtime, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    let server = start_development_server(&runtime);
    let reply = request(
        server.port,
        "GET",
        "/v1/render/receipt",
        &[("Authorization", &format!("Bearer {API_KEY}"))],
        None,
    );
    assert_eq!(
        reply.status,
        400,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let text = String::from_utf8_lossy(&reply.body);
    assert!(
        text.contains("document-generation.invalid-argument") && text.contains("request method"),
        "{text}"
    );
    drop(server);
    let lines = audit_lines(&home);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("invalid-argument") && l.contains("refused")),
        "the method refusal is audited: {lines:?}"
    );
}

#[test]
fn pathological_renders_are_bounded_and_the_service_recovers() {
    // A compute- and memory-heavy bundle exercises the worker resource walls.
    // It never ends by itself, so the timeout can leave the healthy render
    // time enough on a loaded machine.
    // Depending on binary and platform layout, either the address-space cap or
    // the timeout can win. Both must kill only that worker, be audited, and
    // leave the service ready to spawn a fresh worker for the next request.
    let (_heavy, bundle) = physical_tempdir();
    std::fs::write(
        bundle.join("document-generation.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: heavy\n    version: 1\n    entryFile: templates/heavy.typ\n  - id: healthy\n    version: 1\n    entryFile: templates/healthy.typ\n",
    )
    .unwrap();
    std::fs::create_dir_all(bundle.join("templates")).unwrap();
    std::fs::write(
        bundle.join("templates/heavy.typ"),
        "#let payload = json(bytes(sys.inputs.data))\n#let x = range(20000000).fold(0, (a, b) => range(20000000).fold(a, (c, d) => c + d))\n#x\n",
    )
    .unwrap();
    std::fs::write(
        bundle.join("templates/healthy.typ"),
        "#let payload = json(bytes(sys.inputs.data))\n= Worker recovered\n",
    )
    .unwrap();
    registry_platform_config::package::write_sum_file(
        &bundle,
        None,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .unwrap();

    let (home, runtime, _) = deployment(
        "limits:\n  renderTimeoutSeconds: 60\n  maximumOutputBytes: 8388608\n  maximumRequestBytes: 8388608\n  maximumConcurrentRenders: 2\n",
        &bundle,
    );
    let server = start_development_server(&runtime);
    let slow = request(
        server.port,
        "POST",
        "/v1/render/heavy",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(r#"{"issuedAt":"2026-09-16T10:32:00Z","data":{}}"#),
    );
    assert_worker_hit_resource_wall(&slow);

    // Recovery: an immediate second request is served by a fresh worker.
    let second = request(
        server.port,
        "POST",
        "/v1/render/healthy",
        &[
            ("Authorization", &format!("Bearer {API_KEY}")),
            ("Content-Type", "application/json"),
        ],
        Some(r#"{"issuedAt":"2026-09-16T10:32:00Z","data":{}}"#),
    );
    assert_eq!(
        second.status,
        200,
        "a fresh worker serves a healthy render: {}",
        String::from_utf8_lossy(&second.body)
    );
    assert!(second.body.starts_with(b"%PDF-"));
    drop(server);
    let lines = audit_lines(&home);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("render-timeout") || l.contains("render-panicked"))
            .count(),
        1,
        "the bounded render is audited once"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("\"outcome\":\"rendered\"")),
        "the recovery render is audited: {lines:?}"
    );
}

fn assert_worker_hit_resource_wall(reply: &Reply) {
    let body = String::from_utf8_lossy(&reply.body);
    assert!(
        (reply.status == 504 && body.contains("render-timeout"))
            || (reply.status == 500 && body.contains("render-panicked")),
        "expected the timeout or memory wall to stop the worker: {body}"
    );
    let problem: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        problem["detail"],
        "The request was refused; use the problem code and the operator diagnostics to correct it."
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .expect("valid base64")
}

#[test]
#[cfg(unix)]
fn shutdown_is_bounded_by_grace_even_with_renders_in_flight() {
    // A render far beyond the grace (and a huge render timeout so nothing
    // else reaps it): SIGTERM must still exit the process within the
    // bounded window — the drain holds the door for grace, connection
    // teardown gets grace, then stragglers are abandoned and their workers
    // killed. Waiting for the render itself would take tens of seconds.
    let (_heavy, bundle) = physical_tempdir();
    std::fs::write(
        bundle.join("document-generation.yaml"),
        "apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1\nkind: DocumentGenerationProject\nproject:\n  id: document-generation\n  version: '1'\ndocumentTypes:\n  - id: heavy\n    version: 1\n    entryFile: templates/heavy.typ\n",
    )
    .unwrap();
    std::fs::create_dir_all(bundle.join("templates")).unwrap();
    std::fs::write(
        bundle.join("templates/heavy.typ"),
        "#let x = range(200000000).fold(0, (a, b) => a + b)\n#x\n",
    )
    .unwrap();
    registry_platform_config::package::write_sum_file(
        &bundle,
        None,
        &registry_document_generation::runtime::package_limits(),
        "registry-document-generation package",
    )
    .unwrap();

    let (home, runtime, port) = deployment(
        "limits:\n  renderTimeoutSeconds: 120\n  maximumOutputBytes: 8388608\n  maximumRequestBytes: 8388608\n  maximumConcurrentRenders: 2\n",
        &bundle,
    );
    // Tighten the grace: the deployment default is 5s.
    let text = std::fs::read_to_string(&runtime).unwrap();
    std::fs::write(
        &runtime,
        text.replace(
            "shutdownGraceMilliseconds: 5000",
            "shutdownGraceMilliseconds: 1000",
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_registry-document-generation"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args([
            "serve",
            "--posture",
            "development",
            "--runtime-config",
            runtime.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            let _ =
                stream.write_all(b"GET /health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            let mut buf = [0u8; 128];
            if stream.read(&mut buf).is_ok_and(|n| n > 0) {
                break;
            }
        }
        assert!(Instant::now() < deadline, "server did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    // A render in flight, from a detached thread (its socket closes when
    // the process exits).
    let body = r#"{"issuedAt":"2026-09-16T10:32:00Z","data":{}}"#.to_owned();
    std::thread::spawn(move || {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream.write_all(
                format!(
                    "POST /v1/render/heavy HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {API_KEY}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = stream.write_all(body.as_bytes());
            let mut sink = Vec::new();
            use std::io::Read as _;
            let _ = stream.read_to_end(&mut sink);
        }
    });
    std::thread::sleep(Duration::from_millis(700));
    let started = Instant::now();
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .output()
        .expect("send SIGTERM");
    let code = wait_for_exit(&mut child);
    let elapsed = started.elapsed();
    assert_eq!(code, 0, "graceful exit code");
    assert!(
        elapsed < Duration::from_secs(60),
        "SIGTERM exit took {elapsed:?}; the shutdown window is bounded (grace 1s here)"
    );
    let _ = home;
}

#[test]
fn maintained_sdk_uses_the_real_oidc_adapter_for_render_and_typed_refusals() {
    use base64::Engine as _;
    use registry_document_generation_client::{
        BearerToken, DocumentGenerationClient, DocumentGenerationClientConfig,
    };
    use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm};
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let make_token = |scope: &str, audience: serde_json::Value| {
        let now = chrono::Utc::now().timestamp();
        let header = serde_json::json!({"alg":"ES256","kid":key.kid,"typ":"at+jwt"});
        let claims = serde_json::json!({"iss":"https://issuer.example.test","sub":"canary-principal","client_id":"portal","aud":audience,"iat":now,"exp":now+300,"scope":scope,"registry_grant_id":"canary-unrelated"});
        let encoded = |value: &serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(value).unwrap())
        };
        let input = format!("{}.{}", encoded(&header), encoded(&claims));
        let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sign(input.as_bytes(), &key).unwrap());
        BearerToken::new(format!("{input}.{signature}")).unwrap()
    };
    let (home, runtime_path, _) = deployment(
        DEFAULT_LIMITS,
        &repo_root().join("products/document-generation/bundles/receipt"),
    );
    write_secret(
        &home.join("jwks.json"),
        &serde_json::json!({"keys":[key.public()]}).to_string(),
    );
    let runtime_text=std::fs::read_to_string(&runtime_path).unwrap().replace(
        "  apiKeyRef: secret:file/api.key",
        "  oidc:\n    issuers:\n      main:\n        issuer: https://issuer.example.test\n        audience: urn:document-generation:test\n        allowedClients: [portal]\n        jwksSource:\n          type: static\n          documentRef: secret:file/jwks.json"
    );
    std::fs::write(&runtime_path, runtime_text).unwrap();
    let server = spawn_server(&runtime_path, None, "production", Stdio::null());
    let mut client_config =
        DocumentGenerationClientConfig::new(format!("http://127.0.0.1:{}", server.port));
    client_config.attempt_timeout_milliseconds = 300_000;
    let client = DocumentGenerationClient::new_without_peer_policy(client_config).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let input: serde_json::Value = serde_json::from_str(&receipt_body()).unwrap();
    let rendered = runtime
        .block_on(client.render(
            &make_token(
                "document-generation:render",
                serde_json::json!(["urn:other", "urn:document-generation:test"]),
            ),
            "receipt",
            &input,
        ))
        .unwrap();
    assert_eq!(
        rendered.pdf_digest,
        format!("sha256:{}", golden_receipt_sha())
    );
    assert_eq!(rendered.document_version, "receipt v3");
    for (scope, audience, status, code) in [
        (
            "other",
            serde_json::json!("urn:document-generation:test"),
            403,
            "document-generation.forbidden",
        ),
        (
            "document-generation:render",
            serde_json::json!("urn:other"),
            401,
            "document-generation.unauthorized",
        ),
    ] {
        let error = runtime
            .block_on(client.render(&make_token(scope, audience), "receipt", &input))
            .unwrap_err();
        assert_eq!(error.kind, "problem");
        assert_eq!(error.status, Some(status));
        assert_eq!(error.code.as_deref(), Some(code));
        assert!(error.trace_id.is_some());
        assert!(!error.is_outcome_unknown());
    }
    drop(server);
    let records = audit_lines(&home).join("\n");
    for protected in [
        "canary-principal",
        "issuer.example.test",
        "portal",
        "canary-unrelated",
    ] {
        assert!(
            !records.contains(protected),
            "credential claims stay out of audit"
        );
    }
}

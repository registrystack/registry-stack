// SPDX-License-Identifier: Apache-2.0

//! The `registry-mcp` binary as the operator of a citizen gateway runs it:
//! `check` reads the runtime configuration offline, resolving no secret and opening no socket, and
//! reports every finding in the shared diagnostic shape; `serve` resolves the
//! secrets the file names before it listens. Every refusal names the field,
//! never the value.

#[path = "support/citizen/gateway.rs"]
mod gateway;
#[path = "../../registry-breg-mcp/tests/support/mock_registry.rs"]
mod mock_registry;

use std::{os::unix::fs::PermissionsExt as _, path::Path, process::Command};

use gateway::{document, write_secrets, Document, Limits, REVIEW_BASE_URL};
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use serde_json::Value;
use tempfile::TempDir;

/// What every check says of the fixture's plain-http loopback key set.
const LOOPBACK_JWKS_NOTICE: &str = "Explicit production setting platform.posture.issuer-loopback-plaintext at /resourceServer/issuers/main/jwksSource/uri. An issuer endpoint uses plain HTTP on loopback.\n";
const CANARY: &str = "canary-inline-gateway-private-key-material";

struct Project {
    directory: TempDir,
    config: std::path::PathBuf,
    key_secret: String,
}

impl Project {
    fn new() -> Self {
        let directory = private_fixture_directory().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("temporary directory canonicalizes");
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es384).expect("key");
        let secrets = write_secrets(&root, &key);
        let text = document(&Document {
            listen: "127.0.0.1:8110",
            resource: "https://127.0.0.1:8110/mcp",
            issuer: "https://127.0.0.1:8111",
            jwks: "http://127.0.0.1:8111/jwks.json",
            registry: "http://127.0.0.1:8112/",
            token_endpoint: "http://127.0.0.1:8111/token",
            review: REVIEW_BASE_URL,
            secrets: &secrets,
            audit: &root.join("audit").join("audit.jsonl"),
            limits: Limits::default(),
        });
        let config = root.join("runtime.yaml");
        std::fs::write(&config, text).expect("configuration writes");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self {
            directory,
            config,
            key_secret: key.d.clone().expect("private scalar"),
        }
    }

    fn rewrite(&self, from: &str, to: &str) {
        let text = std::fs::read_to_string(&self.config).expect("configuration reads");
        assert_eq!(text.matches(from).count(), 1, "{from}");
        std::fs::write(&self.config, text.replace(from, to)).expect("configuration writes");
    }

    fn check(&self, arguments: &[&str]) -> Outcome {
        let mut all = vec!["--runtime-config", path_text(&self.config), "check"];
        all.extend_from_slice(arguments);
        run(&all)
    }

    /// The JSON report `check --format json` writes.
    fn report(&self) -> (Option<i32>, Value) {
        let outcome = self.check(&["--format", "json"]);
        assert!(outcome.stderr.is_empty(), "{}", outcome.stderr);
        let report = serde_json::from_str(&outcome.stdout).expect("the report is JSON");
        (outcome.code, report)
    }

    /// Run `serve` with a startup that fails before the listener binds.
    fn serve_failing(&self) -> Outcome {
        run(&["--runtime-config", path_text(&self.config), "serve"])
    }
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Outcome {
    fn of(output: &std::process::Output) -> Self {
        Self {
            code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    fn output(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

fn private_fixture_directory() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt as _;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)
}

fn run(arguments: &[&str]) -> Outcome {
    let output = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
        .args(arguments)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .expect("registry-mcp runs");
    Outcome::of(&output)
}

fn path_text(path: &Path) -> &str {
    path.to_str().expect("temporary paths are UTF-8")
}

fn codes(report: &Value) -> Vec<(&str, &str)> {
    report["diagnostics"]
        .as_array()
        .expect("the report lists its diagnostics")
        .iter()
        .map(|diagnostic| {
            (
                diagnostic["code"].as_str().expect("code"),
                diagnostic["path"].as_str().expect("path"),
            )
        })
        .collect()
}

#[test]
fn a_valid_configuration_checks_offline_without_reading_its_secrets() {
    let project = Project::new();
    // `check` resolves no secret, so it passes with every secret file gone.
    for name in ["gateway-key", "audit-key"] {
        std::fs::remove_file(project.directory.path().join("secrets").join(name))
            .expect("secret removes");
    }
    let outcome = project.check(&[]);
    assert_eq!(outcome.code, Some(0), "{}", outcome.output());
    assert_eq!(outcome.stdout, "0 errors, 0 warnings in 1 file\n");
    assert_eq!(outcome.stderr, LOOPBACK_JWKS_NOTICE);
    // `check` writes nothing: the audit log is opened only by `serve`.
    assert!(!project.directory.path().join("audit").exists());

    let (code, report) = project.report();
    assert_eq!(code, Some(0));
    assert_eq!(
        report["apiVersion"],
        "id.registrystack.org/formats/platform/mcp-ctl-report/v1alpha1"
    );
    assert_eq!(report["kind"], "PlatformMcpCtlReport");
    assert_eq!(report["command"], "check");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["ok"], true);
    assert_eq!(report["filesChecked"], 1);
    assert!(codes(&report).is_empty(), "{report}");
}

#[test]
fn a_refused_configuration_reports_every_finding_by_code() {
    let project = Project::new();
    // Decoding stops at the first refused value; once the file decodes,
    // every semantic finding is reported together.
    project.rewrite("bind: 127.0.0.1:8110", "bind: 203.0.113.9:8110");
    project.rewrite(
        "reviewBaseUrl: https://review.example.test",
        "reviewBaseUrl: https://review.example.test/path",
    );
    let (code, report) = project.report();
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["ok"], false);
    assert_eq!(
        codes(&report),
        [
            ("platform.mcp-runtime.listener-invalid", "/listener"),
            (
                "platform.mcp-runtime.breg-review-origin-invalid",
                "/bindings/0/provider/service/reviewBaseUrl"
            ),
        ]
    );

    let outcome = project.check(&[]);
    assert_eq!(outcome.code, Some(1));
    assert!(outcome.stdout.is_empty(), "{}", outcome.stdout);
    assert!(
        outcome
            .stderr
            .starts_with("registry-mcp check refused the input.\n"),
        "{}",
        outcome.stderr
    );
    assert!(
        outcome
            .stderr
            .trim_end()
            .ends_with("2 errors, 0 warnings in 1 file"),
        "{}",
        outcome.stderr
    );
}

#[test]
fn check_names_a_relative_runtime_file_as_given() {
    let project = Project::new();
    project.rewrite("accessProfile: citizen-agent", "accessProfile: Citizen");
    let output = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
        .current_dir(project.directory.path())
        .args([
            "--runtime-config",
            "runtime.yaml",
            "check",
            "--format",
            "json",
        ])
        .output()
        .expect("registry-mcp runs");
    let report: Value = serde_json::from_slice(&output.stdout).expect("the report is JSON");
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(report["diagnostics"][0]["source"]["file"], "runtime.yaml");
}

#[test]
fn an_inline_credential_is_refused_without_echoing_it() {
    let project = Project::new();
    project.rewrite(
        "privateKeyRef: secret:file/gateway-key",
        &format!("privateKeyRef: {CANARY}"),
    );
    let outcome = project.check(&[]);
    assert_eq!(outcome.code, Some(1));
    assert!(
        outcome
            .stderr
            .contains("/bindings/0/provider/exchange/privateKeyRef"),
        "{}",
        outcome.stderr
    );
    assert!(!outcome.output().contains(CANARY), "{}", outcome.output());
    let (_, report) = project.report();
    assert!(!report.to_string().contains(CANARY), "{report}");

    // `serve` refuses the same file before it starts, in the same shape.
    let served = project.serve_failing();
    assert_eq!(served.code, Some(1));
    assert!(served.stdout.is_empty(), "{}", served.stdout);
    assert!(
        served
            .stderr
            .contains("/bindings/0/provider/exchange/privateKeyRef"),
        "{}",
        served.stderr
    );
    assert!(!served.stderr.contains(CANARY), "{}", served.stderr);
}

/// The refusal `serve` wrote on standard error, after it logged the startup
/// posture and the explicit production setting on standard output.
fn startup_failure(outcome: &Outcome) -> &str {
    assert_eq!(outcome.code, Some(1), "{}", outcome.output());
    let lines = log_lines(outcome);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["level"], "INFO");
    assert_eq!(lines[0]["fields"]["message"], "posture declared");
    assert_eq!(lines[0]["fields"]["posture"], "production");
    assert_eq!(lines[0]["fields"]["explicit_production_settings"], 1);
    assert_eq!(lines[1]["level"], "INFO");
    assert_eq!(
        lines[1]["fields"]["message"],
        "explicit production setting in use"
    );
    assert_eq!(
        lines[1]["fields"]["setting_code"],
        "platform.posture.issuer-loopback-plaintext"
    );
    assert_eq!(
        lines[1]["fields"]["pointer"],
        "/resourceServer/issuers/main/jwksSource/uri"
    );
    &outcome.stderr
}

#[test]
fn serve_refuses_a_secret_file_others_can_read() {
    let project = Project::new();
    let key = project.directory.path().join("secrets").join("gateway-key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))
        .expect("permissions change");
    // `check` reads no secret, so only `serve` can refuse the file mode.
    assert_eq!(project.check(&[]).code, Some(0));
    let outcome = project.serve_failing();
    let message = startup_failure(&outcome);
    assert!(
        message.contains("/bindings/0/provider/exchange/privateKeyRef"),
        "{message}"
    );
    assert!(message.contains("could not be resolved"), "{message}");
    assert!(
        !outcome.output().contains("secret:file/gateway-key"),
        "{}",
        outcome.output()
    );
    assert!(!outcome.output().contains(&project.key_secret));
    assert!(!project.directory.path().join("audit").exists());
}

#[test]
fn serve_names_the_member_but_not_the_reference_of_a_missing_secret() {
    let project = Project::new();
    std::fs::remove_file(project.directory.path().join("secrets").join("audit-key"))
        .expect("secret removes");
    let outcome = project.serve_failing();
    let message = startup_failure(&outcome);
    assert!(message.contains("audit.hashKeyRef"), "{message}");
    assert!(message.contains("could not be resolved"), "{message}");
    assert!(
        !outcome.output().contains("secret:file/audit-key"),
        "{}",
        outcome.output()
    );
}

/// The JSON log lines `serve` wrote on standard output.
fn log_lines(outcome: &Outcome) -> Vec<Value> {
    outcome
        .stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("each log line is JSON"))
        .collect()
}

#[test]
fn development_serve_warns_that_allow_insecure_http_is_in_force() {
    let project = Project::new();
    project.rewrite(
        "      issuer: https://127.0.0.1:8111\n",
        "      issuer: http://10.0.0.5:8111\n      allowInsecureHttp: true\n",
    );
    // A missing secret stops startup after the posture is logged.
    std::fs::remove_file(project.directory.path().join("secrets").join("audit-key"))
        .expect("secret removes");
    let outcome = run(&[
        "--posture",
        "development",
        "--runtime-config",
        path_text(&project.config),
        "serve",
    ]);
    assert_eq!(outcome.code, Some(1), "{}", outcome.output());
    let lines = log_lines(&outcome);
    assert!(
        lines.iter().any(|line| line["level"] == "WARN"
            && line["fields"]["error_code"] == "platform.posture.insecure-issuer-http"
            && line["fields"]["pointer"] == "/resourceServer/issuers/main/allowInsecureHttp"
            && line["fields"]["message"]
                == "development-only setting in use; production refuses it"),
        "{lines:?}"
    );
    assert!(
        outcome.stderr.contains("audit.hashKeyRef"),
        "{}",
        outcome.stderr
    );
}

/// `logLevel` is a closed level, not a filter: `error`, `warn`, or `info`.
/// Anything else is refused by `check` and `serve` alike, so a typo can neither
/// silence the log nor turn on a dependency's.
#[test]
fn the_log_level_vocabulary_is_closed() {
    for refused in [
        "debug",
        "trace",
        "off",
        "INFO",
        "''",
        "registry_breg_mcp=info",
    ] {
        let project = Project::new();
        project.rewrite(
            "name: Citizen assistant\n",
            &format!("name: Citizen assistant\nlogLevel: {refused}\n"),
        );
        let (code, report) = project.report();
        assert_eq!(code, Some(1), "{refused}: {report}");
        assert_eq!(codes(&report), [("config.unknown-variant", "/logLevel")]);
        let served = project.serve_failing();
        assert_eq!(served.code, Some(1), "{refused}");
        assert!(served.stdout.is_empty(), "{refused}: {}", served.stdout);
        assert!(served.stderr.contains("/logLevel"), "{}", served.stderr);
        assert!(!project.directory.path().join("audit").exists());
    }
}

#[test]
fn the_runtime_configuration_is_required() {
    let outcome = run(&["check"]);
    assert_eq!(outcome.code, Some(2));
    assert!(
        outcome.stderr.contains("--runtime-config"),
        "{}",
        outcome.stderr
    );
}

#[test]
fn the_runtime_configuration_can_follow_the_subcommand() {
    let project = Project::new();
    let outcome = run(&[
        "--posture",
        "development",
        "check",
        "--runtime-config",
        path_text(&project.config),
    ]);
    assert_eq!(outcome.code, Some(0), "{}", outcome.stderr);
    assert_eq!(outcome.stderr, LOOPBACK_JWKS_NOTICE);
}

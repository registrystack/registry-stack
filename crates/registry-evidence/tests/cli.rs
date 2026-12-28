#![cfg(unix)]
#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]

use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    net::{TcpListener, TcpStream},
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use registry_platform_testing::{RefusingPort, ReservedPort};
use serde_json::{json, Value};

#[path = "support/shared_extract.rs"]
mod shared_extract;

/// A value planted in every mutated artifact so a diagnostic that leaks a
/// document value fails loudly instead of quietly.
const CANARY: &str = "s3cr3t-canary-value";

/// A bounded local JWKS endpoint for exercising the actual CLI process.
///
/// The acceptance bundle is switched to its explicit local-assurance HTTP
/// issuer profile, so this server proves the same fetch path the deployed
/// authenticator uses without depending on a network outside the test.
struct JwksServer {
    origin: String,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl JwksServer {
    fn start() -> Self {
        Self::start_with(None)
    }

    /// The same endpoint served over HTTPS, under a certificate a private
    /// certificate authority signed. Returns the authority's PEM certificate,
    /// which no platform root store holds.
    fn start_under_private_ca() -> (Self, String) {
        use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let mut authority =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("private CA parameters");
        authority.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority_key = rcgen::KeyPair::generate().expect("private CA key");
        let authority_certificate = authority
            .self_signed(&authority_key)
            .expect("private CA certificate");
        let server_key = rcgen::KeyPair::generate().expect("server key");
        let server = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .expect("server parameters")
            .signed_by(
                &server_key,
                &rcgen::Issuer::from_params(&authority, &authority_key),
            )
            .expect("the private CA signs the server certificate");
        let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(
            registry_platform_crypto::tls::provider(),
        )
        .with_safe_default_protocol_versions()
        .expect("TLS protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![server.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.serialize_der())),
        )
        .expect("TLS server configuration");
        let server = Self::start_with(Some(Arc::new(config)));
        (server, pem_certificate(authority_certificate.der()))
    }

    fn start_with(tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("JWKS server binds");
        listener
            .set_nonblocking(true)
            .expect("JWKS listener becomes nonblocking");
        let address = listener.local_addr().expect("JWKS server has an address");
        let key = registry_platform_crypto::PrivateJwk::parse(VERIFY_PRIVATE_JWK)
            .expect("fixture key parses");
        let body =
            serde_json::to_vec(&json!({"keys": [key.public()]})).expect("JWKS response serializes");
        let response = Arc::new(
            [
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .into_bytes(),
                body,
            ]
            .concat(),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let tls_scheme = tls.is_some();
        let worker = std::thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        // A BSD socket inherits the listener's nonblocking
                        // mode, which would read an empty request whenever
                        // the client's bytes had not yet arrived.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        match &tls {
                            None => answer_jwks_request(stream, &response),
                            Some(config) => {
                                let Ok(connection) =
                                    tokio_rustls::rustls::ServerConnection::new(Arc::clone(config))
                                else {
                                    continue;
                                };
                                answer_jwks_request(
                                    tokio_rustls::rustls::StreamOwned::new(connection, stream),
                                    &response,
                                );
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
        });
        let scheme = if tls_scheme { "https" } else { "http" };
        Self {
            origin: format!("{scheme}://{address}"),
            stop,
            worker: Some(worker),
        }
    }

    fn origin(&self) -> &str {
        &self.origin
    }
}

/// Read one request and answer it with the key set, or with 404 for any other
/// request line.
fn answer_jwks_request(mut stream: impl std::io::Read + std::io::Write, response: &[u8]) {
    let mut request = Vec::with_capacity(1_024);
    while request.len() < 8_192 && !request.windows(4).any(|window| window == b"\r\n\r\n") {
        let mut chunk = [0_u8; 512];
        let Ok(read) = stream.read(&mut chunk) else {
            break;
        };
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
    }
    let valid_request = request.starts_with(b"GET /.well-known/jwks.json HTTP/1.1\r\n");
    let rejected = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let _ = stream.write_all(if valid_request { response } else { rejected });
    let _ = stream.flush();
}

/// One DER certificate as a PEM block, the form a `caBundleFile` holds.
fn pem_certificate(der: &[u8]) -> String {
    use base64::Engine as _;

    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let body = encoded
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("base64 is ASCII"))
        .collect::<Vec<_>>()
        .join("\n");
    format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
}

impl Drop for JwksServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.join().expect("JWKS server stops");
        }
    }
}

/// One shipped reference deployment project, staged for the real binary.
///
/// Its fixtures take the reference evaluation path rather than the acceptance
/// path, and they are the fixtures an adopter's own project resembles, so
/// behavior that differs between the two paths is proven on both.
struct ReferenceProject {
    root: tempfile::TempDir,
}

impl ReferenceProject {
    fn stage() -> Self {
        let root = tempfile::tempdir().expect("temporary deployment");
        let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../products/evidence/reference/request-adapter/deployment-projects/opencrvs-family-evidence",
        );
        copy_tree(&project.join("bundle"), &root.path().join("bundle"));
        let bundle_configuration = root.path().join("bundle/evidence.yaml");
        let bundle_document =
            fs::read_to_string(&bundle_configuration).expect("read bundle document");
        fs::write(
            &bundle_configuration,
            bundle_document.replacen(
                "assuranceProfile: evidence-grade",
                "assuranceProfile: local",
                1,
            ),
        )
        .expect("select local assurance for the isolated CLI test");
        let secret_root = root.path().join("secrets");
        fs::create_dir(&secret_root).expect("create private secret root");
        fs::set_permissions(&secret_root, fs::Permissions::from_mode(0o700))
            .expect("set private secret-root mode");

        stage_reference_secrets(&secret_root);

        let runtime =
            fs::read_to_string(project.join("runtime.yaml")).expect("read runtime template");
        let bundle_path = root.path().join("bundle");
        let bundle_directory = bundle_path.to_str().expect("temporary path is UTF-8");
        let audit_path = root.path().join("audit.jsonl");
        let runtime = runtime
            .replacen("/etc/registry-evidence/bundle", bundle_directory, 1)
            .replacen(
                "/run/secrets/registry-evidence",
                secret_root.to_str().expect("temporary path is UTF-8"),
                1,
            )
            .replacen(
                "/var/lib/registry-evidence/audit/evidence.jsonl",
                audit_path.to_str().expect("temporary path is UTF-8"),
                1,
            )
            .replacen(
                "signer:\n  type: transit\n  unixSocketPath: /run/registry-evidence/transit-proxy.sock\n  mount: transit\n  keyName: evidence-signing\n  keyVersion: 7\n  attemptTimeoutMilliseconds: 2000",
                "signer:\n  type: local-jwk\n  privateKeyRef: secret:file/evidence-signing",
                1,
            );
        fs::write(root.path().join("runtime.yaml"), runtime).expect("stage runtime");
        Self { root }
    }

    /// Rewrite the first occurrence of one passage in a staged project file.
    fn replace(&self, relative: &str, from: &str, to: &str) {
        let path = self.root.path().join(relative);
        let text = fs::read_to_string(&path).expect("read staged project file");
        assert!(text.contains(from), "{relative} does not contain {from:?}");
        fs::write(&path, text.replacen(from, to, 1)).expect("write staged project file");
    }

    fn mutate_yaml(&self, relative: &str, mutate: impl FnOnce(&mut Value)) {
        mutate_yaml_file(&self.root.path().join(relative), mutate);
    }

    /// Run against the project with the immutable modes the runtime demands.
    ///
    /// The modes are restored before the caller asserts anything, so a failed
    /// assertion still leaves a tree the temporary directory can remove.
    fn sealed<T>(&self, run: impl FnOnce(&Path) -> T) -> T {
        let bundle = self.root.path().join("bundle");
        let runtime = self.root.path().join("runtime.yaml");
        refresh_package_envelope(&bundle);
        set_tree_mode(&bundle, 0o555, 0o444);
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o444))
            .expect("set immutable runtime mode");
        let outcome = run(&runtime);
        set_tree_mode(&bundle, 0o755, 0o644);
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o644))
            .expect("restore runtime mode");
        outcome
    }
}

#[test]
fn actual_binary_checks_and_evaluates_an_immutable_project() {
    let project = ReferenceProject::stage();
    let (check, evaluate) = project.sealed(|runtime| {
        (
            invoke(runtime, &["check"]),
            invoke(
                runtime,
                &["evaluate", "--fixture", "fixtures/adult-status-cases.yaml"],
            ),
        )
    });

    assert_success(
        &check,
        "Evidence package ",
        " passed check (3 requirements)\n",
    );
    assert_success(
        &evaluate,
        "Evidence fixture passed (",
        " evaluated cases)\n",
    );
}

/// Set the staged bundle's `burstPerPrincipal`, whatever it held before.
fn set_burst(project: &ReferenceProject, burst: u32) {
    let path = project.root.path().join("bundle/evidence.yaml");
    let text = fs::read_to_string(&path).expect("read staged bundle");
    assert!(
        text.contains("burstPerPrincipal:"),
        "the staged bundle declares a burst"
    );
    let rewritten = text
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("burstPerPrincipal:") {
                format!("  burstPerPrincipal: {burst}")
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&path, rewritten).expect("write staged bundle");
}

#[test]
fn check_deny_warnings_accepts_development_settings() {
    let project = ReferenceProject::stage();
    let output = project.sealed(|runtime| invoke(runtime, &["check", "--deny-warnings"]));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("evidence.posture.local-assurance"));
}

/// A burst below the largest request cost the bundle admits makes some
/// requests permanently unadmittable. `check` says so, naming the ceiling and
/// the key to change, and still passes: a smaller burst is a legitimate way to
/// cap batch size, so it is a warning rather than a refusal, and
/// `--deny-warnings` turns it into one.
#[test]
fn check_warns_when_the_burst_cannot_hold_the_largest_request_cost() {
    let project = ReferenceProject::stage();
    set_burst(&project, 10);
    let below = project.sealed(|runtime| invoke(runtime, &["check"]));
    assert!(below.status.success(), "a low burst is not a refusal");
    let stdout = std::str::from_utf8(&below.stdout).expect("stdout is UTF-8");
    assert!(stdout.ends_with(" passed check (3 requirements)\n"));
    let stderr = legacy_diagnostics(&below.stderr);
    let lines = stderr.lines().collect::<Vec<_>>();
    let bundle = project.root.path().join("bundle/evidence.yaml");
    assert_eq!(lines.len(), 4, "one warning and the summary: {stderr}");
    assert!(
        lines[0].starts_with(&format!(
            "warning[evidence.bundle.burst-below-largest-request] {}:",
            bundle.display()
        )) && lines[0].ends_with(" /rateLimits/burstPerPrincipal"),
        "the warning names the key's position and path: {stderr}"
    );
    assert_eq!(
        lines[1],
        "  the burst is below 16, the request batch item ceiling, the largest request cost this \
         bundle admits: a request batch or holder-bound release that costs more than the burst \
         is always refused as evidence.invalid-request"
    );
    assert_eq!(
        lines[2],
        "  next: Raise rateLimits.burstPerPrincipal to at least 16, the request batch item \
         ceiling, unless capping those requests is intended."
    );
    assert!(lines[3].starts_with("0 errors, 1 warning in "), "{stderr}");

    let denied = project.sealed(|runtime| invoke(runtime, &["check", "--deny-warnings"]));
    assert_eq!(
        denied.status.code(),
        Some(1),
        "--deny-warnings refuses a warning"
    );
    assert!(denied.stdout.is_empty(), "a refused check wrote output");

    set_burst(&project, 16);
    let covered = project.sealed(|runtime| invoke(runtime, &["check"]));
    assert_success(
        &covered,
        "Evidence package ",
        " passed check (3 requirements)\n",
    );
    assert!(String::from_utf8_lossy(&denied.stderr)
        .contains("evidence.bundle.burst-below-largest-request"));
}

/// The offline check enforces runtime path permissions but reads no secrets.
/// The owner can still edit the runtime file and package before sealing them.
#[test]
fn check_passes_offline_without_secrets_or_immutable_modes() {
    let deployment = Deployment::stage("all-definitions");
    refresh_package_envelope(&deployment.path("bundle"));
    let runtime = deployment.path("runtime.yaml");
    set_mode(&runtime, 0o600);

    assert_success(
        &invoke(&runtime, &["check"]),
        "Evidence package ",
        " passed check (4 requirements)\n",
    );
}

#[test]
fn offline_check_refuses_a_valid_runtime_under_another_name() {
    let deployment = Deployment::stage("adult-status");
    refresh_package_envelope(&deployment.path("bundle"));
    let candidate = deployment.path("candidate.yaml");
    fs::copy(deployment.path("runtime.yaml"), &candidate).expect("copy staged runtime");
    set_mode(&candidate, 0o600);
    assert_runtime_path_refused(&candidate, "runtime.yaml");
}

#[test]
fn offline_check_refuses_a_directory_named_runtime_yaml() {
    let root = tempfile::tempdir().expect("temporary directory");
    set_mode(root.path(), 0o700);
    let runtime = root.path().join("runtime.yaml");
    fs::create_dir(&runtime).expect("stage runtime directory");
    set_mode(&runtime, 0o700);
    assert_runtime_path_refused(&runtime, "regular file");
}

/// The offline check drops `.` components from the path the operator typed,
/// since they never change which file opens, and still refuses `..`.
#[test]
fn offline_check_drops_dot_components_and_refuses_parent_components() {
    let deployment = Deployment::stage("all-definitions");
    refresh_package_envelope(&deployment.path("bundle"));
    let runtime = deployment.path("runtime.yaml");
    set_mode(&runtime, 0o600);
    let posture = fixture_posture(&deployment.path("bundle/evidence.yaml"));
    let check = |spelling: &str| {
        Command::new(env!("CARGO_BIN_EXE_evidence"))
            .current_dir(runtime.parent().expect("staged runtime has a directory"))
            .args(["check", "--posture", posture, "--format", "json"])
            .args(["--runtime-config", spelling])
            .env_remove("REGISTRY_STACK_POSTURE")
            .env_remove("REGISTRY_EVIDENCE_RUNTIME")
            .output()
            .expect("evidence binary starts")
    };

    for spelling in ["./runtime.yaml", "./bundle/./../runtime.yaml"] {
        let output = check(spelling);
        let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
        if spelling.contains("..") {
            assert_eq!(output.status.code(), Some(1), "{report}");
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(
                diagnostic["code"], "platform.runtime-config.path",
                "{report}"
            );
            assert_eq!(diagnostic["source"]["file"], spelling, "{report}");
        } else {
            assert!(output.status.success(), "{report}");
            assert_eq!(report["ok"], true, "{report}");
            assert_eq!(report["requirements"], 4, "{report}");
        }
    }
}

fn assert_runtime_path_refused(runtime: &Path, correction: &str) {
    let output = invoke(runtime, &["check", "--format", "json"]);
    assert!(output.stderr.is_empty(), "the JSON form wrote to stderr");
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
    assert_eq!(output.status.code(), Some(1), "{report}");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["severity"], "error", "{report}");
    assert_eq!(diagnostic["source"]["file"], runtime.display().to_string());
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .is_some_and(|action| action.contains(correction)),
        "{diagnostic}"
    );
}

/// Every problem the reader finds is reported in one run, each with the line
/// and column of the member it is about.
#[test]
fn check_reports_every_runtime_finding_with_its_position_in_one_run() {
    let deployment = Deployment::stage("all-definitions");
    let runtime = deployment.path("runtime.yaml");
    deployment.replace(
        "runtime.yaml",
        "  bind: 127.0.0.1:8080\n",
        "  bind: 127.0.0.1:8080\n  port: 8080\n",
    );
    deployment.append("runtime.yaml", "unknownField: true\n");

    let output = invoke(&runtime, &["check"]);
    let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    assert_eq!(output.status.code(), Some(1), "check exit code: {stderr}");
    assert!(output.stdout.is_empty(), "a refused check wrote output");
    let lines = stderr.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 7, "two errors and the summary: {stderr}");
    assert_eq!(
        lines[0],
        format!(
            "error[config.removed-key] {}:7:3 /listener/port",
            runtime.display()
        )
    );
    assert_eq!(lines[1], "  `port` is no longer accepted");
    assert_eq!(
        lines[2],
        "  next: Declare listener.bind as host:port, such as 127.0.0.1:8080."
    );
    assert_eq!(
        lines[3],
        format!(
            "error[config.unknown-key] {}:61:1 /unknownField",
            runtime.display()
        )
    );
    assert_eq!(lines[4], "  `unknownField` is not a member of this mapping");
    assert!(lines[5].starts_with("  next: "), "{stderr}");
    assert_eq!(lines[6], "2 errors, 0 warnings in 1 file");
}

/// `--format json` writes one ctl report on stdout and nothing on stderr, in
/// both outcomes, and the diagnostics are the CFG-DIAG-1 objects.
#[test]
fn check_as_json_reports_the_envelope_on_success_and_refusal() {
    let deployment = Deployment::stage("all-definitions");
    refresh_package_envelope(&deployment.path("bundle"));
    let runtime = deployment.path("runtime.yaml");

    let passed = invoke(&runtime, &["check", "--format", "json"]);
    assert!(passed.status.success(), "the check passed");
    assert!(passed.stderr.is_empty(), "the JSON form wrote to stderr");
    let report: Value = serde_json::from_slice(&passed.stdout).expect("one JSON document");
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "check");
    assert_eq!(report["status"], "complete");
    assert_eq!(
        report["apiVersion"],
        "id.registrystack.org/formats/evidence/ctl-report/v1alpha1"
    );
    assert_eq!(report["kind"], "EvidenceCtlReport");
    assert_eq!(report["requirements"], 4);
    assert!(
        report["packageDigest"]
            .as_str()
            .is_some_and(|digest| digest.starts_with("sha256:")),
        "the report names the package digest: {report}"
    );
    assert!(
        report["filesChecked"]
            .as_u64()
            .is_some_and(|files| files > 1),
        "the runtime file and the package were checked: {report}"
    );
    assert_eq!(report["diagnostics"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "evidence.posture.local-assurance"
    );

    deployment.append("runtime.yaml", "unknownField: true\n");
    let refused = invoke(&runtime, &["check", "--format", "json"]);
    assert_eq!(refused.status.code(), Some(1), "the check refused");
    assert!(refused.stderr.is_empty(), "the JSON form wrote to stderr");
    let report: Value = serde_json::from_slice(&refused.stdout).expect("one JSON document");
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "domain-refusal");
    assert!(report.get("packageDigest").is_none(), "{report}");
    assert!(report.get("requirements").is_none(), "{report}");
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("a diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic["severity"], "error");
    assert_eq!(diagnostic["code"], "config.unknown-key");
    assert_eq!(diagnostic["path"], "/unknownField");
    assert_eq!(
        diagnostic["source"],
        json!({"file": runtime.display().to_string(), "line": 60, "column": 1})
    );
    assert!(diagnostic["suggestedAction"].is_string(), "{report}");
}

#[test]
fn offline_check_refuses_a_runtime_file_writable_by_others() {
    let deployment = Deployment::stage("adult-status");
    let runtime = deployment.path("runtime.yaml");
    deployment.seal();
    let sealed = invoke(&runtime, &["check"]);
    set_mode(&runtime, 0o446);
    let writable = invoke(&runtime, &["check"]);
    deployment.unseal();

    assert_success(&sealed, "Evidence package ", " requirements)\n");
    assert_one_check_error(
        &writable,
        1,
        "platform.runtime-config.unsafe-file",
        &format!("`{}` is writable by others", runtime.display()),
    );
}

#[test]
fn offline_check_refuses_a_group_writable_ancestor_only_in_production() {
    let deployment = Deployment::stage("adult-status");
    refresh_package_envelope(&deployment.path("bundle"));
    set_mode(deployment.root.path(), 0o700);
    let parent = deployment.path("staged runtime");
    fs::create_dir(&parent).expect("stage runtime directory");
    let runtime = parent.join("runtime.yaml");
    fs::copy(deployment.path("runtime.yaml"), &runtime).expect("copy staged runtime");
    set_mode(&runtime, 0o600);
    set_mode(&parent, 0o770);

    let development = invoke_with_posture(&runtime, &["check"], "development");
    assert_success(&development, "Evidence package ", " requirements)\n");
    let production = invoke_with_posture(&runtime, &["check"], "production");
    assert_one_check_error(
        &production,
        1,
        "platform.runtime-config.unsafe-file",
        &format!("`{}` is writable by its group", parent.display()),
    );
    let stderr = String::from_utf8_lossy(&production.stderr);
    assert!(
        stderr.contains(&format!("chmod g-w -- '{}'", parent.display())),
        "{stderr}"
    );
}

#[test]
fn runtime_check_and_startup_refuse_the_v052_runtime_header() {
    let deployment = Deployment::stage("adult-status");
    let runtime = deployment.path("runtime.yaml");
    deployment.replace(
        "runtime.yaml",
        "apiVersion: id.registrystack.org/formats/evidence/runtime/v1\n",
        "apiVersion: id.registrystack.org/formats/evidence/runtime/v1alpha1\n",
    );
    deployment.replace(
        "runtime.yaml",
        &format!("root: {}\n", deployment.path("bundle").display()),
        &format!("root: {}\n", deployment.path("absent-bundle").display()),
    );

    let checked = invoke(&runtime, &["check", "--format", "json"]);
    assert_eq!(checked.status.code(), Some(1));
    assert!(checked.stderr.is_empty());
    let report: Value = serde_json::from_slice(&checked.stdout).unwrap();
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "config.retired-api-version", "{report}");
    assert_eq!(diagnostic["path"], "/apiVersion");
    assert_eq!(diagnostic["source"]["line"], 1);
    assert!(diagnostic["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("apiVersion: id.registrystack.org/formats/evidence/runtime/v1."));

    deployment.seal();
    let startup = invoke(&runtime, &["serve"]);
    deployment.unseal();
    assert!(!startup.status.success());
    let stderr = String::from_utf8_lossy(&startup.stderr);
    assert!(
        stderr.contains("apiVersion: id.registrystack.org/formats/evidence/runtime/v1."),
        "{stderr}"
    );
}

/// A runtime file the check cannot read was not refused: the command depends
/// on it, so the check exits 3.
#[test]
fn check_reports_a_runtime_file_it_cannot_read_as_unavailable() {
    let root = tempfile::tempdir().expect("temporary directory");
    let output = invoke(&root.path().join("runtime.yaml"), &["check"]);
    assert_one_check_error(
        &output,
        3,
        "evidence.runtime.unavailable",
        "the runtime file could not be read",
    );

    let json = invoke(
        &root.path().join("runtime.yaml"),
        &["check", "--format", "json"],
    );
    assert_eq!(json.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&json.stdout).expect("one JSON document");
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "operational-failure");
}

/// Without `--environment` an expression is checked by its syntax and
/// position only: no variable is read, a value check that needs the text is
/// skipped, and a package root filled by substitution is reported as not
/// checked. With it, the check substitutes as startup does.
#[test]
fn check_skips_value_checks_on_substituted_members_unless_asked_for_the_environment() {
    let deployment = Deployment::stage("all-definitions");
    refresh_package_envelope(&deployment.path("bundle"));
    let runtime = deployment.path("runtime.yaml");
    let bundle = deployment.path("bundle");
    deployment.replace(
        "runtime.yaml",
        &format!("  root: {}\n", bundle.display()),
        "  root: ${EVIDENCE_PACKAGE_ROOT}\n",
    );
    let audit = deployment.path("audit.jsonl");
    deployment.replace(
        "runtime.yaml",
        &format!("  path: {}\n", audit.display()),
        "  path: ${EVIDENCE_AUDIT_PATH}\n",
    );
    let check = |arguments: &[&str], variables: &[(&str, &Path)]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        command
            .args(["check", "--posture", "development"])
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(&arguments[1..])
            .arg("--runtime-config")
            .arg(&runtime)
            .env_remove("REGISTRY_EVIDENCE_RUNTIME")
            .env_remove("EVIDENCE_PACKAGE_ROOT")
            .env_remove("EVIDENCE_AUDIT_PATH")
            .env_remove("EVIDENCE_BIND");
        for (name, value) in variables {
            command.env(name, value);
        }
        command.output().expect("evidence binary starts")
    };

    // The audit path `${EVIDENCE_AUDIT_PATH}` stands for itself and is not an
    // absolute path, a finding that needs the substituted text: skipped.
    let offline = check(&["check"], &[]);
    let stderr = std::str::from_utf8(&offline.stderr).expect("stderr is UTF-8");
    assert_eq!(
        offline.status.code(),
        Some(0),
        "nothing was refused: {stderr}"
    );
    assert!(
        offline.stdout.is_empty(),
        "an unchecked package is not reported as passing"
    );
    let lines = stderr.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 4, "one warning and the summary: {stderr}");
    assert_eq!(
        lines[0],
        format!(
            "warning[evidence.package.not-checked] {}:4:9 /package/root",
            runtime.display()
        )
    );
    assert_eq!(
        lines[1],
        "  package.root is filled by substitution, so the package was not checked"
    );
    assert_eq!(lines[3], "0 errors, 1 warning in 1 file");

    let with_environment = check(
        &["check", "--environment"],
        &[
            ("EVIDENCE_PACKAGE_ROOT", &bundle),
            ("EVIDENCE_AUDIT_PATH", &audit),
        ],
    );
    assert_success(
        &with_environment,
        "Evidence package ",
        " passed check (4 requirements)\n",
    );

    let unset = check(
        &["check", "--environment"],
        &[("EVIDENCE_AUDIT_PATH", &audit)],
    );
    let stderr = std::str::from_utf8(&unset.stderr).expect("stderr is UTF-8");
    assert_eq!(
        unset.status.code(),
        Some(1),
        "an unset variable is refused: {stderr}"
    );
    assert!(
        stderr.contains("EVIDENCE_PACKAGE_ROOT"),
        "the refusal names the variable: {stderr}"
    );

    // A value the decoder parses, such as the listener address, cannot be
    // read from an expression that stands for itself. Its check is skipped,
    // and so is the rest of the file, and a warning says so.
    deployment.replace(
        "runtime.yaml",
        "  bind: 127.0.0.1:8080\n",
        "  bind: ${EVIDENCE_BIND:-127.0.0.1:8080}\n",
    );
    let parsed = check(&["check"], &[]);
    let stderr = std::str::from_utf8(&parsed.stderr).expect("stderr is UTF-8");
    assert_eq!(
        parsed.status.code(),
        Some(0),
        "nothing was refused: {stderr}"
    );
    assert!(
        parsed.stdout.is_empty(),
        "an unchecked package is not reported as passing"
    );
    let lines = stderr.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 4, "one warning and the summary: {stderr}");
    assert_eq!(
        lines[0],
        format!(
            "warning[evidence.runtime.not-checked] {}:6:9 /listener/bind",
            runtime.display()
        )
    );
    let denied = check(&["check", "--deny-warnings"], &[]);
    assert_eq!(
        denied.status.code(),
        Some(1),
        "--deny-warnings refuses an unchecked file"
    );

    // Substitution fills text only, so an expression in an integer member is
    // refused whatever the environment holds, and the refusal is kept.
    deployment.replace(
        "runtime.yaml",
        "  bind: ${EVIDENCE_BIND:-127.0.0.1:8080}\n",
        "  bind: 127.0.0.1:8080\n",
    );
    deployment.replace(
        "runtime.yaml",
        "  maximumRequestBytes: 65536\n",
        "  maximumRequestBytes: ${EVIDENCE_BIND}\n",
    );
    let typed = check(&["check", "--format", "json"], &[]);
    assert_eq!(typed.status.code(), Some(1), "the integer is refused");
    let report: Value = serde_json::from_slice(&typed.stdout).expect("one JSON document");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic["code"] == "config.expected-integer"
                && diagnostic["path"] == "/listener/maximumRequestBytes"
        }),
        "{report}"
    );
}

const CALL_CONTEXT_BINDING: &str = "authentication:
  callContext:
    trustDomain: https://session.example
    jwksSource:
      type: static
      documentRef: secret:file/session-jwks
";

// Stop at the audit boundary even if the key set is ignored. Neither form of
// the dependency check should get as far as contacting the access-token issuer.
fn stage_call_context_preflight() -> Deployment {
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.stage_audit_file("");
    set_mode(&deployment.path("audit.jsonl"), 0o644);
    deployment
}

#[test]
fn dependency_check_refuses_an_unusable_call_context_document_before_opening_audit() {
    let mut reached_audit = Vec::new();
    for (document, exit) in [("missing", 3), ("unreadable", 3), ("malformed", 1)] {
        let deployment = stage_call_context_preflight();
        deployment.append("runtime.yaml", CALL_CONTEXT_BINDING);
        if document == "unreadable" {
            // A directory cannot be read as a document even by a privileged test runner.
            fs::create_dir(deployment.path("secrets/session-jwks")).unwrap();
        } else if document == "malformed" {
            deployment.write("secrets/session-jwks", CANARY);
            set_mode(&deployment.path("secrets/session-jwks"), 0o444);
        }
        for (mode, output) in [
            ("locked", deployment.check_with_runtime_dependencies()),
            ("lock-free", deployment.check_without_audit_lock()),
        ] {
            let stderr = legacy_diagnostics(&output.stderr);
            assert!(output.stdout.is_empty());
            for value in ["session-jwks", "session.example", CANARY, "bundle"] {
                assert!(!stderr.contains(value));
            }
            if stderr.contains("evidence.deployment.audit-unavailable") {
                reached_audit.push((mode, document));
                continue;
            }
            assert_eq!(output.status.code(), Some(exit), "{document}: {stderr}");
            assert!(
                stderr.contains("authentication.callContext.jwksSource.documentRef"),
                "{stderr}"
            );
            assert!(
                stderr
                    .lines()
                    .any(|line| line.starts_with("  next: ") && line.contains("public key")),
                "{stderr}"
            );
            assert!(stderr.contains("1 error, 0 warnings"), "{stderr}");
        }
    }
    assert!(
        reached_audit.is_empty(),
        "preflights reached audit: {reached_audit:?}"
    );
}

#[test]
fn dependency_checks_reach_audit_with_a_read_only_call_context_key_set_or_no_binding() {
    for configured in [false, true] {
        let deployment = stage_call_context_preflight();
        if configured {
            deployment.append("runtime.yaml", CALL_CONTEXT_BINDING);
            let key = registry_platform_crypto::PrivateJwk::parse(VERIFY_PRIVATE_JWK).unwrap();
            deployment.write(
                "secrets/session-jwks",
                &json!({"keys": [key.public()]}).to_string(),
            );
            set_mode(&deployment.path("secrets/session-jwks"), 0o444);
        }
        for output in [
            deployment.check_with_runtime_dependencies(),
            deployment.check_without_audit_lock(),
        ] {
            assert_one_check_error(
                &output,
                3,
                "evidence.deployment.audit-unavailable",
                "runtime audit initialization failed: the audit file could not be opened: audit \
                 files must be owner-only, singly linked regular files; chmod them 0600 and remove \
                 any extra hard link",
            );
        }
    }
}

#[test]
fn offline_check_and_activation_need_no_mounted_call_context_document() {
    let deployment = Deployment::stage("all-definitions");
    deployment.append("runtime.yaml", CALL_CONTEXT_BINDING);
    assert_success(
        &deployment.check(),
        "Evidence package ",
        " passed check (4 requirements)\n",
    );

    let (deployment, document, _) = stage_activation(false);
    deployment.unseal();
    deployment.append("runtime.yaml", CALL_CONTEXT_BINDING);
    deployment.seal();
    let output = activate_authority(&deployment, &document);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.starts_with(b"ACTIVATED "));
}

#[test]
fn dependency_check_proves_the_real_runtime_boundaries() {
    let key_server = JwksServer::start();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());

    assert_success(
        &deployment.check_with_runtime_dependencies(),
        "Evidence package ",
        " passed check (4 requirements)\n",
    );
}

#[test]
fn dependency_check_accepts_an_audit_sink_inside_the_required_root() {
    let key_server = JwksServer::start();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());

    assert_success(
        &deployment.check_with_audit_under(deployment.root.path()),
        "Evidence package ",
        " passed check (4 requirements)\n",
    );
}

#[test]
fn dependency_check_refuses_an_audit_sink_outside_the_required_root() {
    let key_server = JwksServer::start();
    let ephemeral = tempfile::tempdir().expect("temporary ephemeral root");
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());

    let output = deployment.check_with_audit_under(ephemeral.path());

    assert_one_check_error(
        &output,
        1,
        "evidence.deployment.audit-outside-root",
        "audit destination check failed: the configured audit destination resolves outside the \
         declared audit root",
    );
    let stderr = String::from_utf8(output.stderr).expect("diagnostic is UTF-8");
    assert!(!stderr.contains(&deployment.path("audit.jsonl").display().to_string()));
}

/// A package refusal about the package itself, an entry it may not hold, is
/// reported at the package directory as a whole, not at the runtime file's
/// `package.root` member.
#[test]
fn check_reports_an_unsafe_package_entry_at_the_package_directory() {
    let deployment = Deployment::stage("all-definitions");
    let bundle = deployment.path("bundle");
    std::os::unix::fs::symlink("evidence.yaml", bundle.join("link.yaml"))
        .expect("stage a symlink entry");
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(deployment.path("runtime.yaml"))
        .output()
        .expect("evidence binary starts");
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "evidence.package.unsafe-entry");
    assert_eq!(diagnostic["path"], "");
    assert_eq!(
        diagnostic["source"]["file"],
        bundle.display().to_string(),
        "{diagnostic}"
    );
    assert!(diagnostic["source"].get("line").is_none(), "{diagnostic}");
}

/// A package file a captured source pack names that is a link out of the
/// package is still refused, and the refusal points at the pack member that
/// names the file
/// (CFG-VAL-8, CFG-DIAG-1), so the author sees which path to repair. The file
/// the link resolves to is never read.
#[test]
fn check_reports_a_linked_package_file_at_the_bundle_member_that_names_it() {
    let deployment = Deployment::stage("all-definitions");
    let bundle = deployment.path("bundle");
    let pack = source_pack_root(&bundle, "source-a");
    let pack_document = pack.join("pack.yaml");
    let script = pack.join("scripts/provider.rhai");
    let outside = deployment.path("outside.rhai");
    fs::rename(&script, &outside).expect("move the script out of the package");
    std::os::unix::fs::symlink(&outside, &script).expect("link the script back in");
    let document = fs::read_to_string(&pack_document).expect("read source pack");
    let (line, text) = document
        .lines()
        .enumerate()
        .find(|(_, text)| text.contains("\"path\": \"scripts/provider.rhai\""))
        .expect("the source pack names the script");
    let column = text
        .find("\"scripts/provider.rhai\"")
        .expect("the value starts on the line")
        + 1;

    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(deployment.path("runtime.yaml"))
        .output()
        .expect("evidence binary starts");
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    assert_eq!(diagnostics.len(), 1, "{report}");
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic["severity"], "error", "{diagnostic}");
    assert_eq!(diagnostic["code"], "evidence.package.unsafe-entry");
    assert_eq!(diagnostic["artifact"], "AdapterPack", "{diagnostic}");
    assert_eq!(diagnostic["path"], "/scripts/0/path");
    assert_eq!(
        diagnostic["source"]["file"],
        pack_document.display().to_string(),
        "{diagnostic}"
    );
    assert_eq!(diagnostic["source"]["line"], line + 1, "{diagnostic}");
    assert_eq!(diagnostic["source"]["column"], column, "{diagnostic}");
}

/// The package bound on one file is the shared reader's size cap, so a bundle
/// or a code list one byte over it is refused with the reader's code at that
/// file, as every other format reports it, and not as a package refusal at
/// the directory.
#[test]
fn check_reports_an_oversized_package_document_with_the_reader_code_at_the_file() {
    for document in [
        "evidence.yaml",
        "codelists/professional-registry-regions.yaml",
    ] {
        let deployment = Deployment::stage("all-definitions");
        let file = deployment.path("bundle").join(document);
        let mut bytes = fs::read(&file).expect("read the staged document");
        bytes.resize(1024 * 1024 + 1, b'\n');
        fs::write(&file, bytes).expect("pad the staged document");
        let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
            .args(["check", "--format", "json", "--runtime-config"])
            .arg(deployment.path("runtime.yaml"))
            .output()
            .expect("evidence binary starts");
        assert_eq!(output.status.code(), Some(1), "{document}");
        let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
        let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
        assert_eq!(diagnostics.len(), 1, "{document}: {report}");
        let diagnostic = &diagnostics[0];
        assert_eq!(diagnostic["code"], "yaml.too-large", "{document}");
        assert_eq!(diagnostic["path"], "", "{document}");
        assert_eq!(
            diagnostic["source"]["file"],
            file.display().to_string(),
            "{diagnostic}"
        );
        assert!(diagnostic["source"].get("line").is_none(), "{diagnostic}");
    }
}

/// A package file the shared reader does not read keeps the package refusal:
/// only a configuration document is reported as the reader reports it.
#[test]
fn check_reports_an_oversized_package_file_that_is_no_document_at_the_package() {
    let deployment = Deployment::stage("all-definitions");
    let file = deployment.path("bundle").join("catalog.jsonld");
    let mut bytes = fs::read(&file).expect("read the staged file");
    bytes.resize(1024 * 1024 + 1, b'\n');
    fs::write(&file, bytes).expect("pad the staged file");
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(deployment.path("runtime.yaml"))
        .output()
        .expect("evidence binary starts");
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "evidence.package.too-large");
    assert_eq!(
        diagnostic["source"]["file"],
        deployment.path("bundle").display().to_string(),
        "{diagnostic}"
    );
}

#[test]
fn dependency_check_refuses_an_audit_sink_symlinked_out_of_the_required_root() {
    let key_server = JwksServer::start();
    let ephemeral = tempfile::tempdir().expect("temporary ephemeral root");
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());
    let escape = ephemeral.path().join("audit.jsonl");
    fs::write(&escape, "").expect("stage ephemeral audit file");
    std::os::unix::fs::symlink(&escape, deployment.path("audit.jsonl"))
        .expect("stage escaping audit file");

    let output = deployment.check_with_audit_under(deployment.root.path());

    assert_one_check_error(
        &output,
        1,
        "evidence.deployment.audit-outside-root",
        "audit destination check failed: the configured audit destination resolves outside the \
         declared audit root",
    );
}

/// A `stdout` destination is a complete deployment: the dependency proof opens
/// it like any other destination.
#[test]
fn dependency_check_accepts_a_stdout_audit_destination() {
    let key_server = JwksServer::start();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());
    deployment.write_audit_to_stdout();

    assert_success(
        &deployment.check_with_runtime_dependencies(),
        "Evidence package ",
        " passed check (4 requirements)\n",
    );
    assert!(!deployment.path("audit.jsonl").exists());
}

/// Containment is a statement about a file. A `stdout` destination has none,
/// so the flag is refused rather than silently satisfied.
#[test]
fn dependency_check_refuses_a_required_audit_root_for_a_stdout_destination() {
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.write_audit_to_stdout();

    let output = deployment.check_with_audit_under(deployment.root.path());

    assert_one_check_error(
        &output,
        1,
        "evidence.deployment.audit-not-a-file",
        "--require-audit-under needs a file audit destination; this runtime writes audit to stdout",
    );
}

#[test]
fn dependency_check_refuses_a_required_audit_root_that_is_not_an_absolute_directory() {
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();

    let output = deployment.check_with_audit_under(Path::new("var/lib/registry-evidence"));

    assert_one_check_error(
        &output,
        1,
        "evidence.deployment.audit-outside-root",
        "audit destination check failed: the declared audit root is not an existing absolute \
         directory",
    );
}

#[test]
fn dependency_check_fails_closed_when_the_jwks_endpoint_is_unavailable() {
    let unavailable = RefusingPort::new();
    let origin = unavailable.origin();

    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(&origin);
    let output = deployment.check_with_runtime_dependencies();

    assert_one_check_error(
        &output,
        3,
        "evidence.deployment.dependency-unavailable",
        "a required runtime dependency is unavailable: the key set of an access-token \
         issuer could not be fetched",
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains(&origin));
}

/// A missing secret file is this host's fault. The check names the source
/// that needs it and does not send the operator to the issuer or the source.
#[test]
fn dependency_check_names_the_source_whose_credential_is_missing() {
    let key_server = JwksServer::start();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());
    fs::remove_file(deployment.path("secrets/source-b-token")).expect("remove a staged secret");

    let output = deployment.check_with_runtime_dependencies();

    assert_one_check_error(
        &output,
        3,
        "evidence.deployment.dependency-unavailable",
        "a required runtime dependency is unavailable: the credential of source source-b is not \
         usable",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Provision the secret files"), "{stderr}");
    assert!(!stderr.contains("source-b-token"), "{stderr}");
}

/// An issuer whose key set is served under a private certificate authority is
/// reachable only through the trust profile the bundle names for it: the
/// system roots alone refuse its certificate, and naming the profile adds that
/// one authority for that one connection.
#[test]
fn dependency_check_trusts_a_private_ca_issuer_only_through_its_named_profile() {
    let (key_server, authority) = JwksServer::start_under_private_ca();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());

    let refused = deployment.check_with_runtime_dependencies();
    assert_one_check_error(
        &refused,
        3,
        "evidence.deployment.dependency-unavailable",
        "a required runtime dependency is unavailable: the key set of an access-token \
         issuer could not be fetched",
    );

    deployment.trust_issuer_through("issuer-pki", &authority);
    let output = deployment.check_with_runtime_dependencies();

    assert_success(
        &output,
        "Evidence package ",
        " passed check (4 requirements)\n",
    );
}

/// A trust profile trusts the authority it names and nothing else: an issuer
/// whose certificate another private authority signed is still refused.
#[test]
fn dependency_check_refuses_an_issuer_the_named_profile_does_not_vouch_for() {
    let (key_server, _authority) = JwksServer::start_under_private_ca();
    let (_other_server, other_authority) = JwksServer::start_under_private_ca();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());
    deployment.trust_issuer_through("issuer-pki", &other_authority);

    let output = deployment.check_with_runtime_dependencies();

    assert_one_check_error(
        &output,
        3,
        "evidence.deployment.dependency-unavailable",
        "a required runtime dependency is unavailable: the key set of an access-token \
         issuer could not be fetched",
    );
}

/// A profile bound to a file that holds no certificate refuses when the
/// runtime file loads, rather than leaving the issuer on the system roots
/// alone.
#[test]
fn dependency_check_refuses_an_issuer_profile_that_is_not_a_certificate_bundle() {
    let (key_server, _authority) = JwksServer::start_under_private_ca();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());
    deployment.trust_issuer_through("issuer-pki", "not a certificate\n");

    let output = deployment.check_with_runtime_dependencies();

    assert_one_check_error(
        &output,
        1,
        "evidence.runtime.invalid-ca-bundle",
        "TLS CA bundle contains non-certificate PEM data",
    );
    let stderr = String::from_utf8(output.stderr).expect("diagnostic is UTF-8");
    assert!(
        stderr.contains(" /outboundTls/trustProfiles/issuer-pki/caBundleFile\n"),
        "the refusal names the member that binds the file: {stderr}"
    );
}

#[tokio::test]
async fn dependency_check_fails_when_an_audit_writer_already_holds_the_destination() {
    use registry_evidence::audit::EvidenceAuditLog;
    use registry_platform_audit::{AuditDestination, FileDestination};

    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    let destination = FileDestination::new(deployment.path("audit.jsonl"))
        .expect("the audit destination is valid");
    let writer = EvidenceAuditLog::initialize(
        AuditDestination::File(destination),
        b"audit-hash-secret-32-bytes-minimum-value".to_vec(),
        1,
        registry_platform_config::Posture::Production,
    )
    .await
    .expect("first audit writer initializes");

    let output = deployment.check_with_runtime_dependencies();

    assert_one_check_error(
        &output,
        3,
        "evidence.deployment.audit-unavailable",
        "runtime audit initialization failed: another process holds the single-writer lock \
         beside the audit file; stop it before starting this one",
    );
    drop(writer);
}

/// A candidate staged beside the instance it will replace shares that
/// instance's audit path, so the writer lock is held by design. The lock-free
/// form proves everything else the candidate's start needs and leaves the
/// running writer untouched.
#[tokio::test]
async fn dependency_check_without_the_audit_lock_passes_beside_a_running_writer() {
    use registry_evidence::audit::EvidenceAuditLog;
    use registry_platform_audit::{AuditDestination, FileDestination};

    let key_server = JwksServer::start();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());
    let writer = EvidenceAuditLog::initialize(
        AuditDestination::File(
            FileDestination::new(deployment.path("audit.jsonl"))
                .expect("the audit destination is valid"),
        ),
        b"audit-hash-secret-32-bytes-minimum-value".to_vec(),
        1,
        registry_platform_config::Posture::Production,
    )
    .await
    .expect("first audit writer initializes");

    let output = deployment.check_without_audit_lock();

    assert_success(
        &output,
        "Evidence package ",
        " passed check (4 requirements)\n",
    );
    assert!(
        writer.ready().await,
        "the lock-free check disturbed the running writer"
    );
    drop(writer);
}

/// One audit boundary the lock-free check must still refuse, with the exact
/// operator text, and whether a writer holds the destination while it runs.
struct LockFreeAuditCase {
    label: &'static str,
    running_writer: bool,
    break_audit: fn(&Deployment),
    expected: &'static str,
}

const TORN_LINE_SIDE_FILE_OCCUPIED: &str =
    "evidence: runtime audit initialization failed: the audit file could not be opened: audit \
     file has an incomplete final entry and its torn-line side file `<audit.path>.torn` \
     already holds other bytes; archive the side file and restart\n";

/// Leaving the lock to the running writer does not leave the rest of the audit
/// boundary unchecked: a mode, a file the candidate could not write, and an
/// active file ending in a torn line whose side file already holds another
/// each refuse as they would at `serve`.
#[tokio::test]
async fn dependency_check_without_the_audit_lock_still_refuses_an_unusable_audit_boundary() {
    use registry_evidence::audit::EvidenceAuditLog;
    use registry_platform_audit::{AuditDestination, FileDestination};

    const OWNER_ONLY: &str = "evidence: runtime audit initialization failed: the audit file could \
                              not be opened: audit files must be owner-only, singly linked \
                              regular files; chmod them 0600 and remove any extra hard link\n";
    let cases = [
        LockFreeAuditCase {
            label: "an audit file readable beyond its owner",
            running_writer: false,
            break_audit: |deployment| {
                deployment.stage_audit_file("");
                set_mode(&deployment.path("audit.jsonl"), 0o644);
            },
            expected: OWNER_ONLY,
        },
        LockFreeAuditCase {
            label: "an audit file the service owner cannot write",
            running_writer: false,
            break_audit: |deployment| {
                deployment.stage_audit_file("");
                set_mode(&deployment.path("audit.jsonl"), 0o400);
            },
            expected: "evidence: runtime audit initialization failed: the audit file could not \
                       be opened: audit file is not readable and writable\n",
        },
        LockFreeAuditCase {
            label: "a running writer's audit file made readable beyond its owner",
            running_writer: true,
            break_audit: |deployment| set_mode(&deployment.path("audit.jsonl"), 0o644),
            expected: OWNER_ONLY,
        },
        LockFreeAuditCase {
            label: "a torn final line whose side file already holds another",
            running_writer: false,
            break_audit: |deployment| {
                deployment.stage_audit_file("{\"written\":\"before the interruption\"");
                deployment.stage_torn_line_side_file("an earlier torn line");
            },
            expected: TORN_LINE_SIDE_FILE_OCCUPIED,
        },
    ];

    for case in cases {
        let key_server = JwksServer::start();
        let deployment = Deployment::stage("all-definitions");
        deployment.stage_acceptance_secrets();
        deployment.point_authentication_to(key_server.origin());
        let writer = if case.running_writer {
            Some(
                EvidenceAuditLog::initialize(
                    AuditDestination::File(
                        FileDestination::new(deployment.path("audit.jsonl"))
                            .expect("the audit destination is valid"),
                    ),
                    b"audit-hash-secret-32-bytes-minimum-value".to_vec(),
                    1,
                    registry_platform_config::Posture::Production,
                )
                .await
                .expect("first audit writer initializes"),
            )
        } else {
            None
        };
        (case.break_audit)(&deployment);
        let output = deployment.check_without_audit_lock();
        drop(writer);

        assert!(
            !output.status.success(),
            "{}: the lock-free check accepted an unusable audit boundary",
            case.label
        );
        // `check` reports the sentence `serve` prints, as a diagnostic.
        let message = case
            .expected
            .strip_prefix("evidence: ")
            .and_then(|message| message.strip_suffix('\n'))
            .expect("the expected text is the serve-form sentence");
        assert_one_check_error(&output, 3, "evidence.deployment.audit-unavailable", message);
    }
}

#[test]
fn dependency_check_refuses_an_audit_directory_the_candidate_could_not_write() {
    let key_server = JwksServer::start();
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.point_authentication_to(key_server.origin());
    set_mode(deployment.root.path(), 0o500);
    let output = deployment.check_without_audit_lock();
    set_mode(deployment.root.path(), 0o700);

    assert_one_check_error(
        &output,
        3,
        "evidence.deployment.audit-unavailable",
        "runtime audit initialization failed: the audit file could not be opened: audit \
         directory is not readable, writable, and searchable",
    );
}

#[test]
fn check_accepts_the_lock_free_form_only_with_the_dependency_check() {
    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.seal();
    let output = invoke(
        &deployment.path("runtime.yaml"),
        &["check", "--without-audit-lock"],
    );
    deployment.unseal();

    assert!(
        !output.status.success(),
        "the lock-free form ran without the dependency check it qualifies"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("--require-runtime-dependencies"));
}

#[test]
fn check_refuses_an_already_stale_bound_extract_with_only_the_governed_profile() {
    let output = check_extract_publication("2000-01-01T00:00:00Z", None);
    assert_one_check_error(
        &output,
        3,
        "evidence.deployment.stale-extract",
        "extract licence-register-extract is stale",
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("2000-01-01"));
}

#[test]
fn check_refuses_a_future_extract_with_only_its_profile_and_skew() {
    let output = check_extract_publication("2999-01-01T00:00:00Z", None);
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(!diagnostic.contains("2999-01-01"));
    assert!(!diagnostic.contains("publishedAt"));
    assert!(diagnostic.contains("publisher's clock"));
    assert!(diagnostic.contains("republish"));
    assert_one_check_error(
        &output,
        3,
        "evidence.deployment.future-extract",
        "extract licence-register-extract exceeds the allowed clock skew of 10 minutes",
    );
}

#[test]
fn preflight_reports_stale_and_future_extracts_together() {
    let output = check_extract_publication("2000-01-01T00:00:00Z", Some("2999-01-01T00:00:00Z"));
    let diagnostic = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{diagnostic}");
    assert_eq!(
        diagnostic
            .matches("evidence.deployment.stale-extract")
            .count(),
        1,
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("extract licence-register-extract is stale"),
        "{diagnostic}"
    );
    assert_eq!(
        diagnostic
            .matches("evidence.deployment.future-extract")
            .count(),
        1,
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("extract second-extract exceeds"),
        "{diagnostic}"
    );
    assert!(!diagnostic.contains("2000-01-01"));
    assert!(!diagnostic.contains("2999-01-01"));
}

fn check_extract_publication(published_at: &str, second: Option<&str>) -> Output {
    let root = tempfile::tempdir().expect("temporary deployment");
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../products/evidence/reference/request-adapter/deployment-projects/sqlite-extract-evidence",
    );
    let bundle = root.path().join("bundle");
    copy_tree(&project.join("bundle"), &bundle);
    let bundle_configuration = bundle.join("evidence.yaml");
    let bundle_document = fs::read_to_string(&bundle_configuration).expect("read bundle document");
    fs::write(
        &bundle_configuration,
        bundle_document.replacen(
            "assuranceProfile: evidence-grade",
            "assuranceProfile: local",
            1,
        ),
    )
    .expect("select local assurance");

    let secret_root = root.path().join("secrets");
    fs::create_dir(&secret_root).expect("create private secret root");
    fs::set_permissions(&secret_root, fs::Permissions::from_mode(0o700))
        .expect("set private secret-root mode");
    stage_reference_secrets(&secret_root);

    let fixture: serde_json::Value = serde_norway::from_slice(
        &fs::read(bundle.join("fixtures/professional-licence-cases.yaml"))
            .expect("read statement fixture"),
    )
    .expect("parse statement fixture");
    let seed = fixture
        .pointer("/common/extract")
        .and_then(serde_json::Value::as_str)
        .expect("fixture carries extract seed");
    let write_extract = |path: &Path, publication: &str| {
        rusqlite::Connection::open(path)
            .expect("create extract")
            .execute_batch(&seed.replacen("2026-08-01T00:00:00Z", publication, 1))
            .expect("materialize extract");
        fs::set_permissions(path, fs::Permissions::from_mode(0o444)).expect("seal extract");
    };
    let extract_path = root.path().join("licence-register.sqlite");
    write_extract(&extract_path, published_at);

    let runtime = fs::read_to_string(project.join("runtime.yaml")).expect("read runtime template");
    let runtime = runtime
        .replacen(
            "/etc/registry-evidence/bundle",
            bundle.to_str().expect("bundle path is UTF-8"),
            1,
        )
        .replacen(
            "/run/secrets/registry-evidence",
            secret_root.to_str().expect("secret path is UTF-8"),
            1,
        )
        .replacen(
            "/var/lib/registry-evidence/audit/evidence.jsonl",
            root.path()
                .join("audit.jsonl")
                .to_str()
                .expect("audit path is UTF-8"),
            1,
        )
        .replacen(
            "/var/lib/registry-evidence/extracts/licence-register-2026-08-01.sqlite",
            extract_path.to_str().expect("extract path is UTF-8"),
            1,
        )
        .replacen(
            "signer:\n  type: transit\n  unixSocketPath: /run/registry-evidence/transit-proxy.sock\n  mount: transit\n  keyName: evidence-signing\n  keyVersion: 7\n  attemptTimeoutMilliseconds: 2000",
            "signer:\n  type: local-jwk\n  privateKeyRef: secret:file/evidence-signing",
            1,
        );
    let runtime = if let Some(publication) = second {
        let source = "licence-register";
        let path = source_pack_root(&bundle, source).join("pack.yaml");
        let mut pack: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let mut endpoint = pack["endpoints"][0].clone();
        endpoint["id"] = json!("second");
        endpoint["sqliteExtract"]["extractProfile"] = json!("second-extract");
        pack["endpoints"].as_array_mut().unwrap().push(endpoint);
        let steps = pack["sourceRoutes"][0]["steps"].as_array_mut().unwrap();
        let mut lookup = steps[1].clone();
        lookup["to"]["uri"] = json!("sqlite-extract:second");
        steps.insert(2, lookup);
        repin_source_pack(&bundle, source, &pack);
        // Both sources read the same stale and future extract profiles.
        let mut document: Value =
            serde_norway::from_slice(&fs::read(&bundle_configuration).unwrap()).unwrap();
        shared_extract::add_shared_source(&mut document, "licence-verifier-v1");
        fs::write(
            &bundle_configuration,
            serde_norway::to_string(&document).unwrap(),
        )
        .unwrap();
        let path = root.path().join("second.sqlite");
        write_extract(&path, publication);
        runtime.replace(
            "sourceExtracts:",
            &format!(
                "sourceExtracts:\n  second-extract:\n    path: {}",
                path.display()
            ),
        )
    } else {
        runtime
    };
    let runtime_path = root.path().join("runtime.yaml");
    fs::write(&runtime_path, runtime).expect("stage runtime");
    refresh_package_envelope(&bundle);
    set_tree_mode(&bundle, 0o555, 0o444);
    fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o444)).expect("seal runtime");

    let output = invoke(&runtime_path, &["check", "--require-runtime-dependencies"]);

    set_tree_mode(&bundle, 0o755, 0o644);
    fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o644)).expect("unseal runtime");
    fs::set_permissions(&extract_path, fs::Permissions::from_mode(0o644)).expect("unseal extract");
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(!diagnostic.contains("urn:gov:example:publisher:licence-authority"));
    assert!(!diagnostic.contains("2026-08-01-licence-register"));
    assert!(!diagnostic.contains(extract_path.to_string_lossy().as_ref()));
    output
}

#[test]
fn check_names_the_source_endpoint_and_rule_when_a_runtime_origin_drifts_from_review() {
    let root = tempfile::tempdir().expect("temporary deployment");
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../products/evidence/reference/request-adapter/deployment-projects/dhis2-tracker-evidence",
    );
    let bundle = root.path().join("bundle");
    copy_tree(&project.join("bundle"), &bundle);
    let bundle_configuration = bundle.join("evidence.yaml");
    let bundle_document = fs::read_to_string(&bundle_configuration).expect("read bundle document");
    fs::write(
        &bundle_configuration,
        bundle_document.replace("        tlsTrustProfile: government-internal-pki\n", ""),
    )
    .expect("drop the private trust profile");

    let secret_root = root.path().join("secrets");
    fs::create_dir(&secret_root).expect("create private secret root");
    fs::set_permissions(&secret_root, fs::Permissions::from_mode(0o700))
        .expect("set private secret-root mode");

    let reviewed_origin = "https://dhis2.gov.example";
    let drifted_origin = "https://drifted-tracker.gov.example";
    let runtime = fs::read_to_string(project.join("runtime.yaml")).expect("read runtime template");
    let runtime = runtime
        .replacen(
            "/etc/registry-evidence/bundle",
            bundle.to_str().expect("bundle path is UTF-8"),
            1,
        )
        .replacen(
            "/run/secrets/registry-evidence",
            secret_root.to_str().expect("secret path is UTF-8"),
            1,
        )
        .replacen(
            "/var/lib/registry-evidence/audit/evidence.jsonl",
            root.path()
                .join("audit.jsonl")
                .to_str()
                .expect("audit path is UTF-8"),
            1,
        )
        .replacen(reviewed_origin, drifted_origin, 1)
        .replace("        tlsTrustProfile: government-internal-pki\n", "")
        .replace(
            "    outboundTls:\n      trustProfiles:\n        government-internal-pki:\n          caBundleFile: /etc/registry-evidence/ca/government-internal.pem\n",
            "",
        );
    let runtime_path = root.path().join("runtime.yaml");
    fs::write(&runtime_path, runtime).expect("stage runtime");
    refresh_package_envelope(&bundle);
    set_tree_mode(&bundle, 0o555, 0o444);
    fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o444)).expect("seal runtime");

    let output = invoke(&runtime_path, &["check", "--require-runtime-dependencies"]);

    set_tree_mode(&bundle, 0o755, 0o644);
    fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o644)).expect("unseal runtime");
    assert_one_check_error(
        &output,
        1,
        "evidence.deployment.refused",
        "source pack or connection binding failed compilation: source `population-tracker` endpoint `tracker`: the runtime `baseUrl` differs from the reviewed `baseUrl`",
    );
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    for withheld in [
        reviewed_origin,
        drifted_origin,
        "gov.example",
        "secret:",
        "dhis2-username",
        "dhis2-password",
        "government-internal",
        "BEGIN CERTIFICATE",
        secret_root.to_str().expect("secret path is UTF-8"),
    ] {
        assert!(
            !diagnostic.contains(withheld),
            "the binding refusal carried `{withheld}`: {diagnostic}"
        );
    }
}

#[test]
fn check_reports_a_current_over_budget_extract_as_unavailable_not_stale() {
    let root = tempfile::tempdir().expect("temporary deployment");
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../products/evidence/reference/request-adapter/deployment-projects/sqlite-extract-evidence",
    );
    let bundle = root.path().join("bundle");
    copy_tree(&project.join("bundle"), &bundle);
    let bundle_configuration = bundle.join("evidence.yaml");
    let bundle_document = fs::read_to_string(&bundle_configuration).expect("read bundle document");
    fs::write(
        &bundle_configuration,
        bundle_document.replacen(
            "assuranceProfile: evidence-grade",
            "assuranceProfile: local",
            1,
        ),
    )
    .expect("select local assurance");

    let secret_root = root.path().join("secrets");
    fs::create_dir(&secret_root).expect("create private secret root");
    fs::set_permissions(&secret_root, fs::Permissions::from_mode(0o700))
        .expect("set private secret-root mode");
    stage_reference_secrets(&secret_root);

    let fixture: serde_json::Value = serde_norway::from_slice(
        &fs::read(bundle.join("fixtures/professional-licence-cases.yaml"))
            .expect("read statement fixture"),
    )
    .expect("parse statement fixture");
    let published_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut seed = fixture
        .pointer("/common/extract")
        .and_then(serde_json::Value::as_str)
        .expect("fixture carries extract seed")
        .replacen("2026-08-01T00:00:00Z", &published_at, 1);
    seed.push_str(
        "DROP TABLE evidence_extract;\n\
         CREATE VIEW evidence_extract AS\n\
         WITH RECURSIVE counter(n) AS (\n\
             SELECT 1 UNION ALL SELECT n + 1 FROM counter WHERE n < 50000000\n\
         )\n\
         SELECT '",
    );
    seed.push_str(&published_at);
    seed.push_str(
        "' AS published_at,\n\
         'urn:gov:example:publisher:licence-authority' AS publisher,\n\
         'current-over-budget-extract' AS extract_id\n\
         FROM counter WHERE n = 50000000;\n",
    );
    let extract_path = root.path().join("licence-register.sqlite");
    rusqlite::Connection::open(&extract_path)
        .expect("create extract")
        .execute_batch(&seed)
        .expect("materialize extract");
    fs::set_permissions(&extract_path, fs::Permissions::from_mode(0o444)).expect("seal extract");

    let runtime = fs::read_to_string(project.join("runtime.yaml")).expect("read runtime template");
    let runtime = runtime
        .replacen(
            "/etc/registry-evidence/bundle",
            bundle.to_str().expect("bundle path is UTF-8"),
            1,
        )
        .replacen(
            "/run/secrets/registry-evidence",
            secret_root.to_str().expect("secret path is UTF-8"),
            1,
        )
        .replacen(
            "/var/lib/registry-evidence/audit/evidence.jsonl",
            root.path()
                .join("audit.jsonl")
                .to_str()
                .expect("audit path is UTF-8"),
            1,
        )
        .replacen(
            "/var/lib/registry-evidence/extracts/licence-register-2026-08-01.sqlite",
            extract_path.to_str().expect("extract path is UTF-8"),
            1,
        )
        .replacen(
            "signer:\n  type: transit\n  unixSocketPath: /run/registry-evidence/transit-proxy.sock\n  mount: transit\n  keyName: evidence-signing\n  keyVersion: 7\n  attemptTimeoutMilliseconds: 2000",
            "signer:\n  type: local-jwk\n  privateKeyRef: secret:file/evidence-signing",
            1,
        )
        .replacen(
            "sourceExtracts:",
            "sourceAcquisition:\n  maximumDataOperations: 5\n  acquisitionDeadlineMilliseconds: 1\n  maximumResponseBytes: 1048576\nsourceExtracts:",
            1,
        );
    let runtime_path = root.path().join("runtime.yaml");
    fs::write(&runtime_path, runtime).expect("stage runtime");
    refresh_package_envelope(&bundle);
    set_tree_mode(&bundle, 0o555, 0o444);
    fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o444)).expect("seal runtime");

    let output = invoke(&runtime_path, &["check", "--require-runtime-dependencies"]);

    set_tree_mode(&bundle, 0o755, 0o644);
    fs::set_permissions(&runtime_path, fs::Permissions::from_mode(0o644)).expect("unseal runtime");
    fs::set_permissions(&extract_path, fs::Permissions::from_mode(0o644)).expect("unseal extract");
    assert_one_check_error(
        &output,
        3,
        "evidence.deployment.dependency-unavailable",
        "a required runtime dependency is unavailable",
    );
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert!(!diagnostic.contains("stale-extract"));
    assert!(!diagnostic.contains("current-over-budget-extract"));
    assert!(!diagnostic.contains(extract_path.to_string_lossy().as_ref()));
}

/// The reference path has to explain itself as well as the acceptance path does.
///
/// A reference case that records only the form it was written in says a case
/// was read, never how far it got, which is the whole of what the trace is for.
#[test]
fn explaining_a_reference_project_fixture_traces_how_far_each_case_reached() {
    let project = ReferenceProject::stage();
    let output = project.sealed(|runtime| {
        invoke(
            runtime,
            &[
                "evaluate",
                "--fixture",
                "fixtures/adult-status-cases.yaml",
                "--explain",
                "--explain-format",
                "json",
            ],
        )
    });

    assert!(
        output.status.success(),
        "explained evaluation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    let report: Value = serde_json::from_str(stdout).expect("stdout is one JSON document");
    assert_eq!(report["passed"], json!(true));

    let cases = report["cases"].as_array().expect("cases is an array");
    assert_eq!(cases.len(), 11, "the trace keeps every reference case");

    // One complete pack acquisition is one stage, even when the pack performs
    // more than one internal exchange. The OAuth token exchange is not an
    // Evidence data-operation attempt.
    let resolved = cases
        .iter()
        .find(|case| case["id"] == json!("positive"))
        .expect("the fixture states a resolving case");
    assert_eq!(
        stage_outcomes(resolved),
        vec![
            ("prepare", "ok"),
            ("acquire", "ok"),
            ("extract", "ok"),
            ("derive", "ok"),
            ("validate", "ok"),
            ("sign", "ok"),
        ]
    );
    let acquired = resolved["stages"]
        .as_array()
        .expect("stages is an array")
        .iter()
        .find(|stage| stage["stage"] == json!("acquire"))
        .expect("the resolving case records its pack acquisition");
    assert!(
        acquired["note"]
            .as_str()
            .is_some_and(|note| note.contains("1 data-operation attempt(s)")),
        "the acquisition did not report its admitted data-operation attempts: {acquired}"
    );

    // An ordinary no-match reaches extraction after one successful complete
    // pack acquisition.
    let unresolved = cases
        .iter()
        .find(|case| case["id"] == json!("no-match"))
        .expect("the fixture states an unresolved case");
    assert_eq!(
        stage_outcomes(unresolved),
        vec![
            ("prepare", "ok"),
            ("acquire", "ok"),
            ("extract", "no-match"),
        ]
    );
    let extract = unresolved["stages"]
        .as_array()
        .expect("stages is an array")
        .iter()
        .find(|stage| stage["stage"] == json!("extract"))
        .expect("an unresolved case records its extraction");
    assert_eq!(extract["status"], json!("no-match"));

    // A provider response the selected pack route refuses failed during the
    // complete acquisition. It never produced a lookup for extraction.
    let refused = cases
        .iter()
        .find(|case| case["id"] == json!("missing-fact"))
        .expect("the fixture states a refused provider response");
    assert_eq!(
        stage_outcomes(refused),
        vec![("prepare", "ok"), ("acquire", "failed")]
    );
    assert!(
        refused["stages"][1]["note"]
            .as_str()
            .is_some_and(|note| note.contains("1 data-operation attempt(s)")),
        "the refused acquisition did not report its admitted attempt: {refused}"
    );
}

/// A reference case that fails at its source says so on the acquisition.
///
/// A response the source contract refuses is an acquisition that was reached
/// and failed. Reporting only the preparation before it reads as though the
/// case never got as far as calling its source, which is the opposite of what
/// the reader needs from precisely this failure.
#[test]
fn a_reference_case_whose_response_is_refused_records_a_failed_acquisition() {
    let project = ReferenceProject::stage();
    project.mutate_yaml("bundle/fixtures/adult-status-cases.yaml", |fixture| {
        let excluded = fixture["privacyExpectation"]["diagnosticsExclude"]
            .as_array_mut()
            .expect("the reference fixture carries diagnostic canaries");
        assert!(!excluded.contains(&json!("source-refused")));
        excluded.push(json!("source-refused"));
        let case = fixture_case_mut(fixture, "positive");
        let exchange = case["acquisition"]["exchanges"]
            .as_array_mut()
            .expect("the reference case carries acquisition exchanges")
            .iter_mut()
            .find(|exchange| {
                exchange
                    .pointer("/request/endpoint")
                    .and_then(Value::as_str)
                    == Some("events")
                    && exchange.pointer("/request/tokenRequest").is_none()
            })
            .expect("the reference case carries its source exchange");
        let body = exchange["response"]["body"]
            .as_object_mut()
            .expect("the source exchange carries a response body");
        assert_eq!(body.get("total"), Some(&json!(1)));
        body.insert("total".to_owned(), json!("source-refused"));
    });
    let output = project.sealed(|runtime| {
        invoke(
            runtime,
            &[
                "evaluate",
                "--fixture",
                "fixtures/adult-status-cases.yaml",
                "--explain",
                "--explain-format",
                "json",
            ],
        )
    });

    assert!(
        !output.status.success(),
        "the refused response was accepted"
    );
    assert_eq!(
        std::str::from_utf8(&output.stderr).expect("stderr is UTF-8"),
        concat!(
            "case positive: the source response broke its contract (source_protocol_error, source.unavailable) and the case declares no `error` or `publicProblem` expectation (expected class boolean-true, observed absent)\n",
            "  the body does not satisfy the `validateSchema` schema `schemas/evidence-adult-provider.json` at `/total`\n",
            "evidence: the source response broke its contract (source_protocol_error, source.unavailable) and the case declares no `error` or `publicProblem` expectation\n",
        )
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    let report: Value = serde_json::from_str(stdout).expect("stdout is one JSON document");
    let refused = report["cases"]
        .as_array()
        .expect("cases is an array")
        .iter()
        .find(|case| case["id"] == json!("positive"))
        .expect("the refused case is traced");
    assert_eq!(
        stage_outcomes(refused),
        vec![("prepare", "ok"), ("acquire", "failed")]
    );
    let acquire = &refused["stages"][1];
    assert!(
        acquire["note"]
            .as_str()
            .is_some_and(|note| note.contains("1 data-operation attempt(s)")),
        "the refused acquisition did not report its admitted attempt: {acquire}"
    );
    assert_eq!(refused["reasonCode"], json!("source-protocol-refused"));
    assert!(!stdout.contains("source-refused"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("source-refused"));
}

/// A reference case whose derivation returns an output the definition does not
/// declare is refused with the cause named, not as a case with no expectation.
///
/// The case declares no failure expectation, so the report must say that the
/// output gate refused the derived values rather than only that an exact
/// expectation is missing.
#[test]
fn a_derivation_output_the_definition_does_not_declare_is_named_as_the_cause() {
    let project = ReferenceProject::stage();
    project.replace(
        "bundle/derivations/adult-status.rhai",
        "concept_id: \"urn:gov:example:concept:adult-status\"",
        "concept_id: \"urn:gov:example:concept:undeclared\"",
    );
    let output = project.sealed(|runtime| {
        invoke(
            runtime,
            &["evaluate", "--fixture", "fixtures/adult-status-cases.yaml"],
        )
    });

    assert!(
        !output.status.success(),
        "a derivation output the definition does not declare was accepted"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    assert!(
        stderr.starts_with(concat!(
            "case positive: the output gate refused the derived values ",
            "(service_unavailable, service.unavailable) and the case declares no `error` ",
            "or `publicProblem` expectation"
        )),
        "the refusal did not name the output gate: {stderr}"
    );
    assert!(
        !stderr.contains("no exact expectation"),
        "the refusal still hides its cause: {stderr}"
    );
}

/// A reference case whose source answers an undeclared 404 says so on the
/// acquisition, as the runtime does for an operator.
///
/// A bare 404 is the likeliest pack authoring mistake. Without the endpoint and
/// the status, the trace says only that the acquisition stopped, and the author
/// cannot tell an undeclared not-found from a refused response shape.
#[test]
fn a_reference_case_whose_source_answers_an_undeclared_404_names_the_endpoint_and_status() {
    assert_eq!(
        acquire_details_when_the_source_answers(404),
        json!([concat!(
            "endpoint `events` answered 404 with an undeclared shape; ",
            "correct the recorded response, or declare the not-found answer in the pack ",
            "(https://docs.registrystack.org/configure/adapter-routes/#answer-no-match-for-a-404)"
        )])
    );
}

/// The documented way to read a 404 as "no such record", run with the script
/// the page publishes: accept that one status, then answer `no-match` when the
/// body carries the provider's not-found member. A 404 without that member and
/// every other failure status still stop the acquisition.
#[test]
fn a_pack_can_answer_no_match_for_a_404() {
    let page = include_str!("../../../docs/site/src/content/docs/configure/adapter-routes.mdx");
    let published = page
        .split_once("## Answer no match for a 404")
        .and_then(|(_, section)| section.split_once("```rust\n"))
        .and_then(|(_, code)| code.split_once("```"))
        .map(|(script, _)| script)
        .expect("the page publishes the not-found script");
    assert!(published.contains("fn person(exchange)"), "{published}");
    let documented = json!({"code": "person-not-found"});
    for (status, body, passes) in [
        (404, &documented, true),
        (404, &json!({"title": "not found"}), false),
        (404, &json!({"code": "route-not-found"}), false),
        (404, &json!([]), false),
        (500, &documented, false),
    ] {
        let project = ReferenceProject::stage();
        let bundle = project.root.path().join("bundle");
        let source = "registered-birth-date";
        let root = source_pack_root(&bundle, source);
        let script = fs::read_to_string(root.join("scripts/evidence.rhai"))
            .expect("read the reviewed script")
            + r#"
fn is_missing(exchange) {
    exchange.headers["camelhttpresponsecode"] == 404
}

"# + published;
        repin_source_pack_artifact(&bundle, source, "scripts/evidence.rhai", script.as_bytes());

        let pack_path = source_pack_root(&bundle, source).join("pack.yaml");
        let mut pack: Value =
            serde_norway::from_slice(&fs::read(&pack_path).expect("read staged source pack"))
                .expect("parse staged source pack");
        let steps = pack["sourceRoutes"]
            .as_array_mut()
            .expect("the pack carries source routes")
            .iter_mut()
            .find(|route| route["id"] == json!("evidence-birth-date"))
            .expect("the pack carries the birth-date route")["steps"]
            .as_array_mut()
            .expect("the route carries steps");
        let send = steps
            .iter()
            .position(|step| step.get("to").is_some())
            .expect("the route sends one request");
        steps[send]["to"]["parameters"]["okStatusCodeRange"] = json!("200-299,404");
        let answered = steps.split_off(send + 1);
        steps.push(json!({"choice": {
            "when": [{
                "rhai": {"file": "scripts/evidence.rhai", "entrypoint": "is_missing"},
                "steps": [{"setBody": {
                    "rhai": {"file": "scripts/evidence.rhai", "entrypoint": "person"}
                }}]
            }],
            "otherwise": {"steps": answered}
        }}));
        repin_source_pack(&bundle, source, &pack);

        project.mutate_yaml("bundle/fixtures/adult-status-cases.yaml", |fixture| {
            let case = fixture_case_mut(fixture, "no-match");
            case["acquisition"]["exchanges"][1]["response"] =
                json!({"status": status, "body": body});
        });
        let output = project.sealed(|runtime| {
            invoke(
                runtime,
                &["evaluate", "--fixture", "fixtures/adult-status-cases.yaml"],
            )
        });
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.success(),
            passes,
            "status {status} with {body}: {stderr}"
        );
    }
}

/// A 409 or 422 is the source answering, not a protocol fault: the trace names
/// the endpoint and says it was a client error, so the author looks at the
/// request the pack sent rather than at the response shape.
#[test]
fn a_reference_case_whose_source_answers_another_4xx_names_a_client_error() {
    for status in [409, 422] {
        assert_eq!(
            acquire_details_when_the_source_answers(status),
            json!(["endpoint `events` answered a 4xx client error"]),
            "status {status}"
        );
    }
}

/// A recorded request that differs from the one the pack sends names the
/// header, never its value, so the author knows which side to correct.
#[test]
fn a_reference_case_whose_recorded_request_differs_names_the_header() {
    let project = ReferenceProject::stage();
    let details = acquire_details(&project, |exchange| {
        exchange["request"]["headers"] = json!({"x-recorded-only": "PRIVATE-HEADER-CANARY"});
    });
    assert_eq!(
        details,
        json!([concat!(
            "the recording does not fit: the outgoing header names or values differ ",
            "from the next recorded send: `accept`, `x-recorded-only`"
        )])
    );
}

/// A pack script that throws is named by file and entrypoint. The thrown text
/// can carry a response value, so it is never repeated.
#[test]
fn a_reference_case_whose_pack_script_fails_names_the_script() {
    let project = ReferenceProject::stage();
    let bundle = project.root.path().join("bundle");
    let script = source_pack_root(&bundle, "registered-birth-date").join("scripts/evidence.rhai");
    let source = fs::read_to_string(&script).expect("read the reviewed script");
    repin_source_pack_artifact(
        &bundle,
        "registered-birth-date",
        "scripts/evidence.rhai",
        source
            .replace(
                "fn lookup_date(exchange) {",
                "fn lookup_date(exchange) {\n    throw exchange.body.results[0].trackingId;",
            )
            .as_bytes(),
    );
    assert_eq!(
        acquire_details(&project, |_| {}),
        json!(["script `scripts/evidence.rhai` failed in `lookup_date` with error class `script`"])
    );
}

/// A response or fact that breaks a reviewed schema is named by the schema and
/// the member, never by its value.
#[test]
fn a_reference_case_that_breaks_a_pack_schema_names_the_member() {
    let project = ReferenceProject::stage();
    assert_eq!(
        acquire_details(&project, |exchange| {
            exchange["response"]["body"]["results"][0]["dateOfEvent"] =
                json!("PRIVATE-DATE-CANARY");
        }),
        json!([concat!(
            "the body does not satisfy the `validateSchema` schema ",
            "`schemas/evidence-adult-provider.json` at `/results/0/dateOfEvent`"
        )])
    );

    let project = ReferenceProject::stage();
    let bundle = project.root.path().join("bundle");
    let script = source_pack_root(&bundle, "registered-birth-date").join("scripts/evidence.rhai");
    let source = fs::read_to_string(&script).expect("read the reviewed script");
    repin_source_pack_artifact(
        &bundle,
        "registered-birth-date",
        "scripts/evidence.rhai",
        source
            .replace(
                "date_of_birth: record.dateOfEvent",
                "invented: record.dateOfEvent",
            )
            .as_bytes(),
    );
    assert_eq!(
        acquire_details(&project, |_| {}),
        json!([concat!(
            "the returned facts do not satisfy the route's `factsSchema` ",
            "at the top level, `/date_of_birth`"
        )])
    );
}

/// Run the reference `positive` case with its source exchange answering
/// `status`, and return the details of the failed acquire stage.
fn acquire_details_when_the_source_answers(status: u16) -> Value {
    acquire_details(&ReferenceProject::stage(), |exchange| {
        exchange["response"]["status"] = json!(status);
    })
}

/// Run the reference `positive` case after `change` edits its source exchange,
/// and return the details of the failed acquire stage. A run without
/// `--explain` prints the same lines under the failing case.
fn acquire_details(project: &ReferenceProject, change: impl FnOnce(&mut Value)) -> Value {
    project.mutate_yaml("bundle/fixtures/adult-status-cases.yaml", |fixture| {
        let case = fixture_case_mut(fixture, "positive");
        let exchange = case["acquisition"]["exchanges"]
            .as_array_mut()
            .expect("the reference case carries acquisition exchanges")
            .iter_mut()
            .find(|exchange| {
                exchange
                    .pointer("/request/endpoint")
                    .and_then(Value::as_str)
                    == Some("events")
                    && exchange.pointer("/request/tokenRequest").is_none()
            })
            .expect("the reference case carries its source exchange");
        change(exchange);
    });
    let output = project.sealed(|runtime| {
        invoke(
            runtime,
            &[
                "evaluate",
                "--fixture",
                "fixtures/adult-status-cases.yaml",
                "--explain",
                "--explain-format",
                "json",
            ],
        )
    });

    assert!(!output.status.success(), "the changed case was accepted");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("CANARY"), "a value was printed: {stderr}");
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    let report: Value = serde_json::from_str(stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not one JSON document ({error}); stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let refused = report["cases"]
        .as_array()
        .expect("cases is an array")
        .iter()
        .find(|case| case["id"] == json!("positive"))
        .expect("the refused case is traced");
    assert_eq!(
        stage_outcomes(refused),
        vec![("prepare", "ok"), ("acquire", "failed")]
    );
    assert_eq!(
        refused["stages"][0]["details"],
        json!(["source registered-birth-date, pack opencrvs-events, route evidence-birth-date"]),
        "ids are written as authored, not as Rust values"
    );
    for detail in refused["stages"][1]["details"]
        .as_array()
        .expect("the refused stage carries details")
    {
        let detail = detail.as_str().expect("a detail is text");
        assert!(
            stderr.contains(detail),
            "stderr misses {detail:?}: {stderr}"
        );
    }
    refused["stages"][1]["details"].clone()
}

/// A reference case whose scalar expectation misses by class says so, and the
/// run names the case in both output forms without ever naming the value.
///
/// The fixed message on its own says only that a scalar did not match; the
/// structured line beside it carries the case identifier and the two value
/// classes, which is what a reader needs to find the case and see the shape of
/// the mistake. The mistyped expectation itself reaches neither form.
#[test]
fn a_reference_scalar_mismatch_names_the_case_and_the_value_classes() {
    let project = ReferenceProject::stage();
    project.replace(
        "bundle/fixtures/adult-status-cases.yaml",
        "      value: true\n",
        "      value: definitely-not-a-boolean\n",
    );
    let unexplained = project.sealed(|runtime| {
        invoke(
            runtime,
            &["evaluate", "--fixture", "fixtures/adult-status-cases.yaml"],
        )
    });
    let explained = project.sealed(|runtime| {
        invoke(
            runtime,
            &[
                "evaluate",
                "--fixture",
                "fixtures/adult-status-cases.yaml",
                "--explain",
                "--explain-format",
                "json",
            ],
        )
    });

    for output in [&unexplained, &explained] {
        assert!(!output.status.success(), "the mistyped expectation passed");
        let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
        assert_eq!(
            stderr,
            concat!(
                "case positive: reference scalar value did not match ",
                "(expected class string, observed class boolean-true)\n",
                "evidence: reference scalar value did not match\n",
            ),
            "the failure must name the case and the classes, never the value"
        );
    }

    let stdout = std::str::from_utf8(&explained.stdout).expect("stdout is UTF-8");
    let report: Value = serde_json::from_str(stdout).expect("stdout is one JSON document");
    assert_eq!(report["passed"], json!(false));
    assert_eq!(
        report["failingCase"],
        json!({
            "id": "positive",
            "cause": "reference scalar value did not match",
            "expectedClass": "string",
            "observedClass": "boolean-true",
        }),
        "the document must carry the same named case the line printed"
    );
    for surface in [
        stdout,
        std::str::from_utf8(&explained.stderr).expect("stderr is UTF-8"),
        std::str::from_utf8(&unexplained.stderr).expect("stderr is UTF-8"),
    ] {
        assert!(
            !surface.contains("definitely-not-a-boolean"),
            "a diagnostic reprinted the authored expectation: {surface}"
        );
    }
}

/// A derivation that returns a structured key its reviewed schema never
/// declared fails the fixture evaluation, and the diagnostic names the key.
///
/// The output gate closes the declared property set itself, so the refusal
/// says which key was undeclared instead of only that a shape was wrong. The
/// value the derivation put under that key reaches no diagnostic.
#[test]
fn a_structured_value_naming_an_undeclared_key_fails_the_fixture_and_names_the_key() {
    let deployment = Deployment::stage("adult-status");
    deployment.mutate_yaml("bundle/evidence.yaml", |bundle| {
        let requirement = bundle["requirements"]
            .as_array_mut()
            .expect("the bundle carries requirements")
            .iter_mut()
            .find(|requirement| requirement["handle"] == json!("adult-status"))
            .expect("the bundle carries the adult-status requirement");
        let concepts = requirement["concepts"]
            .as_array_mut()
            .expect("the requirement carries concepts");
        assert_eq!(concepts.len(), 1, "the requirement starts with one concept");
        concepts.push(json!({
            "handle": "record_note",
            "uri": "urn:example:fixture:concept:record-note",
            "type": "reviewed-structured-value",
            "required": false,
            "constraints": {
                "schema": "urn:example:fixture:schema:record-note:v1",
                "maximumSerializedBytes": 512
            }
        }));
    });
    deployment.write(
        "bundle/schemas/record-note.schema.yaml",
        concat!(
            "$schema: https://json-schema.org/draft/2020-12/schema\n",
            "$id: urn:example:fixture:schema:record-note:v1\n",
            "type: object\n",
            "additionalProperties: false\n",
            "required: [note]\n",
            "properties:\n",
            "  note: {type: string, maxLength: 64}\n",
        ),
    );
    deployment.replace(
        "bundle/derivations/adult-status.rhai",
        "        value: compare_dates(evaluation_context.legal_local_date, threshold) >= 0\n    }]",
        concat!(
            "        value: compare_dates(evaluation_context.legal_local_date, threshold) >= 0\n",
            "    }, #{\n",
            "        concept_id: \"urn:example:fixture:concept:record-note\",\n",
            "        value: #{\n",
            "            form: \"reviewed-structured-value\",\n",
            "            schema: \"urn:example:fixture:schema:record-note:v1\",\n",
            "            fields: #{\n",
            "                note: \"computed\",\n",
            "                undeclared_key: \"CANARY\"\n",
            "            }\n",
            "        }\n",
            "    }]",
        )
        .replace("CANARY", CANARY)
        .as_str(),
    );
    let output = deployment.evaluate(&["--explain", "--explain-format", "json"]);

    assert!(
        !output.status.success(),
        "an undeclared structured key passed the output gate"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    // Every case that reaches the output gate fails there, and each is
    // reported with the gate's value-free requirements beneath it.
    let gate = concat!(
        "  the gate requires concept \"urn:example:fixture:concept:adult-status\" ",
        "in declared form Boolean, and it is required\n",
        "  the gate requires concept \"urn:example:fixture:concept:record-note\" ",
        "in declared form ReviewedStructuredValue, and it is optional\n",
    );
    let expected = [
        ("positive", "boolean-true"),
        ("negative-false-is-success", "boolean-false"),
        ("boundary-before", "boolean-false"),
        ("boundary-on", "boolean-true"),
        ("boundary-after", "boolean-true"),
        ("boundary-leap-day", "boolean-true"),
    ]
    .iter()
    .map(|(id, class)| {
        format!(
            "case {id}: fixture evaluation failed unexpectedly \
             (expected class {class}, observed absent)\n{gate}"
        )
    })
    .collect::<String>()
        + "evidence: fixture evaluation failed unexpectedly\n";
    assert_eq!(stderr, expected);
    assert!(!stderr.contains(CANARY), "the diagnostic reprinted a value");

    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(!stdout.contains(CANARY), "the trace reprinted a value");
    let report: Value = serde_json::from_str(stdout).expect("stdout is one JSON document");
    assert_eq!(report["failingCase"]["id"], json!("positive"));
    let failed = report["cases"]
        .as_array()
        .expect("cases is an array")
        .iter()
        .find(|case| case.get("failure").is_some())
        .expect("the document names the case that failed");
    let validate = failed["stages"]
        .as_array()
        .expect("stages is an array")
        .iter()
        .find(|stage| stage["stage"] == json!("validate"))
        .expect("the failed case records its output gate");
    assert_eq!(validate["status"], json!("failed"));
    assert_eq!(
        validate["note"],
        json!("the output gate rejected an undeclared structured key \"undeclared_key\"")
    );
}

/// A reviewed multi-operation route reports one acquisition and its stop point.
///
/// The admitted attempt count distinguishes which provider operation the pack
/// reached without inventing separate Evidence Sources for internal calls.
#[test]
fn explaining_a_multi_operation_pack_reports_its_acquisition_stop_and_attempt_count() {
    let deployment = Deployment::stage("surviving-spouse-status");
    deployment.append(
        "runtime.yaml",
        "sourceAcquisition:\n  maximumDataOperations: 3\n  acquisitionDeadlineMilliseconds: 30000\n  maximumResponseBytes: 1048576\n",
    );
    let output = deployment.evaluate(&["--explain", "--explain-format", "json"]);
    assert!(
        output.status.success(),
        "explained evaluation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value =
        serde_json::from_slice(&output.stdout).expect("stdout is one JSON document");
    let cases = report["cases"].as_array().expect("cases is an array");
    let resolved = cases
        .iter()
        .find(|case| case["id"] == "positive")
        .expect("positive case");
    assert_eq!(
        stage_outcomes(resolved),
        vec![
            ("prepare", "ok"),
            ("acquire", "ok"),
            ("extract", "ok"),
            ("derive", "ok"),
            ("validate", "ok"),
            ("expect", "ok"),
            ("sign", "ok"),
        ]
    );
    assert_pack_acquisition_attempts(resolved, 3);
    for (id, attempts) in [
        ("negative-union-register-unresolved", 2),
        ("negative-death-register-unresolved", 3),
    ] {
        let refused = cases
            .iter()
            .find(|case| case["id"] == id)
            .expect("refused member case");
        assert_eq!(
            stage_outcomes(refused),
            vec![("prepare", "ok"), ("acquire", "failed"), ("expect", "ok")]
        );
        assert_pack_acquisition_attempts(refused, attempts);
    }
    let ambiguous = cases
        .iter()
        .find(|case| case["id"] == "ambiguous")
        .expect("ambiguous search case");
    assert_eq!(
        stage_outcomes(ambiguous),
        vec![
            ("prepare", "ok"),
            ("acquire", "ok"),
            ("extract", "ambiguous"),
            ("expect", "ok")
        ]
    );
    assert_pack_acquisition_attempts(ambiguous, 1);
}

fn assert_pack_acquisition_attempts(case: &Value, attempts: u64) {
    let acquire = case["stages"]
        .as_array()
        .expect("stage array")
        .iter()
        .find(|stage| stage["stage"] == "acquire")
        .expect("one complete pack acquisition");
    let expected = format!(" {attempts} data-operation attempt(s)");
    assert!(
        acquire["note"]
            .as_str()
            .expect("acquisition note")
            .ends_with(&expected),
        "unexpected acquisition progress: {acquire}"
    );
}

/// The stages one traced case recorded, each with the status it reached.
fn stage_outcomes(case: &Value) -> Vec<(&str, &str)> {
    case["stages"]
        .as_array()
        .expect("stages is an array")
        .iter()
        .map(|stage| {
            (
                stage["stage"].as_str().expect("a stage is named"),
                stage["status"].as_str().expect("a stage has a status"),
            )
        })
        .collect()
}

/// The exact unexplained success output of the acceptance fixture.
///
/// It is pinned as one literal rather than a prefix and a suffix, because the
/// property under test is that asking for no trace produces this and nothing
/// else. A shape assertion would pass with a trace printed in the middle.
const UNEXPLAINED_SUCCESS: &str = "Evidence fixture passed (13 evaluated cases)\n";

/// The message the mutated acceptance fixture fails with, trace or no trace.
///
/// The structured line beside it names the case the fixed message belongs to.
/// This mutation fails at the expectation comparison before any value class was
/// reached on either side, so the line carries the case and the cause alone.
const MUTATED_FIXTURE_FAILURE: &str = concat!(
    "case no-match: fixture kernel failure did not match its public problem\n",
    "evidence: fixture kernel failure did not match its public problem\n",
);

/// Turn one acceptance case into a case whose stated outcome cannot happen.
///
/// The record is absent, so the lookup can only be unresolved, while the case
/// now claims a unique match. This is the ordinary authoring mistake `--explain`
/// exists for: the fixed message names the contract that broke, and only the
/// trace can say the extraction never found a record to begin with.
fn state_an_impossible_lookup(deployment: &Deployment) {
    deployment.mutate_yaml("bundle/fixtures/cases.yaml", |fixture| {
        let case = fixture_case_mut(fixture, "no-match");
        assert_eq!(case["expectedLookup"], json!("no_match"));
        case["expectedLookup"] = json!("match");
    });
}

#[test]
fn an_unexplained_fixture_run_prints_the_summary_line_and_nothing_else() {
    let deployment = Deployment::stage("adult-status");
    let output = deployment.evaluate(&[]);
    assert!(output.status.success(), "fixture evaluation failed");
    assert!(output.stderr.is_empty(), "fixture evaluation wrote stderr");
    assert_eq!(
        std::str::from_utf8(&output.stdout).expect("stdout is UTF-8"),
        UNEXPLAINED_SUCCESS
    );
}

#[test]
fn explaining_a_passing_fixture_keeps_its_exit_code_and_keeps_its_summary_line() {
    let deployment = Deployment::stage("adult-status");
    let output = deployment.evaluate(&["--explain"]);
    assert!(output.status.success(), "explained evaluation failed");
    assert!(
        output.stderr.is_empty(),
        "explained evaluation wrote stderr"
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(
        stdout.ends_with(UNEXPLAINED_SUCCESS),
        "the summary line changed: {stdout}"
    );
    assert!(stdout.contains("case: positive\n"), "{stdout}");
    assert!(stdout.contains("-> case passed\n"), "{stdout}");
    for stage in [
        "prepare", "acquire", "extract", "derive", "validate", "expect", "sign",
    ] {
        assert!(stdout.contains(stage), "the trace never named {stage}");
    }
}

/// The trace names shapes, never values.
///
/// The acceptance fixture states the selector values its diagnostics may never
/// disclose. They are synthetic, but a trace that reprints them is a trace that
/// would reprint a real one from a bundle authored the same way.
#[test]
fn an_explained_fixture_run_discloses_no_protected_selector_value() {
    let deployment = Deployment::stage("adult-status");
    let passing = deployment.evaluate(&["--explain"]);
    let passing_json = deployment.evaluate(&["--explain", "--explain-format", "json"]);
    state_an_impossible_lookup(&deployment);
    let failing = deployment.evaluate(&["--explain"]);
    let failing_json = deployment.evaluate(&["--explain", "--explain-format", "json"]);
    for output in [&passing, &passing_json, &failing, &failing_json] {
        let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
        for protected in ["Amina", "Diallo", "2000-01-01", "fixture-source-canary"] {
            assert!(
                !stdout.contains(protected),
                "the trace disclosed protected input {protected:?}"
            );
        }
    }
}

#[test]
fn explaining_a_failing_fixture_shows_where_the_case_stopped_and_keeps_its_message() {
    let deployment = Deployment::stage("adult-status");
    state_an_impossible_lookup(&deployment);
    let output = deployment.evaluate(&["--explain"]);

    assert!(!output.status.success(), "the mutated fixture passed");
    assert_eq!(
        std::str::from_utf8(&output.stderr).expect("stderr is UTF-8"),
        MUTATED_FIXTURE_FAILURE
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(
        !stdout.contains("Evidence fixture passed"),
        "a failed run announced success: {stdout}"
    );
    assert!(stdout.contains("case: no-match\n"), "{stdout}");
    assert!(stdout.contains("extract    no-match"), "{stdout}");
    assert!(
        stdout.contains("response keys available []"),
        "the trace never named the response shape the script saw: {stdout}"
    );
    // The expectation comparison is what rejected this case, so its own stage
    // reports the rejection. A satisfied expectation printed immediately above
    // `case failed` would point a reader away from the stage that failed.
    assert!(
        stdout.contains("expect     failed"),
        "the stage that rejected the case reported success: {stdout}"
    );
    assert!(
        stdout
            .contains("-> case failed: fixture kernel failure did not match its public problem\n"),
        "{stdout}"
    );
    // The cases before the mutated one are reported as reached and passed, so
    // the trace says how far the run got and not only where it stopped.
    assert!(stdout.contains("case: positive\n"), "{stdout}");
}

/// A fixture cannot forge trace lines through its own case identifiers.
///
/// The identifier is interpolated into the rendered text trace, so a control
/// character in one would let a fixture write lines that read as stages the run
/// never reached. It is refused where the identifier is validated rather than
/// escaped where it is rendered: the readable form stays readable, and the
/// forgery has nowhere to start.
#[test]
fn a_case_identifier_carrying_a_control_character_is_refused() {
    let deployment = Deployment::stage("adult-status");
    // Appended rather than substituted: the bundle's category coverage reads
    // the identifiers, so a case renamed outright is refused before evaluation
    // and the identifier check is never reached.
    deployment.mutate_yaml("bundle/fixtures/cases.yaml", |fixture| {
        let case = fixture_case_mut(fixture, "negative-false-is-success");
        case["id"] = json!("negative-false-is-success\n  sign       ok         forged");
    });
    let output = deployment.evaluate(&["--explain"]);

    assert!(
        !output.status.success(),
        "the forged identifier was accepted"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    assert!(
        stderr.contains("error[config.invalid-value]")
            && stderr.contains("/cases/1/id")
            && !stderr.contains("forged"),
        "the forged identifier was not refused by the reader, or was echoed: {stderr}"
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(
        !stdout.contains("forged"),
        "the forged stage line reached the trace: {stdout}"
    );
}

/// A run that fails is checked against its own canaries before it is read.
///
/// The failing run is the one whose trace an operator reads, so it is the one
/// the canaries most need to cover. Checking only a run that settled every case
/// would leave the diagnostic nobody guards being exactly the diagnostic
/// everybody reads.
#[test]
fn a_failing_run_is_refused_when_its_trace_holds_a_declared_canary() {
    let deployment = Deployment::stage("adult-status");
    state_an_impossible_lookup(&deployment);
    // The unresolved lookup names the response members the extraction script
    // saw, and the fixture now declares one of those names protected.
    deployment.mutate_yaml("bundle/fixtures/cases.yaml", |fixture| {
        let excluded = fixture["privacyExpectation"]["diagnosticsExclude"]
            .as_array_mut()
            .expect("the fixture carries excluded diagnostic canaries");
        assert!(!excluded.contains(&json!("total")));
        excluded.push(json!("total"));
        // Pack acquisition no longer exposes the raw provider member names in
        // the trace. Keep the historical canary above and also prohibit text
        // the current trace actually renders, so the before-render guard is
        // still exercised rather than weakened to an absent token.
        assert!(!excluded.contains(&json!("response keys available")));
        excluded.push(json!("response keys available"));
    });
    let output = deployment.evaluate(&["--explain"]);

    assert!(!output.status.success(), "the leaking run passed");
    assert_eq!(
        std::str::from_utf8(&output.stderr).expect("stderr is UTF-8"),
        "evidence: fixture prohibited diagnostic is present\n"
    );
    // The refusal has to come before the render. A trace reported as prohibited
    // and printed anyway would disclose the value the canary named.
    assert!(
        output.stdout.is_empty(),
        "a prohibited trace was printed: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn a_failing_fixture_run_is_unchanged_when_no_trace_is_asked_for() {
    let deployment = Deployment::stage("adult-status");
    state_an_impossible_lookup(&deployment);
    let output = deployment.evaluate(&[]);

    assert!(!output.status.success(), "the mutated fixture passed");
    assert_eq!(
        std::str::from_utf8(&output.stderr).expect("stderr is UTF-8"),
        MUTATED_FIXTURE_FAILURE
    );
    assert!(
        output.stdout.is_empty(),
        "an unexplained failure wrote stdout"
    );
}

/// The trace is an offline fixture diagnostic and reaches nothing else.
///
/// `serve` is the case that matters: a running service must have no way to be
/// asked for a per-case breakdown of an evaluation.
#[test]
fn the_fixture_trace_is_offline_only_and_no_other_subcommand_accepts_it() {
    let deployment = Deployment::stage("adult-status");
    for command in ["serve", "check", "local-audit-last-operation"] {
        let output = invoke(&deployment.path("runtime.yaml"), &[command, "--explain"]);
        assert!(
            !output.status.success(),
            "{command} accepted the fixture trace flag"
        );
        let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
        assert!(
            stderr.contains("unexpected argument '--explain'"),
            "{command} did not reject the flag during parsing: {stderr}"
        );
    }
}

/// The JSON form is the whole of standard output, so a reader can pipe it.
///
/// The summary line is what would otherwise trail the document, so its absence
/// is asserted rather than assumed, and the count it carries is asserted in the
/// place it moved to.
#[test]
fn explaining_a_passing_fixture_as_json_prints_one_document_and_no_summary_line() {
    let deployment = Deployment::stage("adult-status");
    let output = deployment.evaluate(&["--explain", "--explain-format", "json"]);
    assert!(output.status.success(), "explained evaluation failed");
    assert!(
        output.stderr.is_empty(),
        "explained evaluation wrote stderr"
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(
        !stdout.contains("Evidence fixture passed"),
        "the JSON document trails the human summary line: {stdout}"
    );

    let report: Value = serde_json::from_str(stdout).expect("stdout is one JSON document");
    assert_eq!(report["passed"], json!(true));
    assert_eq!(report["evaluatedCases"], json!(13));
    assert_eq!(report["cases"][0]["id"], json!("positive"));
    assert_eq!(report["cases"][0]["stages"][0]["stage"], json!("prepare"));
    assert_eq!(report["cases"][0]["stages"][0]["status"], json!("ok"));
    let cases = report["cases"].as_array().expect("cases is an array");
    assert_eq!(cases.len(), 13, "the document dropped cases");
    assert!(
        cases.iter().all(|case| case.get("failure").is_none()),
        "a passing run reported a failed case"
    );
}

/// The JSON form changes what stdout carries and nothing else.
#[test]
fn explaining_a_failing_fixture_as_json_keeps_its_exit_code_and_keeps_its_message() {
    let deployment = Deployment::stage("adult-status");
    state_an_impossible_lookup(&deployment);
    let output = deployment.evaluate(&["--explain", "--explain-format", "json"]);

    assert!(!output.status.success(), "the mutated fixture passed");
    assert_eq!(
        std::str::from_utf8(&output.stderr).expect("stderr is UTF-8"),
        MUTATED_FIXTURE_FAILURE
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    let report: Value = serde_json::from_str(stdout).expect("stdout is one JSON document");
    assert_eq!(report["passed"], json!(false));
    // A failing case does not stop the run, so the mutated `no-match` case
    // still leaves all thirteen cases of the fixture's `cases.yaml` traced. A
    // reader counts what the run got through, failed or not.
    assert_eq!(
        report["evaluatedCases"],
        json!(13),
        "a failed run lost its evaluated-case count"
    );

    let cases = report["cases"].as_array().expect("cases is an array");
    assert_eq!(
        report["evaluatedCases"],
        json!(cases.len()),
        "the count and the traced cases disagree"
    );
    let failed = cases
        .iter()
        .find(|case| case.get("failure").is_some())
        .expect("the document names the case that failed");
    assert_eq!(failed["id"], json!("no-match"));
    assert_eq!(
        failed["failure"],
        json!("fixture kernel failure did not match its public problem")
    );
    // The document names the failing case beside the trace, with the fixed
    // cause and whatever classes its comparison reached. This mutation stopped
    // at the expectation, so neither side reached a value class.
    assert_eq!(
        report["failingCase"],
        json!({
            "id": "no-match",
            "cause": "fixture kernel failure did not match its public problem"
        }),
        "a failed document must name its failing case value-free"
    );
    let extract = failed["stages"]
        .as_array()
        .expect("stages is an array")
        .iter()
        .find(|stage| stage["stage"] == json!("extract"))
        .expect("the document carries the stage the case stopped at");
    assert_eq!(extract["status"], json!("no-match"));
    assert_eq!(extract["details"], json!(["response keys available []"]));
    let expect = failed["stages"]
        .as_array()
        .expect("stages is an array")
        .iter()
        .find(|stage| stage["stage"] == json!("expect"))
        .expect("the document carries the expectation comparison");
    assert_eq!(
        expect["status"],
        json!("failed"),
        "the stage that rejected the case reported success"
    );

    // A case the comparison accepted still reports a satisfied expectation, so
    // the failed status above distinguishes cases rather than marking them all.
    let passed = report["cases"]
        .as_array()
        .expect("cases is an array")
        .iter()
        .find(|case| case["id"] == json!("positive"))
        .expect("the document carries the cases that passed");
    let satisfied = passed["stages"]
        .as_array()
        .expect("stages is an array")
        .iter()
        .find(|stage| stage["stage"] == json!("expect"))
        .expect("a passing case carries its expectation comparison");
    assert_eq!(satisfied["status"], json!("ok"));
}

/// Asking for a format without asking for the trace is a mistake, not a no-op.
#[test]
fn the_json_trace_format_is_rejected_without_the_trace_it_formats() {
    let deployment = Deployment::stage("adult-status");
    let output = deployment.evaluate(&["--explain-format", "json"]);
    assert!(
        !output.status.success(),
        "a format without a trace was accepted"
    );
    assert!(
        output.stdout.is_empty(),
        "a rejected invocation wrote stdout"
    );
    let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    assert!(
        stderr.contains("--explain"),
        "the rejection never named the flag it needs: {stderr}"
    );
}

#[test]
fn local_relying_procedure_is_bearer_free_closed_and_selector_private() {
    let deployment = Deployment::stage("adult-status");
    deployment.stage_acceptance_secrets();
    deployment.seal();
    let input_path = deployment.path("relying-procedure-input.json");
    let draft = json!({
        "schema": "registry.evidence.local-relying-procedure-input/v1",
        "responseFormat": "signed-jws",
        "requirement": "urn:example:fixture:requirement:adult-status:v1",
        "purpose": "fixture-eligibility",
        "audience": "urn:example:local-client:age-checker",
        "subjects": [{
            "role": "subject",
            "selector": {
                "profile": "person-demographics-v1",
                "values": {
                    "given_name": "Amina",
                    "family_name": "Diallo",
                    "birth_date": "2000-01-01"
                }
            }
        }]
    });
    write_private_json(&input_path, &draft);

    // Non-token stdin is deliberately present. Success proves this seam does
    // not authenticate, parse, or otherwise depend on bearer input.
    let output = invoke_local_relying_procedure(
        &deployment.path("runtime.yaml"),
        &input_path,
        b"this-is-not-a-bearer-token\n",
    );
    assert!(
        output.status.success(),
        "procedure preparation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let procedure: Value =
        serde_json::from_slice(&output.stdout).expect("procedure output is one JSON document");
    assert_eq!(
        procedure["schema"],
        json!("registry.evidence.local-relying-procedure/v1")
    );
    assert_eq!(procedure["responseFormat"], json!("signed-jws"));
    assert_eq!(procedure["expectedAssuranceProfile"], json!("local"));
    assert_eq!(
        procedure["requirement"],
        json!("urn:example:fixture:requirement:adult-status:v1")
    );
    assert_eq!(procedure["purpose"], json!("fixture-eligibility"));
    assert_eq!(
        procedure["audience"],
        json!("urn:example:local-client:age-checker")
    );
    assert!(procedure["configurationRevision"]
        .as_str()
        .is_some_and(|revision| revision.starts_with("sha256:") && revision.len() == 71));
    assert!(procedure["trustedJwks"]["keys"]
        .as_array()
        .is_some_and(|keys| keys.len() == 1));
    assert!(procedure["expectedSubjects"][0]["binding"]
        .as_str()
        .is_some_and(|binding| binding.starts_with("urn:evidence:subject:v1_")));
    assert_eq!(
        procedure["expectedOutputs"],
        json!([{
            "handle": "is_adult",
            "concept": "urn:example:fixture:concept:adult-status",
            "required": true,
            "form": {"type": "boolean"}
        }])
    );
    assert_eq!(procedure["maximumAssertionLifetimeSeconds"], json!(300));
    assert_eq!(procedure["clockSkewSeconds"], json!(30));
    assert!(procedure.get("requestNonce").is_none());
    let serialized = std::str::from_utf8(&output.stdout).expect("procedure output is UTF-8");
    for protected in [
        "Amina",
        "Diallo",
        "2000-01-01",
        "person-demographics-v1",
        "subject-binding-secret-32-bytes-minimum-value",
        "fixture-agency",
    ] {
        assert!(
            !serialized.contains(protected),
            "procedure output disclosed protected input {protected:?}"
        );
    }
    assert!(
        !deployment.path("audit.jsonl").exists(),
        "procedure preparation never opens audit storage"
    );

    let mut wrong_purpose = draft.clone();
    wrong_purpose["purpose"] = json!("not-configured");
    let mut wrong_profile = draft.clone();
    wrong_profile["subjects"][0]["selector"]["profile"] = json!("not-configured-v1");
    let mut missing_value = draft.clone();
    missing_value["subjects"][0]["selector"]["values"]
        .as_object_mut()
        .expect("selector values are an object")
        .remove("birth_date");
    let mut absent_values = draft.clone();
    absent_values["subjects"][0]["selector"]
        .as_object_mut()
        .expect("selector is an object")
        .remove("values");
    let mut unsupported_format = draft.clone();
    unsupported_format["responseFormat"] = json!("sd-jwt-vc");
    for (label, invalid) in [
        ("purpose", wrong_purpose),
        ("profile", wrong_profile),
        ("missing selector value", missing_value),
        ("absent selector values", absent_values),
        ("response format", unsupported_format),
    ] {
        write_private_json(&input_path, &invalid);
        let refused = invoke_local_relying_procedure(
            &deployment.path("runtime.yaml"),
            &input_path,
            b"ignored-stdin\n",
        );
        assert!(!refused.status.success(), "an invalid {label} was accepted");
        assert!(refused.stdout.is_empty(), "an invalid {label} wrote output");
        assert_eq!(
            std::str::from_utf8(&refused.stderr).expect("diagnostic is UTF-8"),
            "evidence: local relying procedure preparation failed\n"
        );
    }

    write_private_json(&input_path, &draft);
    fs::set_permissions(&input_path, fs::Permissions::from_mode(0o644)).expect("widen draft mode");
    let public_input = invoke_local_relying_procedure(
        &deployment.path("runtime.yaml"),
        &input_path,
        b"ignored-stdin\n",
    );
    assert!(
        !public_input.status.success(),
        "a non-private selector draft was accepted"
    );
    assert_eq!(
        std::str::from_utf8(&public_input.stderr).expect("diagnostic is UTF-8"),
        "evidence: local relying procedure preparation failed\n"
    );

    deployment.unseal();
}

/// Stage the platform secrets the reference project's bundle names, with a
/// signing key matching the bundle's governed active public JWK.
/// Source credentials stay absent: `check` must not resolve them.
fn stage_reference_secrets(secret_root: &Path) {
    let write = |name: &str, value: &str| {
        let path = secret_root.join(name);
        fs::write(&path, value).expect("write reference secret");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("set owner-only secret mode");
    };
    write("audit-hmac-key", "audit-hash-secret-32-bytes-minimum-value");
    write(
        "subject-binding-hmac-key",
        "subject-binding-secret-32-bytes-minimum-value",
    );
    write("evidence-signing", VERIFY_PRIVATE_JWK);
}

/// Stage a standalone deployment with a target authority document and an
/// authority binding, sealed and ready for `evidence authority activate`.
fn stage_activation(stdout: bool) -> (Deployment, PathBuf, Value) {
    let deployment = Deployment::stage("adult-status");
    let mut bundle: Value = serde_norway::from_str(
        &fs::read_to_string(deployment.path("bundle/evidence.yaml")).unwrap(),
    )
    .unwrap();
    bundle["project"] = json!("standalone-evidence");
    for requirement in bundle["requirements"].as_array_mut().unwrap() {
        requirement["question"] = json!("Is the subject an adult?");
        requirement["representations"] = json!(["signed-jws"]);
        requirement["grantCeiling"] = json!({
            "authorities": ["statutory"], "actorKinds": ["service"],
            "valueOrigins": ["request", "authenticated-context"],
            "audiences": ["urn:example:audience:relying-party"]
        });
    }
    let mut profiles = bundle["authorityProfiles"].take();
    for profile in profiles.as_object_mut().unwrap().values_mut() {
        profile["actorKind"] = json!("service");
    }
    bundle["authorityProfiles"] = json!({});
    deployment.write(
        "bundle/evidence.yaml",
        &serde_norway::to_string(&bundle).unwrap(),
    );
    let authority = json!({
        "apiVersion": registry_evidence::authority::AUTHORITY_API_VERSION,
        "kind": registry_evidence::authority::AUTHORITY_KIND,
        "target": "local", "project": "standalone-evidence", "accessProfiles": profiles
    });
    let document = deployment.path("compiled-authority.yaml");
    write_private_json(&document, &authority);
    deployment.append(
        "runtime.yaml",
        &format!(
            "authority:\n  target: local\n  root: {}\n",
            deployment.path("authority").display()
        ),
    );
    deployment.write_secret("audit-hash-key", "activation-audit-key-canary-32-bytes");
    if stdout {
        deployment.write_audit_to_stdout();
    }
    deployment.seal();
    (deployment, document, authority)
}

fn stage_route_incomplete_activation() -> (Deployment, PathBuf) {
    let (deployment, document, mut authority) = stage_activation(false);
    deployment.unseal();
    let mut bundle: Value = serde_norway::from_str(
        &fs::read_to_string(deployment.path("bundle/evidence.yaml")).unwrap(),
    )
    .unwrap();
    bundle["lookups"]["given-only-v1"] = json!({
        "maximumAggregateBytes": 200,
        "fields": {
            "given_name": {"type": "string", "minimumBytes": 1, "maximumBytes": 200}
        }
    });
    bundle["sources"]["source-a"]["inputs"]["given_name"]["selector"]["profile"] =
        json!("given-only-v1");
    bundle["requirements"][0]["subjectRoles"][0]["lookups"] =
        json!(["person-demographics-v1", "given-only-v1"]);
    deployment.write(
        "bundle/evidence.yaml",
        &serde_norway::to_string(&bundle).unwrap(),
    );

    let profile = authority["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .values_mut()
        .next()
        .unwrap();
    let mut alternate = profile["grants"][0].clone();
    alternate["subjects"][0]["lookup"] = json!("given-only-v1");
    profile["grants"].as_array_mut().unwrap().push(alternate);
    write_private_json(&document, &authority);
    deployment.seal();
    (deployment, document)
}

/// Run `evidence authority activate` against a deployment staged by
/// [`stage_activation`].
fn activate_authority(deployment: &Deployment, document: &Path) -> std::process::Output {
    activate_authority_with_reference(deployment, document, "operator-reference-canary")
}

fn activate_authority_with_reference(
    deployment: &Deployment,
    document: &Path,
    reference: &str,
) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args([
            "authority",
            "activate",
            "--posture",
            "development",
            "--runtime-config",
        ])
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg(deployment.path("runtime.yaml"))
        .arg("--document")
        .arg(document)
        .args(["--operator-reference", reference])
        .output()
        .unwrap()
}

#[test]
fn unsafe_secret_root_is_refused_by_runtime_checks_serve_and_activation() {
    let deployment = Deployment::stage("adult-status");
    let runtime = deployment.path("runtime.yaml");
    deployment.seal();
    fs::set_permissions(
        deployment.path("secrets"),
        fs::Permissions::from_mode(0o770),
    )
    .expect("set writable secret root mode");
    let offline = invoke(&runtime, &["check"]);
    assert!(offline.status.success(), "{offline:?}");

    let (activation, document, _) = stage_activation(false);
    fs::set_permissions(
        activation.path("secrets"),
        fs::Permissions::from_mode(0o770),
    )
    .expect("set writable activation secret root mode");

    for output in [
        invoke(&runtime, &["check", "--require-runtime-dependencies"]),
        invoke(&runtime, &["serve"]),
        activate_authority(&activation, &document),
    ] {
        assert_eq!(output.status.code(), Some(1));
        let diagnostics = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            diagnostics.contains("/secretProviders/file/root"),
            "{diagnostics}"
        );
        assert!(
            diagnostics.contains("group and other write"),
            "{diagnostics}"
        );
        for fixture in [&deployment, &activation] {
            assert!(!diagnostics.contains(&fixture.path("secrets").display().to_string()));
        }
    }

    fs::rename(
        deployment.path("secrets"),
        deployment.path("missing-provider"),
    )
    .expect("move the root away from the configured path");
    let unavailable = invoke(&runtime, &["check", "--require-runtime-dependencies"]);
    assert_eq!(unavailable.status.code(), Some(3));
}

#[test]
fn authority_activation_requires_development_for_a_local_bundle() {
    let (deployment, document, _) = stage_activation(false);
    let run = |posture| {
        Command::new(env!("CARGO_BIN_EXE_evidence"))
            .args([
                "authority",
                "activate",
                "--posture",
                posture,
                "--runtime-config",
            ])
            .arg(deployment.path("runtime.yaml"))
            .arg("--document")
            .arg(&document)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap()
    };
    let production = run("production");
    let refusal = String::from_utf8_lossy(&production.stderr);
    assert!(!production.status.success(), "{refusal}");
    assert!(
        refusal.contains("evidence.posture.local-assurance"),
        "{refusal}"
    );
    assert!(refusal.contains("/assuranceProfile"), "{refusal}");
    assert!(activation_audit_entries(&deployment, &production, false).is_empty());

    let development = run("development");
    assert!(
        development.status.success(),
        "{}",
        String::from_utf8_lossy(&development.stderr)
    );
    let entries = activation_audit_entries(&deployment, &development, false);
    assert!(!entries.is_empty());
    assert!(entries
        .iter()
        .all(|entry| entry["posture"] == "development"));
    let history = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args([
            "authority",
            "history",
            "--posture",
            "production",
            "--runtime-config",
        ])
        .arg(deployment.path("runtime.yaml"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert!(history.status.success());
    assert_eq!(String::from_utf8_lossy(&history.stdout).lines().count(), 1);
    deployment.unseal();
}

/// The activation audit entries a command wrote: the companion file beside a
/// file destination, or the command's stderr for a `stdout` destination.
fn activation_audit_entries(
    deployment: &Deployment,
    output: &std::process::Output,
    stdout: bool,
) -> Vec<Value> {
    let bytes = if stdout {
        output.stderr.clone()
    } else {
        fs::read(deployment.path("audit.activation.jsonl")).unwrap_or_default()
    };
    String::from_utf8(bytes)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// Activation resolves the audit boundary alone. Missing source and signer
/// secrets do not prevent an operator from activating target authority. It
/// writes the companion of the configured destination, so the service's own
/// stream and stdout stay untouched.
#[test]
fn authority_activation_uses_configured_audit_without_source_or_signer_initialization() {
    for stdout in [false, true] {
        let (deployment, document, mut authority) = stage_activation(stdout);
        let first = activate_authority(&deployment, &document);
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        assert!(String::from_utf8_lossy(&first.stdout).starts_with("ACTIVATED "));
        assert!(!deployment.path("audit.jsonl").exists());
        let entries = activation_audit_entries(&deployment, &first, stdout);
        assert_eq!(entries.len(), 2);
        let (request, response) = (&entries[0], &entries[1]);
        assert_eq!(request["schema"], "evidence-activation-audit/v1");
        assert_eq!(request["phase"], "request");
        assert_eq!(response["phase"], "response");
        assert_eq!(response["record"]["outcome"], "applied");
        assert_eq!(response["record"]["activationSequence"], 1);
        assert_eq!(request["correlation"], request["record"]["activationId"]);
        assert_eq!(request["correlation"], response["correlation"]);
        assert!(!serde_json::to_string(&entries)
            .unwrap()
            .contains("operator-reference-canary"));
        // An exact repeat is refused as already active and audited as such.
        let repeated = activate_authority(&deployment, &document);
        assert!(!repeated.status.success());
        assert!(String::from_utf8_lossy(&repeated.stderr).contains("already active"));
        let entries = activation_audit_entries(&deployment, &repeated, stdout);
        assert_eq!(entries.len(), if stdout { 2 } else { 4 });
        assert_eq!(entries.last().unwrap()["record"]["outcome"], "refused");
        authority["project"] = json!("other-project");
        write_private_json(&document, &authority);
        let refused = activate_authority(&deployment, &document);
        assert!(!refused.status.success());
        let entries = activation_audit_entries(&deployment, &refused, stdout);
        let refusal = entries.last().unwrap();
        assert_eq!(refusal["record"]["outcome"], "refused");
        let refusal_request = &entries[entries.len() - 2];
        assert_eq!(refusal_request["phase"], "request");
        assert_ne!(
            request["record"]["operatorReferenceHash"],
            refusal_request["record"]["operatorReferenceHash"]
        );
        let history = Command::new(env!("CARGO_BIN_EXE_evidence"))
            .args(["authority", "history", "--runtime-config"])
            .env_remove("REGISTRY_STACK_POSTURE")
            .arg(deployment.path("runtime.yaml"))
            .output()
            .unwrap();
        assert!(history.status.success());
        assert_eq!(String::from_utf8_lossy(&history.stdout).lines().count(), 1);
    }
}

#[test]
fn route_incomplete_authority_is_audited_before_activation_refuses() {
    let (deployment, document) = stage_route_incomplete_activation();
    let output = activate_authority(&deployment, &document);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());

    let entries = activation_audit_entries(&deployment, &output, false);
    assert_eq!(entries.len(), 2, "the refusal must have one audited pair");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    assert_eq!(entries[1]["record"]["outcome"], "refused");
    assert!(entries[1]["record"]["activationSequence"].is_null());
    assert!(!deployment.path("authority/authority-state.json").exists());

    let diagnostic = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stderr),
        serde_json::to_string(&entries).unwrap()
    );
    for protected in [
        "given-only-v1",
        "person-demographics-v1",
        "given_name",
        "family_name",
        "birth_date",
        "operator-reference-canary",
    ] {
        assert!(!diagnostic.contains(protected), "{diagnostic}");
    }
}

#[test]
fn authority_activation_audits_invalid_operator_references_without_values() {
    for reference in [
        String::new(),
        format!("operator-reference-canary{}", "x".repeat(257)),
        "operator-reference-canary\n".to_owned(),
    ] {
        let (deployment, document, _) = stage_activation(false);
        let output = activate_authority_with_reference(&deployment, &document, &reference);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("operator reference must be 1 to 256 bytes"));
        assert!(!stderr.contains("operator-reference-canary"));
        let entries = activation_audit_entries(&deployment, &output, false);
        assert_eq!(
            entries.len(),
            2,
            "an invalid reference must leave an audited refusal"
        );
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        assert!(entries[0]["record"]["operatorReferenceHash"].is_null());
        assert_eq!(entries[1]["record"]["outcome"], "refused");
        assert!(entries[1]["record"]["activationSequence"].is_null());
        assert!(!serde_json::to_string(&entries)
            .unwrap()
            .contains("operator-reference-canary"));
        assert!(!deployment.path("authority/authority-state.json").exists());
    }
}

/// The documented flow activates while `evidence serve` runs and then
/// restarts it, so activation must not need the service's single-writer lock.
#[tokio::test]
async fn authority_activation_succeeds_while_the_service_holds_the_audit_lock() {
    use registry_evidence::audit::EvidenceAuditLog;
    use registry_platform_audit::{AuditDestination, FileDestination};

    let (deployment, document, _) = stage_activation(false);
    let service = EvidenceAuditLog::initialize(
        AuditDestination::File(
            FileDestination::new(deployment.path("audit.jsonl"))
                .expect("the audit destination is valid"),
        ),
        b"audit-hash-secret-32-bytes-minimum-value".to_vec(),
        1,
        registry_platform_config::Posture::Production,
    )
    .await
    .expect("the service writer initializes");

    let output = activate_authority(&deployment, &document);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let entries = activation_audit_entries(&deployment, &output, false);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["record"]["outcome"], "applied");
    assert!(
        service.ready().await,
        "activation disturbed the service writer"
    );
    drop(service);
}

/// A second activation holding the companion lock is refused with the
/// writer's own reason, not a generic sentence that hides it.
#[tokio::test]
async fn authority_activation_reports_why_the_companion_audit_is_unavailable() {
    use registry_evidence::audit::EvidenceAuditLog;
    use registry_platform_audit::{AuditDestination, FileDestination};

    let (deployment, document, _) = stage_activation(false);
    let other = EvidenceAuditLog::initialize(
        AuditDestination::File(
            FileDestination::new(deployment.path("audit.jsonl"))
                .expect("the audit destination is valid"),
        )
        .for_process("activation")
        .expect("the companion destination is valid"),
        b"audit-hash-secret-32-bytes-minimum-value".to_vec(),
        1,
        registry_platform_config::Posture::Production,
    )
    .await
    .expect("the other activation writer initializes");

    let output = activate_authority(&deployment, &document);

    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "evidence: activation audit initialization failed: another activation invocation \
         holds the single-writer lock on its companion audit file; wait for it to finish \
         before starting this one\n"
    );
    drop(other);
}

fn verified_package_digest(bundle: &Path) -> String {
    registry_platform_config::verify_package(
        bundle,
        &registry_evidence::bundle::evidence_package_limits(),
        "evidencectl package",
    )
    .expect("staged bundle verifies")
    .digest()
    .to_owned()
}

fn parse_activated_line(output: &Output, expected_sequence: u64) -> (String, String) {
    assert!(output.status.success(), "authority activation must succeed");
    let stdout = String::from_utf8(output.stdout.clone()).expect("UTF-8 activation output");
    let line = stdout.trim_end_matches('\n');
    let mut parts = line.split(' ');
    assert!(
        parts.next() == Some("ACTIVATED"),
        "expected ACTIVATED prefix"
    );
    let revision = parts.next().expect("activation revision").to_owned();
    let digest = parts.next().expect("activation digest").to_owned();
    let expected_seq = format!("sequence={expected_sequence}");
    assert!(
        parts.next() == Some(expected_seq.as_str()),
        "unexpected activation sequence"
    );
    assert!(
        parts.next().is_none(),
        "unexpected trailing activation token"
    );
    (revision, digest)
}

const ZERO_DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

const AUTHORITY_STATE_UNAVAILABLE_GUIDANCE: &str =
    "No target authority is active for this runtime: none was activated yet, or its store \
     could not be read. Activate an authority, then run status again.";

const AUTHORITY_UNAVAILABLE_STDERR: &str =
    "evidence: target authority is unavailable; activate a valid authority document before startup\n";

const ACTIVATION_SENSITIVE_VALUES: [&str; 6] = [
    "statutory-caseworker-v1",
    "fixture-agency",
    "narrower-agency-canary",
    "standalone-evidence",
    "operator-reference-canary",
    "activation-audit-key-canary-32-bytes",
];

fn activate_once(deployment: &Deployment, document: &Path) -> (String, String) {
    let activated = parse_activated_line(&activate_authority(deployment, document), 1);
    fs::remove_file(deployment.path("authority/authority.lock"))
        .expect("remove activation lock file");
    activated
}

fn invoke_with_runtime(
    subcommand: &[&str],
    cwd: Option<&Path>,
    runtime: &Path,
    posture: Option<&str>,
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
    command.args(subcommand);
    if let Some(posture) = posture {
        command.args(["--posture", posture]);
    }
    command
        .arg("--runtime-config")
        .arg(runtime)
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("REGISTRY_EVIDENCE_RUNTIME");
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.output().expect("evidence command starts")
}

fn invoke_runtime_status(cwd: Option<&Path>, runtime: &Path, posture: Option<&str>) -> Output {
    invoke_with_runtime(&["runtime-status"], cwd, runtime, posture)
}

fn assert_no_forbidden_text(text: &str, forbidden: &[&str], stream: &str) {
    for value in forbidden {
        assert!(
            !text.contains(value),
            "runtime-status {stream} leaked a forbidden value"
        );
    }
}

fn parse_runtime_status_json(output: &Output, forbidden: &[&str]) -> Value {
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stderr.is_empty(),
        "runtime-status stderr must be empty on success"
    );
    let stdout = String::from_utf8(output.stdout.clone()).expect("UTF-8 runtime-status stdout");
    assert_no_forbidden_text(&stdout, forbidden, "stdout");
    assert_eq!(
        stdout.lines().count(),
        1,
        "runtime-status must emit one JSON line"
    );
    serde_json::from_str(&stdout).expect("runtime-status stdout must be JSON")
}

fn assert_runtime_status_failure(
    output: &Output,
    expected_exit: i32,
    expected_fragments: &[&str],
    forbidden: &[&str],
) -> String {
    assert_eq!(
        output.status.code(),
        Some(expected_exit),
        "runtime-status exited with unexpected status class"
    );
    assert!(
        output.stdout.is_empty(),
        "runtime-status must emit no stdout on failure"
    );
    let stderr = String::from_utf8(output.stderr.clone()).expect("UTF-8 runtime-status stderr");
    assert!(
        !stderr.trim().is_empty(),
        "runtime-status must emit diagnostic text on stderr"
    );
    assert_no_forbidden_text(&stderr, forbidden, "stderr");
    for fragment in expected_fragments {
        assert!(
            stderr.contains(fragment),
            "runtime-status stderr missed expected diagnostic"
        );
    }
    stderr
}

fn assert_authority_history_lines(runtime: &Path, posture: Option<&str>, expected: &str) {
    let output = invoke_with_runtime(&["authority", "history"], None, runtime, posture);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        output.stderr.is_empty(),
        "authority history stderr must be empty on success"
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 history stdout");
    assert!(
        stdout == expected,
        "authority history stdout did not match expected historical columns"
    );
}

fn assert_authority_history_failure(runtime: &Path, expected_stderr: &str) {
    let output = invoke_with_runtime(&["authority", "history"], None, runtime, None);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "authority history stdout must be empty on failure"
    );
    let stderr = String::from_utf8(output.stderr).expect("UTF-8 history stderr");
    assert!(
        stderr == expected_stderr,
        "authority history stderr did not match expected historical text"
    );
}

fn write_sealed_runtime(path: &Path, contents: &str) {
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).expect("unseal runtime");
    }
    fs::write(path, contents).expect("write runtime");
    fs::set_permissions(path, fs::Permissions::from_mode(0o444)).expect("seal runtime");
}

fn directory_entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("directory reads")
        .map(|entry| {
            entry
                .expect("directory entry reads")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort_unstable();
    names
}

struct ActivationSideEffectGuard<'a> {
    deployment: &'a Deployment,
    state_before: Vec<u8>,
    activation_audit_before: Vec<u8>,
    activated_at: Vec<String>,
}

impl<'a> ActivationSideEffectGuard<'a> {
    fn capture(deployment: &'a Deployment) -> Self {
        let state_before = fs::read(deployment.path("authority/authority-state.json"))
            .expect("read authority-state.json");
        let state_json: Value =
            serde_json::from_slice(&state_before).expect("parse authority state");
        let activated_at = state_json["activations"]
            .as_array()
            .expect("activations array")
            .iter()
            .map(|entry| {
                entry["activatedAt"]
                    .as_str()
                    .expect("activation timestamp")
                    .to_owned()
            })
            .collect();
        let activation_audit_before =
            fs::read(deployment.path("audit.activation.jsonl")).expect("read activation audit");
        let guard = Self {
            deployment,
            state_before,
            activation_audit_before,
            activated_at,
        };
        guard.assert_unchanged();
        guard
    }

    fn sensitive_values(&self) -> Vec<&str> {
        self.activated_at
            .iter()
            .map(String::as_str)
            .chain(ACTIVATION_SENSITIVE_VALUES)
            .collect()
    }

    fn assert_unchanged(&self) {
        assert!(
            fs::read(self.deployment.path("authority/authority-state.json"))
                .expect("re-read authority state")
                == self.state_before,
            "authority state changed during read-only inspection"
        );
        assert_eq!(
            directory_entry_names(&self.deployment.path("authority")),
            vec!["authority-state.json"]
        );
        assert!(
            fs::read(self.deployment.path("audit.activation.jsonl"))
                .expect("re-read activation audit")
                == self.activation_audit_before,
            "activation audit changed during read-only inspection"
        );
        assert!(!self.deployment.path("audit.jsonl").exists());
    }
}

fn stage_two_real_activations() -> (Deployment, String, (String, String), (String, String)) {
    let (deployment, document, mut authority) = stage_activation(false);
    let package_digest = verified_package_digest(&deployment.path("bundle"));
    let first = parse_activated_line(&activate_authority(&deployment, &document), 1);
    for profile in authority["accessProfiles"]
        .as_object_mut()
        .expect("accessProfiles object")
        .values_mut()
    {
        profile["requesterTags"] = json!(["narrower-agency-canary"]);
    }
    write_private_json(&document, &authority);
    let second = parse_activated_line(&activate_authority(&deployment, &document), 2);
    assert_ne!(first.0, second.0);
    assert_ne!(first.1, second.1);
    fs::remove_file(deployment.path("authority/authority.lock"))
        .expect("remove activation lock file");
    (deployment, package_digest, first, second)
}

#[test]
fn runtime_status_is_hidden_from_help() {
    for args in [&["--help"][..], &["help"][..]] {
        let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
            .args(args)
            .env_remove("REGISTRY_STACK_POSTURE")
            .env_remove("REGISTRY_EVIDENCE_RUNTIME")
            .output()
            .expect("evidence help starts");
        assert_eq!(output.status.code(), Some(0));
        let stdout = String::from_utf8(output.stdout).expect("UTF-8 help stdout");
        let stderr = String::from_utf8(output.stderr).expect("UTF-8 help stderr");
        assert!(!stdout.contains("runtime-status"));
        assert!(!stderr.contains("runtime-status"));
    }

    let cli = registry_evidence::cli::command();
    let subcommand = cli
        .find_subcommand("runtime-status")
        .expect("runtime-status subcommand exists");
    assert!(subcommand.is_hide_set(), "runtime-status must stay hidden");
    let runtime = subcommand
        .get_arguments()
        .find(|argument| argument.get_id() == "runtime_config")
        .expect("runtime-status declares --runtime-config");
    assert_eq!(runtime.get_long(), Some("runtime-config"));
    assert_eq!(runtime.get_env(), None);
    assert!(runtime.get_default_values().is_empty());
    assert!(runtime.is_required_set());
    let posture = subcommand
        .get_arguments()
        .find(|argument| argument.get_id() == "posture")
        .expect("runtime-status declares --posture");
    assert_eq!(posture.get_long(), Some("posture"));
    assert!(!posture.is_required_set());
}

#[test]
fn runtime_status_reports_unbound_verified_package_digest_without_side_effects() {
    let production = Deployment::stage_production("adult-status");
    production.seal();
    let expected_digest = verified_package_digest(&production.path("bundle"));
    let sums_before = fs::read(production.path("bundle/SHA256SUMS")).expect("read SHA256SUMS");
    let root_text = production.root.path().display().to_string();

    let report = parse_runtime_status_json(
        &invoke_runtime_status(
            Some(production.root.path()),
            Path::new("runtime.yaml"),
            None,
        ),
        &[
            root_text.as_str(),
            "runtime.yaml",
            "SHA256SUMS",
            "activatedAt",
        ],
    );
    assert!(
        report
            == json!({
                "authority": "unbound",
                "packageDigest": expected_digest,
            }),
        "unbound production runtime-status JSON did not match expected shape"
    );
    assert!(
        fs::read(production.path("bundle/SHA256SUMS")).expect("re-read SHA256SUMS") == sums_before,
        "SHA256SUMS changed during read-only inspection"
    );
    assert!(!production.path("audit.jsonl").exists());
    assert!(!production.path("audit.activation.jsonl").exists());
    assert!(!production.path("authority").exists());
    production.unseal();

    let development = Deployment::stage("adult-status");
    development.seal_and_pin();
    let dev_digest = verified_package_digest(&development.path("bundle"));
    let dev_root_text = development.root.path().display().to_string();
    let dev_report = parse_runtime_status_json(
        &invoke_runtime_status(None, &development.path("runtime.yaml"), Some("development")),
        &[
            dev_root_text.as_str(),
            "runtime.yaml",
            "SHA256SUMS",
            "activatedAt",
        ],
    );
    assert!(
        dev_report
            == json!({
                "authority": "unbound",
                "packageDigest": dev_digest,
            }),
        "unbound development runtime-status JSON did not match expected shape"
    );
    assert!(!development.path("audit.jsonl").exists());
    assert!(!development.path("authority").exists());
    development.unseal();
}

#[test]
fn runtime_status_reports_bound_activations_and_active_binding_state() {
    let (deployment, package_digest_v1, (rev1, dig1), (rev2, dig2)) = stage_two_real_activations();
    let guard = ActivationSideEffectGuard::capture(&deployment);
    let sums_before = fs::read(deployment.path("bundle/SHA256SUMS")).expect("read SHA256SUMS");
    let expected_activations = json!([
        {
            "sequence": 1,
            "revision": rev1,
            "digest": dig1,
            "packageDigest": package_digest_v1,
        },
        {
            "sequence": 2,
            "revision": rev2,
            "digest": dig2,
            "packageDigest": package_digest_v1,
        }
    ]);
    let root_text = deployment.root.path().display().to_string();
    let mut forbidden = vec![
        root_text.as_str(),
        "runtime.yaml",
        "authority-state.json",
        "activatedAt",
    ];
    forbidden.extend(guard.sensitive_values());

    let assert_bound = |cwd: Option<&Path>, runtime: &Path, digest: &str, binds: bool| {
        let report = parse_runtime_status_json(
            &invoke_runtime_status(cwd, runtime, Some("development")),
            &forbidden,
        );
        assert!(
            report
                == json!({
                    "packageDigest": digest,
                    "authority": "bound",
                    "activeBindsPackage": binds,
                    "activations": expected_activations,
                }),
            "bound runtime-status JSON did not match expected shape"
        );
    };

    assert_bound(
        Some(deployment.root.path()),
        Path::new("runtime.yaml"),
        &package_digest_v1,
        true,
    );
    guard.assert_unchanged();
    assert!(
        fs::read(deployment.path("bundle/SHA256SUMS")).expect("re-read SHA256SUMS") == sums_before,
        "SHA256SUMS changed during read-only inspection"
    );

    // Target mismatch flips activeBindsPackage to false while keeping status exit 0.
    let runtime_path = deployment.path("runtime.yaml");
    let original_runtime = fs::read_to_string(&runtime_path).expect("read runtime");
    let other_target_runtime =
        original_runtime.replacen("  target: local\n", "  target: other-target\n", 1);
    assert!(
        other_target_runtime != original_runtime,
        "runtime must bind target local"
    );
    write_sealed_runtime(&runtime_path, &other_target_runtime);
    assert_bound(None, &runtime_path, &package_digest_v1, false);

    // Package mismatch reports the new verified package digest and activeBindsPackage: false.
    write_sealed_runtime(&runtime_path, &original_runtime);
    deployment.unseal();
    deployment.replace(
        "bundle/evidence.yaml",
        "burstPerPrincipal: 16",
        "burstPerPrincipal: 17",
    );
    deployment.seal();
    let package_digest_v2 = verified_package_digest(&deployment.path("bundle"));
    assert_ne!(package_digest_v1, package_digest_v2);
    assert_bound(None, &runtime_path, &package_digest_v2, false);
    guard.assert_unchanged();
    deployment.unseal();
}

#[test]
fn authority_history_preserves_exact_text_columns_before_and_after_package_removal() {
    let (deployment, package_digest, (rev1, dig1), (rev2, dig2)) = stage_two_real_activations();
    let guard = ActivationSideEffectGuard::capture(&deployment);
    let expected = format!("1 {rev1} {dig1} {package_digest}\n2 {rev2} {dig2} {package_digest}\n");
    let runtime_path = deployment.path("runtime.yaml");

    assert_authority_history_lines(&runtime_path, None, &expected);

    deployment.unseal();
    fs::remove_dir_all(deployment.path("bundle")).expect("remove staged package");
    assert!(!deployment.path("bundle").exists());

    assert_authority_history_lines(&runtime_path, None, &expected);
    guard.assert_unchanged();
}

#[test]
fn runtime_status_reports_operational_failures_for_missing_runtime_and_package() {
    let missing_dir = tempfile::tempdir().expect("temporary missing-runtime dir");
    let missing_runtime = missing_dir.path().join("missing-runtime.yaml");
    let missing_stderr = assert_runtime_status_failure(
        &invoke_runtime_status(None, &missing_runtime, None),
        3,
        &[],
        &[CANARY],
    );
    let missing_lower = missing_stderr.to_ascii_lowercase();
    assert!(
        missing_lower.contains("runtime")
            && (missing_lower.contains("unavailable")
                || missing_lower.contains("could not be read")
                || missing_lower.contains("missing")
                || missing_lower.contains("not found")),
        "missing runtime failure must explain that the runtime file is unavailable"
    );
    assert_authority_history_failure(
        &missing_runtime,
        "evidence: runtime configuration is unavailable\n",
    );

    let (deployment, package_digest, (rev1, dig1), (rev2, dig2)) = stage_two_real_activations();
    let guard = ActivationSideEffectGuard::capture(&deployment);
    let forbidden = guard.sensitive_values();

    deployment.unseal();
    fs::remove_dir_all(deployment.path("bundle")).expect("remove staged package");
    let runtime_path = deployment.path("runtime.yaml");
    let runtime_text = fs::read_to_string(&runtime_path).expect("read runtime");
    let root_line = format!("  root: {}", deployment.path("bundle").display());
    let pinned_runtime = runtime_text.replacen(
        &root_line,
        &format!("{root_line}\n  expectedDigest: {package_digest}"),
        1,
    );
    assert!(
        pinned_runtime != runtime_text,
        "runtime must carry package.root line"
    );

    // Missing package fails operationally both without and with package.expectedDigest:
    // status never infers packageDigest from history or expectedDigest alone.
    for contents in [&runtime_text, &pinned_runtime] {
        write_sealed_runtime(&runtime_path, contents);
        let stderr = assert_runtime_status_failure(
            &invoke_runtime_status(None, &runtime_path, Some("development")),
            3,
            &["evidence authority history"],
            &forbidden,
        );
        let lower = stderr.to_ascii_lowercase();
        assert!(
            lower.contains("package")
                && (lower.contains("missing")
                    || lower.contains("not there")
                    || lower.contains("does not exist")
                    || lower.contains("not found")
                    || lower.contains("unavailable")),
            "missing package failure must state that the package is not present"
        );
        guard.assert_unchanged();
    }

    assert_authority_history_lines(
        &runtime_path,
        None,
        &format!("1 {rev1} {dig1} {package_digest}\n2 {rev2} {dig2} {package_digest}\n"),
    );
}

#[test]
fn runtime_status_reports_exact_guidance_for_absent_or_unreadable_authority_state() {
    let (deployment, document, _) = stage_activation(false);
    let runtime_path = deployment.path("runtime.yaml");
    let authority_dir = deployment.path("authority");
    assert!(!authority_dir.exists());

    let assert_unavailable = |check_history: bool| {
        assert_runtime_status_failure(
            &invoke_runtime_status(None, &runtime_path, Some("development")),
            3,
            &[AUTHORITY_STATE_UNAVAILABLE_GUIDANCE],
            &ACTIVATION_SENSITIVE_VALUES,
        );
        if check_history {
            assert_authority_history_failure(&runtime_path, AUTHORITY_UNAVAILABLE_STDERR);
        }
    };

    assert_unavailable(true);
    assert!(!authority_dir.exists());
    assert!(!deployment.path("audit.jsonl").exists());
    assert!(!deployment.path("audit.activation.jsonl").exists());

    fs::create_dir(&authority_dir).expect("create authority store dir");
    fs::set_permissions(&authority_dir, fs::Permissions::from_mode(0o700))
        .expect("set owner-only authority dir mode");
    assert_unavailable(false);
    assert!(directory_entry_names(&authority_dir).is_empty());

    activate_once(&deployment, &document);
    let state_path = authority_dir.join("authority-state.json");
    if rustix::process::geteuid().as_raw() != 0 {
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o000))
            .expect("revoke authority state read permission");
        assert_unavailable(true);
        fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600))
            .expect("restore authority state mode");
    }

    deployment.unseal();
}

#[test]
fn runtime_status_refuses_digest_mismatch_posture_and_invalid_runtime_file() {
    let deployment = Deployment::stage_production("adult-status");
    let runtime_path = deployment.path("runtime.yaml");
    let original_runtime = fs::read_to_string(&runtime_path).expect("read runtime");
    let root_line = format!("  root: {}", deployment.path("bundle").display());
    deployment.seal();

    let runtime_cases = [
        (
            "expectedDigest mismatch",
            original_runtime.replacen(
                &root_line,
                &format!("{root_line}\n  expectedDigest: {ZERO_DIGEST}"),
                1,
            ),
            "package.expectedDigest",
        ),
        (
            "unknown runtime field",
            format!("{original_runtime}unknownField: {CANARY}\n"),
            "unknownField",
        ),
        (
            "relative package.root",
            original_runtime.replacen(&root_line, &format!("  root: relative/{CANARY}"), 1),
            "package root must be an absolute path",
        ),
    ];
    for (label, contents, expected_fragment) in runtime_cases {
        assert!(contents != original_runtime, "{label} must mutate runtime");
        write_sealed_runtime(&runtime_path, &contents);
        assert_runtime_status_failure(
            &invoke_runtime_status(None, &runtime_path, None),
            1,
            &[expected_fragment],
            &[CANARY],
        );
    }
    assert!(!deployment.path("audit.jsonl").exists());
    assert!(!deployment.path("authority").exists());
    deployment.unseal();

    let (local, document, _) = stage_activation(false);
    let local_runtime = local.path("runtime.yaml");
    let package_digest = verified_package_digest(&local.path("bundle"));
    let (rev1, dig1) = activate_once(&local, &document);

    for posture in [None, Some("production")] {
        assert_runtime_status_failure(
            &invoke_runtime_status(None, &local_runtime, posture),
            1,
            &["evidence.posture.local-assurance", "/assuranceProfile"],
            &ACTIVATION_SENSITIVE_VALUES,
        );
    }
    assert_runtime_status_failure(
        &invoke_runtime_status(None, &local_runtime, Some(CANARY)),
        2,
        &["platform.posture.invalid-value"],
        &[CANARY],
    );
    assert_authority_history_lines(
        &local_runtime,
        Some("production"),
        &format!("1 {rev1} {dig1} {package_digest}\n"),
    );
    local.unseal();
}

#[test]
fn runtime_status_refuses_corrupt_state_and_unsafe_authority_store() {
    const UNSAFE_STORAGE_MESSAGE: &str =
        "target authority storage is invalid; use an owned directory with no group or world write access";
    const INVALID_DOCUMENT_MESSAGE: &str =
        "target authority document is invalid; check its envelope and complete grant tuples";

    let (deployment, document, _) = stage_activation(false);
    activate_once(&deployment, &document);
    let authority_dir = deployment.path("authority");
    let runtime_path = deployment.path("runtime.yaml");
    let state_path = authority_dir.join("authority-state.json");
    let valid_json: Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read authority-state.json"))
            .expect("parse authority state");
    let activated_at = valid_json["activations"][0]["activatedAt"]
        .as_str()
        .expect("activation timestamp")
        .to_owned();
    let mut forbidden = vec![CANARY, activated_at.as_str()];
    forbidden.extend_from_slice(&ACTIVATION_SENSITIVE_VALUES);

    let assert_refused = |runtime: &Path, expected_message: &str, check_history: bool| {
        assert_runtime_status_failure(
            &invoke_runtime_status(None, runtime, Some("development")),
            1,
            &[expected_message],
            &forbidden,
        );
        if check_history {
            assert_authority_history_failure(runtime, &format!("evidence: {expected_message}\n"));
        }
    };

    for (path, unsafe_mode, safe_mode, check_history) in [
        (&state_path, 0o666, 0o600, true),
        (&authority_dir, 0o770, 0o700, false),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(unsafe_mode))
            .expect("widen authority store permissions");
        assert_refused(&runtime_path, UNSAFE_STORAGE_MESSAGE, check_history);
        fs::set_permissions(path, fs::Permissions::from_mode(safe_mode))
            .expect("restore authority store permissions");
    }

    let alias_root = deployment.path("authority-link");
    std::os::unix::fs::symlink(&authority_dir, &alias_root).expect("symlink authority store");
    let runtime_text = fs::read_to_string(&runtime_path).expect("read runtime");
    let symlink_runtime_text = runtime_text.replacen(
        &format!("  root: {}\n", authority_dir.display()),
        &format!("  root: {}\n", alias_root.display()),
        1,
    );
    assert!(
        symlink_runtime_text != runtime_text,
        "symlink runtime must redirect authority.root"
    );
    let symlink_runtime = deployment.path("runtime-symlink-authority.yaml");
    write_sealed_runtime(&symlink_runtime, &symlink_runtime_text);
    assert_refused(&symlink_runtime, UNSAFE_STORAGE_MESSAGE, true);

    let mut tampered = valid_json;
    tampered["activations"][0]["authorityDigest"] = json!(ZERO_DIGEST);
    write_private_json(&state_path, &tampered);
    assert_refused(&runtime_path, INVALID_DOCUMENT_MESSAGE, false);

    fs::write(&state_path, format!("{{\"broken\": \"{CANARY}\"")).expect("write corrupt state");
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600))
        .expect("set owner-only state mode");
    assert_refused(&runtime_path, INVALID_DOCUMENT_MESSAGE, true);
    deployment.unseal();
}

/// Target grants are validated even when the project declares no fixtures.
/// No runtime file, secret, signer, source or authority store is needed.
#[test]
fn bundle_check_validates_complete_target_authority_without_fixtures_or_effects() {
    let deployment = Deployment::stage("adult-status");
    let mut bundle: Value = serde_norway::from_str(
        &fs::read_to_string(deployment.path("bundle/evidence.yaml")).unwrap(),
    )
    .unwrap();
    bundle["project"] = json!("standalone-evidence");
    for requirement in bundle["requirements"].as_array_mut().unwrap() {
        requirement["question"] = json!("Is the subject an adult?");
        requirement["representations"] = json!(["signed-jws"]);
        requirement["grantCeiling"] = json!({
            "authorities": ["statutory"], "actorKinds": ["service"],
            "valueOrigins": ["request", "authenticated-context"],
            "audiences": ["urn:example:audience:relying-party"]
        });
        requirement.as_object_mut().unwrap().remove("fixtures");
    }
    fs::remove_file(deployment.path("bundle/fixtures/cases.yaml"))
        .expect("remove the now-unreferenced fixture asset");
    fs::remove_dir(deployment.path("bundle/fixtures")).expect("remove the empty fixture directory");
    let mut profiles = bundle["authorityProfiles"].take();
    for profile in profiles.as_object_mut().unwrap().values_mut() {
        profile["actorKind"] = json!("service");
    }
    bundle["authorityProfiles"] = json!({});
    deployment.write(
        "bundle/evidence.yaml",
        &serde_norway::to_string(&bundle).unwrap(),
    );
    let mut authority = json!({
        "apiVersion": registry_evidence::authority::AUTHORITY_API_VERSION,
        "kind": registry_evidence::authority::AUTHORITY_KIND,
        "target": "local", "project": "standalone-evidence", "accessProfiles": profiles
    });
    let authority_path = deployment.path("compiled-authority.yaml");
    write_private_json(&authority_path, &authority);
    deployment.seal();
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_evidence"))
            .args(["bundle-check", "--posture", "development", "--bundle"])
            .env_remove("REGISTRY_STACK_POSTURE")
            .arg(deployment.path("bundle"))
            .arg("--authority-document")
            .arg(&authority_path)
            .arg("--json")
            .env_remove("REGISTRY_EVIDENCE_RUNTIME")
            .output()
            .expect("offline bundle check starts")
    };
    let accepted = check();
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    assert!(
        serde_json::from_slice::<Value>(&accepted.stdout).unwrap()["packageDigest"].is_string()
    );

    for profile in authority["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        profile["grants"][0]["subjects"][0]["valueOrigin"] = json!("authenticated-context");
    }
    write_private_json(&authority_path, &authority);
    let refused = check();
    assert!(
        !refused.status.success(),
        "missing authenticated claims must be refused"
    );
    assert!(refused.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&refused.stderr),
        "evidence: compiled target authority exceeds the package ceilings\n"
    );
    assert_eq!(fs::read_dir(deployment.path("secrets")).unwrap().count(), 0);
    assert!(!deployment.path("audit.jsonl").exists());
    assert!(!deployment.path("authority-state.json").exists());
    deployment.unseal();
}

/// One deployment failure class, with the exact operator text it must produce.
///
/// The expected text is split into a prefix and a suffix so a case that
/// reports a text location can pin the cause and the location shape without
/// pinning a line number that ordinary fixture edits would move. The acceptance
/// bundle is named per case because a failure class can be reachable only from
/// the bundle that declares the configuration it is about.
///
/// `needs_runtime` marks a case whose break only exists in `runtime.yaml` or
/// whose bundle is refused only once a runtime document is in scope. `check`
/// carries every case; `bundle-check` has no runtime document at all, so it
/// runs only the bundle-only subset.
struct FailureCase {
    label: &'static str,
    bundle: &'static str,
    break_deployment: fn(&Deployment),
    prefix: &'static str,
    suffix: &'static str,
    needs_runtime: bool,
    /// The code and the message `check` reports for the case, as one
    /// CFG-DIAG-2 diagnostic.
    check: (&'static str, &'static str),
}

/// The shared failure-class table `check` and `bundle-check` both iterate.
///
/// `main.rs` routes `Command::Check` and `Command::BundleCheck` through the
/// same `deployment_load_error` and `kernel_compile_error`, so a bundle-only
/// case produces the identical fixed prefix and suffix under either command;
/// only the third pass (source plan compilation) differs between them.
fn failure_cases() -> Vec<FailureCase> {
    vec![
        FailureCase {
            label: "malformed bundle YAML",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.append("bundle/evidence.yaml", &format!("trailing: [{CANARY}\n"));
            },
            prefix: "evidence: the configuration reader refused the configuration\nerror[yaml.unexpected-end] ",
            suffix: ", which needs a closing `]`\n  next: Complete or remove the unfinished item.\n1 error, 0 warnings in 1 file\n",
            needs_runtime: false,
            check: (
                "yaml.unexpected-end",
                "the document ends inside the list or mapping opened with `[` on line 454, which needs a closing `]`",
            ),
        },
        FailureCase {
            label: "unknown bundle field",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.replace(
                    "bundle/evidence.yaml",
                    "    principalClaim: sub\n",
                    &format!("    principalClaim: sub\n    unknownField: {CANARY}\n"),
                );
            },
            prefix: "evidence: the configuration reader refused the configuration\nerror[config.unknown-key] ",
            suffix: " /authentication/oidc/unknownField\n  `unknownField` is not a member of this mapping\n  next: Remove `unknownField`; the accepted keys are `issuers`, `principalClaim`, `requesterTagsClaim`, `evidenceAudienceClaim`, `requiredScopes`, `actorClaim`.\n1 error, 0 warnings in 1 file\n",
            needs_runtime: false,
            check: (
                "config.unknown-key",
                "`unknownField` is not a member of this mapping",
            ),
        },
        FailureCase {
            label: "wrong bundle field type",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.replace(
                    "bundle/evidence.yaml",
                    "  keyVersion: 1\n",
                    &format!("  keyVersion: \"{CANARY}\"\n"),
                );
            },
            prefix: "evidence: the configuration reader refused the configuration\nerror[config.expected-integer] ",
            suffix: " /subjectBinding/keyVersion\n  expected a whole number from 1 to 2147483647, not quoted text\n  next: Write a whole number from 1 to 2147483647.\n1 error, 0 warnings in 1 file\n",
            needs_runtime: false,
            check: (
                "config.expected-integer",
                "expected a whole number from 1 to 2147483647, not quoted text",
            ),
        },
        FailureCase {
            label: "unaccepted bundle field variant",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.replace(
                    "bundle/evidence.yaml",
                    "  format: flattened-jws-json\n",
                    &format!("  format: {CANARY}\n"),
                );
            },
            prefix: "evidence: the configuration reader refused the configuration\nerror[config.unknown-variant] ",
            suffix: " /signing/format\n  expected `flattened-jws-json`\n  next: Write `flattened-jws-json`.\n1 error, 0 warnings in 1 file\n",
            needs_runtime: false,
            check: (
                "config.unknown-variant",
                "expected `flattened-jws-json`",
            ),
        },
        FailureCase {
            label: "configuration cross-reference",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.replace(
                    "bundle/evidence.yaml",
                    "      source: source-a\n",
                    &format!("      source: {CANARY}\n"),
                );
            },
            prefix: "evidence: the configuration reader refused the configuration\nerror[evidence.bundle.invalid-requirement] ",
            suffix: " /requirements/0/acquisition\n  requirement acquisition references an unknown source\n  next: Change this member so it meets the rule the message states.\n1 error, 0 warnings in 1 file\n",
            needs_runtime: false,
            check: (
                "evidence.bundle.invalid-requirement",
                "requirement acquisition references an unknown source",
            ),
        },
        FailureCase {
            label: "artifact closure references a missing file",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.remove("bundle/derivations/adult-status.rhai");
            },
            prefix: "evidence: deployment artifact closure is invalid: artifact derivations/adult-status.rhai: the configuration references an artifact the bundle does not contain\n",
            suffix: "",
            needs_runtime: false,
            check: (
                "evidence.bundle.unknown-file",
                "the configuration references an artifact the bundle does not contain",
            ),
        },
        FailureCase {
            label: "artifact closure carries an unreferenced file",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.write("bundle/schemas/orphan.schema.yaml", &format!("x: {CANARY}\n"));
            },
            prefix: "evidence: deployment artifact closure is invalid: artifact schemas/orphan.schema.yaml: the bundle contains an artifact the configuration does not reference\n",
            suffix: "",
            needs_runtime: false,
            check: (
                "evidence.bundle.unknown-file",
                "the bundle contains an artifact the configuration does not reference",
            ),
        },
        FailureCase {
            label: "unsafe artifact name is never echoed",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.write(
                    &format!("bundle/fixtures/orphan {CANARY}.yaml"),
                    "syntheticOnly: true\n",
                );
            },
            prefix: "evidence: deployment artifact closure is invalid: the bundle contains an artifact the configuration does not reference\n",
            suffix: "",
            needs_runtime: false,
            check: (
                "evidence.bundle.unknown-file",
                "the bundle contains an artifact the configuration does not reference",
            ),
        },
        FailureCase {
            label: "script",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.append(
                    "bundle/derivations/adult-status.rhai",
                    &format!("\nthis is not rhai {CANARY}(((\n"),
                );
            },
            prefix: "evidence: deployment script is invalid: artifact derivations/adult-status.rhai: script does not compile\n",
            suffix: "",
            needs_runtime: false,
            check: (
                "evidence.bundle.invalid-script",
                "script does not compile",
            ),
        },
        // The bundle loader compiles a script on a permissive engine that only
        // proves an entrypoint. The kernel is the pass that applies the
        // hardened grammar, so a script using a construct the runtime disables
        // is refused there and has to name its artifact there too.
        FailureCase {
            label: "script the hardened kernel grammar refuses",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.append(
                    "bundle/derivations/adult-status.rhai",
                    &format!("\nfn unreviewed() {{\n    let value = \"{CANARY}\";\n    while false {{ }}\n    value\n}}\n"),
                );
            },
            prefix: "evidence: bundle compilation failed: artifact derivations/adult-status.rhai: script does not compile\n",
            suffix: "",
            needs_runtime: false,
            check: (
                "evidence.bundle.compile-refused",
                "script does not compile",
            ),
        },
        FailureCase {
            label: "fact schema",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.mutate_json(
                    "bundle/schemas/adult-status-facts.schema.yaml",
                    |schema| {
                        assert_eq!(schema["additionalProperties"], json!(false));
                        schema["additionalProperties"] = json!(true);
                        schema["description"] = json!(CANARY);
                    },
                );
            },
            prefix: "evidence: deployment artifact is invalid: artifact schemas/adult-status-facts.schema.yaml: the source facts schema does not equal the selected pack route's pinned schema\n",
            suffix: "",
            needs_runtime: false,
            check: (
                "evidence.bundle.invalid-artifact",
                "the source facts schema does not equal the selected pack route's pinned schema",
            ),
        },
        FailureCase {
            label: "codelist",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.write(
                    "bundle/codelists/residence-region-map.yaml",
                    &format!("apiVersion: id.registrystack.org/formats/evidence/codelist/v1\nkind: EvidenceCodelist\nuri: urn:example:broken\nversion: \"1\"\ntype: mapping\nentries: {CANARY}\nallowedOutputs: [A]\n"),
                );
            },
            prefix: "evidence: the configuration reader refused the configuration\nerror[config.invalid-type] ",
            suffix: "codelists/residence-region-map.yaml:6:10 /entries\n  expected a mapping, not unquoted text\n  next: Write the members as a mapping.\n1 error, 0 warnings in 1 file\n",
            needs_runtime: false,
            check: (
                "config.invalid-type",
                "expected a mapping, not unquoted text",
            ),
        },
        FailureCase {
            label: "fixture",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.write(
                    "bundle/fixtures/adult-status-cases.yaml",
                    &format!("apiVersion: id.registrystack.org/formats/evidence/fixture/v1alpha1\nkind: EvidenceFixture\nsyntheticOnly: true\ncases: {CANARY}\n"),
                );
            },
            prefix: "evidence: the configuration reader refused the configuration\nerror[config.invalid-type] ",
            suffix: "fixtures/adult-status-cases.yaml:4:8 /cases\n  expected a list, not unquoted text\n  next: Write the items as a list.\n1 error, 0 warnings in 1 file\n",
            needs_runtime: false,
            check: (
                "config.invalid-type",
                "expected a list, not unquoted text",
            ),
        },
        FailureCase {
            label: "unknown runtime field",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.append("runtime.yaml", &format!("unknownField: {CANARY}\n"));
            },
            prefix: "evidence: deployment configuration is invalid: artifact runtime.yaml: unknown field at unknownField\n",
            suffix: "",
            needs_runtime: true,
            check: (
                "config.unknown-key",
                "`unknownField` is not a member of this mapping",
            ),
        },
        FailureCase {
            label: "wrong runtime field type",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.replace(
                    "runtime.yaml",
                    "  maximumRequestBytes: 65536\n",
                    &format!("  maximumRequestBytes: \"{CANARY}\"\n"),
                );
            },
            prefix: "evidence: deployment configuration is invalid: artifact runtime.yaml: field has the wrong type at listener.maximumRequestBytes\n",
            suffix: "",
            needs_runtime: true,
            check: (
                "config.expected-integer",
                "expected a whole number of bytes from 1024 to 1048576, not quoted text",
            ),
        },
        FailureCase {
            label: "runtime operator path",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.replace_line(
                    "runtime.yaml",
                    "  root: ",
                    &format!("  root: relative/{CANARY}\n"),
                );
            },
            prefix: "evidence: deployment configuration is invalid: artifact runtime.yaml: package root must be an absolute path (package.root)\n",
            suffix: "",
            needs_runtime: true,
            check: (
                "evidence.runtime.invalid-package",
                "package root must be an absolute path",
            ),
        },
        // A key an earlier runtime grammar accepted is refused with the key
        // that replaced it, and the value it carried is never echoed.
        FailureCase {
            label: "removed runtime key",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.append("runtime.yaml", &format!("bundleDirectory: /{CANARY}\n"));
            },
            prefix: "evidence: deployment configuration is invalid: artifact runtime.yaml: key is no longer accepted at bundleDirectory; Declare package.root as the absolute path of the package directory.\n",
            suffix: "",
            needs_runtime: true,
            check: (
                "config.removed-key",
                "`bundleDirectory` is no longer accepted",
            ),
        },
        FailureCase {
            label: "removed bundle key",
            bundle: "all-definitions",
            break_deployment: |deployment| {
                deployment.replace(
                    "bundle/evidence.yaml",
                    "    principalClaim: sub\n",
                    &format!("    principalClaim: sub\n    audiences: [{CANARY}]\n"),
                );
            },
            prefix: "evidence: the configuration reader refused the configuration\nerror[config.removed-key] ",
            suffix: " /authentication/oidc/audiences\n  `audiences` is no longer accepted\n  next: Declare the one accepted audience as authentication.oidc.issuers.ISSUER_ID.audience.\n1 error, 0 warnings in 1 file\n",
            needs_runtime: false,
            check: (
                "config.removed-key",
                "`audiences` is no longer accepted",
            ),
        },
        // The selected route needs three data operations. A lower operator
        // budget is a deployment refusal before any source effect.
        FailureCase {
            label: "reviewed route exceeds the operator data-operation budget",
            bundle: "surviving-spouse-status",
            break_deployment: |deployment| deployment.append("runtime.yaml", "sourceAcquisition:\n  maximumDataOperations: 1\n  acquisitionDeadlineMilliseconds: 30000\n  maximumResponseBytes: 1048576\n"),
            prefix: "evidence: deployment artifact is invalid: a selected source route requires 3 data operations in its static worst case, above the configured maximum of 1\n",
            suffix: "",
            needs_runtime: true,
            check: (
                "evidence.runtime.source-operation-budget-exceeded",
                "a selected source route requires 3 data operations in its static worst case, above the configured maximum of 1",
            ),
        },
    ]
}

#[test]
fn check_names_a_safe_artifact_and_a_value_free_cause_for_every_failure_class() {
    let mut mismatches = Vec::new();
    for case in failure_cases() {
        let deployment = Deployment::stage(case.bundle);
        (case.break_deployment)(&deployment);
        let output = deployment.check();

        let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
        let stderr = legacy_diagnostics(&output.stderr);
        assert!(
            !stdout.contains(CANARY) && !stderr.contains(CANARY),
            "{}: diagnostic disclosed a document value",
            case.label
        );
        let (code, message) = case.check;
        let lines = stderr.lines().collect::<Vec<_>>();
        let reported = output.status.code() == Some(1)
            && stdout.is_empty()
            && lines.len() == 4
            && lines[0].starts_with(&format!("error[{code}] "))
            && lines[1] == format!("  {message}")
            && lines[2].starts_with("  next: ")
            && lines[3].starts_with("1 error, 0 warnings in ");
        if !reported {
            mismatches.push(format!(
                "{}: exit {:?}, stdout {stdout:?}, stderr {stderr:?}",
                case.label,
                output.status.code()
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "check reported an unexpected diagnostic:\n{}",
        mismatches.join("\n")
    );
}

/// The bundle-only half of the same pin, from the seam Evidencectl uses.
///
/// `bundle-check` shares `Bundle::load` and `OfflineKernel::compile` with
/// `check`, by way of the same `deployment_load_error` and
/// `kernel_compile_error`, so every case here that does not touch
/// `runtime.yaml` must produce the identical value-free diagnostic under
/// either command. The four cases that break or depend on `runtime.yaml`
/// (unknown runtime field, wrong runtime field type, runtime operator path,
/// insufficient operator data-operation budget) are skipped: a bundle
/// alone has no runtime document for them to break, and Evidencectl's build
/// never has one to check either.
#[test]
fn bundle_check_names_a_safe_artifact_and_a_value_free_cause_for_every_failure_class() {
    for case in failure_cases()
        .into_iter()
        .filter(|case| !case.needs_runtime)
    {
        let deployment = Deployment::stage(case.bundle);
        (case.break_deployment)(&deployment);
        let output = deployment.bundle_check();

        assert!(
            !output.status.success(),
            "{}: bundle-check accepted a broken bundle",
            case.label
        );
        let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
        let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
        assert!(
            stdout.is_empty(),
            "{}: bundle-check wrote output",
            case.label
        );
        if stderr.contains("warning[evidence.posture.local-assurance]") {
            let diagnostic = legacy_diagnostics(&output.stderr);
            let (code, message) = case.check;
            assert!(
                diagnostic.contains(&format!("error[{code}]"))
                    && diagnostic.contains(message)
                    && diagnostic.contains("  next: "),
                "{}: unexpected diagnostic {stderr:?}",
                case.label
            );
        } else {
            assert!(
                stderr.starts_with(case.prefix) && stderr.ends_with(case.suffix),
                "{}: unexpected diagnostic {stderr:?}",
                case.label
            );
        }
        assert!(
            !stdout.contains(CANARY) && !stderr.contains(CANARY),
            "{}: diagnostic disclosed a document value",
            case.label
        );
    }
}

#[test]
fn bundle_check_with_runtime_refuses_every_static_target_binding_mismatch() {
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../products/evidence/reference/request-adapter/deployment-projects/sqlite-extract-evidence",
    );
    for (label, mutate, code, pointer) in [
        (
            "missing extract",
            "missing-extract",
            "evidence.runtime.source-extract-unbound",
            "/sourceExtracts",
        ),
        (
            "unused extract",
            "unused-extract",
            "evidence.runtime.source-extract-unused",
            "/sourceExtracts/unused-extract",
        ),
        (
            "signer assurance",
            "local-signer",
            "evidence.runtime.signer-assurance-mismatch",
            "/signer/type",
        ),
        (
            "listener",
            "trusted-proxy",
            "evidence.runtime.invalid-listener",
            "/listener/trustProxyIdentityHeaders",
        ),
    ] {
        let root = tempfile::tempdir().expect("temporary deployment");
        let bundle = root.path().join("bundle");
        copy_tree(&project.join("bundle"), &bundle);
        let runtime = root.path().join("runtime.yaml");
        fs::copy(project.join("runtime.yaml"), &runtime).expect("stage runtime");
        let text = fs::read_to_string(&runtime).expect("read runtime");
        if mutate == "unused-extract" {
            mutate_yaml_file(&runtime, |document| {
                let extracts = document["sourceExtracts"]
                    .as_object_mut()
                    .expect("runtime carries source extract bindings");
                let binding = extracts
                    .remove("licence-register-extract")
                    .expect("runtime binds the reviewed licence extract");
                assert!(extracts
                    .insert("unused-extract".to_owned(), binding)
                    .is_none());
            });
        } else {
            let text = match mutate {
                "missing-extract" => text
                    .split_once("sourceExtracts:\n")
                    .expect("extract block")
                    .0
                    .to_owned(),
                "local-signer" => {
                    let start = text.find("signer:\n").expect("signer block");
                    let end = text[start..]
                        .find("audit:\n")
                        .map(|offset| start + offset)
                        .expect("audit block");
                    format!(
                        "{}signer:\n  type: local-jwk\n  privateKeyRef: secret:file/signing-key\n{}",
                        &text[..start],
                        &text[end..]
                    )
                }
                "trusted-proxy" => text.replacen(
                    "  trustProxyIdentityHeaders: false\n",
                    "  trustProxyIdentityHeaders: true\n",
                    1,
                ),
                _ => unreachable!(),
            };
            fs::write(&runtime, text).expect("write mismatched runtime");
        }
        refresh_package_envelope(&bundle);
        set_tree_mode(&bundle, 0o555, 0o444);

        let output = invoke_bundle_check_with_runtime(&bundle, &runtime);

        set_tree_mode(&bundle, 0o755, 0o644);
        assert_eq!(output.status.code(), Some(1), "{label}");
        assert!(output.stderr.is_empty(), "{label}");
        let report: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("{label}: invalid JSON report: {error}"));
        let diagnostic = report["diagnostics"]
            .as_array()
            .and_then(|items| items.iter().find(|item| item["code"] == code))
            .unwrap_or_else(|| panic!("{label}: missing {code}: {report}"));
        assert_eq!(diagnostic["path"], pointer, "{label}");
        assert_eq!(diagnostic["source"]["file"], runtime.display().to_string());
    }
}

/// The source-pack pass is the one place `bundle-check` and `check` differ:
/// `compile_bundle_source_plans` checks a statement offline, with no extract
/// mounted, where `compile_source_plans` may open a bound one. None of the
/// acceptance fixtures declare a `sqlite-extract` source, so this reaches that
/// pass through the reference project that does, staging only its `bundle/`
/// directory since `bundle-check` needs nothing else.
#[test]
fn bundle_check_names_a_safe_artifact_and_a_value_free_cause_for_a_broken_statement() {
    let root = tempfile::tempdir().expect("temporary bundle");
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../products/evidence/reference/request-adapter/deployment-projects/sqlite-extract-evidence",
    );
    let bundle = root.path().join("bundle");
    copy_tree(&project.join("bundle"), &bundle);
    let bundle_configuration = bundle.join("evidence.yaml");
    let bundle_document = fs::read_to_string(&bundle_configuration).expect("read bundle document");
    fs::write(
        &bundle_configuration,
        bundle_document.replacen(
            "assuranceProfile: evidence-grade",
            "assuranceProfile: local",
            1,
        ),
    )
    .expect("select local assurance");
    // A first statement with no table reference (so the offline check's
    // deliberate no-op pass on an unresolved name never reaches it) followed by
    // a second statement, which SQLite refuses before either statement runs.
    // The canary sits in the statement that is never reached, so a diagnostic
    // that echoed the artifact's SQL instead of naming its cause would surface it.
    repin_source_pack_artifact(
        &bundle,
        "licence-register",
        "queries/professional-licence-lookup.sql",
        format!("SELECT 1;\nSELECT '{CANARY}';\n").as_bytes(),
    );
    let (_, pack_prefix) = source_pack_binding(&bundle, "licence-register");
    let statement_artifact = format!("{pack_prefix}/queries/professional-licence-lookup.sql");

    refresh_package_envelope(&bundle);
    set_tree_mode(&bundle, 0o555, 0o444);
    let output = invoke_bundle_check(&bundle);
    set_tree_mode(&bundle, 0o755, 0o644);

    assert!(
        !output.status.success(),
        "a broken statement passed bundle-check"
    );
    assert!(output.stdout.is_empty(), "bundle-check wrote output");
    assert_eq!(
        std::str::from_utf8(&output.stderr).expect("diagnostic is UTF-8"),
        format!(
            "evidence: source pack compilation failed: artifact {statement_artifact}: the artifact holds more than one statement\n"
        )
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains(CANARY));
}

/// A writable bundle is a refusal the caller can parse and act on: under
/// `--json` the report is the whole of standard output, and in both forms the
/// diagnostic names the path and the command that fixes it.
#[test]
fn bundle_check_reports_a_writable_bundle_naming_the_path_and_the_fix() {
    let root = tempfile::tempdir().expect("temporary bundle");
    let project = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../products/evidence/reference/request-adapter/deployment-projects/sqlite-extract-evidence",
    );
    let bundle = root.path().join("bundle");
    copy_tree(&project.join("bundle"), &bundle);
    set_tree_mode(&bundle, 0o755, 0o644);
    let bundle_path = bundle.display().to_string();

    let json = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .arg("bundle-check")
        .arg("--bundle")
        .arg(&bundle)
        .arg("--json")
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .output()
        .expect("evidence binary starts");
    assert_eq!(json.status.code(), Some(1));
    assert!(json.stderr.is_empty(), "{:?}", json.stderr);
    let report: Value = serde_json::from_slice(&json.stdout)
        .expect("a writable bundle under --json is a JSON report");
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "domain-refusal");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "evidence.bundle.not-immutable");
    assert_eq!(diagnostic["source"]["file"], bundle_path.as_str());
    assert!(
        diagnostic["suggestedAction"]
            .as_str()
            .is_some_and(|action| action.contains("chmod -R a-w") && action.contains(&bundle_path)),
        "{report}"
    );

    let human = invoke_bundle_check(&bundle);
    assert_eq!(human.status.code(), Some(1));
    assert!(human.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(stderr.contains("evidence.bundle.not-immutable"), "{stderr}");
    assert!(stderr.contains(&bundle_path), "{stderr}");
    assert!(stderr.contains("chmod -R a-w"), "{stderr}");
}

/// The operator can admit a reviewed route with a sufficient finite budget.
/// Retired capability switches remain refused by the closed runtime grammar.
#[test]
fn check_accepts_a_reviewed_route_with_a_sufficient_operator_budget() {
    let retired = Deployment::stage("surviving-spouse-status");
    retired.append(
        "runtime.yaml",
        "acquisitionCapabilities: [search-then-fetch-set]\n",
    );
    let refused = retired.check();
    assert_one_check_error(
        &refused,
        1,
        "config.invalid-value",
        "expected no acquisition capability; the member is retired",
    );
    assert!(String::from_utf8_lossy(&refused.stderr).contains("/acquisitionCapabilities"));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("Delete `acquisitionCapabilities`"));
    let deployment = Deployment::stage("surviving-spouse-status");
    deployment.append(
        "runtime.yaml",
        "sourceAcquisition:\n  maximumDataOperations: 3\n  acquisitionDeadlineMilliseconds: 30000\n  maximumResponseBytes: 1048576\n",
    );
    deployment.write_secret("audit-hash-key", "audit-hash-secret-32-bytes-minimum-value");
    deployment.write_secret(
        "subject-binding-key",
        "subject-binding-secret-32-bytes-minimum-value",
    );
    deployment.write_secret("signing-key", VERIFY_PRIVATE_JWK);
    deployment.write_secret("civil-record-search-token", "synthetic-source-token");
    deployment.write_secret("union-register-token", "synthetic-source-token");
    deployment.write_secret("death-register-token", "synthetic-source-token");

    assert_success(
        &deployment.check(),
        "Evidence package ",
        " passed check (1 requirements)\n",
    );
}

/// Invalid operational limits belong to the runtime document, not the package.
#[test]
fn invalid_acquisition_limits_are_reported_once_by_check_and_bundle_check() {
    let deployment = Deployment::stage("surviving-spouse-status");
    deployment.append("runtime.yaml", "sourceAcquisition:\n  maximumDataOperations: 0\n  acquisitionDeadlineMilliseconds: 30000\n  maximumResponseBytes: 1048576\n");
    let output = deployment.check();
    assert_one_check_error(
        &output,
        1,
        "evidence.runtime.invalid-source-acquisition",
        "source acquisition limits must be finite and nonzero",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("/sourceAcquisition"));
    assert!(!stderr.contains("selected source pack route cannot compile"));
    assert!(!stderr.contains("rebuild the package"));
    refresh_package_envelope(&deployment.path("bundle"));
    set_tree_mode(&deployment.path("bundle"), 0o555, 0o444);
    let output = invoke_bundle_check_with_runtime(
        &deployment.path("bundle"),
        &deployment.path("runtime.yaml"),
    );
    set_tree_mode(&deployment.path("bundle"), 0o755, 0o644);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stderr.is_empty(),
        "bundle-check wrote stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON diagnostic report");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostic array");
    let diagnostics = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic["severity"] == "error")
        .collect::<Vec<_>>();
    assert_eq!(
        diagnostics.len(),
        1,
        "runtime-only mistake acquired a package error: {report}"
    );
    assert_eq!(
        diagnostics[0]["code"],
        "evidence.runtime.invalid-source-acquisition"
    );
    assert_eq!(diagnostics[0]["path"], "/sourceAcquisition");
}

/// Secret material the server would refuse at startup must already fail
/// `check`, with the same fixed operator message startup produces. Each case
/// stages the complete acceptance secret set and then breaks exactly one
/// piece of it.
/// The target-host proof validates deployment secret material exactly as
/// `serve` does. A key that is served but is not the governed one is refused
/// input (exit 1); a key or provider this host could not reach is an
/// unavailable dependency (exit 3).
#[test]
fn check_rejects_secret_material_the_server_would_refuse_at_startup() {
    struct SecretFailureCase {
        label: &'static str,
        break_secrets: fn(&Deployment),
        exit: i32,
        code: &'static str,
        expected: &'static str,
    }
    let cases = [
        SecretFailureCase {
            label: "signing key differs from the governed active public JWK",
            break_secrets: |deployment| deployment.write_mismatched_signing_key(),
            exit: 1,
            code: "evidence.deployment.signing-refused",
            expected: "runtime signing initialization failed: the signing key is not the \
                       bundle's governed active public JWK",
        },
        SecretFailureCase {
            label: "signing certificate chain has expired",
            break_secrets: |deployment| {
                deployment.install_signing_certificate_chain(SigningChain::Expired);
            },
            exit: 1,
            code: "evidence.deployment.signing-refused",
            expected: "runtime signing initialization failed: a certificate in the signing \
                       certificate chain is not valid at startup",
        },
        SecretFailureCase {
            label: "signing certificate leaf certifies a different key",
            break_secrets: |deployment| {
                deployment.install_signing_certificate_chain(SigningChain::OtherKey);
            },
            exit: 1,
            code: "evidence.deployment.signing-refused",
            expected: "runtime signing initialization failed: the signing certificate leaf \
                       does not certify the active signing key",
        },
        SecretFailureCase {
            label: "Transit signer socket is missing",
            break_secrets: |deployment| {
                // Transit custody is what the evidence-grade profile demands,
                // so the staged bundle returns to the profile it ships with.
                deployment.replace(
                    "bundle/evidence.yaml",
                    "assuranceProfile: local",
                    "assuranceProfile: evidence-grade",
                );
                let socket = deployment.path("transit.sock");
                deployment.replace(
                    "runtime.yaml",
                    "signer:\n  type: local-jwk\n  privateKeyRef: secret:file/signing-key\n",
                    &format!(
                        "signer:\n  type: transit\n  unixSocketPath: {}\n  mount: transit\n  \
                         keyName: evidence-signing\n  keyVersion: 7\n  attemptTimeoutMilliseconds: 2000\n",
                        socket.display()
                    ),
                );
            },
            exit: 3,
            code: "evidence.deployment.signing-unavailable",
            expected: "runtime signing initialization failed: the Transit provider did not \
                       answer on the configured Unix socket (missing socket, refused connection, \
                       or timeout)",
        },
        SecretFailureCase {
            label: "audit hash key below the minimum length",
            break_secrets: |deployment| deployment.write_secret("audit-hash-key", "short"),
            exit: 3,
            code: "evidence.deployment.audit-unavailable",
            expected: "runtime audit initialization failed: the audit hash key is unusable",
        },
        SecretFailureCase {
            label: "subject binding key missing",
            break_secrets: |deployment| deployment.remove("secrets/subject-binding-key"),
            exit: 3,
            code: "evidence.deployment.secret-unavailable",
            expected: "runtime secret initialization failed",
        },
    ];

    for case in cases {
        let deployment = Deployment::stage("all-definitions");
        deployment.stage_acceptance_secrets();
        (case.break_secrets)(&deployment);
        let offline = deployment.check();
        assert_success(
            &offline,
            "Evidence package ",
            " passed check (4 requirements)\n",
        );
        let output = deployment.check_with_runtime_dependencies();

        assert!(
            !output.status.success(),
            "{}: check accepted secret material the server would refuse",
            case.label
        );
        assert_one_check_error(&output, case.exit, case.code, case.expected);
    }
}

/// A signing certificate chain that certifies the governed key is not itself a
/// refusal. The all-definitions deployment reaches no source here, so the proof
/// ends at the first unreachable dependency, after the signing boundary; the
/// same check without a chain ends in the same place.
#[test]
fn check_passes_the_signing_boundary_with_a_chain_that_certifies_the_governed_key() {
    let baseline = Deployment::stage("all-definitions");
    baseline.stage_acceptance_secrets();
    let without_chain = baseline.check_with_runtime_dependencies();

    let deployment = Deployment::stage("all-definitions");
    deployment.stage_acceptance_secrets();
    deployment.install_signing_certificate_chain(SigningChain::Valid);
    let with_chain = deployment.check_with_runtime_dependencies();

    for output in [&without_chain, &with_chain] {
        let stderr = legacy_diagnostics(&output.stderr);
        assert!(
            stderr.contains("error[evidence.deployment.dependency-unavailable]"),
            "{stderr}"
        );
        assert!(!stderr.contains("signing"), "{stderr}");
    }
    assert_eq!(without_chain.status.code(), with_chain.status.code());
}

/// One audit initialization failure class, with the exact operator text it
/// must produce and any handle the fault needs held open while `serve` runs.
struct AuditFaultCase {
    label: &'static str,
    break_audit: fn(&Deployment) -> Option<fs::File>,
    expected: &'static str,
}

/// The audit boundary refuses to start for unrelated reasons, and from outside
/// the process they are indistinguishable: a mode an operator fixes with
/// `chmod`, a destination setting outside the platform bounds, and a second
/// writer already holding the destination lock are different questions with
/// different answers. Each names itself, and none of them names the audit
/// path, which the operator already has in the runtime file.
#[test]
fn serve_names_why_the_audit_boundary_refused_to_initialize() {
    let cases = [
        AuditFaultCase {
            label: "an audit file readable beyond its owner",
            break_audit: |deployment| {
                deployment.stage_audit_file("");
                set_mode(&deployment.path("audit.jsonl"), 0o644);
                None
            },
            expected: "evidence: runtime audit initialization failed: the audit file could not \
                       be opened: audit files must be owner-only, singly linked regular files; \
                       chmod them 0600 and remove any extra hard link\n",
        },
        AuditFaultCase {
            label: "a second writer holding the audit destination lock",
            break_audit: |deployment| {
                let path = deployment.path("audit.jsonl.lock");
                fs::write(&path, "").expect("stage audit destination lock");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                    .expect("set owner-only audit lock mode");
                let held = fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .expect("open audit destination lock");
                held.try_lock().expect("hold the audit destination lock");
                Some(held)
            },
            expected: "evidence: runtime audit initialization failed: another process holds the \
                       single-writer lock beside the audit file; stop it before starting this \
                       one\n",
        },
        AuditFaultCase {
            label: "a torn final line whose side file already holds another",
            break_audit: |deployment| {
                // No trailing newline: the writer moves the torn line to its
                // side file at open, and never overwrites one that holds
                // other bytes.
                deployment.stage_audit_file("{\"written\":\"before the interruption\"");
                deployment.stage_torn_line_side_file("an earlier torn line");
                None
            },
            expected: TORN_LINE_SIDE_FILE_OCCUPIED,
        },
        AuditFaultCase {
            label: "an audit file an earlier writer left in another format",
            break_audit: |deployment| {
                deployment.stage_audit_file("{\"envelope_id\":\"01J000000000000000000000\"}\n");
                None
            },
            expected: "evidence: runtime audit initialization failed: the audit file could not \
                       be opened: audit file's first entry is not in the format this writer \
                       produces; archive it and restart with a fresh path\n",
        },
        AuditFaultCase {
            label: "a malformed rotation sequence file beside the audit file",
            break_audit: |deployment| {
                let path = deployment.path("audit.jsonl.seq");
                fs::write(&path, "not a number\n").expect("stage audit sequence file");
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                    .expect("set owner-only audit sequence mode");
                None
            },
            expected: "evidence: runtime audit initialization failed: the audit file could not \
                       be opened: audit sequence file is malformed; it must hold the next sealed \
                       segment sequence as one decimal number and a newline\n",
        },
    ];

    for case in cases {
        let reserved = ReservedPort::new();
        let deployment = Deployment::stage_on_port("all-definitions", reserved.port());
        deployment.stage_acceptance_secrets();
        deployment.seal();
        let _held = (case.break_audit)(&deployment);
        let output = invoke(&deployment.path("runtime.yaml"), &["serve"]);
        deployment.unseal();

        assert!(
            !output.status.success(),
            "{}: serve started on a refused audit boundary",
            case.label
        );
        let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
        let mut lines = stderr.split_inclusive('\n');
        let declaration: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(declaration["fields"]["message"], "posture declared");
        assert_eq!(declaration["fields"]["posture"], "development");
        assert_eq!(declaration["fields"]["development_settings"], 1);
        let setting: Value = serde_json::from_str(lines.next().unwrap()).unwrap();
        assert_eq!(
            setting["fields"]["message"],
            "development-only setting in use; production refuses it"
        );
        assert_eq!(
            setting["fields"]["error_code"],
            "evidence.posture.local-assurance"
        );
        assert_eq!(setting["fields"]["pointer"], "/assuranceProfile");
        // The class line is unchanged; the check diagnostic with its code
        // and fix follows it.
        let rest = lines.collect::<String>();
        assert!(
            rest.starts_with(case.expected),
            "{}: unexpected diagnostic\n{rest}",
            case.label
        );
        assert!(
            rest.contains("[evidence.deployment.audit-"),
            "{}: no audit diagnostic code\n{rest}",
            case.label
        );
    }
}

/// A restart is a SIGTERM stop and a start on the same path, executed against
/// the real binary. The writer reopens the existing active file and appends:
/// it neither verifies nor rewrites what an earlier process wrote, because
/// integrity after the fact belongs to the append-only store audit is shipped
/// to. This also proves the SIGTERM handling that makes the stop possible.
#[test]
fn serve_stops_on_sigterm_and_restarts_on_the_same_audit_file() {
    let reserved = ReservedPort::new();
    let port = reserved.port();
    let deployment = Deployment::stage_on_port("all-definitions", port);
    deployment.stage_acceptance_secrets();
    // A real entry shape: the writer now refuses to open a file whose first
    // entry is not in its current envelope format (eventId/schema/time/
    // correlation/phase), so this stub must satisfy that shape to stand in
    // for content an earlier process wrote.
    let earlier = "{\"eventId\":\"5b1b5b8e-6f2b-4c1a-9b7a-6b1b5b8e6f2b\",\"schema\":\"registry.test.audit/v1\",\"time\":\"2024-01-01T00:00:00Z\",\"correlation\":\"by-an-earlier-process\",\"phase\":\"request\",\"record\":{\"written\":\"by an earlier process\"}}\n";
    deployment.stage_audit_file(earlier);
    deployment.seal();
    let path = deployment.path("audit.jsonl");

    let mut service = deployment.serve();
    wait_until_ready(port);
    stop(&mut service);
    let inode = fs::metadata(&path)
        .expect("the service kept its audit file")
        .ino();

    let mut restarted = deployment.serve();
    wait_until_ready(port);
    stop(&mut restarted);
    deployment.unseal();

    assert_eq!(
        fs::metadata(&path)
            .expect("the restart kept the audit file")
            .ino(),
        inode,
        "a restart reopens the same active file"
    );
    assert!(
        fs::read_to_string(&path)
            .expect("the audit file reads")
            .starts_with(earlier),
        "a restart never rewrites earlier content"
    );
}

/// A `stdout` audit destination carries audit entries alone: the serving
/// process writes its operational records to stderr whatever the destination
/// is, so a collector never meets a log line in the audit stream.
#[test]
fn serve_keeps_operational_records_off_a_stdout_audit_destination() {
    let reserved = ReservedPort::new();
    let port = reserved.port();
    let deployment = Deployment::stage_on_port("all-definitions", port);
    deployment.stage_acceptance_secrets();
    deployment.write_audit_to_stdout();
    deployment.seal();
    let service = deployment.serve_capturing();
    wait_until_ready(port);
    let (stdout, stderr) = service.stop();
    deployment.unseal();

    assert!(
        stderr
            .lines()
            .any(|line| line.contains("evidence service listening")),
        "the operational records reach stderr: {stderr}"
    );
    for line in stdout.lines() {
        let entry: serde_json::Value =
            serde_json::from_str(line).expect("every stdout line is JSON");
        assert!(
            entry.get("schema").is_some(),
            "stdout carried a line that is not an audit entry: {line}"
        );
    }
}

/// A torn final line left by an interrupted write no longer blocks a restart:
/// `serve` moves it to the owner-only side file, truncates the active file to
/// its last complete line, and says so on stderr with the side file's path
/// and byte count, never the torn bytes.
#[test]
fn serve_moves_a_torn_final_line_aside_and_starts() {
    let reserved = ReservedPort::new();
    let port = reserved.port();
    let deployment = Deployment::stage_on_port("all-definitions", port);
    deployment.stage_acceptance_secrets();
    let earlier = "{\"eventId\":\"5b1b5b8e-6f2b-4c1a-9b7a-6b1b5b8e6f2b\",\"schema\":\"registry.test.audit/v1\",\"time\":\"2024-01-01T00:00:00Z\",\"correlation\":\"by-an-earlier-process\",\"phase\":\"request\",\"record\":{\"written\":\"by an earlier process\"}}\n";
    let torn = "{\"eventId\":\"torn-canary\",\"record\":{\"written\":";
    deployment.stage_audit_file(&format!("{earlier}{torn}"));
    deployment.seal();
    let service = deployment.serve_capturing();
    wait_until_ready(port);
    let (_, stderr) = service.stop();
    deployment.unseal();

    let side = deployment.path("audit.jsonl.torn");
    assert_eq!(fs::read_to_string(&side).expect("side file"), torn);
    assert_eq!(
        fs::metadata(&side).expect("side file").permissions().mode() & 0o777,
        0o600
    );
    assert!(fs::read_to_string(deployment.path("audit.jsonl"))
        .expect("active file")
        .starts_with(earlier));
    let recovery = stderr
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("JSON record"))
        .find(|record| record["fields"]["side_file"].is_string())
        .unwrap_or_else(|| panic!("the recovery is logged: {stderr}"));
    assert_eq!(recovery["level"], "ERROR");
    assert_eq!(
        recovery["fields"]["side_file"],
        side.display().to_string().as_str()
    );
    assert_eq!(recovery["fields"]["bytes"], torn.len());
    assert!(
        !stderr.contains("torn-canary"),
        "the torn bytes were logged"
    );
}

/// The staged verification key identifier, echoed by the protected header.
const VERIFY_KEY_ID: &str = "_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo";

/// A staged P-256 test key. It signs fixture assertions in this test binary
/// only and is not a deployment key.
const VERIFY_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"MInq88dvxx-e1-MEfmdes4I6Gt2QbsKoEmYyk2j0Oj4","x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4","y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU","alg":"ES256","kid":"_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo"}"#;

/// A different valid P-256 key used to prove exact public-key matching.
/// Which certificate chain a deployment names for its signing key.
enum SigningChain {
    Valid,
    Expired,
    OtherKey,
}

impl SigningChain {
    /// A leaf and intermediate generated for this run, certifying the
    /// governed signing key (or a different key) for the stated period.
    fn pem(&self) -> String {
        use base64::{
            engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
            Engine as _,
        };
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, IsCa,
            KeyPair, KeyUsagePurpose,
        };
        let day = time::Duration::days(1);
        let now = time::OffsetDateTime::now_utc();
        let (not_before, not_after) = match self {
            Self::Expired => (now - day * 3, now - day),
            _ => (now - day, now + day),
        };
        let jwk: Value = serde_json::from_str(match self {
            Self::OtherKey => MISMATCHED_PRIVATE_JWK,
            _ => VERIFY_PRIVATE_JWK,
        })
        .expect("test key parses");
        let part = |name: &str| {
            URL_SAFE_NO_PAD
                .decode(jwk[name].as_str().expect("JWK member"))
                .expect("base64url")
        };
        let pkcs8 = [
            [
                0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce,
                0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04,
                0x6d, 0x30, 0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
            ]
            .as_slice(),
            part("d").as_slice(),
            [0xa1, 0x44, 0x03, 0x42, 0x00, 0x04].as_slice(),
            part("x").as_slice(),
            part("y").as_slice(),
        ]
        .concat();
        let authority = |name: &str, constraint| {
            let mut params = CertificateParams::new(vec![]).expect("params");
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, name);
            params.distinguished_name = dn;
            params.is_ca = IsCa::Ca(constraint);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
            params.not_before = now - day * 30;
            params.not_after = now + day * 30;
            params
        };
        let root = CertifiedIssuer::self_signed(
            authority("test root", BasicConstraints::Unconstrained),
            KeyPair::generate().expect("key"),
        )
        .expect("root");
        let intermediate = CertifiedIssuer::signed_by(
            authority("test intermediate", BasicConstraints::Constrained(0)),
            KeyPair::generate().expect("key"),
            &root,
        )
        .expect("intermediate");
        let mut params = CertificateParams::new(vec![]).expect("params");
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.not_before = not_before;
        params.not_after = not_after;
        let leaf = params
            .signed_by(
                &KeyPair::try_from(pkcs8.as_slice()).expect("signing key pair"),
                &intermediate,
            )
            .expect("leaf");
        [leaf.der().to_vec(), intermediate.der().to_vec()]
            .iter()
            .map(|der| {
                let encoded = STANDARD.encode(der);
                let lines = encoded
                    .as_bytes()
                    .chunks(64)
                    .map(|line| std::str::from_utf8(line).expect("base64"))
                    .collect::<Vec<_>>()
                    .join("\n");
                format!("-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n")
            })
            .collect()
    }
}

const MISMATCHED_PRIVATE_JWK: &str = r#"{"kty":"EC","crv":"P-256","d":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","alg":"ES256","kid":"xx0BcA-wMohw8atYDJOe6peGModklG2wRHBlXHMvl0M"}"#;

/// A staged request nonce, of the exact 43-character request-nonce shape.
const FIXTURE_NONCE: &str = "r1N1mq48U3PpZ5keuZEgmA5KMC2KDrF1hT6640koy6I";

/// A different nonce of the same shape, carrying the canary so a policy
/// diagnostic that echoed the expected value would fail loudly.
const CANARY_NONCE: &str = "s3cr3t-canary-value000000000000000000000000";

#[test]
fn verify_accepts_an_authentic_and_current_stored_response() {
    let stored = StoredResponse::stage(&fixture_evidence(), &fixture_evidence(), &fixture_policy());
    let output = stored.verify(Some("2026-08-02T12:00:00Z"));

    assert_eq!(
        output.status.code(),
        Some(0),
        "verify rejected a good response"
    );
    assert!(output.stderr.is_empty(), "verify wrote diagnostics");
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(
        stdout.starts_with(
            "verified-at: 2026-08-02T12:00:00Z\nauthentic: yes\ncurrently-valid: yes\n"
        ),
        "unexpected verification output {stdout:?}"
    );
    assert!(
        stdout.contains(&format!("\"requestNonce\": \"{FIXTURE_NONCE}\"")),
        "verify did not print the verified Evidence for inspection"
    );
}

#[test]
fn verify_separates_authenticity_from_current_validity() {
    let stored = StoredResponse::stage(&fixture_evidence(), &fixture_evidence(), &fixture_policy());
    let output = stored.verify(Some("2026-08-05T00:00:00Z"));

    assert_eq!(
        output.status.code(),
        Some(3),
        "an expired response did not report its own exit status"
    );
    assert!(output.stderr.is_empty(), "verify wrote diagnostics");
    assert_eq!(
        std::str::from_utf8(&output.stdout).expect("stdout is UTF-8"),
        "verified-at: 2026-08-05T00:00:00Z\nauthentic: yes\ncurrently-valid: no\nstatus: none\n",
        "an expired response must stay authentic without being current"
    );
}

#[test]
fn verify_rejects_a_tampered_payload_without_naming_a_value() {
    let mut tampered = fixture_evidence();
    tampered["supportedValues"][0]["value"] = serde_json::Value::String(CANARY.to_owned());
    let stored = StoredResponse::stage(&fixture_evidence(), &tampered, &fixture_policy());
    let output = stored.verify(Some("2026-08-02T12:00:00Z"));

    assert_verification_failure(
        &output,
        "2026-08-02T12:00:00Z",
        "authentic: no\n",
        "evidence: stored response verification failed (signature)\n",
    );
}

#[test]
fn verify_reports_only_the_generic_policy_class_for_a_wrong_expected_nonce() {
    let policy = fixture_policy().replacen(FIXTURE_NONCE, CANARY_NONCE, 1);
    let stored = StoredResponse::stage(&fixture_evidence(), &fixture_evidence(), &policy);
    let output = stored.verify(Some("2026-08-02T12:00:00Z"));

    assert_verification_failure(
        &output,
        "2026-08-02T12:00:00Z",
        "authentic: no\n",
        "evidence: stored response verification failed (policy)\n",
    );
}

#[test]
fn verify_rejects_a_policy_document_with_an_unknown_field() {
    let policy = format!("{}unknownField: {CANARY}\n", fixture_policy());
    let stored = StoredResponse::stage(&fixture_evidence(), &fixture_evidence(), &policy);
    let output = stored.verify(Some("2026-08-02T12:00:00Z"));

    assert_verification_failure(
        &output,
        "2026-08-02T12:00:00Z",
        "",
        "evidence: stored response verification failed (malformed)\n",
    );
}

/// A policy stating a time bound the verification policy contract forbids is an
/// unusable input document, not a verification outcome: honouring it would make
/// the verifier accept assertions a conformant relying party must refuse, and
/// the failure-class vocabulary is frozen, so there is no class to report it
/// under. The command therefore refuses it before verifying anything, exactly as
/// it refuses a policy with an unknown field.
#[test]
fn verify_rejects_a_policy_document_outside_the_contract_time_bounds() {
    for (label, replaced, with) in [
        (
            "a lifetime past the contract ceiling",
            "maximumAssertionLifetimeSeconds: 172800",
            "maximumAssertionLifetimeSeconds: 315360001",
        ),
        (
            "a zero lifetime",
            "maximumAssertionLifetimeSeconds: 172800",
            "maximumAssertionLifetimeSeconds: 0",
        ),
        (
            "a skew past the contract ceiling",
            "clockSkewSeconds: 30",
            "clockSkewSeconds: 301",
        ),
    ] {
        let policy = fixture_policy().replacen(replaced, with, 1);
        assert!(policy.contains(with), "{label} did not reach the policy");
        let stored = StoredResponse::stage(&fixture_evidence(), &fixture_evidence(), &policy);
        let output = stored.verify(Some("2026-08-02T12:00:00Z"));

        assert_verification_failure(
            &output,
            "2026-08-02T12:00:00Z",
            "",
            "evidence: stored response verification failed (malformed)\n",
        );
    }
}

#[test]
fn verify_rejects_a_policy_document_outside_the_contract_list_bounds() {
    for (label, minimum_items, maximum_items) in [
        ("a zero minimum", 0, 1),
        ("a minimum past the ceiling", 65, 64),
        ("a zero maximum", 1, 0),
        ("a maximum past the ceiling", 1, 65),
    ] {
        let policy = fixture_policy().replacen(
            "form: {type: boolean}",
            &format!(
                "form:\n      type: list\n      minimumItems: {minimum_items}\n      maximumItems: {maximum_items}"
            ),
            1,
        );
        let stored = StoredResponse::stage(&fixture_evidence(), &fixture_evidence(), &policy);
        let output = stored.verify(Some("2026-08-02T12:00:00Z"));

        assert_verification_failure(
            &output,
            "2026-08-02T12:00:00Z",
            "",
            "evidence: stored response verification failed (malformed)\n",
        );
        assert_eq!(output.status.code(), Some(1), "{label} was accepted");
    }
}

#[test]
fn verify_rejects_a_verification_instant_that_is_not_strict_utc() {
    let stored = StoredResponse::stage(&fixture_evidence(), &fixture_evidence(), &fixture_policy());

    for at in ["2026-08-02T12:00:00+02:00", "2026-08-02", CANARY] {
        let output = stored.verify(Some(at));
        assert_eq!(output.status.code(), Some(1), "verify accepted {at:?}");
        assert!(
            output.stdout.is_empty(),
            "verify printed an unusable instant"
        );
        let stderr = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
        assert_eq!(
            stderr, "evidence: verification instant is not strict RFC 3339 UTC\n",
            "unexpected verification diagnostic"
        );
    }
}

#[test]
fn verify_accepts_an_authentic_and_current_stored_sd_jwt_vc() {
    let stored = StoredCredential::stage(&fixture_policy(), |credential| credential);
    let output = stored.verify(Some("2026-08-02T12:00:00Z"));

    assert_eq!(
        output.status.code(),
        Some(0),
        "verify rejected a good credential"
    );
    assert!(output.stderr.is_empty(), "verify wrote diagnostics");
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(
        stdout.contains("authentic: yes\n") && stdout.contains("currently-valid: yes\n"),
        "verify did not report the credential as authentic and current"
    );
    assert!(
        stdout.contains("urn:example:concept"),
        "verify did not print the rebuilt Evidence for inspection"
    );
}

#[test]
fn verify_rejects_a_stored_sd_jwt_vc_whose_disclosure_was_replaced() {
    // Substitute a well-formed disclosure of the same claim with the opposite
    // value. Its digest is absent from the signed `_sd`, so the credential
    // fails without the signature itself being touched.
    let stored = StoredCredential::stage(&fixture_policy(), |credential| {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

        let body = credential
            .strip_suffix('~')
            .expect("the credential ends with the key-binding terminator");
        let (jwt, disclosure) = body.split_once('~').expect("the credential discloses");
        let decoded: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(disclosure)
                .expect("disclosure decodes"),
        )
        .expect("disclosure parses");
        let replaced = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!([decoded[0], decoded[1], true]))
                .expect("disclosure serializes"),
        );
        format!("{jwt}~{replaced}~")
    });
    let output = stored.verify(Some("2026-08-02T12:00:00Z"));

    assert_verification_failure(
        &output,
        "2026-08-02T12:00:00Z",
        "authentic: no\n",
        "evidence: stored response verification failed (disclosure)\n",
    );
}

#[test]
fn verify_requires_exactly_one_stored_response_format() {
    let stored = StoredCredential::stage(&fixture_policy(), |credential| credential);
    for arguments in [
        vec![],
        vec![
            "--jws".to_owned(),
            stored.path("response.sd-jwt").display().to_string(),
            "--sd-jwt-vc".to_owned(),
            stored.path("response.sd-jwt").display().to_string(),
        ],
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        command
            .arg("verify")
            .args(&arguments)
            .arg("--jwks")
            .arg(stored.path("trusted.jwks.json"))
            .arg("--policy")
            .arg(stored.path("policy.yaml"))
            .env_remove("REGISTRY_EVIDENCE_RUNTIME");
        let output = command.output().expect("evidence binary starts");
        assert_eq!(
            output.status.code(),
            Some(2),
            "verify accepted an ambiguous stored-response selection"
        );
        assert!(
            output.stdout.is_empty(),
            "verify began before selecting a stored response"
        );
    }
}

/// The https provider a status-bearing fixture credential is issued by, so its
/// status list can share the provider's origin.
const STATUS_PROVIDER: &str = "https://evidence.example";
/// The status list the fixture credentials name, on the provider's origin.
const STATUS_LIST_URI: &str = "https://evidence.example/status/v1/lists/AAAAAAAAAAAAAAAAAAAAAA";
/// The status list index of a valid, a revoked and a suspended entry.
const VALID_ENTRY: u64 = 0;
const REVOKED_ENTRY: u64 = 1;
const SUSPENDED_ENTRY: u64 = 2;

/// A version 2 policy text: `policy` with its version 2 apiVersion, the https
/// provider, and `credential_status` appended when given.
fn status_policy(policy: &str, credential_status: Option<&str>) -> String {
    let mut policy = policy.replacen("-policy/v1\n", "-policy/v2\n", 1).replacen(
        "providedBy: urn:example:provider",
        &format!("providedBy: {STATUS_PROVIDER}"),
        1,
    );
    if let Some(credential_status) = credential_status {
        policy.push_str(credential_status);
    }
    policy
}

const ACCEPT_UNAVAILABLE: &str = "credentialStatus:\n  whenUnavailable: accept\n";

/// One signed status list token for [`STATUS_LIST_URI`], current at the
/// staged verification instant, signed with `private_jwk` under `kid`.
fn status_list_token(private_jwk: &str, kid: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    let mut values = vec![0_u8; 64];
    values[usize::try_from(REVOKED_ENTRY).expect("small")] = 1;
    values[usize::try_from(SUSPENDED_ENTRY).expect("small")] = 2;
    let lst = registry_evidence_verifier::status_list::encode(2, &values).expect("list encodes");
    let at = presentation_instant();
    sign_compact_jwt(
        &json!({"alg": "ES256", "typ": "statuslist+jwt", "kid": kid}),
        &json!({
            "sub": STATUS_LIST_URI,
            "iat": at - 60,
            "exp": at + 3600,
            "ttl": 300,
            "status_list": {"bits": 2, "lst": URL_SAFE_NO_PAD.encode(lst)},
        }),
        private_jwk,
    )
}

/// A status-bearing credential staged for one of the two verify commands,
/// with its pinned key set, its policy and, when given, the stored list.
struct StoredStatusCredential {
    root: tempfile::TempDir,
    presentation: bool,
}

impl StoredStatusCredential {
    /// Issue the fixture credential from the https provider carrying entry
    /// `idx` (or no status for `None`), as an audience-scoped credential or,
    /// with `presentation`, as a holder-bound presentation.
    fn stage(idx: Option<u64>, presentation: bool, policy: &str, list: Option<&str>) -> Self {
        use registry_evidence::{
            model::{Evidence, HolderPublicKey},
            sdjwt_vc::issuance_input,
            signing::{jwks_document, EvidenceSigner},
        };
        use registry_platform_crypto::{LocalJwkSigner, PrivateJwk, SigningProvider};
        use std::sync::Arc;

        let root = tempfile::tempdir().expect("temporary verification inputs");
        let mut payload = if presentation {
            holder_bound_fixture_evidence()
        } else {
            fixture_evidence()
        };
        payload["providedBy"] = json!(STATUS_PROVIDER);
        let evidence: Evidence =
            serde_json::from_value(payload).expect("the fixture is an Evidence payload");
        let holder: HolderPublicKey =
            serde_json::from_str(HOLDER_PUBLIC_JWK).expect("the holder key parses");
        let private = PrivateJwk::parse(VERIFY_PRIVATE_JWK).expect("fixture key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("fixture signer builds"));

        let (issued, trusted) = tokio::runtime::Runtime::new()
            .expect("issuance runtime starts")
            .block_on(async {
                let signer = EvidenceSigner::initialize(provider, VERIFY_KEY_ID)
                    .await
                    .expect("signer initializes");
                let mut input =
                    issuance_input(&evidence, presentation.then_some(&holder), &BTreeMap::new())
                        .expect("the fixture maps");
                input.status =
                    idx.map(|idx| json!({"status_list": {"idx": idx, "uri": STATUS_LIST_URI}}));
                let issued = signer
                    .sign_sd_jwt_vc(input)
                    .await
                    .expect("credential serializes");
                let trusted = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
                (issued, trusted)
            });
        let stored = if presentation {
            let key_binding = sign_compact_jwt(
                &json!({"alg": "ES256", "typ": "kb+jwt"}),
                &valid_key_binding_claims(&issued),
                HOLDER_PRIVATE_JWK,
            );
            format!("{issued}{key_binding}")
        } else {
            issued
        };
        fs::write(root.path().join("stored.sd-jwt"), stored).expect("stage the credential");
        fs::write(
            root.path().join("trusted.jwks.json"),
            serde_json::to_vec(&trusted).expect("JWKS serializes"),
        )
        .expect("stage the pinned key set");
        fs::write(root.path().join("policy.yaml"), policy).expect("stage the policy");
        if let Some(list) = list {
            fs::write(root.path().join("list.jwt"), list).expect("stage the status list");
        }
        Self { root, presentation }
    }

    fn run(&self) -> Output {
        let path = |name: &str| self.root.path().join(name);
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        if self.presentation {
            command
                .arg("verify-presentation")
                .arg("--sd-jwt-vc-presentation");
        } else {
            command.arg("verify").arg("--sd-jwt-vc");
        }
        command
            .arg(path("stored.sd-jwt"))
            .arg("--jwks")
            .arg(path("trusted.jwks.json"))
            .arg("--policy")
            .arg(path("policy.yaml"))
            .arg("--at")
            .arg(PRESENTATION_INSTANT)
            .env_remove("REGISTRY_EVIDENCE_RUNTIME");
        if path("list.jwt").exists() {
            command.arg("--status-list").arg(path("list.jwt"));
        }
        command.output().expect("evidence binary starts")
    }
}

/// The lines an authentic, current input prints before its status.
fn status_prefix(presentation: bool) -> String {
    let possession = if presentation {
        "possession: proven when the key-binding JWT was signed; not proof that the presentation is fresh, single-use, or unreplayed\n"
    } else {
        ""
    };
    format!(
        "verified-at: {PRESENTATION_INSTANT}\nauthentic: yes\n{possession}currently-valid: yes\n"
    )
}

fn assert_status_accepted(output: &Output, presentation: bool, word: &str) {
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert_eq!(
        output.status.code(),
        Some(0),
        "status {word} was refused: {stdout:?} {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "an accepted run wrote diagnostics"
    );
    assert!(
        stdout.starts_with(&format!("{}status: {word}\n", status_prefix(presentation))),
        "unexpected verification output {stdout:?}"
    );
    assert!(
        stdout.contains("urn:example:concept"),
        "an accepted run did not print the rebuilt Evidence"
    );
}

fn assert_status_refused(output: &Output, presentation: bool, word: &str) {
    assert_eq!(output.status.code(), Some(1), "status {word} was accepted");
    assert_eq!(
        std::str::from_utf8(&output.stdout).expect("stdout is UTF-8"),
        format!("{}status: {word}\n", status_prefix(presentation)),
        "unexpected verification output"
    );
    assert_eq!(
        std::str::from_utf8(&output.stderr).expect("stderr is UTF-8"),
        "evidence: stored response verification failed (status)\n",
        "unexpected verification diagnostic"
    );
}

#[test]
fn verify_reads_a_stored_status_list_for_a_valid_credential() {
    let list = status_list_token(VERIFY_PRIVATE_JWK, VERIFY_KEY_ID);
    let stored = StoredStatusCredential::stage(
        Some(VALID_ENTRY),
        false,
        &status_policy(&fixture_policy(), None),
        Some(&list),
    );
    assert_status_accepted(&stored.run(), false, "valid");
}

#[test]
fn verify_refuses_a_revoked_or_suspended_credential_under_every_policy() {
    let list = status_list_token(VERIFY_PRIVATE_JWK, VERIFY_KEY_ID);
    for credential_status in [None, Some(ACCEPT_UNAVAILABLE)] {
        for (idx, word) in [(REVOKED_ENTRY, "revoked"), (SUSPENDED_ENTRY, "suspended")] {
            let stored = StoredStatusCredential::stage(
                Some(idx),
                false,
                &status_policy(&fixture_policy(), credential_status),
                Some(&list),
            );
            assert_status_refused(&stored.run(), false, word);
        }
    }
}

#[test]
fn verify_refuses_a_missing_or_untrusted_list_by_default_and_accepts_it_only_as_unavailable() {
    let foreign = status_list_token(
        MISMATCHED_PRIVATE_JWK,
        "xx0BcA-wMohw8atYDJOe6peGModklG2wRHBlXHMvl0M",
    );
    for list in [None, Some(foreign.as_str())] {
        let refused = StoredStatusCredential::stage(
            Some(VALID_ENTRY),
            false,
            &status_policy(&fixture_policy(), None),
            list,
        );
        assert_status_refused(&refused.run(), false, "unavailable");

        let accepted = StoredStatusCredential::stage(
            Some(VALID_ENTRY),
            false,
            &status_policy(&fixture_policy(), Some(ACCEPT_UNAVAILABLE)),
            list,
        );
        assert_status_accepted(&accepted.run(), false, "unavailable");
    }
}

#[test]
fn verify_reports_no_status_for_a_credential_without_one() {
    for policy in [fixture_policy(), status_policy(&fixture_policy(), None)] {
        let policy = policy.replacen(
            "providedBy: urn:example:provider",
            &format!("providedBy: {STATUS_PROVIDER}"),
            1,
        );
        let stored = StoredStatusCredential::stage(None, false, &policy, None);
        assert_status_accepted(&stored.run(), false, "none");
    }
}

#[test]
fn verify_refuses_a_status_list_beside_a_version_1_policy_as_unusable_input() {
    let list = status_list_token(VERIFY_PRIVATE_JWK, VERIFY_KEY_ID);
    let policy = fixture_policy().replacen(
        "providedBy: urn:example:provider",
        &format!("providedBy: {STATUS_PROVIDER}"),
        1,
    );
    let stored = StoredStatusCredential::stage(None, false, &policy, Some(&list));
    assert_verification_failure(
        &stored.run(),
        PRESENTATION_INSTANT,
        "",
        "evidence: stored response verification failed (malformed)\n",
    );
    // A version 1 policy keeps refusing a credential that carries status.
    let stored = StoredStatusCredential::stage(Some(VALID_ENTRY), false, &policy, None);
    assert_verification_failure(
        &stored.run(),
        PRESENTATION_INSTANT,
        "authentic: no\n",
        "evidence: stored response verification failed (payload)\n",
    );
}

#[test]
fn verify_refuses_a_stored_status_list_over_the_input_bound_before_reading_it() {
    let oversized = "a".repeat(1024 * 1024 + 1);
    let stored = StoredStatusCredential::stage(
        Some(VALID_ENTRY),
        false,
        &status_policy(&fixture_policy(), None),
        Some(&oversized),
    );
    assert_verification_failure(
        &stored.run(),
        PRESENTATION_INSTANT,
        "",
        "evidence: stored response verification failed (malformed)\n",
    );
}

#[test]
fn verify_presentation_judges_the_stored_status_list() {
    let list = status_list_token(VERIFY_PRIVATE_JWK, VERIFY_KEY_ID);
    let policy = status_policy(&holder_bound_fixture_policy(), None);
    let valid = StoredStatusCredential::stage(Some(VALID_ENTRY), true, &policy, Some(&list));
    assert_status_accepted(&valid.run(), true, "valid");
    let suspended =
        StoredStatusCredential::stage(Some(SUSPENDED_ENTRY), true, &policy, Some(&list));
    assert_status_refused(&suspended.run(), true, "suspended");
    let missing = StoredStatusCredential::stage(Some(VALID_ENTRY), true, &policy, None);
    assert_status_refused(&missing.run(), true, "unavailable");
    let accepting = StoredStatusCredential::stage(
        Some(VALID_ENTRY),
        true,
        &status_policy(&holder_bound_fixture_policy(), Some(ACCEPT_UNAVAILABLE)),
        None,
    );
    assert_status_accepted(&accepting.run(), true, "unavailable");
}

/// The audience the fixture relying party put in the challenge it issued.
const KEY_BINDING_AUDIENCE: &str = "urn:example:relying-party";

/// The challenge the fixture relying party issued and retained. Comparing it is
/// not consuming it, so every run below may present it again.
const KEY_BINDING_NONCE: &str = "QH-fpo3GJG9ksxAJeee7wQqpaRCkly8q-ltiG5QQmSk";

/// The holder's own key: the second staged test pair, reused here because no
/// deployment ever holds a holder private key and this is a test pair only.
const HOLDER_PRIVATE_JWK: &str = MISMATCHED_PRIVATE_JWK;

/// The public half of [`HOLDER_PRIVATE_JWK`], as a credential's confirmation
/// key. No key identifier is confirmed, so the proof header nominates none.
const HOLDER_PUBLIC_JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU","alg":"ES256"}"#;

/// The instant every holder-bound run below verifies at. The fixture assertion
/// is current at it, and a proof stamped with it is inside the accepted window.
const PRESENTATION_INSTANT: &str = "2026-08-02T12:00:00Z";

#[test]
fn verify_presentation_accepts_an_authentic_and_current_presentation() {
    let stored = StoredPresentation::stage(
        &holder_bound_fixture_policy(),
        valid_key_binding_claims,
        HOLDER_PRIVATE_JWK,
    );
    let output = stored.verify_presentation(Some(PRESENTATION_INSTANT));

    assert_eq!(
        output.status.code(),
        Some(0),
        "verify-presentation rejected a good presentation"
    );
    assert!(
        output.stderr.is_empty(),
        "verify-presentation wrote diagnostics"
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(
        stdout.starts_with("verified-at: 2026-08-02T12:00:00Z\nauthentic: yes\npossession: "),
        "unexpected verification output {stdout:?}"
    );
    assert!(
        stdout.contains("currently-valid: yes\n"),
        "verify-presentation did not report the presentation as current"
    );
    assert!(
        stdout.contains("\"subjectBinding\": \"holder-bound\""),
        "verify-presentation did not print the rebuilt Evidence for inspection"
    );
    // The command answers what possession was proven and refuses to imply
    // more: the challenge was compared, and comparing it retired nothing.
    assert!(
        stdout.contains(
            "possession: proven when the key-binding JWT was signed; \
             not proof that the presentation is fresh, single-use, or unreplayed\n"
        ),
        "verify-presentation overstated what a verified proof establishes"
    );
}

/// The documented behavior, asserted deliberately rather than left implied: the
/// expected challenge is compared and never consumed, so the same stored bytes
/// verify again under the same policy. Nothing here is a replay defence, and a
/// relying party that needs one owns it in its own challenge lifecycle.
#[test]
fn verify_presentation_accepts_the_same_stored_bytes_every_time() {
    let stored = StoredPresentation::stage(
        &holder_bound_fixture_policy(),
        valid_key_binding_claims,
        HOLDER_PRIVATE_JWK,
    );

    for attempt in 1..=2 {
        let output = stored.verify_presentation(Some(PRESENTATION_INSTANT));
        assert_eq!(
            output.status.code(),
            Some(0),
            "attempt {attempt} over unchanged bytes was refused"
        );
        assert!(
            output.stderr.is_empty(),
            "attempt {attempt} wrote diagnostics"
        );
        let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
        assert!(
            stdout.contains("authentic: yes\n") && stdout.contains("currently-valid: yes\n"),
            "attempt {attempt} did not report the same answer"
        );
    }
}

#[test]
fn verify_presentation_reports_only_the_key_binding_class_for_a_failed_proof() {
    let policy = holder_bound_fixture_policy();
    let cases = [
        (
            "a challenge answered to another relying party",
            StoredPresentation::stage(
                &policy,
                |issued| {
                    let mut claims = valid_key_binding_claims(issued);
                    claims["aud"] = json!("urn:example:other-relying-party");
                    claims
                },
                HOLDER_PRIVATE_JWK,
            ),
        ),
        (
            "a proof bound to bytes other than the presented ones",
            StoredPresentation::stage(
                &policy,
                |issued| {
                    let mut claims = valid_key_binding_claims(issued);
                    claims["sd_hash"] = json!(disclosure_hash(&format!("{issued}~")));
                    claims
                },
                HOLDER_PRIVATE_JWK,
            ),
        ),
        (
            "a signer other than the confirmed holder key",
            // The service signing key: authentic for the credential, and not
            // the key the issuer confirmed for the holder.
            StoredPresentation::stage(&policy, valid_key_binding_claims, VERIFY_PRIVATE_JWK),
        ),
    ];

    for (label, stored) in &cases {
        let output = stored.verify_presentation(Some(PRESENTATION_INSTANT));
        assert_verification_failure(
            &output,
            PRESENTATION_INSTANT,
            "authentic: no\n",
            "evidence: stored response verification failed (key-binding)\n",
        );
        assert_eq!(output.status.code(), Some(1), "{label} was accepted");
    }
}

/// Neither command reads the other's serialization. A presentation carries no
/// trailing tilde, so `verify` refuses it, and it is refused for its shape
/// rather than its policy: the Version 1 policy staged for this run is one that
/// command does accept.
#[test]
fn verify_refuses_a_holder_bound_presentation() {
    let stored = StoredPresentation::stage(
        &holder_bound_fixture_policy(),
        valid_key_binding_claims,
        HOLDER_PRIVATE_JWK,
    );
    let output = stored.verify_as_stored_response(Some(PRESENTATION_INSTANT));

    assert_verification_failure(
        &output,
        PRESENTATION_INSTANT,
        "authentic: no\n",
        "evidence: stored response verification failed (malformed)\n",
    );
}

/// The other direction: an audience-scoped credential ends in the trailing
/// tilde that marks an absent proof, so it is refused for offering no
/// possession rather than verified without one.
#[test]
fn verify_presentation_refuses_an_audience_scoped_credential() {
    let stored = StoredCredential::stage(&holder_bound_fixture_policy(), |credential| credential);
    let output = stored.verify_presentation(Some(PRESENTATION_INSTANT));

    assert_verification_failure(
        &output,
        PRESENTATION_INSTANT,
        "authentic: no\n",
        "evidence: stored response verification failed (key-binding)\n",
    );
}

/// Assert one closed verification failure: exit 1, the chosen instant, the
/// expected remaining stdout, only the closed class on stderr, and no leaked
/// document value on either stream.
fn assert_verification_failure(
    output: &Output,
    instant: &str,
    remaining_stdout: &str,
    stderr: &str,
) {
    assert_eq!(output.status.code(), Some(1), "verify accepted a bad input");
    let printed_out = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    let printed_err = std::str::from_utf8(&output.stderr).expect("stderr is UTF-8");
    assert_eq!(
        printed_out,
        format!("verified-at: {instant}\n{remaining_stdout}"),
        "unexpected verification output"
    );
    assert_eq!(printed_err, stderr, "unexpected verification diagnostic");
    assert!(
        !printed_out.contains(CANARY) && !printed_err.contains(CANARY),
        "verification disclosed a document value"
    );
}

/// The stored Evidence payload the verify tests sign and re-verify.
fn fixture_evidence() -> serde_json::Value {
    serde_json::json!({
        "schema": "registry.assertion-evidence/v1",
        "assuranceProfile": "evidence-grade",
        "subjectBinding": "audience-scoped",
        "channel": "source",
        "requestNonce": FIXTURE_NONCE,
        "id": "urn:ulid:01K1EXAMPLE0000000000000000",
        "type": "Evidence",
        "supportsRequirement": "urn:example:requirement:v1",
        "isConformantTo": "urn:example:type:v1",
        "issuedBy": "urn:example:issuer",
        "providedBy": "urn:example:provider",
        "issuedAt": "2026-08-02T00:00:00Z",
        "observedAt": "2026-08-02T00:00:00Z",
        "validUntil": "2026-08-03T00:00:00Z",
        "purpose": "casework",
        "audience": "urn:example:audience",
        "configurationRevision": format!("sha256:{}", "0".repeat(64)),
        "subjects": [{"role": "subject", "binding": format!("urn:evidence:subject:v1_{}", "A".repeat(43))}],
        "supportedValues": [{"providesValueFor": "urn:example:concept", "value": false}],
    })
}

/// The relying-procedure policy matching that payload.
///
/// A real relying party builds this from independently retained trusted state.
/// The test simulates that state from the fixture it controls.
/// `check-policy` reads a policy exactly as `verify` and `verify-presentation`
/// read it, and says where a refused one is wrong without repeating a value
/// written in it; the verify commands keep reporting only their closed class.
#[test]
fn check_policy_positions_what_verify_reports_only_as_malformed() {
    let root = tempfile::tempdir().expect("temporary policies");
    let policy = root.path().join("policy.yaml");
    let holder_bound = root.path().join("holder-bound.yaml");
    fs::write(&policy, fixture_policy()).expect("stage the policy");
    fs::write(&holder_bound, holder_bound_fixture_policy()).expect("stage the policy");
    let check = |arguments: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_evidence"))
            .arg("check-policy")
            .args(arguments)
            .env_remove("REGISTRY_EVIDENCE_RUNTIME")
            .output()
            .expect("evidence binary starts")
    };
    let policy_arg = policy.display().to_string();
    let holder_bound_arg = holder_bound.display().to_string();

    let passed = check(&["--verification-policy", &policy_arg]);
    assert_eq!(passed.status.code(), Some(0), "the policy was refused");
    assert_eq!(
        passed.stdout,
        b"Evidence verification policy passed check\n"
    );
    let summary = String::from_utf8(passed.stderr).expect("stderr is UTF-8");
    assert!(
        !summary.contains("error["),
        "a passing check reported an error: {summary}"
    );

    // A policy with no warning still passes when warnings are denied.
    let passed = check(&["--verification-policy", &policy_arg, "--deny-warnings"]);
    assert_eq!(
        passed.status.code(),
        Some(0),
        "the policy was refused with --deny-warnings"
    );

    let passed = check(&[
        "--holder-bound-policy",
        &holder_bound_arg,
        "--format",
        "json",
    ]);
    assert_eq!(passed.status.code(), Some(0), "the policy was refused");
    assert!(passed.stderr.is_empty(), "the JSON form wrote to stderr");
    let report: Value = serde_json::from_slice(&passed.stdout).expect("one JSON document");
    assert_eq!(
        report,
        json!({
            "ok": true,
            "command": "check-policy",
            "status": "complete",
            "apiVersion": "id.registrystack.org/formats/evidence/ctl-report/v1alpha1",
            "kind": "EvidenceCtlReport",
            "filesChecked": 1,
            "diagnostics": []
        })
    );

    // Each document is closed to the other, as on the verify paths.
    let crossed = check(&["--holder-bound-policy", &policy_arg, "--format", "json"]);
    assert_eq!(
        crossed.status.code(),
        Some(1),
        "a Version 1 policy read as holder-bound"
    );

    fs::write(
        &policy,
        format!("{}unknownExpectation: {CANARY}\n", fixture_policy()),
    )
    .expect("stage the policy");
    let refused = check(&["--verification-policy", &policy_arg, "--format", "json"]);
    assert_eq!(
        refused.status.code(),
        Some(1),
        "the check accepted the policy"
    );
    let stdout = String::from_utf8(refused.stdout).expect("stdout is UTF-8");
    assert!(!stdout.contains(CANARY), "the report repeated a value");
    let report: Value = serde_json::from_str(&stdout).expect("one JSON document");
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "domain-refusal");
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("a diagnostics list");
    assert_eq!(diagnostics.len(), 1, "{report}");
    assert_eq!(diagnostics[0]["code"], "config.unknown-key");
    assert_eq!(diagnostics[0]["path"], "/unknownExpectation");
    assert_eq!(
        diagnostics[0]["source"],
        json!({"file": policy_arg, "line": 21, "column": 1})
    );

    let human = check(&["--verification-policy", &policy_arg]);
    assert_eq!(
        human.status.code(),
        Some(1),
        "the check accepted the policy"
    );
    assert!(
        human.stdout.is_empty(),
        "a refused check printed a success line"
    );
    let stderr = String::from_utf8(human.stderr).expect("stderr is UTF-8");
    assert!(stderr.contains("config.unknown-key"), "{stderr}");
    assert!(!stderr.contains(CANARY), "the report repeated a value");

    let stored = StoredResponse::stage(
        &fixture_evidence(),
        &fixture_evidence(),
        &fs::read_to_string(&policy).expect("the staged policy"),
    );
    assert_verification_failure(
        &stored.verify(Some("2026-08-02T12:00:00Z")),
        "2026-08-02T12:00:00Z",
        "",
        "evidence: stored response verification failed (malformed)\n",
    );

    let absent = root.path().join("absent.yaml").display().to_string();
    let unavailable = check(&["--verification-policy", &absent, "--format", "json"]);
    assert_eq!(
        unavailable.status.code(),
        Some(3),
        "an unreadable policy was refused"
    );
    let report: Value = serde_json::from_slice(&unavailable.stdout).expect("one JSON document");
    assert_eq!(report["status"], "operational-failure");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "evidence.policy.unavailable"
    );

    // A file over the size cap was read, and the reader refuses it.
    let oversized = root.path().join("oversized.yaml");
    let mut padded = fixture_policy();
    while padded.len() <= 1024 * 1024 {
        padded.push_str("# padding\n");
    }
    fs::write(&oversized, padded).expect("stage the oversized policy");
    let oversized_arg = oversized.display().to_string();
    let too_large = check(&["--verification-policy", &oversized_arg, "--format", "json"]);
    assert_eq!(
        too_large.status.code(),
        Some(1),
        "an oversized policy was not refused"
    );
    let report: Value = serde_json::from_slice(&too_large.stdout).expect("one JSON document");
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["diagnostics"][0]["code"], "yaml.too-large");

    let both = check(&[
        "--verification-policy",
        &policy_arg,
        "--holder-bound-policy",
        &holder_bound_arg,
    ]);
    assert_eq!(
        both.status.code(),
        Some(2),
        "two policies were checked as one"
    );
}

/// `check-policy` refuses a list form the verifier would refuse, for both
/// policy kinds, at the member that is wrong and without repeating a value.
#[test]
fn check_policy_refuses_a_list_form_the_verifier_refuses() {
    let root = tempfile::tempdir().expect("temporary policies");
    let list = |form: &str| format!("    form: {{type: list, {form}}}\n");
    let cases = [
        (
            "unique false",
            "items: string, minimumItems: 1, maximumItems: 4, unique: false",
            "evidence.policy.list-not-unique",
            "/expectedOutputs/0/form/unique",
        ),
        (
            "inverted bounds",
            "items: string, minimumItems: 5, maximumItems: 4, unique: true",
            "evidence.policy.list-bounds-inverted",
            "/expectedOutputs/0/form/minimumItems",
        ),
    ];
    for (flag, document) in [
        ("--verification-policy", fixture_policy()),
        ("--holder-bound-policy", holder_bound_fixture_policy()),
    ] {
        for (label, form, code, path) in cases {
            let file = root.path().join("policy.yaml");
            fs::write(
                &file,
                document.replace("    form: {type: boolean}\n", &list(form)),
            )
            .expect("stage the policy");
            let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
                .args(["check-policy", flag, &file.display().to_string()])
                .args(["--format", "json"])
                .env_remove("REGISTRY_EVIDENCE_RUNTIME")
                .output()
                .expect("evidence binary starts");
            assert_eq!(output.status.code(), Some(1), "{flag} {label}");
            let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON document");
            assert_eq!(report["status"], "domain-refusal", "{flag} {label}");
            assert_eq!(report["diagnostics"][0]["code"], code, "{flag} {label}");
            assert_eq!(report["diagnostics"][0]["path"], path, "{flag} {label}");
        }
    }
}

fn fixture_policy() -> String {
    format!(
        "apiVersion: id.registrystack.org/formats/evidence/verification-policy/v1
kind: EvidenceVerificationPolicy
expectedAssuranceProfile: evidence-grade
issuedBy: urn:example:issuer
providedBy: urn:example:provider
requirement: urn:example:requirement:v1
evidenceType: urn:example:type:v1
purpose: casework
audience: urn:example:audience
configurationRevision: sha256:{revision}
requestNonce: {FIXTURE_NONCE}
expectedSubjects:
  - role: subject
    binding: urn:evidence:subject:v1_{binding}
expectedOutputs:
  - concept: urn:example:concept
    form: {{type: boolean}}
maximumAssertionLifetimeSeconds: 172800
clockSkewSeconds: 30
revokedKeyIds: []
",
        revision = "0".repeat(64),
        binding = "A".repeat(43),
    )
}

/// The same fixture assertion under the holder-bound mode: no audience and no
/// request nonce, because it names no relying party and correlates to no single
/// request.
fn holder_bound_fixture_evidence() -> serde_json::Value {
    let mut evidence = fixture_evidence();
    evidence["subjectBinding"] = json!("holder-bound");
    let members = evidence.as_object_mut().expect("the fixture is an object");
    members.remove("audience");
    members.remove("requestNonce");
    evidence
}

/// The holder-bound relying-procedure policy matching that payload.
///
/// A real relying party builds this from independently retained trusted state,
/// including the challenge it issued itself. The test simulates that state from
/// the fixture it controls.
fn holder_bound_fixture_policy() -> String {
    format!(
        "apiVersion: id.registrystack.org/formats/evidence/holder-bound-verification-policy/v1
kind: EvidenceHolderBoundVerificationPolicy
subjectBinding: holder-bound
expectedAssuranceProfile: evidence-grade
issuedBy: urn:example:issuer
providedBy: urn:example:provider
requirement: urn:example:requirement:v1
evidenceType: urn:example:type:v1
expectedIssuancePurpose: casework
configurationRevision: sha256:{revision}
expectedSubjects:
  - role: subject
    binding: urn:evidence:subject:v1_{binding}
expectedOutputs:
  - concept: urn:example:concept
    form: {{type: boolean}}
maximumAssertionLifetimeSeconds: 172800
revokedKeyIds: []
keyBindingAudience: {KEY_BINDING_AUDIENCE}
keyBindingNonce: {KEY_BINDING_NONCE}
maximumKeyBindingAgeSeconds: 300
clockSkewSeconds: 30
",
        revision = "0".repeat(64),
        binding = "A".repeat(43),
    )
}

/// The four members RFC 9901 section 4.3 permits, over one presentation prefix.
///
/// `sd_hash_input` is the presentation up to and including its last tilde,
/// which for a complete issued credential is that serialization itself.
fn valid_key_binding_claims(sd_hash_input: &str) -> Value {
    json!({
        "nonce": KEY_BINDING_NONCE,
        "aud": KEY_BINDING_AUDIENCE,
        "iat": presentation_instant(),
        "sd_hash": disclosure_hash(sd_hash_input),
    })
}

/// The verification instant the holder-bound runs share, as a Unix second.
fn presentation_instant() -> i64 {
    chrono::DateTime::parse_from_rfc3339(PRESENTATION_INSTANT)
        .expect("the staged instant parses")
        .timestamp()
}

/// The `sd_hash` a proof carries over one presentation prefix.
fn disclosure_hash(sd_hash_input: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

    URL_SAFE_NO_PAD.encode(registry_platform_sdjwt::presentation_disclosure_hash(
        sd_hash_input,
    ))
}

/// Sign one compact JWT over the given header and claims with a staged test
/// key.
fn sign_compact_jwt(header: &Value, claims: &Value, private_jwk: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use registry_platform_crypto::{sign, PrivateJwk};

    let key = PrivateJwk::parse(private_jwk).expect("the staged key parses");
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header serializes")),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serialize")),
    );
    let signature =
        URL_SAFE_NO_PAD.encode(sign(signing_input.as_bytes(), &key).expect("the staged key signs"));
    format!("{signing_input}.{signature}")
}

/// The three files an operator holds for offline re-verification: one stored
/// signed response, one pinned trusted key set, and one policy document.
struct StoredResponse {
    root: tempfile::TempDir,
}

impl StoredResponse {
    /// Sign `signed`, store `stored` as the response payload, and stage
    /// `policy`. Passing different payloads produces a tampered response whose
    /// signature no longer covers the stored bytes.
    fn stage(signed: &serde_json::Value, stored: &serde_json::Value, policy: &str) -> Self {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use registry_platform_crypto::{sign, PrivateJwk};

        let root = tempfile::tempdir().expect("temporary verification inputs");
        let key = PrivateJwk::parse(VERIFY_PRIVATE_JWK).expect("fixture key parses");
        let protected = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"alg":"ES256","kid":"{VERIFY_KEY_ID}","typ":"evidence+jws","cty":"application/evidence+json"}}"#
        ));
        let signed_payload = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(signed).expect("Evidence payload serializes"));
        let signature = URL_SAFE_NO_PAD.encode(
            sign(format!("{protected}.{signed_payload}").as_bytes(), &key)
                .expect("fixture payload signs"),
        );
        let stored_payload = URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(stored).expect("Evidence payload serializes"));

        fs::write(
            root.path().join("response.jws.json"),
            format!(
                r#"{{"protected":"{protected}","payload":"{stored_payload}","signature":"{signature}"}}"#
            ),
        )
        .expect("stage the stored response");
        fs::write(
            root.path().join("trusted.jwks.json"),
            serde_json::to_vec(&serde_json::json!({"keys": [key.public()]}))
                .expect("trusted JWKS serializes"),
        )
        .expect("stage the pinned key set");
        fs::write(root.path().join("policy.yaml"), policy).expect("stage the policy");
        Self { root }
    }

    /// Run `verify` with no runtime file staged, so the command proves it needs
    /// no deployment and opens no socket.
    fn verify(&self, at: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        command
            .arg("verify")
            .arg("--jws")
            .arg(self.root.path().join("response.jws.json"))
            .arg("--jwks")
            .arg(self.root.path().join("trusted.jwks.json"))
            .arg("--policy")
            .arg(self.root.path().join("policy.yaml"))
            .env_remove("REGISTRY_EVIDENCE_RUNTIME");
        if let Some(at) = at {
            command.arg("--at").arg(at);
        }
        command.output().expect("evidence binary starts")
    }
}

/// The SD-JWT VC counterpart of `StoredResponse`. The same assertion is
/// serialized through the production issuance path, so the command is proven
/// against the bytes an adopter actually receives rather than a hand-built
/// approximation.
struct StoredCredential {
    root: tempfile::TempDir,
}

impl StoredCredential {
    /// Issue the fixture assertion, apply `mutate` to the serialization, and
    /// stage it beside the pinned key set and the policy.
    fn stage(policy: &str, mutate: impl FnOnce(String) -> String) -> Self {
        use registry_evidence::{
            model::Evidence,
            sdjwt_vc::issuance_input,
            signing::{jwks_document, EvidenceSigner},
        };
        use registry_platform_crypto::{LocalJwkSigner, PrivateJwk, SigningProvider};
        use std::sync::Arc;

        let root = tempfile::tempdir().expect("temporary verification inputs");
        let evidence: Evidence =
            serde_json::from_value(fixture_evidence()).expect("the fixture is an Evidence payload");
        let private = PrivateJwk::parse(VERIFY_PRIVATE_JWK).expect("fixture key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("fixture signer builds"));

        let (credential, trusted) = tokio::runtime::Runtime::new()
            .expect("issuance runtime starts")
            .block_on(async {
                let signer = EvidenceSigner::initialize(provider, VERIFY_KEY_ID)
                    .await
                    .expect("signer initializes");
                let input =
                    issuance_input(&evidence, None, &BTreeMap::new()).expect("the fixture maps");
                let credential = signer
                    .sign_sd_jwt_vc(input)
                    .await
                    .expect("credential serializes");
                let trusted = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
                (credential, trusted)
            });

        fs::write(root.path().join("response.sd-jwt"), mutate(credential))
            .expect("stage the stored credential");
        fs::write(
            root.path().join("trusted.jwks.json"),
            serde_json::to_vec(&trusted).expect("JWKS serializes"),
        )
        .expect("stage the pinned key set");
        fs::write(root.path().join("policy.yaml"), policy).expect("stage the policy");
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn verify(&self, at: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        command
            .arg("verify")
            .arg("--sd-jwt-vc")
            .arg(self.path("response.sd-jwt"))
            .arg("--jwks")
            .arg(self.path("trusted.jwks.json"))
            .arg("--policy")
            .arg(self.path("policy.yaml"))
            .env_remove("REGISTRY_EVIDENCE_RUNTIME");
        if let Some(at) = at {
            command.arg("--at").arg(at);
        }
        command.output().expect("evidence binary starts")
    }

    /// Offer the issued audience-scoped credential to the holder-bound command,
    /// which must refuse bytes that carry no proof of possession.
    fn verify_presentation(&self, at: Option<&str>) -> Output {
        invoke_verify_presentation(
            &self.path("response.sd-jwt"),
            &self.path("trusted.jwks.json"),
            &self.path("policy.yaml"),
            at,
        )
    }
}

/// The three files an operator holds for offline re-verification of a
/// holder-bound presentation: one stored presentation carrying the holder's
/// key-binding JWT after its last tilde, one pinned trusted key set, and one
/// holder-bound policy document.
struct StoredPresentation {
    root: tempfile::TempDir,
}

impl StoredPresentation {
    /// Issue the holder-bound fixture confirming the test holder key, append a
    /// key-binding JWT carrying `claims` and signed by `key_binding_jwk`, and
    /// stage the result beside the pinned key set and the policy.
    ///
    /// `claims` receives the issued serialization, which is exactly the input
    /// RFC 9901 section 4.3.1 hashes into `sd_hash`, so a case can bind a proof
    /// to bytes other than the ones it travels with.
    fn stage(policy: &str, claims: impl FnOnce(&str) -> Value, key_binding_jwk: &str) -> Self {
        use registry_evidence::{
            model::{Evidence, HolderPublicKey},
            sdjwt_vc::issuance_input,
            signing::{jwks_document, EvidenceSigner},
        };
        use registry_platform_crypto::{LocalJwkSigner, PrivateJwk, SigningProvider};
        use std::sync::Arc;

        let root = tempfile::tempdir().expect("temporary verification inputs");
        let evidence: Evidence = serde_json::from_value(holder_bound_fixture_evidence())
            .expect("the fixture is a holder-bound Evidence payload");
        let holder: HolderPublicKey =
            serde_json::from_str(HOLDER_PUBLIC_JWK).expect("the holder key parses");
        let private = PrivateJwk::parse(VERIFY_PRIVATE_JWK).expect("fixture key parses");
        let provider: Arc<dyn SigningProvider> =
            Arc::new(LocalJwkSigner::new(private).expect("fixture signer builds"));

        let (issued, trusted) = tokio::runtime::Runtime::new()
            .expect("issuance runtime starts")
            .block_on(async {
                let signer = EvidenceSigner::initialize(provider, VERIFY_KEY_ID)
                    .await
                    .expect("signer initializes");
                let input = issuance_input(&evidence, Some(&holder), &BTreeMap::new())
                    .expect("the fixture maps");
                let issued = signer
                    .sign_sd_jwt_vc(input)
                    .await
                    .expect("credential serializes");
                let trusted = jwks_document(signer.public_jwk(), []).expect("JWKS builds");
                (issued, trusted)
            });
        let key_binding = sign_compact_jwt(
            &json!({"alg": "ES256", "typ": "kb+jwt"}),
            &claims(&issued),
            key_binding_jwk,
        );

        fs::write(
            root.path().join("presentation.sd-jwt"),
            format!("{issued}{key_binding}"),
        )
        .expect("stage the stored presentation");
        fs::write(
            root.path().join("trusted.jwks.json"),
            serde_json::to_vec(&trusted).expect("JWKS serializes"),
        )
        .expect("stage the pinned key set");
        fs::write(root.path().join("policy.yaml"), policy).expect("stage the policy");
        Self { root }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn verify_presentation(&self, at: Option<&str>) -> Output {
        invoke_verify_presentation(
            &self.path("presentation.sd-jwt"),
            &self.path("trusted.jwks.json"),
            &self.path("policy.yaml"),
            at,
        )
    }

    /// Offer the same presentation bytes to the Version 1 `verify` command,
    /// against a policy document that command does accept, so its refusal is
    /// about the serialization rather than the policy it was handed.
    fn verify_as_stored_response(&self, at: Option<&str>) -> Output {
        let policy = self.path("audience-scoped-policy.yaml");
        fs::write(&policy, fixture_policy()).expect("stage the Version 1 policy");
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        command
            .arg("verify")
            .arg("--sd-jwt-vc")
            .arg(self.path("presentation.sd-jwt"))
            .arg("--jwks")
            .arg(self.path("trusted.jwks.json"))
            .arg("--policy")
            .arg(policy)
            .env_remove("REGISTRY_EVIDENCE_RUNTIME");
        if let Some(at) = at {
            command.arg("--at").arg(at);
        }
        command.output().expect("evidence binary starts")
    }
}

/// Run `verify-presentation` with no runtime file staged, so the command proves
/// it needs no deployment and opens no socket.
fn invoke_verify_presentation(
    presentation: &Path,
    jwks: &Path,
    policy: &Path,
    at: Option<&str>,
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
    command
        .arg("verify-presentation")
        .arg("--sd-jwt-vc-presentation")
        .arg(presentation)
        .arg("--jwks")
        .arg(jwks)
        .arg("--policy")
        .arg(policy)
        .env_remove("REGISTRY_EVIDENCE_RUNTIME");
    if let Some(at) = at {
        command.arg("--at").arg(at);
    }
    command.output().expect("evidence binary starts")
}

/// A service whose standard output and error threads collect everything it
/// writes until it exits.
struct CapturedService {
    child: Child,
    stdout: std::thread::JoinHandle<String>,
    stderr: std::thread::JoinHandle<String>,
}

impl CapturedService {
    /// Stop the service with SIGTERM and return what it wrote to stdout and
    /// stderr.
    fn stop(mut self) -> (String, String) {
        stop(&mut self.child);
        (
            self.stdout.join().expect("stdout drains"),
            self.stderr.join().expect("stderr drains"),
        )
    }
}

fn stop(service: &mut Child) {
    let pid = rustix::process::Pid::from_raw(
        i32::try_from(service.id()).expect("child identifier is a pid"),
    )
    .expect("child identifier is a pid");
    rustix::process::kill_process(pid, rustix::process::Signal::TERM).expect("send SIGTERM");
    let status = service.wait().expect("service exits");
    assert!(
        status.success(),
        "SIGTERM did not stop the service cleanly: {status}"
    );
}

/// Poll `/ready` until the service reports a healthy audit writer.
///
/// Readiness covers the subject-binding key, the signer, the audit writer's
/// hold on its active file, and every source credential, so a ready service
/// proves the whole startup path completed rather than only that a socket is
/// open.
fn wait_until_ready(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut last = String::new();
    while Instant::now() < deadline {
        if let Some(status) = probe(port, "/ready") {
            if status == "HTTP/1.1 200 OK" {
                return;
            }
            last = status;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the service never became ready (last status {last:?})");
}

fn probe(port: u16, path: &str) -> Option<String> {
    use std::io::{BufRead as _, BufReader, Write as _};

    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut status = String::new();
    BufReader::new(stream).read_line(&mut status).ok()?;
    Some(status.trim_end().to_owned())
}

/// A staged deployment: one acceptance bundle, one operator runtime file, and
/// one private secret root under a single temporary directory.
#[test]
fn posture_local_bundle_requires_development() {
    let deployment = Deployment::stage("all-definitions");
    deployment.seal();
    for flag in [None, Some("production"), Some("development")] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        command
            .args(["check", "--runtime-config"])
            .arg(deployment.path("runtime.yaml"))
            .env_remove("REGISTRY_STACK_POSTURE");
        if let Some(flag) = flag {
            command.args(["--posture", flag]);
        }
        let output = command.output().expect("evidence check runs");
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            output.status.success(),
            flag == Some("development"),
            "{rendered}"
        );
        assert!(
            rendered.contains("evidence.posture.local-assurance"),
            "{rendered}"
        );
        assert!(rendered.contains("/assuranceProfile"), "{rendered}");
        if flag != Some("development") {
            assert!(rendered.contains("rstack dev"), "{rendered}");
            assert!(
                rendered.contains("REGISTRY_STACK_POSTURE=development"),
                "{rendered}"
            );

            let mut serve = Command::new(env!("CARGO_BIN_EXE_evidence"));
            serve
                .args(["serve", "--runtime-config"])
                .arg(deployment.path("runtime.yaml"))
                .env_remove("REGISTRY_STACK_POSTURE");
            if let Some(flag) = flag {
                serve.args(["--posture", flag]);
            }
            let output = serve.output().expect("Evidence startup exits");
            assert!(!output.status.success());
            let refusal = String::from_utf8_lossy(&output.stderr);
            assert!(
                refusal.contains("evidence.posture.local-assurance"),
                "{refusal}"
            );
            assert!(refusal.contains("/assuranceProfile"), "{refusal}");
        }
    }
}
#[test]
// The decode-failure test below guards preserving package findings when the
// runtime cannot be decoded. These settings both come from the package.
fn production_reports_package_development_settings_together() {
    let deployment = Deployment::stage("all-definitions");
    deployment.replace(
        "bundle/evidence.yaml",
        "    issuer: https://identity.invalid",
        "    issuer: https://identity.invalid\n        allowInsecureHttp: true",
    );
    deployment.seal();

    for command in ["check", "serve", "bundle-check"] {
        let mut process = Command::new(env!("CARGO_BIN_EXE_evidence"));
        process
            .args([command, "--posture", "production", "--runtime-config"])
            .arg(deployment.path("runtime.yaml"))
            .env_remove("REGISTRY_STACK_POSTURE");
        if command == "bundle-check" {
            process.arg("--bundle").arg(deployment.path("bundle"));
        }
        let output = process.output().unwrap();
        let refusal = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{command}: {refusal}");
        for (code, pointer) in [
            (
                "platform.posture.insecure-issuer-http",
                "/authentication/oidc/issuers/primary/allowInsecureHttp",
            ),
            ("evidence.posture.local-assurance", "/assuranceProfile"),
        ] {
            assert!(
                refusal.contains(code) && refusal.contains(pointer),
                "{command}: {refusal}"
            );
        }
    }
    deployment.unseal();
}

#[test]
fn cli_reports_deployable_http_opt_in_as_both_semantic_and_posture_errors() {
    let deployment = Deployment::stage("adult-status");
    deployment.replace(
        "bundle/evidence.yaml",
        "assuranceProfile: local",
        "assuranceProfile: production",
    );
    deployment.replace(
        "bundle/evidence.yaml",
        "    issuer: https://identity.invalid",
        "    issuer: https://identity.invalid\n        allowInsecureHttp: true",
    );
    deployment.seal();
    for name in ["serve", "check", "bundle-check"] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        command.arg(name).env_remove("REGISTRY_STACK_POSTURE");
        if name == "bundle-check" {
            command.arg("--bundle").arg(deployment.path("bundle"));
        } else {
            command
                .arg("--runtime-config")
                .arg(deployment.path("runtime.yaml"));
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        for expected in [
            "only the local assurance profile accepts",
            "platform.posture.insecure-issuer-http",
            "/authentication/oidc/issuers/primary/allowInsecureHttp",
            "rstack dev",
            "REGISTRY_STACK_POSTURE=development",
        ] {
            assert!(stderr.contains(expected), "{name}, {expected}: {stderr}");
        }
    }
    deployment.unseal();
}

#[test]
fn refused_packages_keep_their_diagnostic_and_development_settings() {
    for code in [
        "evidence.bundle.invalid-script",
        "evidence.bundle.invalid-configuration",
        "evidence.bundle.invalid-authentication",
    ] {
        let deployment = Deployment::stage("adult-status");
        deployment.replace_line(
            "bundle/evidence.yaml",
            "        issuer: ",
            "        issuer: https://identity.invalid\n        allowInsecureHttp: true\n",
        );
        match code {
            "evidence.bundle.invalid-script" => {
                deployment.append("bundle/derivations/adult-status.rhai", "\nfn broken(\n");
            }
            "evidence.bundle.invalid-configuration" => {
                deployment.mutate_yaml("bundle/evidence.yaml", |document| {
                    document["project"] = json!("adult-status");
                    document["requirements"][0]["grantCeiling"] = json!({
                        "authorities": ["statutory"],
                        "actorKinds": ["service"],
                        "valueOrigins": ["request"],
                        "audiences": ["urn:example:audience:fixture"]
                    });
                    document["requirements"][0]["representations"] = json!(["signed-jws"]);
                });
            }
            _ => deployment.replace_line(
                "bundle/evidence.yaml",
                "          uri: https://identity.invalid",
                "          uri: http://127.0.0.1:8082/jwks\n        tlsTrustProfile: issuer-ca\n",
            ),
        }
        deployment.seal();
        for name in ["check", "serve", "bundle-check"] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
            command
                .args([name, "--posture", "production"])
                .env_remove("REGISTRY_STACK_POSTURE");
            if name == "bundle-check" {
                command.arg("--bundle").arg(deployment.path("bundle"));
            } else {
                command
                    .arg("--runtime-config")
                    .arg(deployment.path("runtime.yaml"));
            }
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(1));
            let stderr = String::from_utf8_lossy(&output.stderr);
            for expected in [
                code,
                "evidence.posture.local-assurance",
                "platform.posture.insecure-issuer-http",
                "REGISTRY_STACK_POSTURE=development",
            ] {
                assert!(stderr.contains(expected), "{name}, {expected}: {stderr}");
            }
            if code != "evidence.bundle.invalid-authentication" {
                assert!(stderr.contains("evidencectl package"), "{name}: {stderr}");
            }
        }
        deployment.unseal();
    }
}

#[test]
fn check_refuses_offline_dependency_proof_without_a_posture_refusal() {
    let deployment = Deployment::stage_production("adult-status");
    deployment.seal();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["check", "--runtime-config"])
        .arg(deployment.path("runtime.yaml"))
        .args([
            "--require-runtime-dependencies",
            "--offline-dependencies-only",
        ])
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    deployment.unseal();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("only after a posture refusal"));
    assert!(!deployment.path("audit.jsonl").exists());
}

#[test]
fn startup_keeps_posture_findings_after_runtime_validation_refuses() {
    let deployment = Deployment::stage("adult-status");
    deployment.replace(
        "runtime.yaml",
        &format!("path: {}", deployment.path("audit.jsonl").display()),
        "path: relative-audit.jsonl",
    );
    deployment.replace(
        "bundle/evidence.yaml",
        "    issuer: https://identity.invalid",
        "    issuer: https://identity.invalid\n        allowInsecureHttp: true",
    );
    deployment.seal();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["serve", "--posture", "production", "--runtime-config"])
        .arg(deployment.path("runtime.yaml"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{refusal}");
    assert!(
        refusal.contains("absolute operator path is invalid"),
        "{refusal}"
    );
    assert!(
        refusal.contains("evidence.posture.local-assurance"),
        "{refusal}"
    );
    assert!(
        refusal.contains("platform.posture.insecure-issuer-http"),
        "{refusal}"
    );
    deployment.unseal();
}

#[test]
fn startup_keeps_package_faults_with_a_listener_refusal() {
    let deployment = Deployment::stage("adult-status");
    deployment.replace(
        "runtime.yaml",
        "trustProxyIdentityHeaders: false",
        "trustProxyIdentityHeaders: true",
    );
    deployment.replace(
        "bundle/evidence.yaml",
        "        issuer: https://identity.invalid",
        "        issuer: https://identity.invalid\n        allowInsecureHttp: true",
    );
    deployment.append("bundle/derivations/adult-status.rhai", "\nlet = ;\n");
    deployment.seal_and_pin();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["serve", "--posture", "production", "--runtime-config"])
        .arg(deployment.path("runtime.yaml"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{refusal}");
    for expected in [
        "evidence.bundle.invalid-script",
        "derivations/adult-status.rhai",
        "platform.posture.insecure-issuer-http",
        "/authentication/oidc/issuers/primary/allowInsecureHttp",
        "evidence.posture.local-assurance",
        "/assuranceProfile",
        "--posture development",
        "REGISTRY_STACK_POSTURE=development",
        "proxy identity headers must not be trusted",
    ] {
        assert!(refusal.contains(expected), "missing {expected}: {refusal}");
    }
}

#[test]
fn activation_keeps_posture_findings_when_authority_binding_is_missing() {
    let deployment = Deployment::stage("adult-status");
    deployment.replace(
        "bundle/evidence.yaml",
        "    issuer: https://identity.invalid",
        "    issuer: https://identity.invalid\n        allowInsecureHttp: true",
    );
    deployment.seal();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args([
            "authority",
            "activate",
            "--posture",
            "production",
            "--runtime-config",
        ])
        .arg(deployment.path("runtime.yaml"))
        .arg("--document")
        .arg(deployment.path("authority.yaml"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{refusal}");
    assert!(
        refusal.contains("runtime authority binding is required"),
        "{refusal}"
    );
    assert!(
        refusal.contains("evidence.posture.local-assurance"),
        "{refusal}"
    );
    assert!(
        refusal.contains("platform.posture.insecure-issuer-http"),
        "{refusal}"
    );
    deployment.unseal();
}

#[test]
fn offline_fixture_commands_enforce_posture_before_evaluation() {
    let deployment = Deployment::stage("adult-status");
    deployment.seal();
    for name in ["bundle-evaluate", "bundle-record-fixture-facts"] {
        for posture in [None, Some("production"), Some("development")] {
            let expected_success = posture == Some("development");
            let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
            command
                .args([name, "--bundle"])
                .arg(deployment.path("bundle"))
                .args(["--fixture", "fixtures/cases.yaml"])
                .env_remove("REGISTRY_STACK_POSTURE");
            if let Some(posture) = posture {
                command.args(["--posture", posture]);
            }
            let output = command.output().unwrap();
            let refusal = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                output.status.success(),
                expected_success,
                "{name}: {refusal}"
            );
            assert!(
                refusal.contains("evidence.posture.local-assurance"),
                "{name}: {refusal}"
            );
            if expected_success {
                assert!(!output.stdout.is_empty(), "{name}: missing fixture payload");
            } else {
                assert!(
                    refusal.contains("--posture development"),
                    "{name}: {refusal}"
                );
                assert!(output.stdout.is_empty());
            }
        }
    }
    deployment.unseal();
}

#[test]
fn bundle_check_keeps_package_posture_when_runtime_decode_fails() {
    let deployment = Deployment::stage("all-definitions");
    deployment.append("runtime.yaml", "unexpectedKey: true\n");
    deployment.seal();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["bundle-check", "--posture", "production", "--bundle"])
        .arg(deployment.path("bundle"))
        .arg("--runtime-config")
        .arg(deployment.path("runtime.yaml"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{refusal}");
    assert!(refusal.contains("/unexpectedKey"), "{refusal}");
    assert!(
        refusal.contains("evidence.posture.local-assurance"),
        "{refusal}"
    );
    deployment.unseal();
}

#[test]
fn local_helpers_keep_value_free_posture_refusals() {
    let deployment = Deployment::stage("all-definitions");
    deployment.seal();
    for helper in [
        "prepare-local-relying-procedure",
        "local-audit-last-operation",
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_evidence"));
        command
            .args([helper, "--runtime-config"])
            .arg(deployment.path("runtime.yaml"))
            .env_remove("REGISTRY_STACK_POSTURE");
        if helper == "prepare-local-relying-procedure" {
            command
                .arg("--input")
                .arg(deployment.path("procedure.json"));
        }
        let output = command.output().unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        for expected in [
            "evidence.posture.local-assurance",
            "/assuranceProfile",
            "rstack dev",
            "REGISTRY_STACK_POSTURE=development",
        ] {
            assert!(stderr.contains(expected), "{helper}: {stderr}");
        }
    }
    deployment.unseal();
}

#[test]
#[ignore = "requires a matching evidencectl binary in EVIDENCECTL_BIN"]
fn doctor_preserves_real_posture_and_audit_diagnostics_without_opening_a_writer() {
    let evidencectl = std::env::var_os("EVIDENCECTL_BIN").expect("matching evidencectl binary");
    for (profile, posture, code) in [
        (
            "production",
            Some("development"),
            "evidence.posture.assurance-profile-conflict",
        ),
        ("local", None, "evidence.posture.local-assurance"),
    ] {
        let deployment = if profile == "production" {
            let deployment = Deployment::stage_production("adult-status");
            deployment.append("bundle/derivations/adult-status.rhai", "\nlet = ;\n");
            deployment
        } else {
            Deployment::stage("adult-status")
        };
        deployment.seal_and_pin();
        let mut command = Command::new(&evidencectl);
        command
            .args(["--format", "json", "doctor", "--runtime-config"])
            .arg(deployment.path("runtime.yaml"))
            .arg("--evidence-bin")
            .arg(env!("CARGO_BIN_EXE_evidence"))
            .arg("--require-audit-under")
            .arg(deployment.path("secrets"))
            .env_remove("REGISTRY_STACK_POSTURE");
        if let Some(posture) = posture {
            command.args(["--posture", posture]);
        }
        let output = command.output().unwrap();
        deployment.unseal();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        for (code, path, artifact) in [
            (code, "/assuranceProfile", "EvidenceBundle"),
            (
                "evidence.deployment.audit-outside-root",
                "",
                "EvidenceRuntimeConfig",
            ),
        ] {
            assert!(
                diagnostics.iter().any(|entry| {
                    entry["code"] == code && entry["path"] == path && entry["artifact"] == artifact
                }),
                "{profile}: {report}"
            );
        }
        if profile == "production" {
            assert!(
                diagnostics
                    .iter()
                    .any(|entry| entry["code"] == "evidence.bundle.invalid-script"),
                "{profile}: {report}"
            );
        }
        assert_eq!(
            diagnostics.len(),
            if profile == "production" { 3 } else { 2 },
            "{profile}: {report}"
        );
        assert!(!deployment.path("audit.jsonl").exists());
        assert!(!deployment.path("audit.jsonl.lock").exists());
    }
}

#[test]
fn posture_development_refuses_an_evidence_grade_package() {
    let deployment = Deployment::stage("all-definitions");
    deployment.replace(
        "bundle/evidence.yaml",
        "assuranceProfile: local",
        "assuranceProfile: evidence-grade",
    );
    deployment.seal();
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["check", "--posture", "development", "--runtime-config"])
        .arg(deployment.path("runtime.yaml"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .expect("run Evidence check");
    assert_eq!(output.status.code(), Some(1));
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert!(
        refusal.contains("evidence.posture.assurance-profile-conflict"),
        "{refusal}"
    );
    assert!(refusal.contains("/assuranceProfile"), "{refusal}");
    let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["check", "--posture", "development", "--runtime-config"])
        .arg(deployment.path("runtime.yaml"))
        .args([
            "--require-runtime-dependencies",
            "--offline-dependencies-only",
            "--require-audit-under",
        ])
        .arg(deployment.path("secrets"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let refusal = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{refusal}");
    assert!(
        refusal.contains("evidence.posture.assurance-profile-conflict"),
        "{refusal}"
    );
    assert!(
        refusal.contains("evidence.deployment.audit-outside-root"),
        "{refusal}"
    );
    assert!(!deployment.path("audit.jsonl").exists());
}

struct Deployment {
    root: tempfile::TempDir,
    port: u16,
}

impl Deployment {
    fn stage(case: &str) -> Self {
        Self::stage_on_port(case, 8080)
    }

    fn stage_production(case: &str) -> Self {
        let deployment = Self::stage(case);
        deployment.replace(
            "bundle/evidence.yaml",
            "assuranceProfile: local",
            "assuranceProfile: production",
        );
        deployment.replace(
            "runtime.yaml",
            "signer:\n  type: local-jwk\n  privateKeyRef: secret:file/signing-key",
            "signer:\n  type: transit\n  unixSocketPath: /run/evidence-test/transit.sock\n  mount: transit\n  keyName: evidence-signing\n  keyVersion: 7\n  attemptTimeoutMilliseconds: 2000",
        );
        deployment
    }

    fn stage_on_port(case: &str, port: u16) -> Self {
        let deployment = Self {
            root: tempfile::tempdir().expect("temporary deployment"),
            port,
        };
        let source = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/evidence/fixtures/acceptance")
            .join(case);
        copy_tree(&source, &deployment.path("bundle"));
        deployment.replace(
            "bundle/evidence.yaml",
            "assuranceProfile: evidence-grade",
            "assuranceProfile: local",
        );
        // The acceptance bundles keep the burst of ten the runtime rate-limit
        // tests rewrite. A staged deployment holds a full request batch, as a
        // deployment that heeded the burst warning would, so a clean `check`
        // here still means no diagnostics at all.
        deployment.replace(
            "bundle/evidence.yaml",
            "burstPerPrincipal: 10",
            "burstPerPrincipal: 16",
        );
        let secrets = deployment.path("secrets");
        fs::create_dir(&secrets).expect("create private secret root");
        fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700))
            .expect("set private secret-root mode");
        fs::write(
            deployment.path("runtime.yaml"),
            deployment.runtime_document(case),
        )
        .expect("stage runtime");
        deployment
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn runtime_document(&self, case: &str) -> String {
        let source_connections = match case {
            "adult-status" => {
                r#"sourceConnections:
  provider:
    id: provider
    endpoints:
      - endpoint: provider
        baseUrl: https://source.invalid
        credential:
          type: static-authorization
          tokenRef: secret:file/source-a-token
"#
            }
            "all-definitions" => {
                r#"sourceConnections:
  source-a:
    id: source-a
    endpoints:
      - endpoint: provider
        baseUrl: https://source.invalid
        credential:
          type: static-authorization
          tokenRef: secret:file/source-a-token
  source-b:
    id: source-b
    endpoints:
      - endpoint: provider
        baseUrl: https://source.invalid
        credential:
          type: static-authorization
          tokenRef: secret:file/source-b-token
  source-c:
    id: source-c
    endpoints:
      - endpoint: provider
        baseUrl: https://source.invalid
        credential:
          type: basic
          usernameRef: secret:file/source-c-username
          passwordRef: secret:file/source-c-password
  source-d:
    id: source-d
    endpoints:
      - endpoint: provider
        baseUrl: https://source.invalid
        credential:
          type: static-authorization
          tokenRef: secret:file/source-d-token
"#
            }
            "surviving-spouse-status" => {
                r#"sourceConnections:
  registers:
    id: registers
    endpoints:
      - endpoint: civil-records
        baseUrl: https://civil-source.invalid
        credential:
          type: static-authorization
          tokenRef: secret:file/source-a-token
      - endpoint: union-register
        baseUrl: https://union-source.invalid
        credential:
          type: static-authorization
          tokenRef: secret:file/source-b-token
      - endpoint: death-register
        baseUrl: https://death-source.invalid
        credential:
          type: static-authorization
          tokenRef: secret:file/source-d-token
"#
            }
            _ => panic!("the CLI deployment fixture has no runtime binding for {case}"),
        };
        format!(
            "apiVersion: id.registrystack.org/formats/evidence/runtime/v1
kind: EvidenceRuntimeConfig
package:
  root: {bundle}
listener:
  bind: 127.0.0.1:{port}
  tlsTermination: operator-controlled-upstream
  trustProxyIdentityHeaders: false
  maximumRequestBytes: 65536
  maximumConcurrentRequests: 64
  requestTimeoutMilliseconds: 10000
  shutdownGraceMilliseconds: 5000
secretProviders:
  file:
    root: {secrets}
signer:
  type: local-jwk
  privateKeyRef: secret:file/signing-key
audit:
  path: {audit}
  retentionDays: 90
outboundTls:
  systemRoots: true
  trustProfiles: {{}}
{source_connections}
",
            bundle = self.path("bundle").display(),
            port = self.port,
            secrets = self.path("secrets").display(),
            audit = self.path("audit.jsonl").display(),
            source_connections = source_connections,
        )
    }

    fn write(&self, relative: &str, contents: &str) {
        fs::write(self.path(relative), contents).expect("write staged artifact");
    }

    fn mutate_yaml(&self, relative: &str, mutate: impl FnOnce(&mut Value)) {
        mutate_yaml_file(&self.path(relative), mutate);
    }

    fn mutate_json(&self, relative: &str, mutate: impl FnOnce(&mut Value)) {
        mutate_json_file(&self.path(relative), mutate);
    }

    fn append(&self, relative: &str, contents: &str) {
        let path = self.path(relative);
        let mut text = fs::read_to_string(&path).expect("read staged artifact");
        text.push_str(contents);
        fs::write(path, text).expect("write staged artifact");
    }

    fn remove(&self, relative: &str) {
        fs::remove_file(self.path(relative)).expect("remove staged artifact");
    }

    fn replace(&self, relative: &str, from: &str, to: &str) {
        let path = self.path(relative);
        let text = fs::read_to_string(&path).expect("read staged artifact");
        assert!(text.contains(from), "staged artifact has no {from:?}");
        fs::write(path, text.replacen(from, to, 1)).expect("write staged artifact");
    }

    fn replace_line(&self, relative: &str, prefix: &str, line: &str) {
        let path = self.path(relative);
        let text = fs::read_to_string(&path).expect("read staged artifact");
        let replaced = text
            .lines()
            .map(|current| {
                if current.starts_with(prefix) {
                    line.to_owned()
                } else {
                    format!("{current}\n")
                }
            })
            .collect::<String>();
        assert_ne!(replaced, text, "staged artifact has no {prefix:?} line");
        fs::write(path, replaced).expect("write staged artifact");
    }

    /// Name a certificate chain for the governed signing key in the bundle
    /// and stage its PEM file under `public-keys/`.
    fn install_signing_certificate_chain(&self, chain: SigningChain) {
        let file = "public-keys/_QkPweRjMZxmIHnz7v8tj3coTKx-90L2LRsZbkeP_Bo.chain.pem";
        self.replace(
            "bundle/evidence.yaml",
            "  publishedPublicJwkFiles: []",
            &format!("  certificateChainFile: {file}\n  publishedPublicJwkFiles: []"),
        );
        fs::write(self.path("bundle").join(file), chain.pem()).expect("stage signing chain");
    }

    fn write_secret(&self, name: &str, value: &str) {
        let path = self.path("secrets").join(name);
        fs::write(&path, value).expect("write staged secret");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("set owner-only secret mode");
    }

    /// Stage every logical secret the acceptance bundle references.
    ///
    /// The signing key matches the governed public fixture key, and the source
    /// credentials are synthetic constants that never reach a network because
    /// the test performs no evidence request.
    fn stage_acceptance_secrets(&self) {
        self.write_secret("audit-hash-key", "audit-hash-secret-32-bytes-minimum-value");
        self.write_secret(
            "subject-binding-key",
            "subject-binding-secret-32-bytes-minimum-value",
        );
        self.write_secret("signing-key", VERIFY_PRIVATE_JWK);
        self.write_secret("source-a-token", "synthetic-source-token");
        self.write_secret("source-b-token", "synthetic-source-token");
        self.write_secret("source-c-username", "synthetic-source-user");
        self.write_secret("source-c-password", "synthetic-source-password");
        self.write_secret("source-d-token", "synthetic-source-token");
    }

    fn point_authentication_to(&self, origin: &str) {
        self.replace(
            "bundle/evidence.yaml",
            "  issuer: https://identity.invalid\n",
            &format!("  issuer: {origin}\n"),
        );
        self.replace(
            "bundle/evidence.yaml",
            "      uri: https://identity.invalid/.well-known/jwks.json\n",
            &format!("      uri: {origin}/.well-known/jwks.json\n"),
        );
    }

    /// Name `profile` as the issuer's TLS trust profile in the bundle and bind
    /// it in the runtime file to a read-only file holding `authority_pem`.
    fn trust_issuer_through(&self, profile: &str, authority_pem: &str) {
        let bundle_path = self.path(&format!("{profile}.pem"));
        fs::write(&bundle_path, authority_pem).expect("stage the issuer CA bundle");
        fs::set_permissions(&bundle_path, fs::Permissions::from_mode(0o444))
            .expect("seal the issuer CA bundle");
        let text =
            fs::read_to_string(self.path("bundle/evidence.yaml")).expect("read staged bundle");
        let jwks_line = text
            .lines()
            .find(|line| line.starts_with("          uri: "))
            .expect("the bundle names a JWKS URI")
            .to_owned();
        self.replace(
            "bundle/evidence.yaml",
            &format!("{jwks_line}\n"),
            &format!("{jwks_line}\n        tlsTrustProfile: {profile}\n"),
        );
        self.replace(
            "runtime.yaml",
            "  trustProfiles: {}\n",
            &format!(
                "  trustProfiles:\n    {profile}: {{caBundleFile: {}}}\n",
                bundle_path.display()
            ),
        );
    }

    /// Place an audit file the service will find on start, owner-only as the
    /// writer requires. A case that is about a mode widens it afterwards.
    fn stage_torn_line_side_file(&self, contents: &str) {
        let path = self.path("audit.jsonl.torn");
        fs::write(&path, contents).expect("stage torn-line side file");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("set owner-only torn-line side file mode");
    }

    fn stage_audit_file(&self, contents: &str) {
        let path = self.path("audit.jsonl");
        fs::write(&path, contents).expect("stage audit file");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("set owner-only audit file mode");
    }

    /// Point the runtime's audit at `stdout` instead of the staged file.
    fn write_audit_to_stdout(&self) {
        self.replace(
            "runtime.yaml",
            &format!(
                "audit:\n  path: {}\n  retentionDays: 90\n",
                self.path("audit.jsonl").display()
            ),
            "audit:\n  destination: stdout\n",
        );
    }

    /// Overwrite the staged signing key with a different valid P-256 key.
    fn write_mismatched_signing_key(&self) {
        self.write_secret("signing-key", MISMATCHED_PRIVATE_JWK);
    }

    /// Start `serve` against the sealed deployment.
    fn serve(&self) -> Child {
        Command::new(env!("CARGO_BIN_EXE_evidence"))
            .arg("serve")
            .args(["--posture", "development"])
            .env_remove("REGISTRY_STACK_POSTURE")
            .arg("--runtime-config")
            .arg(self.path("runtime.yaml"))
            .env_remove("REGISTRY_EVIDENCE_RUNTIME")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("evidence service starts")
    }

    /// Start `serve` with both output streams drained into memory, so a test
    /// can read what the process wrote to each.
    fn serve_capturing(&self) -> CapturedService {
        let mut child = Command::new(env!("CARGO_BIN_EXE_evidence"))
            .arg("serve")
            .args(["--posture", "development"])
            .env_remove("REGISTRY_STACK_POSTURE")
            .arg("--runtime-config")
            .arg(self.path("runtime.yaml"))
            .env_remove("REGISTRY_EVIDENCE_RUNTIME")
            .env_remove("EVIDENCE_LOG")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("evidence service starts");
        let drain = |mut stream: Box<dyn std::io::Read + Send>| {
            std::thread::spawn(move || {
                let mut text = String::new();
                stream.read_to_string(&mut text).expect("output reads");
                text
            })
        };
        let stdout = drain(Box::new(child.stdout.take().expect("stdout")));
        let stderr = drain(Box::new(child.stderr.take().expect("stderr")));
        CapturedService {
            child,
            stdout,
            stderr,
        }
    }

    /// Run `check` against the sealed deployment, then restore write access so
    /// the temporary directory can be cleaned up.
    fn check(&self) -> Output {
        self.seal();
        let output = invoke(&self.path("runtime.yaml"), &["check"]);
        self.unseal();
        output
    }

    fn check_with_runtime_dependencies(&self) -> Output {
        self.seal();
        let output = invoke(
            &self.path("runtime.yaml"),
            &["check", "--require-runtime-dependencies"],
        );
        self.unseal();
        output
    }

    /// Run `bundle-check` against the sealed bundle directory alone, the same
    /// seam Evidencectl uses to validate a compiled project before it has a
    /// runtime document.
    fn bundle_check(&self) -> Output {
        self.seal();
        let output = invoke_bundle_check(&self.path("bundle"));
        self.unseal();
        output
    }

    /// Run the dependency proof without taking the audit writer lock, the form
    /// that checks a candidate beside the instance holding that lock.
    fn check_without_audit_lock(&self) -> Output {
        self.seal();
        let output = invoke(
            &self.path("runtime.yaml"),
            &[
                "check",
                "--require-runtime-dependencies",
                "--without-audit-lock",
            ],
        );
        self.unseal();
        output
    }

    /// Run the dependency proof and additionally require the configured audit
    /// file to resolve inside `root`, the path an operator declares persistent.
    fn check_with_audit_under(&self, root: &Path) -> Output {
        self.seal();
        let output = invoke(
            &self.path("runtime.yaml"),
            &[
                "check",
                "--require-runtime-dependencies",
                "--require-audit-under",
                &root.display().to_string(),
            ],
        );
        self.unseal();
        output
    }

    /// Evaluate the staged bundle's own fixture, with any extra arguments.
    fn evaluate(&self, arguments: &[&str]) -> Output {
        let mut invocation = vec!["evaluate", "--fixture", "fixtures/cases.yaml"];
        invocation.extend_from_slice(arguments);
        self.seal();
        let output = invoke(&self.path("runtime.yaml"), &invocation);
        self.unseal();
        output
    }

    fn seal(&self) {
        refresh_package_envelope(&self.path("bundle"));
        set_tree_mode(&self.path("bundle"), 0o555, 0o444);
        fs::set_permissions(self.path("runtime.yaml"), fs::Permissions::from_mode(0o444))
            .expect("seal runtime");
    }

    fn seal_and_pin(&self) {
        let bundle = self.path("bundle");
        refresh_package_envelope(&bundle);
        let verified = registry_platform_config::verify_package(
            &bundle,
            &registry_evidence::bundle::evidence_package_limits(),
            "evidencectl package",
        )
        .unwrap();
        let pin = format!("  root: {}", bundle.display());
        self.replace(
            "runtime.yaml",
            &pin,
            &format!("{pin}\n  expectedDigest: {}", verified.digest()),
        );
        self.seal();
    }

    fn unseal(&self) {
        set_tree_mode(&self.path("bundle"), 0o755, 0o644);
        fs::set_permissions(self.path("runtime.yaml"), fs::Permissions::from_mode(0o644))
            .expect("unseal runtime");
    }
}

fn refresh_package_envelope(root: &Path) {
    for reserved in [
        registry_platform_config::SUM_FILE,
        registry_platform_config::REVISION_FILE,
    ] {
        let path = root.join(reserved);
        if path.exists() {
            fs::remove_file(path).expect("prior package envelope is removed");
        }
    }
    registry_platform_config::write_sum_file(
        root,
        None,
        &registry_evidence::bundle::evidence_package_limits(),
        "evidencectl package",
    )
    .expect("package envelope is refreshed");
}

impl Drop for Deployment {
    fn drop(&mut self) {
        if self.path("bundle").is_dir() {
            set_tree_mode(&self.path("bundle"), 0o755, 0o644);
        }
    }
}

fn write_private_json(path: &Path, value: &Value) {
    fs::write(
        path,
        serde_json::to_vec(value).expect("local relying procedure draft serializes"),
    )
    .expect("write local relying procedure draft");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .expect("make local relying procedure draft owner-only");
}

fn invoke_local_relying_procedure(runtime: &Path, input: &Path, stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .arg("prepare-local-relying-procedure")
        .args(["--posture", "development"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--runtime-config")
        .arg(runtime)
        .arg("--input")
        .arg(input)
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("evidence binary starts");
    let mut child_stdin = child.stdin.take().expect("command stdin is piped");
    child_stdin
        .write_all(stdin)
        .expect("write deliberately irrelevant stdin");
    drop(child_stdin);
    child.wait_with_output().expect("evidence command exits")
}

#[test]
fn the_removed_runtime_inputs_are_refused_with_their_replacement_named() {
    let flag = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["check", "--runtime", "/etc/registry-evidence/runtime.yaml"])
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .output()
        .expect("evidence binary starts");
    assert_eq!(
        flag.status.code(),
        Some(2),
        "the removed flag is a usage error"
    );
    assert_eq!(
        std::str::from_utf8(&flag.stderr).expect("stderr is UTF-8"),
        "evidence: --runtime is no longer accepted; pass --runtime-config FILE\n"
    );
    assert!(flag.stdout.is_empty(), "the refusal wrote to stdout");

    let environment = Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args([
            "check",
            "--runtime-config",
            "/etc/registry-evidence/runtime.yaml",
        ])
        .env(
            "REGISTRY_EVIDENCE_RUNTIME",
            "/etc/registry-evidence/runtime.yaml",
        )
        .output()
        .expect("evidence binary starts");
    assert_eq!(
        environment.status.code(),
        Some(2),
        "the removed environment variable is a usage error"
    );
    assert_eq!(
        std::str::from_utf8(&environment.stderr).expect("stderr is UTF-8"),
        "evidence: REGISTRY_EVIDENCE_RUNTIME is no longer read; unset it and pass --runtime-config FILE\n"
    );
}

/// Run one runtime subcommand, `arguments[0]`, against `runtime`.
// Several CLI tests assert the exact text of a separate diagnostic. The
// posture-specific tests assert the local warning and its source directly.
fn legacy_diagnostics(stderr: &[u8]) -> String {
    let stderr = std::str::from_utf8(stderr).expect("stderr is UTF-8");
    let mut lines = stderr.lines();
    let mut result = String::new();
    let mut count = 0;
    while let Some(line) = lines.next() {
        if line.starts_with("Explicit production setting platform.posture.") {
            assert!(line.contains(" at ") && line.ends_with('.'), "{line}");
            continue;
        }
        if line.starts_with("warning[evidence.posture.local-assurance] ") {
            assert!(lines.next().unwrap().contains("production refuses it"));
            assert!(lines.next().unwrap().starts_with("  next: "));
            count += 1;
            continue;
        }
        if count > 0 {
            if let Some((error_count, warnings)) = line.split_once(", ") {
                if let Some((warnings_count, files)) = warnings.split_once(" in ") {
                    if let Some(actual) = warnings_count
                        .split_whitespace()
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                    {
                        let remaining = actual - count;
                        let label = if remaining == 1 {
                            "warning"
                        } else {
                            "warnings"
                        };
                        result
                            .push_str(&format!("{error_count}, {remaining} {label} in {files}\n"));
                        continue;
                    }
                }
            }
        }
        result.push_str(line);
        result.push('\n');
    }
    result
}

fn fixture_posture(bundle_config: &Path) -> &'static str {
    if fs::read_to_string(bundle_config).is_ok_and(|text| {
        text.contains("assuranceProfile: local")
            || text.contains("assuranceProfile: 'local'")
            || text.contains("assuranceProfile: \"local\"")
    }) {
        "development"
    } else {
        "production"
    }
}

fn invoke(runtime: &Path, arguments: &[&str]) -> Output {
    let posture = fixture_posture(&runtime.with_file_name("bundle/evidence.yaml"));
    invoke_with_posture(runtime, arguments, posture)
}

fn invoke_with_posture(runtime: &Path, arguments: &[&str], posture: &str) -> Output {
    let (command, rest) = arguments.split_first().expect("a subcommand is named");
    Command::new(env!("CARGO_BIN_EXE_evidence"))
        .arg(command)
        .args(["--posture", posture])
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--runtime-config")
        .arg(runtime)
        .args(rest)
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .output()
        .expect("evidence binary starts")
}

/// Run `bundle-check` against a bundle directory, with no runtime document at
/// all: the subcommand takes no runtime configuration.
fn invoke_bundle_check(bundle: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evidence"))
        .arg("bundle-check")
        .args(["--posture", fixture_posture(&bundle.join("evidence.yaml"))])
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--bundle")
        .arg(bundle)
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .output()
        .expect("evidence binary starts")
}

fn invoke_bundle_check_with_runtime(bundle: &Path, runtime: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evidence"))
        .arg("bundle-check")
        .args(["--posture", fixture_posture(&bundle.join("evidence.yaml"))])
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--bundle")
        .arg(bundle)
        .arg("--runtime-config")
        .arg(runtime)
        .arg("--json")
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .output()
        .expect("evidence binary starts")
}

fn assert_success(output: &Output, prefix: &str, suffix: &str) {
    assert!(output.status.success(), "evidence command failed");
    let stderr = legacy_diagnostics(&output.stderr);
    assert!(
        stderr.is_empty() || is_clean_check_summary(&stderr),
        "evidence command wrote diagnostics: {stderr}"
    );
    let stdout = std::str::from_utf8(&output.stdout).expect("stdout is UTF-8");
    assert!(
        stdout.starts_with(prefix) && stdout.ends_with(suffix),
        "evidence command output shape changed"
    );
}

/// `check` ends its human report with one summary line even when it found
/// nothing to report.
fn is_clean_check_summary(stderr: &str) -> bool {
    stderr
        .strip_prefix("0 errors, 0 warnings in ")
        .and_then(|rest| rest.strip_suffix(" files\n"))
        .is_some_and(|count| count.parse::<usize>().is_ok())
}

/// Assert that a refused `check` exited `exit`, wrote nothing to stdout, and
/// reported exactly one error: `code` on its position line, then `message`, a
/// `next:` action, and the summary line.
fn assert_one_check_error(output: &Output, exit: i32, code: &str, message: &str) {
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "check exit code: {stderr}"
    );
    assert!(output.stdout.is_empty(), "a refused check wrote output");
    let lines = stderr.lines().collect::<Vec<_>>();
    assert_eq!(lines.len(), 4, "check reported one error: {stderr}");
    assert!(
        lines[0].starts_with(&format!("error[{code}] ")),
        "check reported {code}: {stderr}"
    );
    assert_eq!(lines[1], format!("  {message}"), "check message: {stderr}");
    assert!(lines[2].starts_with("  next: "), "check action: {stderr}");
    assert!(
        lines[3].starts_with("1 error, 0 warnings in "),
        "check summary: {stderr}"
    );
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create staged directory");
    for entry in fs::read_dir(source).expect("read source tree") {
        let entry = entry.expect("source entry");
        let target = destination.join(entry.file_name());
        if entry.file_type().expect("source entry type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy staged artifact");
        }
    }
}

fn mutate_yaml_file(path: &Path, mutate: impl FnOnce(&mut Value)) {
    let mut document: Value =
        serde_norway::from_str(&fs::read_to_string(path).expect("read staged YAML artifact"))
            .expect("parse staged YAML artifact");
    mutate(&mut document);
    fs::write(
        path,
        serde_norway::to_string(&document).expect("serialize staged YAML artifact"),
    )
    .expect("write staged YAML artifact");
}

fn mutate_json_file(path: &Path, mutate: impl FnOnce(&mut Value)) {
    let mut document: Value =
        serde_json::from_slice(&fs::read(path).expect("read staged JSON artifact"))
            .expect("parse staged JSON artifact");
    mutate(&mut document);
    fs::write(
        path,
        serde_json::to_vec_pretty(&document).expect("serialize staged JSON artifact"),
    )
    .expect("write staged JSON artifact");
}

fn fixture_case_mut<'a>(fixture: &'a mut Value, id: &str) -> &'a mut Value {
    fixture["cases"]
        .as_array_mut()
        .expect("the fixture carries cases")
        .iter_mut()
        .find(|case| case["id"].as_str() == Some(id))
        .unwrap_or_else(|| panic!("the fixture carries case {id:?}"))
}

fn source_pack_binding(bundle: &Path, source_id: &str) -> (String, String) {
    let document: Value = serde_norway::from_slice(
        &fs::read(bundle.join("evidence.yaml")).expect("read staged Evidence bundle"),
    )
    .expect("parse staged Evidence bundle");
    let pack = document["sources"][source_id]["pack"]
        .as_object()
        .unwrap_or_else(|| panic!("the staged source {source_id:?} carries a pack binding"));
    let id = pack["id"]
        .as_str()
        .expect("the staged source pack carries an id")
        .to_owned();
    let prefix = pack["artifactPrefix"]
        .as_str()
        .expect("the staged source pack carries an artifact prefix")
        .to_owned();
    (id, prefix)
}

fn source_pack_root(bundle: &Path, source_id: &str) -> PathBuf {
    bundle.join(source_pack_binding(bundle, source_id).1)
}

/// Replace one captured pack artifact and move the complete closure under the
/// digest-derived prefix the Source binding pins.
fn repin_source_pack_artifact(bundle: &Path, source_id: &str, artifact: &str, contents: &[u8]) {
    let old_root = source_pack_root(bundle, source_id);
    let artifact_path = old_root.join(artifact);
    assert!(artifact_path.is_file(), "the captured pack owns {artifact}");
    fs::write(&artifact_path, contents).expect("write staged source pack artifact");

    let pack_path = old_root.join("pack.yaml");
    let mut pack: Value =
        serde_norway::from_slice(&fs::read(&pack_path).expect("read staged source pack document"))
            .expect("parse staged source pack document");
    let artifact_digest = registry_platform_config::sha256_uri(contents);
    assert_eq!(
        update_pack_artifact_digest(&mut pack, artifact, &artifact_digest),
        1,
        "the source pack pins the staged artifact exactly once"
    );
    repin_source_pack(bundle, source_id, &pack);
}

fn repin_source_pack(bundle: &Path, source_id: &str, pack: &Value) {
    let (pack_id, old_prefix) = source_pack_binding(bundle, source_id);
    let old_root = bundle.join(&old_prefix);
    let pack_path = old_root.join("pack.yaml");
    let pack_bytes = serde_json::to_vec_pretty(pack).expect("serialize staged source pack");
    fs::write(&pack_path, &pack_bytes).expect("write staged source pack document");

    let pack_digest = registry_platform_config::sha256_uri(&pack_bytes);
    let digest = pack_digest
        .strip_prefix("sha256:")
        .expect("a source pack digest is a SHA-256 URI");
    let new_prefix = format!("adapter-packs/{pack_id}/{digest}");
    assert_ne!(new_prefix, old_prefix, "the pack edit changes its digest");
    let new_root = bundle.join(&new_prefix);
    fs::rename(&old_root, &new_root).expect("move the repinned source pack closure");

    let configuration = bundle.join("evidence.yaml");
    let mut document: Value =
        serde_norway::from_slice(&fs::read(&configuration).expect("read staged Evidence bundle"))
            .expect("parse staged Evidence bundle");
    // Sources that share the moved closure follow it.
    for source in document["sources"]
        .as_object_mut()
        .expect("the staged bundle carries sources")
        .values_mut()
        .filter(|source| source["pack"]["artifactPrefix"] == json!(old_prefix))
    {
        source["pack"]["digest"] = json!(pack_digest);
        source["pack"]["artifactPrefix"] = json!(new_prefix);
    }
    fs::write(
        &configuration,
        serde_norway::to_string(&document).expect("serialize staged Evidence bundle"),
    )
    .expect("write staged Evidence bundle");
}

fn update_pack_artifact_digest(document: &mut Value, artifact: &str, digest: &str) -> usize {
    match document {
        Value::Object(object) => {
            let pinned = object.get("path").and_then(Value::as_str) == Some(artifact)
                && object.get("digest").is_some_and(Value::is_string);
            if pinned {
                object.insert("digest".to_owned(), json!(digest));
            }
            usize::from(pinned)
                + object
                    .values_mut()
                    .map(|value| update_pack_artifact_digest(value, artifact, digest))
                    .sum::<usize>()
        }
        Value::Array(items) => items
            .iter_mut()
            .map(|value| update_pack_artifact_digest(value, artifact, digest))
            .sum(),
        _ => 0,
    }
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set staged mode");
}

fn set_tree_mode(path: &Path, directory_mode: u32, file_mode: u32) {
    let metadata = fs::symlink_metadata(path).expect("staged path metadata");
    if metadata.is_dir() {
        for entry in fs::read_dir(path).expect("read staged tree") {
            set_tree_mode(
                &entry.expect("staged entry").path(),
                directory_mode,
                file_mode,
            );
        }
        fs::set_permissions(path, fs::Permissions::from_mode(directory_mode))
            .expect("set staged directory mode");
    } else {
        fs::set_permissions(path, fs::Permissions::from_mode(file_mode))
            .expect("set staged file mode");
    }
}

#[test]
fn bundle_check_json_retains_fixture_unknown_duplicate_and_bounded_diagnostics() {
    let header = "apiVersion: id.registrystack.org/formats/evidence/fixture/v1alpha1\nkind: EvidenceFixture\nsyntheticOnly: true\ncases:\n  - id: positive\n";
    for (text, code, path) in [
        (
            format!("{header}unknownControl: {CANARY}\n"),
            "config.unknown-key",
            "/unknownControl",
        ),
        (
            format!("{header}common: null\n"),
            "config.null-value",
            "/common",
        ),
        (
            format!("{header}common: {{observedAt: null}}\n"),
            "config.null-value",
            "/common/observedAt",
        ),
        (
            format!("{header}  - id: positive\n"),
            "config.duplicate-id",
            "/cases/1/id",
        ),
        (
            format!(
                "{header}{}",
                (0..105)
                    .map(|index| format!("unknown-{index}: {CANARY}\n"))
                    .collect::<String>()
            ),
            "config.too-many-problems",
            "",
        ),
    ] {
        let deployment = Deployment::stage("adult-status");
        deployment.write("bundle/fixtures/cases.yaml", &text);
        deployment.seal();
        let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
            .args(["bundle-check", "--posture", "development", "--bundle"])
            .env_remove("REGISTRY_STACK_POSTURE")
            .arg(deployment.path("bundle"))
            .arg("--json")
            .env_remove("REGISTRY_EVIDENCE_RUNTIME")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "native JSON refusal missing: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        assert_eq!(report["kind"], "EvidenceCtlReport");
        assert_eq!(report["ok"], false);
        let diagnostics = report["diagnostics"].as_array().unwrap();
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic["code"] == code && diagnostic["path"] == path)
            .unwrap_or_else(|| panic!("missing {code} at {path}: {diagnostics:?}"));
        assert_eq!(diagnostic["artifact"], "EvidenceFixture");
        if code != "config.too-many-problems" {
            assert!(diagnostic["source"]["line"].is_number());
        }
        assert!(!String::from_utf8_lossy(&output.stdout).contains(CANARY));
        if code == "config.duplicate-id" {
            assert_eq!(diagnostic["related"][0]["path"], "/cases/0/id");
            assert_eq!(diagnostic["related"][0]["line"], 5);
        }
        if code == "config.too-many-problems" {
            assert_eq!(
                diagnostics
                    .iter()
                    .filter(|item| item["severity"] == "error")
                    .count(),
                101
            );
            assert!(diagnostics
                .iter()
                .any(|item| item["code"] == "evidence.posture.local-assurance"
                    && item["severity"] == "warning"));
        }
    }
}

/// An author who re-records a source and breaks `expectedFacts` in several
/// cases sees every failing case in one run, each with the fact names that
/// differ, are unknown or are missing, and the outcome a non-matching route
/// gave. Fact names come from the governed facts schema; no value is printed.
#[test]
fn coequal_expected_facts_failures_name_the_keys_and_report_every_failing_case() {
    const WRONG_VALUE: &str = "1901-02-03";
    let deployment = Deployment::stage("adult-status");
    let path = deployment.path("bundle/fixtures/cases.yaml");
    let document = registry_platform_yaml::Reader::new("fixture")
        .scan(&fs::read(&path).unwrap())
        .unwrap()
        .unwrap();
    let mut fixture = document.to_json_value();
    for (id, expected_facts) in [
        ("positive", json!({"date_of_birth": WRONG_VALUE})),
        (
            "boundary-before",
            json!({"date_of_birth": "2000-01-01", "unknown_key": "x"}),
        ),
        ("boundary-on", json!({})),
        ("no-match", json!({"date_of_birth": WRONG_VALUE})),
    ] {
        let case = fixture["cases"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|case| case["id"] == json!(id))
            .unwrap_or_else(|| panic!("the fixture carries case {id}"));
        case["expectedFacts"] = expected_facts;
    }
    deployment.write(
        "bundle/fixtures/cases.yaml",
        &serde_norway::to_string(&fixture).unwrap(),
    );

    let output = deployment.evaluate(&[]);
    assert!(!output.status.success(), "the wrong expectations passed");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for expected in [
        "case positive: fixture expected facts did not match actual pack facts",
        "facts that differ: [\"date_of_birth\"]",
        "case boundary-before: fixture expected facts do not match the source schema",
        "facts the source schema does not declare: [\"unknown_key\"]",
        "case boundary-on: fixture expected facts do not match the source schema",
        "facts the source schema requires but the case omits: [\"date_of_birth\"]",
        "case no-match: fixture expected facts require the pack route to match",
        "the pack route answered no-match",
    ] {
        assert!(
            stderr.contains(expected),
            "missing {expected:?} in:\n{stderr}"
        );
    }
    assert!(
        !stderr.contains(WRONG_VALUE),
        "a fact value leaked:\n{stderr}"
    );
}

#[test]
fn coequal_fixture_selector_overrides_reach_existing_authorization() {
    let deployment = Deployment::stage("adult-status");
    let path = deployment.path("bundle/fixtures/cases.yaml");
    let document = registry_platform_yaml::Reader::new("fixture")
        .scan(&fs::read(&path).unwrap())
        .unwrap()
        .unwrap();
    let mut fixture = document.to_json_value();
    let valid_values = fixture["common"]["selectors"]["subject"]["values"].clone();
    fixture["common"]["selectors"]["subject"]["values"]["given_name"] = json!(true);
    fixture["cases"][0]["selectorOverrides"] = json!({"subject":{"values":valid_values}});
    deployment.write(
        "bundle/fixtures/cases.yaml",
        &serde_norway::to_string(&fixture).unwrap(),
    );
    let accepted = deployment.evaluate(&["--case", "positive"]);
    assert!(
        accepted.status.success(),
        "{}",
        String::from_utf8_lossy(&accepted.stderr)
    );
    fixture["cases"][0]
        .as_object_mut()
        .unwrap()
        .remove("selectorOverrides");
    deployment.write(
        "bundle/fixtures/cases.yaml",
        &serde_norway::to_string(&fixture).unwrap(),
    );
    let refused = deployment.evaluate(&["--case", "positive"]);
    assert!(
        !refused.status.success(),
        "the invalid common selector was accepted without its override"
    );
}

#[test]
fn standalone_check_reports_explicit_settings_when_accepted_and_refused() {
    let deployment = Deployment::stage("all-definitions");
    let bundle_path = deployment.path("bundle/evidence.yaml");
    let authored = fs::read_to_string(&bundle_path).unwrap();
    let updated = authored.replace("accessTokenType: at+jwt", "accessTokenType: JWT");
    assert_ne!(authored, updated);
    fs::write(&bundle_path, updated).unwrap();
    refresh_package_envelope(&deployment.path("bundle"));
    let runtime = deployment.path("runtime.yaml");
    for (posture, expected_status) in [("development", 0), ("production", 1)] {
        let output = Command::new(env!("CARGO_BIN_EXE_evidence"))
            .args([
                "check",
                "--format",
                "json",
                "--posture",
                posture,
                "--runtime-config",
            ])
            .arg(&runtime)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(expected_status), "{:?}", output);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["posture"]["value"], posture);
        assert!(report["explicitProductionSettings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|setting| {
                setting["code"] == "platform.posture.jwt-access-token"
                    && setting["pointer"] == "/authentication/oidc/issuers/primary/accessTokenType"
            }));
    }
    let invalid = fs::read_to_string(&bundle_path).unwrap().replace(
        "secretRef: secret:file/subject-binding-key",
        "secretRef: secret:file/audit-hash-key",
    );
    assert!(invalid.contains("secretRef: secret:file/audit-hash-key"));
    fs::write(&bundle_path, invalid).unwrap();
    refresh_package_envelope(&deployment.path("bundle"));
    let output = invoke(&runtime, &["check", "--format", "json"]);
    assert_eq!(output.status.code(), Some(1));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(report["explicitProductionSettings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|setting| { setting["code"] == "platform.posture.jwt-access-token" }));

    let human = invoke(&runtime, &["check", "--format", "human"]);
    assert_eq!(human.status.code(), Some(1));
    let human_stderr = String::from_utf8(human.stderr).unwrap();
    assert!(
        human_stderr.contains(
            "Explicit production setting platform.posture.jwt-access-token at /authentication/oidc/issuers/primary/accessTokenType."
        ),
        "{human_stderr}"
    );

    let missing = deployment.path("missing/runtime.yaml");
    let unavailable = invoke(&missing, &["check", "--format", "json"]);
    assert_eq!(unavailable.status.code(), Some(3));
    let unavailable_report: Value = serde_json::from_slice(&unavailable.stdout).unwrap();
    assert!(
        unavailable_report
            .get("explicitProductionSettings")
            .is_none(),
        "operational failure must omit explicitProductionSettings: {unavailable_report}"
    );
}

/// The adult-status deployment without its publication block and discovery
/// description, which is a projection of the bundle these tests edit.
fn stage_adult_status_without_discovery() -> Deployment {
    let deployment = Deployment::stage("adult-status");
    deployment.replace(
        "bundle/evidence.yaml",
        "publication:\n  serviceId: urn:example:fixture:service:evidence\n  title: Synthetic Evidence service\n  description: Synthetic minimum-disclosure assertions for acceptance testing\n  endpointUrl: https://evidence.example.invalid\n  jurisdictions:\n    - urn:example:jurisdiction:acceptance\n",
        "",
    );
    deployment.remove("bundle/catalog.jsonld");
    deployment
}

/// Declare `credentialStatus` on the adult-status requirement, offering the
/// SD-JWT VC representation it requires.
fn declare_credential_status(deployment: &Deployment) {
    deployment.replace(
        "bundle/evidence.yaml",
        "responseFormats:\n  - signed-jws\n",
        "responseFormats:\n  - signed-jws\n  - sd-jwt-vc\n",
    );
    deployment.replace(
        "bundle/evidence.yaml",
        "    validitySeconds: 300\n",
        "    validitySeconds: 300\n    representations:\n      - sd-jwt-vc\n    credentialStatus: {}\n",
    );
}

/// A deployment with a `credentialStatus` runtime block whose two status keys
/// are staged as distinct 32-byte secrets.
fn stage_credential_status_deployment() -> Deployment {
    let deployment = stage_adult_status_without_discovery();
    deployment.stage_acceptance_secrets();
    deployment.replace(
        "bundle/evidence.yaml",
        "providerId: urn:example:fixture:provider:evidence",
        "providerId: https://evidence.invalid",
    );
    deployment.append(
        "runtime.yaml",
        "credentialStatus:
  database:
    runtimeUrlRef: secret:file/status-runtime-url
    migrationUrlRef: secret:file/status-migration-url
  pseudonymKeys:
    current:
      version: 1
      keyRef: secret:file/status-pseudonym-key
  holderDigestKeys:
    current:
      version: 1
      keyRef: secret:file/status-holder-digest-key
",
    );
    deployment.write_secret(
        "status-pseudonym-key",
        "status-pseudonym-key-32-bytes-minimum-value",
    );
    deployment.write_secret(
        "status-holder-digest-key",
        "status-holder-digest-key-32-bytes-minimum-value",
    );
    deployment
}

#[test]
fn startup_refuses_a_status_key_equal_to_the_audit_key_naming_the_member_and_rule() {
    let deployment = stage_credential_status_deployment();
    deployment.write_secret(
        "status-holder-digest-key",
        "audit-hash-secret-32-bytes-minimum-value",
    );
    let output = deployment.check_with_runtime_dependencies();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("/credentialStatus/holderDigestKeys"),
        "{stderr}"
    );
    assert!(
        stderr.contains("a holder-key digest key equals the audit pseudonymization key"),
        "{stderr}"
    );
    assert!(!stderr.contains("audit-hash-secret"), "{stderr}");
}

#[test]
fn startup_refuses_a_short_status_key_naming_its_reference() {
    let deployment = stage_credential_status_deployment();
    deployment.write_secret("status-pseudonym-key", "short");
    let output = deployment.check_with_runtime_dependencies();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("/credentialStatus/pseudonymKeys/current/keyRef"),
        "{stderr}"
    );
    assert!(
        stderr.contains("a status key must hold at least 32 bytes"),
        "{stderr}"
    );
}

/// A requirement declaring `credentialStatus` beside the runtime block passes
/// the offline check, and startup goes on to open the status database rather
/// than refusing the deployment. With that database unreachable the runtime
/// dependency check reports it unavailable, naming no connection value.
#[test]
fn a_requirement_declaring_credential_status_starts_against_its_status_database() {
    let deployment = stage_credential_status_deployment();
    declare_credential_status(&deployment);
    assert_success(
        &deployment.check(),
        "Evidence package ",
        " passed check (1 requirements)\n",
    );
    for member in ["status-runtime-url", "status-migration-url"] {
        deployment.write_secret(member, "postgresql://evidence@127.0.0.1:1/evidence");
    }
    let output = deployment.check_with_runtime_dependencies();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("the credential status database is unavailable"),
        "{stderr}"
    );
    assert!(!stderr.contains("issuing is not available"), "{stderr}");
    assert!(!stderr.contains("127.0.0.1"), "{stderr}");
}

/// `serve` refused for want of a status key keeps its class line and adds
/// the code, the member and the fix, and exits 1.
#[test]
fn serve_names_a_missing_status_key_with_its_member_and_fix() {
    let deployment = stage_credential_status_deployment();
    declare_credential_status(&deployment);
    deployment.remove("secrets/status-pseudonym-key");
    deployment.seal();
    let output = invoke(&deployment.path("runtime.yaml"), &["serve"]);
    deployment.unseal();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("evidence: runtime credential status initialization failed"),
        "{stderr}"
    );
    assert!(
        stderr.contains("evidence.deployment.invalid-input"),
        "{stderr}"
    );
    assert!(
        stderr.contains("/credentialStatus/pseudonymKeys/current/keyRef"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Provision the secret the credentialStatus member's reference names"),
        "{stderr}"
    );
}

/// `serve` refused for an unreachable status database keeps its class line,
/// adds `evidence.deployment.credential-status-unavailable` with the fix, and
/// exits 3 as `check` does.
#[test]
fn serve_names_an_unreachable_status_database_and_exits_3() {
    let deployment = stage_credential_status_deployment();
    declare_credential_status(&deployment);
    for member in ["status-runtime-url", "status-migration-url"] {
        deployment.write_secret(member, "postgresql://evidence@127.0.0.1:1/evidence");
    }
    deployment.seal();
    let output = invoke(&deployment.path("runtime.yaml"), &["serve"]);
    deployment.unseal();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(
        stderr.contains("evidence: the credential status database is unavailable"),
        "{stderr}"
    );
    assert!(
        stderr.contains("evidence.deployment.credential-status-unavailable"),
        "{stderr}"
    );
    assert!(
        stderr.contains("Point credentialStatus.database at a PostgreSQL"),
        "{stderr}"
    );
    assert!(!stderr.contains("127.0.0.1"), "{stderr}");
}

#[test]
fn a_status_block_with_no_declaring_requirement_loads_and_is_otherwise_ignored() {
    let deployment = stage_credential_status_deployment();
    // The database URL secrets are never staged: nothing reads them, and no
    // connection is opened.
    assert_success(
        &deployment.check(),
        "Evidence package ",
        " passed check (1 requirements)\n",
    );
    let output = deployment.check_with_runtime_dependencies();
    let stderr = legacy_diagnostics(&output.stderr);
    assert!(!stderr.contains("credentialStatus"), "{stderr}");
    assert!(!stderr.contains("credential status"), "{stderr}");
    assert!(!stderr.contains("bundle"), "{stderr}");
}

#[test]
fn a_requirement_declaring_credential_status_needs_the_runtime_block() {
    let deployment = stage_adult_status_without_discovery();
    declare_credential_status(&deployment);
    let output = deployment.check();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("evidence.runtime.credential-status-unbound"),
        "{stderr}"
    );
    assert!(stderr.contains("requirements/adult-status"), "{stderr}");
}

/// Declare `credentialStatus` with a source-change mapping from
/// `https://registry.example.org` on the adult-status requirement.
fn declare_source_changes(deployment: &Deployment) {
    declare_credential_status(deployment);
    deployment.replace(
        "bundle/evidence.yaml",
        "    credentialStatus: {}\n",
        "    credentialStatus:
      sourceChanges:
        publisher: https://registry.example.org
        mappingVersion: 1
        recordType: person
        fields:
          given_name: givenName
          family_name: familyName
          birth_date: birthDate
        statusField: status
        statusValues:
          withdrawn: revoked
",
    );
}

/// A listed operator client must be one an issuer declares human: a client
/// no issuer declares, or one declared a service, is refused at the entry
/// that lists it, and declaring it human passes.
#[test]
fn an_operator_client_must_be_declared_human() {
    let deployment = stage_credential_status_deployment();
    declare_credential_status(&deployment);
    deployment.append(
        "runtime.yaml",
        "  operatorClients:
    - status-operator-console
",
    );
    let output = deployment.check();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("evidence.runtime.status-operator-not-human"),
        "{stderr}"
    );
    assert!(
        stderr.contains("/credentialStatus/operatorClients/0"),
        "{stderr}"
    );

    deployment.replace(
        "bundle/evidence.yaml",
        "        allowedClients: unrestricted\n",
        "        allowedClients: unrestricted\n        clientActorKinds:\n          status-operator-console: service\n",
    );
    let output = deployment.check();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("evidence.runtime.status-operator-not-human"),
        "{stderr}"
    );

    deployment.replace(
        "bundle/evidence.yaml",
        "          status-operator-console: service\n",
        "          status-operator-console: human\n",
    );
    assert_success(
        &deployment.check(),
        "Evidence package ",
        " passed check (1 requirements)\n",
    );
}

#[test]
fn source_changes_need_a_hook_source_for_their_publisher() {
    let deployment = stage_credential_status_deployment();
    declare_source_changes(&deployment);
    let output = deployment.check();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("evidence.runtime.credential-status-hook-source-unbound"),
        "{stderr}"
    );
    assert!(stderr.contains("requirements/adult-status"), "{stderr}");
    assert!(stderr.contains("/credentialStatus/hookSources"), "{stderr}");

    deployment.append(
        "runtime.yaml",
        "  hookSources:
    - publisher: https://registry.example.org
      hmacSha256KeyRef: secret:file/status-hook-key
",
    );
    deployment.write_secret("status-hook-key", "status-hook-key-32-bytes-minimum-value!");
    assert_success(
        &deployment.check(),
        "Evidence package ",
        " passed check (1 requirements)\n",
    );
}

#[test]
fn startup_refuses_a_short_hook_key_naming_its_reference() {
    let deployment = stage_credential_status_deployment();
    declare_source_changes(&deployment);
    deployment.append(
        "runtime.yaml",
        "  hookSources:
    - publisher: https://registry.example.org
      hmacSha256KeyRef: secret:file/status-hook-key
",
    );
    deployment.write_secret("status-hook-key", "canary-hook-key");
    let output = deployment.check_with_runtime_dependencies();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("/credentialStatus/hookSources/0/hmacSha256KeyRef"),
        "{stderr}"
    );
    assert!(!stderr.contains("canary-hook-key"), "{stderr}");
}

#[test]
fn startup_refuses_a_ring_holding_one_key_under_two_versions() {
    let deployment = stage_credential_status_deployment();
    deployment.replace(
        "runtime.yaml",
        "  pseudonymKeys:\n    current:\n      version: 1\n",
        "  pseudonymKeys:\n    retained:\n      - version: 1\n        keyRef: secret:file/status-pseudonym-key-copy\n    current:\n      version: 2\n",
    );
    deployment.write_secret(
        "status-pseudonym-key-copy",
        "status-pseudonym-key-32-bytes-minimum-value",
    );
    let output = deployment.check_with_runtime_dependencies();
    let stderr = legacy_diagnostics(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("/credentialStatus/pseudonymKeys"),
        "{stderr}"
    );
    assert!(
        stderr.contains("a status key ring holds the same key material under two versions"),
        "{stderr}"
    );
}

/// Run one `evidence credential-status` subcommand against `runtime`.
fn invoke_credential_status(runtime: &Path, subcommand: &str, arguments: &[&str]) -> Output {
    let posture = fixture_posture(&runtime.with_file_name("bundle/evidence.yaml"));
    Command::new(env!("CARGO_BIN_EXE_evidence"))
        .args(["credential-status", subcommand, "--posture", posture])
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--runtime-config")
        .arg(runtime)
        .args(arguments)
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .output()
        .expect("evidence binary starts")
}

#[test]
fn each_credential_status_change_refuses_without_an_operator_and_a_case_reference() {
    // The refusals come before the runtime file is read, so the file need
    // not exist and no database is touched.
    let runtime = Path::new("/nonexistent/runtime.yaml");
    let entry = "AAAAAAAAAAAAAAAAAAAAAA/7";
    for verb in ["suspend", "revoke", "reinstate"] {
        let output = invoke_credential_status(
            runtime,
            verb,
            &[
                "--entry",
                entry,
                "--case-reference",
                "CASE-1",
                "--reason",
                "lost-device",
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{verb}: {stderr}");
        assert_eq!(
            stderr,
            format!("evidence: {verb} requires --operator-reference\n")
        );

        let output = invoke_credential_status(
            runtime,
            verb,
            &[
                "--entry",
                entry,
                "--operator-reference",
                "OPS-1042",
                "--reason",
                "lost-device",
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{verb}: {stderr}");
        assert_eq!(
            stderr,
            format!("evidence: {verb} requires --case-reference\n")
        );

        let output = invoke_credential_status(
            runtime,
            verb,
            &[
                "--entry",
                entry,
                "--operator-reference",
                "ops ticket 1042",
                "--case-reference",
                "CASE-1",
                "--reason",
                "lost-device",
            ],
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{verb}: {stderr}");
        assert_eq!(
            stderr,
            format!(
                "evidence: {}\n",
                registry_evidence::status::OPERATOR_REFERENCE_GRAMMAR_MESSAGE
            )
        );
        assert!(!stderr.contains("ops ticket"), "{stderr}");
    }
    for (arguments, message) in [
        (
            vec!["--entry", entry, "--case-reference", "", "--reason", "lost-device"],
            "--case-reference must be 1 to 256 bytes with no control characters",
        ),
        (
            vec!["--entry", entry, "--case-reference", "CASE-1", "--reason", "Lost Device"],
            "--reason must be a lower-case letter, then up to 63 lower-case letters, digits or hyphens",
        ),
        (
            vec!["--entry", "not-an-entry", "--case-reference", "CASE-1", "--reason", "lost-device"],
            "an entry is <list-id>/<index>",
        ),
    ] {
        let mut full = vec!["--operator-reference", "OPS-1042"];
        full.extend(arguments);
        let output = invoke_credential_status(runtime, "suspend", &full);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{stderr}");
        assert!(stderr.contains(message), "{stderr}");
    }
}

#[test]
fn each_run_decision_refuses_without_an_operator_and_a_case_reference() {
    // The refusals come before the runtime file is read, so the file need
    // not exist and no database is touched.
    let runtime = Path::new("/nonexistent/runtime.yaml");
    let run = format!("sha256:{}", "a".repeat(64));
    for verb in ["confirm-revoked-run", "reinstate-run"] {
        for (arguments, message) in [
            (
                vec![
                    "--run",
                    run.as_str(),
                    "--case-reference",
                    "CASE-1",
                    "--reason",
                    "reviewed",
                ],
                format!("evidence: {verb} requires --operator-reference\n"),
            ),
            (
                vec![
                    "--run",
                    run.as_str(),
                    "--operator-reference",
                    "OPS-1042",
                    "--reason",
                    "reviewed",
                ],
                format!("evidence: {verb} requires --case-reference\n"),
            ),
            (
                vec![
                    "--run",
                    "a-run",
                    "--operator-reference",
                    "OPS-1042",
                    "--case-reference",
                    "CASE-1",
                    "--reason",
                    "reviewed",
                ],
                "evidence: --run must be sha256: and 64 lower-case hex\n".to_owned(),
            ),
        ] {
            let output = invoke_credential_status(runtime, verb, &arguments);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{verb}: {stderr}");
            assert_eq!(stderr, message);
        }
    }
}

#[test]
fn a_reconcile_command_removes_its_extract_on_every_early_exit() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = Path::new("/nonexistent/runtime.yaml");
    for (arguments, code, message) in [
        (
            vec!["--accept-guard", "0"],
            2,
            "evidence: --accept-guard must be a whole number of entries, 1 or more\n",
        ),
        (
            vec![
                "--accept-guard",
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ],
            2,
            "evidence: --accept-guard must be a whole number of entries, 1 or more\n",
        ),
        (
            vec![],
            3,
            "evidence: runtime configuration is unavailable\n",
        ),
    ] {
        let extract = directory.path().join("extract.jsonl");
        fs::write(&extract, "{\"kind\":\"header\"}\n").unwrap();
        let mut full = vec![
            "--requirement",
            "practice-permit",
            "--extract",
            extract.to_str().unwrap(),
        ];
        full.extend(arguments);
        let output = invoke_credential_status(runtime, "reconcile", &full);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(code), "{stderr}");
        assert_eq!(stderr, message);
        assert!(!extract.exists(), "the extract outlived the command");
    }
}

#[test]
fn a_list_identifier_may_begin_with_a_hyphen() {
    // List identifiers are base64url, so one in four begins with `-`; the
    // flag takes it as a value, not as another flag.
    let output = invoke_credential_status(
        Path::new("/nonexistent/runtime.yaml"),
        "suspend",
        &[
            "--entry",
            "-AAAAAAAAAAAAAAAAAAAAA/7",
            "--case-reference",
            "CASE-1",
            "--reason",
            "lost-device",
        ],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert_eq!(stderr, "evidence: suspend requires --operator-reference\n");
}

#[test]
fn a_credential_status_command_names_a_target() {
    let output = invoke_credential_status(
        Path::new("/nonexistent/runtime.yaml"),
        "suspend",
        &[
            "--operator-reference",
            "OPS-1042",
            "--case-reference",
            "CASE-1",
            "--reason",
            "lost-device",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
    let output = invoke_credential_status(
        Path::new("/nonexistent/runtime.yaml"),
        "suspend",
        &[
            "--entry",
            "AAAAAAAAAAAAAAAAAAAAAA/7",
            "--requirement",
            "adult-status",
            "--selector",
            "given_name=Amina",
            "--operator-reference",
            "OPS-1042",
            "--case-reference",
            "CASE-1",
            "--reason",
            "lost-device",
        ],
    );
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn a_credential_status_command_refuses_a_deployment_without_the_status_block() {
    let deployment = stage_adult_status_without_discovery();
    deployment.stage_acceptance_secrets();
    deployment.seal();
    let output = invoke_credential_status(&deployment.path("runtime.yaml"), "pending", &[]);
    deployment.unseal();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr,
        "evidence: the runtime file has no credentialStatus block\n"
    );
}

#[cfg(feature = "postgres-test")]
#[path = "status_support/logins.rs"]
mod logins;

#[cfg(feature = "postgres-test")]
mod credential_status_commands {
    use super::*;
    use registry_evidence::config::EvidenceConfig;
    use registry_evidence::status::{
        AllocationFields, CredentialMembers, HolderDigestKeyRing, IssuancePool, KeyRing,
        KeyVersion, LedgerConfig, ListPolicy, PseudonymKeyRing, ReservedPool, SchemaName,
        SourceRead, StatusKey, StatusLedger, StatusSubject, StatusTarget, DEFAULT_CLOCK_SKEW,
        DEFAULT_SCHEMA,
    };
    use std::str::FromStr as _;

    const GIVEN_NAME: &str = "Canarygiven-Wanjiru";
    const FAMILY_NAME: &str = "Canaryfamily-Abernathy";
    const BIRTH_DATE: &str = "1990-07-13";
    const OPERATOR: &str = "OPS-CANARY-5520";
    const CASE: &str = "CASE-CANARY-6631";
    const REQUIREMENT_URI: &str = "urn:example:fixture:requirement:adult-status:v1";

    fn ring(secret: &str) -> KeyRing {
        KeyRing::new(
            StatusKey::new(
                KeyVersion::new(1).unwrap(),
                zeroize::Zeroizing::new(secret.as_bytes().to_vec()),
            )
            .unwrap(),
            Vec::new(),
        )
        .unwrap()
    }

    fn pool(url: &str, size: usize) -> deadpool_postgres::Pool {
        let manager = deadpool_postgres::Manager::from_config(
            tokio_postgres::Config::from_str(url).unwrap(),
            tokio_postgres::NoTls,
            deadpool_postgres::ManagerConfig {
                recycling_method: deadpool_postgres::RecyclingMethod::Verified,
            },
        );
        deadpool_postgres::Pool::builder(manager)
            .max_size(size)
            .runtime(deadpool_postgres::Runtime::Tokio1)
            .build()
            .unwrap()
    }

    async fn inspector(url: &str) -> tokio_postgres::Client {
        let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(connection);
        client
    }

    /// A fresh database on the test server, and its URL.
    async fn fresh_database() -> String {
        let server = std::env::var("EVIDENCE_STATUS_TEST_DATABASE_URL")
            .expect("EVIDENCE_STATUS_TEST_DATABASE_URL names a test server");
        let name = format!("evidence_status_cli_{}", uuid::Uuid::new_v4().simple());
        inspector(&server)
            .await
            .batch_execute(&format!("CREATE DATABASE {name}"))
            .await
            .unwrap();
        let mut url = url::Url::parse(&server).unwrap();
        url.set_path(&name);
        url.to_string()
    }

    /// Points the deployment at `url`'s database over a migration and a
    /// separate runtime login, and returns the runtime login's URL.
    fn write_split_urls(
        runtime: &tokio::runtime::Runtime,
        deployment: &Deployment,
        url: &str,
    ) -> String {
        let (migration, service) =
            runtime.block_on(async { logins::split_logins(&inspector(url).await).await });
        deployment.write_secret("status-migration-url", &migration.url(url));
        let service_url = service.url(url);
        deployment.write_secret("status-runtime-url", &service_url);
        service_url
    }

    fn selectors() -> Vec<String> {
        vec![
            format!("given_name={GIVEN_NAME}"),
            format!("family_name={FAMILY_NAME}"),
            format!("birth_date={BIRTH_DATE}"),
        ]
    }

    fn report(output: &Output) -> Value {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
            panic!(
                "a JSON report; stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    /// While another credential-status command holds the companion audit
    /// file, a change says so and writes nothing.
    #[test]
    fn a_change_names_the_credential_status_command_holding_the_audit_file() {
        use registry_evidence::audit::EvidenceAuditLog;
        use registry_platform_audit::{AuditDestination, FileDestination};

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let url = runtime.block_on(fresh_database());
        let deployment = stage_credential_status_deployment();
        declare_credential_status(&deployment);
        deployment.replace(
            "runtime.yaml",
            "    migrationUrlRef: secret:file/status-migration-url\n",
            "    migrationUrlRef: secret:file/status-migration-url\n    transport: loopback-plaintext\n",
        );
        write_split_urls(&runtime, &deployment, &url);
        let companion = AuditDestination::File(
            FileDestination::new(deployment.path("audit.jsonl"))
                .expect("the audit destination is valid"),
        )
        .for_process("credential-status")
        .expect("the companion destination derives");
        let holder = runtime
            .block_on(EvidenceAuditLog::initialize(
                companion,
                b"audit-hash-secret-32-bytes-minimum-value".to_vec(),
                1,
                registry_platform_config::Posture::Production,
            ))
            .expect("the other command's audit writer initializes");

        let mut arguments = vec!["--requirement", "adult-status"];
        let selector_arguments: Vec<String> = selectors()
            .into_iter()
            .flat_map(|selector| ["--selector".to_owned(), selector])
            .collect();
        arguments.extend(selector_arguments.iter().map(String::as_str));
        arguments.extend([
            "--operator-reference",
            OPERATOR,
            "--case-reference",
            CASE,
            "--reason",
            "lost-device",
        ]);
        deployment.seal();
        let output =
            invoke_credential_status(&deployment.path("runtime.yaml"), "suspend", &arguments);
        deployment.unseal();

        assert_eq!(output.status.code(), Some(3));
        assert!(output.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "evidence: another credential-status invocation holds the single-writer lock on \
             its companion audit file; wait for it to finish before starting this one\n"
        );
        drop(holder);
    }

    /// A command whose key ring lacks a key that live credentials were issued
    /// under names the version, and says nothing once the key is retained. A
    /// file from before the rotation is refused.
    #[test]
    fn a_command_names_a_pseudonym_key_its_ring_lacks() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let url = runtime.block_on(fresh_database());
        let deployment = stage_credential_status_deployment();
        declare_credential_status(&deployment);
        deployment.replace(
            "runtime.yaml",
            "    migrationUrlRef: secret:file/status-migration-url\n",
            "    migrationUrlRef: secret:file/status-migration-url\n    transport: loopback-plaintext\n",
        );
        let service_url = write_split_urls(&runtime, &deployment, &url);
        deployment.write_secret(
            "status-pseudonym-key-2",
            "status-pseudonym-key-2-32-bytes-minimum-value",
        );
        let pending = || {
            deployment.seal();
            let output = invoke_credential_status(&deployment.path("runtime.yaml"), "pending", &[]);
            deployment.unseal();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            (output.status.code(), stderr)
        };
        assert_eq!(pending(), (Some(0), String::new()));
        allocate(&runtime, &deployment, &service_url, chrono::Utc::now());

        let earlier = "      version: 1\n      keyRef: secret:file/status-pseudonym-key\n";
        let alone = "      version: 2\n      keyRef: secret:file/status-pseudonym-key-2\n";
        let retained = format!(
            "{alone}    retained:\n      - version: 1\n        \
             keyRef: secret:file/status-pseudonym-key\n"
        );
        deployment.replace("runtime.yaml", earlier, alone);
        assert_eq!(
            pending(),
            (
                Some(0),
                "evidence: warning: live credentials were issued under status pseudonym key \
                 versions this process does not hold: 1; keep those keys under \
                 credentialStatus.pseudonymKeys.retained\n"
                    .to_owned()
            )
        );
        deployment.replace("runtime.yaml", alone, &retained);
        assert_eq!(pending(), (Some(0), String::new()));
        deployment.replace("runtime.yaml", &retained, earlier);
        assert_eq!(
            pending(),
            (
                Some(3),
                "evidence: the credential status database is unavailable: pseudonym key version \
                 1 is not the highest registered pseudonym key version\n"
                    .to_owned()
            )
        );
    }

    #[test]
    fn an_operator_changes_status_through_the_evidence_binary() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let url = runtime.block_on(fresh_database());
        let deployment = stage_credential_status_deployment();
        declare_credential_status(&deployment);
        deployment.replace(
            "runtime.yaml",
            "    migrationUrlRef: secret:file/status-migration-url\n",
            "    migrationUrlRef: secret:file/status-migration-url\n    transport: loopback-plaintext\n",
        );
        let service_url = write_split_urls(&runtime, &deployment, &url);
        let mut outputs = Vec::new();
        let run = |subcommand: &str, arguments: &[&str]| {
            deployment.seal();
            let output =
                invoke_credential_status(&deployment.path("runtime.yaml"), subcommand, arguments);
            deployment.unseal();
            output
        };

        // The first command migrates the ledger; nothing is pending.
        let pending = run("pending", &[]);
        assert_eq!(
            pending.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&pending.stderr)
        );
        assert_eq!(report(&pending), json!({"pending": []}));
        outputs.push(pending);

        // Two credentials issued to the subject, keyed as the deployment
        // keys them.
        let entries = allocate(&runtime, &deployment, &service_url, chrono::Utc::now());

        let mut change = |subcommand: &str, target: &[&str]| {
            let mut arguments = target.to_vec();
            arguments.extend([
                "--operator-reference",
                OPERATOR,
                "--case-reference",
                CASE,
                "--reason",
                "lost-device",
            ]);
            let output = run(subcommand, &arguments);
            let parsed = report(&output);
            let code = output.status.code();
            outputs.push(output);
            (code, parsed)
        };
        let selector_arguments: Vec<String> = selectors()
            .into_iter()
            .flat_map(|selector| ["--selector".to_owned(), selector])
            .collect();
        let mut subject_arguments = vec!["--requirement", "adult-status"];
        subject_arguments.extend(selector_arguments.iter().map(String::as_str));

        assert_eq!(
            change("suspend", &subject_arguments),
            (
                Some(0),
                json!({"action": "suspend", "matched": 2, "changed": 2, "unchanged": 0, "refused": {}})
            )
        );
        assert_eq!(
            change("revoke", &["--entry", &entries[0]]),
            (
                Some(0),
                json!({"action": "revoke", "matched": 1, "changed": 1, "unchanged": 0, "refused": {}})
            )
        );
        // A subject target matches live entries only, so the revoked one is
        // not matched; named by entry, it is refused as revoked.
        assert_eq!(
            change("reinstate", &subject_arguments),
            (
                Some(0),
                json!({"action": "reinstate", "matched": 1, "changed": 1, "unchanged": 0, "refused": {}})
            )
        );
        assert_eq!(
            change("reinstate", &["--entry", &entries[0]]),
            (
                Some(1),
                json!({"action": "reinstate", "matched": 1, "changed": 0, "unchanged": 0, "refused": {"revoked": 1}})
            )
        );
        // No source has said VALID for a suspended entry, so nothing is
        // pending.
        let pending = run("pending", &[]);
        assert_eq!(pending.status.code(), Some(0));
        assert_eq!(report(&pending), json!({"pending": []}));
        outputs.push(pending);

        // The database and the audit hold the change, keyed.
        let (statuses, ledger_text) = runtime.block_on(async {
            let client = inspector(&url).await;
            let statuses: Vec<i16> = client
                .query(
                    "SELECT status FROM evidence_status.allocations ORDER BY list_id, idx",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            let tables: Vec<String> = client
                .query(
                    "SELECT table_name::text FROM information_schema.tables \
                     WHERE table_schema = 'evidence_status'",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            let mut text = String::new();
            for table in tables {
                for row in client
                    .query(
                        &format!("SELECT row_to_json(t)::text FROM evidence_status.\"{table}\" t"),
                        &[],
                    )
                    .await
                    .unwrap()
                {
                    text.push_str(row.get(0));
                    text.push('\n');
                }
            }
            (statuses, text)
        });
        let mut sorted = statuses.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, [0, 1], "one revoked, one reinstated");
        assert!(
            ledger_text.contains("\"cause\":\"operator\""),
            "{ledger_text}"
        );

        let mut audit_text = String::new();
        for path in files_under(deployment.root.path()) {
            if let Ok(text) = fs::read_to_string(&path) {
                if text.contains(registry_evidence::audit::STATUS_AUDIT_SCHEMA) {
                    audit_text.push_str(&text);
                }
            }
        }
        let records: Vec<Value> = audit_text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|line| line["schema"] == registry_evidence::audit::STATUS_AUDIT_SCHEMA)
            .map(|line| line["record"].clone())
            .collect();
        // Two suspensions, one revocation, one reinstatement and one refused
        // reinstatement.
        assert_eq!(records.len(), 5, "{audit_text}");
        for record in &records {
            assert_eq!(record["cause"], "operator");
            assert_eq!(record["requirement"], REQUIREMENT_URI);
            assert!(record["operator"]
                .as_str()
                .unwrap()
                .starts_with("hmac-sha256:v1:"));
        }

        let mut searched = vec![
            ("ledger".to_owned(), ledger_text),
            ("audit".to_owned(), audit_text),
        ];
        for (position, output) in outputs.iter().enumerate() {
            searched.push((
                format!("output {position}"),
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                ),
            ));
        }
        for path in files_under(deployment.root.path()) {
            if path.starts_with(deployment.path("secrets")) {
                continue;
            }
            if let Ok(bytes) = fs::read(&path) {
                searched.push((
                    path.display().to_string(),
                    String::from_utf8_lossy(&bytes).into_owned(),
                ));
            }
        }
        for canary in [GIVEN_NAME, FAMILY_NAME, OPERATOR, CASE] {
            let hex: String = canary.bytes().map(|byte| format!("{byte:02x}")).collect();
            for (place, text) in &searched {
                for form in [canary.to_owned(), canary.to_lowercase(), hex.clone()] {
                    assert!(!text.contains(&form), "{place} holds {canary}");
                }
            }
        }
    }

    /// Allocate two unbound entries of adult-status for the canary subject,
    /// keyed as the deployment keys them, read from the source at
    /// `source_read`, and name them as `<list-id>/<index>`.
    fn allocate(
        runtime: &tokio::runtime::Runtime,
        deployment: &Deployment,
        url: &str,
        source_read: chrono::DateTime<chrono::Utc>,
    ) -> Vec<String> {
        let config =
            EvidenceConfig::parse_yaml(&fs::read(deployment.path("bundle/evidence.yaml")).unwrap())
                .unwrap();
        let StatusTarget::Subject { subjects, .. } =
            StatusTarget::subject(&config, "adult-status", &selectors()).unwrap()
        else {
            panic!("a subject target");
        };
        let subject: StatusSubject = subjects[0].clone();
        runtime.block_on(async {
            let ledger = StatusLedger::new(LedgerConfig {
                schema: SchemaName::new(DEFAULT_SCHEMA).unwrap(),
                public_origin: "https://evidence.invalid".to_owned(),
                list_policy: ListPolicy::new(std::time::Duration::from_secs(86_400)).unwrap(),
                pseudonym_keys: PseudonymKeyRing::new(ring(
                    "status-pseudonym-key-32-bytes-minimum-value",
                )),
                holder_digest_keys: HolderDigestKeyRing::new(ring(
                    "status-holder-digest-key-32-bytes-minimum-value",
                )),
                clock_skew: DEFAULT_CLOCK_SKEW,
            })
            .unwrap();
            let issuance = IssuancePool::new(pool(url, 2));
            let issued_at = chrono::Utc::now();
            let mut transaction = ledger
                .begin(&issuance, std::time::Duration::from_secs(20))
                .await
                .unwrap();
            let references = transaction
                .allocate(
                    &AllocationFields {
                        requirement_id: REQUIREMENT_URI,
                        subject: &subject,
                        issued_at,
                        not_after: issued_at + chrono::TimeDelta::days(30),
                        source_read: SourceRead::Http {
                            request_time: source_read,
                        },
                    },
                    CredentialMembers::Unbound { count: 2 },
                )
                .await
                .unwrap();
            transaction.commit().await.unwrap();
            drop(ReservedPool::new(pool(url, 1)));
            references
                .iter()
                .map(|reference| format!("{}/{}", reference.list_id(), reference.idx()))
                .collect::<Vec<_>>()
        })
    }

    /// One credential status command, answering its exit code and report.
    type CommandRun<'a> = dyn FnMut(&str, &[&str]) -> (Option<i32>, Value) + 'a;

    #[test]
    fn a_reconcile_run_and_its_decision_through_the_evidence_binary() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let url = runtime.block_on(fresh_database());
        let deployment = stage_credential_status_deployment();
        declare_source_changes(&deployment);
        deployment.append(
            "runtime.yaml",
            "  hookSources:
    - publisher: https://registry.example.org
      hmacSha256KeyRef: secret:file/status-hook-key
",
        );
        deployment.write_secret("status-hook-key", "status-hook-key-32-bytes-minimum-value!");
        deployment.replace(
            "runtime.yaml",
            "    migrationUrlRef: secret:file/status-migration-url\n",
            "    migrationUrlRef: secret:file/status-migration-url\n    transport: loopback-plaintext\n",
        );
        let service_url = write_split_urls(&runtime, &deployment, &url);
        let mut outputs = Vec::new();
        let mut run = |subcommand: &str, arguments: &[&str]| {
            deployment.seal();
            let output =
                invoke_credential_status(&deployment.path("runtime.yaml"), subcommand, arguments);
            deployment.unseal();
            let parsed = report(&output);
            let code = output.status.code();
            outputs.push(output);
            (code, parsed)
        };
        assert_eq!(run("pending", &[]).0, Some(0), "the ledger migrates");
        allocate(
            &runtime,
            &deployment,
            &service_url,
            chrono::Utc::now() - chrono::TimeDelta::hours(2),
        );

        let extract_text = [
            json!({
                "kind": "header",
                "schema": "registry.evidence.status-reconciliation-extract/v1",
                "extractId": "cli-run-1",
                "publisher": "https://registry.example.org",
                "mapping": "adult-status",
                "publishedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            }),
            json!({"kind": "record", "revision": 2, "projection": {
                "givenName": GIVEN_NAME,
                "familyName": FAMILY_NAME,
                "birthDate": BIRTH_DATE,
                "status": "withdrawn"
            }}),
            json!({"kind": "trailer", "recordCount": 1}),
        ]
        .iter()
        .map(|line| format!("{line}\n"))
        .collect::<String>();
        let extract = deployment.root.path().join("extract.jsonl");
        let reconcile = |run: &mut CommandRun<'_>, accept: Option<&str>| {
            fs::write(&extract, &extract_text).unwrap();
            let mut arguments = vec![
                "--requirement",
                "adult-status",
                "--extract",
                extract.to_str().unwrap(),
            ];
            if let Some(accept) = accept {
                arguments.extend(["--accept-guard", accept]);
            }
            let answer = run("reconcile", &arguments);
            assert!(!extract.exists(), "the extract outlived the command");
            answer
        };

        // Two of two live entries is past the default 5 percent guard.
        let (code, stopped) = reconcile(&mut run, None);
        assert_eq!(code, Some(4), "{stopped}");
        assert_eq!(stopped["outcome"], "guard-stopped");
        assert_eq!(stopped["guard"]["wouldSuspend"], 2);
        assert_eq!(stopped["rerunWith"], "--accept-guard 2");

        let (code, applied) = reconcile(&mut run, Some("2"));
        assert_eq!(code, Some(0), "{applied}");
        assert_eq!(applied["guard"]["acceptedBound"], 2);
        let digest = applied["digest"].as_str().unwrap().to_owned();
        assert_eq!(applied["outcome"], "applied");
        assert_eq!(applied["suspended"], 2);
        assert_eq!(applied["sourceSaysRevoked"], 2);
        assert!(applied.get("publisherNotified").is_none(), "{applied}");
        assert_eq!(applied["extractRemoved"], true);

        let decision_arguments = [
            "--run",
            &digest,
            "--operator-reference",
            OPERATOR,
            "--case-reference",
            CASE,
            "--reason",
            "source-confirmed",
        ];
        // The answer says which entries the decision did not reach.
        assert_eq!(
            run("confirm-revoked-run", &decision_arguments),
            (
                Some(0),
                json!({
                    "action": "revoke",
                    "matched": 2,
                    "changed": 2,
                    "unchanged": 0,
                    "refused": {},
                    "covers": "the entries this run suspended; entries that were already \
                               suspended when the run read revoked are listed in the run's \
                               report under alreadySuspendedSourceSaysRevoked"
                })
            )
        );
        // The run left no absent entry to reinstate.
        assert_eq!(
            run("reinstate-run", &decision_arguments),
            (
                Some(1),
                json!({"action": "reinstate", "matched": 0, "changed": 0, "unchanged": 0, "refused": {}})
            )
        );

        let (statuses, causes) = runtime.block_on(async {
            let client = inspector(&url).await;
            let statuses: Vec<i16> = client
                .query("SELECT status FROM evidence_status.allocations", &[])
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            let causes: Vec<String> = client
                .query(
                    "SELECT cause || ':' || reason_category || ':' || to_status::text \
                     FROM evidence_status.transitions ORDER BY occurred_at, cause",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            (statuses, causes)
        });
        assert_eq!(statuses, [1, 1], "both revoked by the person's decision");
        assert_eq!(
            causes,
            [
                "reconciliation:source-revoked:2",
                "reconciliation:source-revoked:2",
                "operator:source-confirmed:1",
                "operator:source-confirmed:1",
            ]
        );
        for output in &outputs {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            for canary in [GIVEN_NAME, FAMILY_NAME, BIRTH_DATE, OPERATOR, CASE] {
                assert!(!text.contains(canary), "an output holds {canary}");
            }
        }
    }

    fn files_under(root: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(directory) = pending.pop() {
            for entry in fs::read_dir(&directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        files
    }
}

// SPDX-License-Identifier: Apache-2.0

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use clap::Parser;
use registry_platform_config::service_compiler::postgres_names;
use serde_json::{json, Value};

#[path = "../../registry-rstack/tests/fixtures/executable.rs"]
mod executable;
use executable::write_executable;

#[derive(Parser)]
struct Host {
    #[command(flatten)]
    hosted: registry_rstack_dev::Args,
}

const BEARER: &str = "synthetic-function-token-canary";
const ADMIN_URL: &str = "postgresql://fixture:synthetic-admin@localhost:1/postgres";

fn provision_output(root: &Path, args: &[&str], expected: ExitCode) -> (String, String) {
    provision_service(root, "register-business", args, expected)
}

fn provision_service(
    root: &Path,
    service: &str,
    args: &[&str],
    expected: ExitCode,
) -> (String, String) {
    let manifest = root.join("manifest.json");
    let mut bundle: Value = serde_json::from_str(include_str!(
        "../../../deploy/examples/business-registration/tests/connections-manifest.json"
    ))
    .unwrap();
    bundle["serviceId"] = json!(service);
    bundle["connections"]["audit"] = json!({"kind": "postgres"});
    bundle["connections"]["mapped"] = json!({"kind": "postgres"});
    fs::write(&manifest, serde_json::to_vec(&bundle).unwrap()).unwrap();

    let host = Host::try_parse_from(
        [
            "host",
            "hosted-service-provision",
            "--manifest",
            manifest.to_str().unwrap(),
        ]
        .into_iter()
        .chain(args.iter().copied()),
    )
    .unwrap_or_else(|_| panic!("hosted-service-provision rejected valid arguments"));
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let exit = registry_rstack_dev::run(host.hosted, &mut stdout, &mut stderr);
    assert_eq!(exit, expected);
    let text = |bytes| String::from_utf8(bytes).unwrap_or_else(|_| panic!("expected UTF-8 output"));
    (text(stdout), text(stderr))
}

fn service_provision(root: &Path, args: &[&str], expected: ExitCode) -> Value {
    let args = [&["--format", "json"][..], args].concat();
    let (stdout, stderr) = provision_output(root, &args, expected);
    assert!(stderr.is_empty());
    let report: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|_| panic!("expected one JSON provision report"));
    assert!(report["command"] == "service-provision");
    assert!(report["executed"].as_bool() == Some(false));
    report
}

fn assert_provision_usage_error(report: &Value, code: &str) {
    assert!(report["status"] == "usage-error");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0]["code"] == code);
}

#[test]
fn provided_name_the_manifest_does_not_declare_is_a_usage_error() {
    let scratch = tempfile::tempdir().unwrap();
    let report = service_provision(
        scratch.path(),
        &["--provided", "missing", "--print-sql"],
        ExitCode::from(2),
    );
    assert_provision_usage_error(&report, "platform.provision.connection-unknown");
}

#[test]
fn provided_name_of_a_tcp_connection_is_a_usage_error() {
    let scratch = tempfile::tempdir().unwrap();
    let report = service_provision(
        scratch.path(),
        &["--provided", "unused-tcp", "--print-sql"],
        ExitCode::from(2),
    );
    assert_provision_usage_error(&report, "platform.provision.connection-unknown");
}

fn write_test_ca(root: &Path) -> std::path::PathBuf {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = params
        .self_signed(&rcgen::KeyPair::generate().unwrap())
        .unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(ca.der().as_ref());
    let path = root.join("ca.pem");
    fs::write(
        &path,
        format!("-----BEGIN CERTIFICATE-----\n{encoded}\n-----END CERTIFICATE-----\n"),
    )
    .unwrap();
    path
}

#[test]
fn credential_for_another_role_is_refused_before_connecting() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let admin = root.join("admin-database-url");
    let ca = write_test_ca(root);
    let (_, other_role) = postgres_names("register-business", "audit");
    let password = URL_SAFE_NO_PAD.encode([42_u8; 32]);
    let credential = json!({"user": other_role, "password": password});
    for (path, contents) in [
        (admin.clone(), ADMIN_URL.to_owned()),
        (root.join("connection-ledger"), credential.to_string()),
    ] {
        File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap()
            .write_all(contents.as_bytes())
            .unwrap();
    }
    let report = service_provision(
        root,
        &[
            "--provided",
            "ledger",
            "--admin-url-file",
            admin.to_str().unwrap(),
            "--ca-file",
            ca.to_str().unwrap(),
            "--credential-directory",
            root.to_str().unwrap(),
        ],
        ExitCode::from(2),
    );
    assert_provision_usage_error(&report, "platform.provision.credential-invalid");
    let output = report.to_string();
    assert!(!output.contains(&password));
    assert!(!output.contains("synthetic-admin"));
}

#[test]
fn print_sql_with_format_json_lists_databases_without_connecting() {
    let scratch = tempfile::tempdir().unwrap();
    let report = service_provision(
        scratch.path(),
        &["--provided", "ledger", "--provided", "audit", "--print-sql"],
        ExitCode::SUCCESS,
    );
    assert!(report["kind"] == "PlatformCliFunctionDatabaseProvisionReport");
    assert!(
        report["apiVersion"]
            == "id.registrystack.org/formats/platform/cli-function-database-provision-report/v1alpha1"
    );
    assert!(report["status"] == "complete");
    assert!(report["serviceId"] == "register-business");
    assert!(report["retained"] == json!([]));
    assert!(report["diagnostics"] == json!([]));
    let databases = report["databases"].as_array().unwrap();
    assert_eq!(databases.len(), 2);
    for (entry, name) in databases.iter().zip(["audit", "ledger"]) {
        let (database, role) = postgres_names("register-business", name);
        assert!(entry["connection"] == name);
        assert!(entry["database"] == database);
        assert!(entry["role"] == role);
        let statements = entry["statements"].as_array().unwrap();
        assert!(statements
            .iter()
            .any(|statement| statement["step"] == "database.create"));
        for statement in statements {
            assert!(statement["outcome"] == "not-run");
            let sql = statement["sql"].as_str().unwrap();
            assert!(!sql.is_empty());
            assert!(!sql.contains("SCRAM-SHA-256$"));
            assert!(!sql.contains("PASSWORD '"));
        }
    }
}

#[test]
fn print_sql_with_a_credential_directory_creates_absent_files_owner_only() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let directory = root.join("credentials");
    let args = ["--provided", "ledger", "--provided", "audit", "--print-sql"];
    let (script, errors) = provision_output(root, &args, ExitCode::SUCCESS);
    assert!(errors.is_empty());
    assert!(script.contains("\\set ON_ERROR_STOP on"));
    let (stdout, stderr) = provision_output(
        root,
        &[
            &args[..],
            &["--credential-directory", directory.to_str().unwrap()],
        ]
        .concat(),
        ExitCode::SUCCESS,
    );
    assert!(stdout == script);
    assert_eq!(
        directory.metadata().unwrap().permissions().mode() & 0o7777,
        0o700
    );
    assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
    let mut passwords = Vec::new();
    let mut notices = Vec::new();
    for name in ["audit", "ledger"] {
        let path = directory.join(format!("connection-{name}"));
        let metadata = path.symlink_metadata().unwrap();
        assert!(metadata.is_file());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o600);
        let credential: Value = serde_json::from_slice(&fs::read(&path).unwrap())
            .unwrap_or_else(|_| panic!("expected credential JSON"));
        let (_, role) = postgres_names("register-business", name);
        assert!(credential["user"] == role);
        assert_eq!(credential.as_object().unwrap().len(), 2);
        let password = credential["password"].as_str().unwrap();
        assert!(URL_SAFE_NO_PAD
            .decode(password)
            .is_ok_and(|bytes| bytes.len() == 32));
        assert!(!stdout.contains(password) && !stderr.contains(password));
        passwords.push(password.to_owned());
        notices.push(format!("created {}", path.display()));
    }
    assert!(passwords[0] != passwords[1]);
    let mut lines: Vec<_> = stderr.lines().collect();
    lines.sort_unstable();
    assert!(lines == notices);
}

#[cfg(feature = "postgres-test")]
#[test]
fn hosted_provision_creates_then_reuses_the_database_and_generated_login() {
    use registry_platform_provision::{
        admin_config, verify_logins, ProvisionTarget, RoleCredential,
    };

    let url = std::env::var("RSTACK_DEV_TEST_DATABASE_URL")
        .unwrap_or_else(|_| panic!("postgres-test needs RSTACK_DEV_TEST_DATABASE_URL"));
    let ca = std::env::var("RSTACK_DEV_TEST_DATABASE_CA")
        .unwrap_or_else(|_| panic!("postgres-test needs RSTACK_DEV_TEST_DATABASE_CA"));
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let directory = root.join("credentials");
    let file = directory.join("connection-ledger");
    // Provision keeps the database and role until the disposable cluster is discarded.
    let service = format!("test-{}", uuid::Uuid::new_v4().simple());
    let (database, role) = postgres_names(&service, "ledger");
    let run = |mode: &[&str]| {
        let common = [
            "--provided",
            "ledger",
            "--credential-directory",
            directory.to_str().unwrap(),
        ];
        provision_service(
            root,
            &service,
            &[&common[..], mode].concat(),
            ExitCode::SUCCESS,
        )
    };
    let (script, notices) = run(&["--print-sql"]);
    assert!(notices == format!("created {}\n", file.display()));
    assert!(script.contains(&format!("\\password \"{role}\"")));
    let credential: Value = serde_json::from_slice(&fs::read(&file).unwrap())
        .unwrap_or_else(|_| panic!("expected credential JSON"));
    assert!(credential["user"] == role);
    let password = credential["password"].as_str().unwrap();
    assert!(!script.contains(password));

    let admin_file = root.join("admin-database-url");
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&admin_file)
        .unwrap()
        .write_all(url.as_bytes())
        .unwrap();
    let apply = [
        "--admin-url-file",
        admin_file.to_str().unwrap(),
        "--ca-file",
        &ca,
    ];
    for (outcome, rotation) in [("created", ""), ("present", "applied  role.password\n")] {
        let (report, errors) = run(&apply);
        assert!(errors.is_empty());
        let expected = format!(
            "connection ledger\n{outcome}  role.function\n{rotation}{outcome}  database.create\n\
             applied  database.mark\napplied  database.revoke-public\n\
             applied  database.grant-connect\napplied  database.allow-connections\n\
             applied  schema.public\ndatabase: {database}\nrole: {role}\n"
        );
        assert!(report == expected, "unexpected {outcome} report");
    }

    let admin = admin_config(&url, Some(&fs::read(ca).unwrap())).unwrap();
    let target = ProvisionTarget {
        database,
        migration: RoleCredential::new(&role, password),
        runtime: RoleCredential::new(&role, password),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(runtime.block_on(verify_logins(&admin, &target)).is_ok());
}

#[test]
fn print_sql_never_rewrites_or_prints_a_credential() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let directory = root.join("credentials");
    fs::create_dir(&directory).unwrap();
    let path = directory.join("connection-ledger");
    let password = URL_SAFE_NO_PAD.encode([37_u8; 32]);
    let (_, role) = postgres_names("register-business", "ledger");
    let bytes = serde_json::to_vec_pretty(&json!({"user": role, "password": password})).unwrap();
    File::options()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap()
        .write_all(&bytes)
        .unwrap();
    let args = ["--provided", "ledger", "--provided", "audit", "--print-sql"];
    let baseline = service_provision(root, &args, ExitCode::SUCCESS);
    let args = [
        &args[..],
        &["--credential-directory", directory.to_str().unwrap()],
    ]
    .concat();
    let audit = directory.join("connection-audit");
    let (stdout, stderr) = provision_output(
        root,
        &[&args[..], &["--format", "json"]].concat(),
        ExitCode::SUCCESS,
    );
    assert!(stderr == format!("created {}\n", audit.display()));
    let report: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|_| panic!("expected one JSON provision report"));
    assert!(report == baseline);
    let generated = fs::read(&audit).unwrap();
    let credential: Value =
        serde_json::from_slice(&generated).unwrap_or_else(|_| panic!("expected credential JSON"));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    let (script, errors) = provision_output(root, &args, ExitCode::SUCCESS);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(errors.is_empty());
    for secret in [password.as_str(), credential["password"].as_str().unwrap()] {
        assert!(!stdout.contains(secret) && !script.contains(secret));
    }
    assert!(fs::read(path).unwrap() == bytes);
    assert!(fs::read(audit).unwrap() == generated);
}

#[test]
fn print_sql_refuses_a_dangling_credential_link_without_creating_its_target() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let directory = root.join("credentials");
    fs::create_dir(&directory).unwrap();
    let link = directory.join("connection-ledger");
    let target = root.join("destination");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let report = service_provision(
        root,
        &[
            "--provided",
            "ledger",
            "--print-sql",
            "--credential-directory",
            directory.to_str().unwrap(),
        ],
        ExitCode::from(2),
    );
    assert_provision_usage_error(&report, "platform.provision.credential-invalid");
    assert_eq!(fs::read_link(link).unwrap(), target);
    assert_eq!(
        fs::symlink_metadata(target).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

const ADMIN_ENV: &str = "RSTACK_TEST_PROVISION_ADMIN_URL";

// Isolate the working directory and administrator environment from parallel tests.
fn isolated_provision_test(check: impl FnOnce(&Path)) {
    const CHILD: &str = "RSTACK_TEST_PROVISION_ROOT";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = Path::new(&root);
        assert!(root.canonicalize().unwrap() == std::env::current_dir().unwrap());
        assert!(std::env::var(ADMIN_ENV).is_ok_and(|value| value == ADMIN_URL));
        check(root);
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", std::thread::current().name().unwrap()])
        .current_dir(scratch.path())
        .env(CHILD, scratch.path())
        .env(ADMIN_ENV, ADMIN_URL)
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(scratch.path().join("manifest.json").is_file());
}

#[test]
fn print_sql_without_a_credential_directory_writes_no_file() {
    isolated_provision_test(|root| {
        let args = ["--provided", "ledger", "--print-sql"];
        let (script, errors) = provision_output(root, &args, ExitCode::SUCCESS);
        assert!(script.contains("\\set ON_ERROR_STOP on"));
        assert!(errors.is_empty());
        let report = service_provision(root, &args, ExitCode::SUCCESS);
        assert!(report["status"] == "complete");
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    });
}

#[test]
fn a_connecting_run_never_creates_a_credential_file() {
    isolated_provision_test(|root| {
        let admin = root.join("admin-database-url");
        let ca = write_test_ca(root);
        File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&admin)
            .unwrap()
            .write_all(ADMIN_URL.as_bytes())
            .unwrap();
        let directory = root.join("credentials");
        fs::create_dir(&directory).unwrap();
        for (flag, source) in [
            ("--admin-url-file", admin.to_str().unwrap()),
            ("--admin-url-env", ADMIN_ENV),
        ] {
            let report = service_provision(
                root,
                &[
                    "--provided",
                    "ledger",
                    flag,
                    source,
                    "--ca-file",
                    ca.to_str().unwrap(),
                    "--credential-directory",
                    directory.to_str().unwrap(),
                ],
                ExitCode::from(2),
            );
            assert_provision_usage_error(&report, "platform.provision.credential-invalid");
            assert!(!report.to_string().contains("synthetic-admin"));
            assert!(report["diagnostics"][0]["suggestedAction"] ==
                "Render the connections again to create connection-ledger, or delete it and render again. \
                 On Kubernetes, create it with rstack service provision --manifest <FILE> --provided ledger \
                 --print-sql --credential-directory <DIR> and put it in the Secret. The user that runs provision must be able to read it.");
            assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        }
    });
}

#[test]
fn public_breg_identity_requires_the_selected_project_and_revision() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path();
    let project = root.join("registry");
    fs::create_dir(&project).unwrap();
    let other_project = root.join("other-registry");
    fs::create_dir(&other_project).unwrap();
    let deployment = root.join("identity-deployment.yaml");
    fs::write(
        &deployment,
        "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1\n\
         kind: PlatformIdentityDeployment\n\
         organizationUnit: {handle: default, name: Registry}\n\
         publicOrigin: https://service.example.test\n",
    )
    .unwrap();
    fs::write(
        root.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\n\
         kind: RStackService\n\
         service: {publicService: permits, manifest: manifest.yaml}\n\
         products: {breg: {projects: {permits: {path: registry}}}}\n\
         roles: {requester: {actorKind: service, accessProfiles: {breg: [case-read]}}}\n\
         functions: {search: {callers: {public: {}}, asService: {role: requester, products: [permits]}}}\n",
    )
    .unwrap();
    let facts = root.join("facts.yaml");
    fs::write(
        &facts,
        include_str!("../../registry-thunderid-tooling/fixtures/identity/facts-breg.yaml")
            .replace("case-portal", "permits-functions-requester"),
    )
    .unwrap();
    let explanation: Value = serde_json::from_str(include_str!(
        "../../registry-thunderid-tooling/fixtures/identity/breg-access.json"
    ))
    .unwrap();
    let report = json!({
        "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
        "kind": "BRegCtlReport",
        "version": "fixture-version",
        "command": "explain",
        "status": "complete",
        "ok": true,
        "revision": "fixture-revision",
        "explanation": explanation,
    });
    let tool = root.join("bregctl");
    write_executable(
        &tool,
        format!(
            "#!/usr/bin/env bash\nset -euo pipefail\n\
             [[ $# == 6 && \"$1 $2 $3 $4\" == '--format json explain access' ]]\n\
             [[ \"$5\" == \"$(dirname \"$0\")/registry\" && \"$6\" == --production ]]\n\
             printf '%s\\n' '{report}'\n"
        ),
        0o700,
    );
    for (name, selected, revision) in [
        ("checked", &project, "fixture-revision"),
        ("different-project", &other_project, "fixture-revision"),
        ("different-revision", &project, "another-revision"),
    ] {
        let output = root.join(name);
        let host = Host::parse_from([
            "host",
            "hosted-function-identity",
            "--deployment",
            deployment.to_str().unwrap(),
            "--facts",
            facts.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--bregctl",
            tool.to_str().unwrap(),
            "--breg-project",
            selected.to_str().unwrap(),
            "--breg-revision",
            revision,
            "--breg-production",
        ]);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = registry_rstack_dev::run(host.hosted, &mut stdout, &mut stderr);
        if name == "checked" {
            assert_eq!(
                exit,
                ExitCode::SUCCESS,
                "{}",
                String::from_utf8_lossy(&stderr)
            );
            let receipt: Value =
                serde_json::from_slice(&fs::read(output.join("identity-receipt.json")).unwrap())
                    .unwrap();
            assert_eq!(
                receipt["functionBindings"]["serviceRoles"]["requester"]["products"]["permits"]
                    ["scopes"],
                json!(["records:get", "records:search"]),
            );
        } else {
            assert_eq!(exit, ExitCode::from(1), "{name}");
            assert!(String::from_utf8_lossy(&stderr).contains("BReg public access"));
            assert!(!output.exists(), "{name} left an identity bundle");
        }
    }
}

fn caller_file(root: &Path, origin: &str) -> (std::path::PathBuf, String) {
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
        include_str!("../../registry-thunderid-tooling/fixtures/identity/facts-breg.yaml").replace(
            "https://id.registry.example",
            "https://id.registry.example/",
        ),
    )
    .unwrap();
    let generated = root.join("identity");
    let host = Host::parse_from([
        "host",
        "hosted-function-identity",
        "--deployment",
        deployment.to_str().unwrap(),
        "--facts",
        facts.to_str().unwrap(),
        "--output",
        generated.to_str().unwrap(),
    ]);
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    assert_eq!(
        registry_rstack_dev::run(host.hosted, &mut stdout, &mut stderr),
        ExitCode::SUCCESS,
        "{}",
        String::from_utf8_lossy(&stderr)
    );
    let file = generated.join("secrets/caller/function-caller.yaml");
    let caller = std::fs::read_to_string(&file)
        .unwrap()
        .replace("https://service.example.test", origin)
        .replace("https://id.registry.example", origin);
    std::fs::write(&file, caller).unwrap();
    let public: Value = serde_json::from_slice(
        &std::fs::read(generated.join("keys/permits-functions-caller.jwks.json")).unwrap(),
    )
    .unwrap();
    (file, public["keys"][0]["kid"].as_str().unwrap().to_owned())
}

fn next_request(listener: &TcpListener) -> (std::net::TcpStream, String, Vec<u8>) {
    // A caller that fails before connecting must not leave the server waiting.
    listener.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(std::time::Instant::now() < deadline, "no caller connection");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("cannot accept caller connection: {error}"),
        }
    };
    socket.set_nonblocking(false).unwrap();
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

fn reply(mut socket: std::net::TcpStream, status: &str, extra_headers: &str, body: &str) {
    write!(socket,
        "HTTP/1.1 {status}\r\n{extra_headers}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    ).unwrap();
}

#[test]
fn deployed_call_settles_a_redirect_with_an_unreadable_body() {
    check_answer(false, AnswerFixture::TruncatedRedirect, false);
}

#[test]
fn preview_call_settles_a_redirect_with_an_unreadable_body() {
    check_answer(true, AnswerFixture::TruncatedRedirect, false);
}

#[test]
fn deployed_call_recovers_a_lost_answer_with_the_sent_key() {
    for generated_key in [false, true] {
        check_answer(false, AnswerFixture::Missing, generated_key);
    }
}

#[test]
fn preview_call_recovers_a_lost_answer_with_the_sent_key() {
    for generated_key in [false, true] {
        check_answer(true, AnswerFixture::Missing, generated_key);
    }
}

#[test]
fn deployed_call_recovers_a_truncated_success_with_the_sent_key() {
    check_answer(false, AnswerFixture::TruncatedSuccess, false);
}

#[test]
fn preview_call_recovers_a_truncated_success_with_the_sent_key() {
    check_answer(true, AnswerFixture::TruncatedSuccess, false);
}

#[test]
fn deployed_call_recovers_an_oversized_success_with_the_sent_key() {
    check_answer(false, AnswerFixture::OversizedSuccess, true);
}

#[test]
fn preview_call_recovers_an_oversized_success_with_the_sent_key() {
    check_answer(true, AnswerFixture::OversizedSuccess, true);
}

#[test]
fn answer_over_4_mib_reports_unknown_outcome() {
    for preview in [false, true] {
        check_answer(preview, AnswerFixture::StreamedOversizedSuccess, false);
    }
}

#[test]
fn encoded_answer_exits_3_and_prints_nothing() {
    for preview in [false, true] {
        check_answer(preview, AnswerFixture::Encoded, false);
        check_answer(preview, AnswerFixture::EncodedError, false);
        check_answer(preview, AnswerFixture::EncodedUnknown, false);
        check_answer(preview, AnswerFixture::Identity, false);
    }
}

#[test]
fn reflected_credentials_keep_their_distinct_rejection() {
    for preview in [false, true] {
        check_answer(preview, AnswerFixture::ReflectedCredential, false);
    }
}

#[test]
fn confirmed_no_write_and_unknown_precedence_on_both_caller_paths() {
    for preview in [false, true] {
        for generated_key in [false, true] {
            for (status, headers, unknown) in [
                ("502 Bad Gateway", "Registry-Function-Outcome: other, NoT-WrItTeN \r\n", false),
                ("403 Forbidden", "Registry-Function-Outcome: not-written\r\n", false),
                ("502 Bad Gateway", "Registry-Function-Outcome: not-written, UNKNOWN\r\n", true),
                ("403 Forbidden", "Registry-Function-Outcome: unknown\r\nRegistry-Function-Outcome: not-written\r\n", true),
            ] {
                check_answer(
                    preview,
                    AnswerFixture::Marked { status, headers, unknown },
                    generated_key,
                );
            }
        }
    }
}

const CUSTOM_PROBLEM: &str = r#"{"type":"https://example.test/problems/refused"}"#;
const UNKNOWN_OUTCOME: &str =
    "rstack: function outcome unknown. Check whether the write already happened. \
     Keep the Idempotency-Key shown above. Retry only if you confirm no write occurred \
     or the downstream service deduplicates writes by that key. \
     On retry, pass the same key with --key.";

const CHILD_KEY: &str = "RSTACK_TEST_PREVIEW_CALL_KEY";

// Use a child process to select a preview via its working directory and state
// directory without changing either setting in the test runner.
#[test]
fn run_preview_call_in_child() {
    let Some(key) = std::env::var_os(CHILD_KEY) else {
        return;
    };
    let key = key.to_str().unwrap();
    let mut args = vec!["host", "hosted-function-call", "draft-notice"];
    if !key.is_empty() {
        args.extend(["--key", key]);
    }
    let host = Host::parse_from(args);
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = registry_rstack_dev::run(host.hosted, &mut stdout, &mut stderr);
    fs::write("function-answer", stdout).unwrap();
    std::io::stderr().write_all(&stderr).unwrap();
    std::process::exit(exit_code(code));
}

fn exit_code(code: ExitCode) -> i32 {
    [0, 1, 2, 3]
        .into_iter()
        .find(|&value| code == ExitCode::from(value))
        .expect("known host exit code")
        .into()
}

fn preview_run(project: &Path, state: &Path, caller_file: &Path, origin: &str) -> File {
    use std::os::unix::fs::DirBuilderExt;

    let id = "a".repeat(32);
    fs::create_dir(state).unwrap();
    let root = state.join(&id);
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let lock = File::create(root.join("worker.lock")).unwrap();
    lock.try_lock().unwrap();
    let caller = registry_thunderid_tooling::function_caller::read(
        "function-caller.yaml",
        &fs::read(caller_file).unwrap(),
    )
    .unwrap();
    fs::copy(
        caller_file.with_file_name(caller.signing_key_ref.name()),
        root.join("issuer-key"),
    )
    .unwrap();
    let input = serde_json::json!({
        "run_id": id, "project": project.canonicalize().unwrap(), "ttl_seconds": 60,
        "plan": {
            "issuer": "https://issuer.example.test",
            "products": [{"product": "breg", "project": ".", "audience": "registry"}],
            "people": {}, "journeyFile": "dev-journeys.yaml"
        },
        "preview": {
            "helper": "preview.mjs",
            "plan": {
                "file": "service.yaml", "workspaceRoot": ".", "ui": {"project": "web", "output": "dist"},
                "functions": {}, "functionProducts": {}, "preview": {}, "machineFunctions": [],
                "machineCallers": {"draft-notice": {"permits-functions-caller": {"kind": "service"}}},
                "product": {"id": "registry", "member": "records", "project": ".", "audience": "registry", "profile": "reader"},
                "serviceId": "permits", "declarationDigest": "fixture-digest"
            }
        },
        "schema_people": [], "breg_authority": null, "casework_principals": {}, "binaries": {}
    });
    fs::write(root.join("input.json"), input.to_string()).unwrap();
    let expires_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300;
    let report =
        serde_json::json!({"status": "ready", "application": origin, "expires_at": expires_at});
    fs::write(root.join("report.json"), report.to_string()).unwrap();
    lock
}

#[derive(Clone, Copy)]
enum AnswerFixture {
    Missing,
    TruncatedRedirect,
    TruncatedSuccess,
    OversizedSuccess,
    StreamedOversizedSuccess,
    Encoded,
    EncodedError,
    EncodedUnknown,
    Identity,
    ReflectedCredential,
    Marked {
        status: &'static str,
        headers: &'static str,
        unknown: bool,
    },
}

fn check_answer(preview: bool, failure: AnswerFixture, generated_key: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let scratch = tempfile::tempdir().unwrap();
    let (file, _) = caller_file(scratch.path(), &origin);
    let (observed_key, recorded_key) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        if !preview {
            let (socket, headers, _) = next_request(&listener);
            assert!(headers.starts_with("POST /oauth2/token HTTP/1.1\r\n"));
            reply(
                socket,
                "200 OK",
                "",
                &format!(r#"{{"access_token":"{BEARER}","token_type":"Bearer","expires_in":300}}"#),
            );
        }
        let (mut socket, headers, _) = next_request(&listener);
        drop(listener);
        assert!(headers.starts_with("POST /api/machine/functions/draft-notice HTTP/1.1\r\n"));
        let credential = headers
            .lines()
            .find_map(|line| line.strip_prefix("authorization: Bearer "))
            .expect("the function request carries a credential");
        let key = headers
            .lines()
            .find_map(|line| line.strip_prefix("idempotency-key: "))
            .unwrap();
        match failure {
            AnswerFixture::Missing => {}
            AnswerFixture::TruncatedRedirect => socket
                .write_all(b"HTTP/1.1 303 See Other\r\nLocation: /confirmation\r\nContent-Length: 10\r\nConnection: close\r\n\r\nshort")
                .unwrap(),
            AnswerFixture::TruncatedSuccess => socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\npartial-body-canary")
                .unwrap(),
            AnswerFixture::OversizedSuccess => socket
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 4194305\r\nConnection: close\r\n\r\n")
                .unwrap(),
            AnswerFixture::StreamedOversizedSuccess => {
                // With no declared length the caller must count the bytes it reads.
                socket.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n").unwrap();
                socket.write_all(&vec![b'x'; 4 * 1024 * 1024 + 1]).unwrap();
            }
            AnswerFixture::Encoded => {
                reply(socket, "200 OK", "Content-Encoding: gzip\r\n", "encoded");
            }
            // The encoding refusal must win even when the body cannot be read whole.
            AnswerFixture::EncodedError => socket
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Encoding: identity\r\n\
                    Content-Encoding: , identity, gzip ,\r\nContent-Length: 100\r\n\
                    Connection: close\r\n\r\nshort")
                .unwrap(),
            AnswerFixture::EncodedUnknown => reply(
                socket,
                "200 OK",
                "Content-Encoding: gzip\r\nRegistry-Function-Outcome: unknown\r\n",
                "encoded",
            ),
            AnswerFixture::Identity => {
                assert!(headers
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
                    .map(|(_, value)| value.trim())
                    .eq(["identity"]));
                reply(
                    socket,
                    "200 OK",
                    "Content-Encoding: , IdEnTiTy , , identity\r\n",
                    "plain",
                );
            }
            AnswerFixture::ReflectedCredential => reply(socket, "200 OK", "", credential),
            AnswerFixture::Marked { status, headers, .. } => write!(
                socket,
                "HTTP/1.1 {status}\r\n{headers}Content-Type: application/problem+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{CUSTOM_PROBLEM}",
                CUSTOM_PROBLEM.len()
            )
            .unwrap(),
        }
        observed_key.send(key.to_owned()).unwrap();
    });
    let key = if generated_key { "" } else { "request-key" };
    let (actual, stdout, stderr) = if preview {
        let state = scratch.path().join("state");
        let _lock = preview_run(scratch.path(), &state, &file, &origin);
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "run_preview_call_in_child"])
            .current_dir(scratch.path())
            .env("RSTACK_DEV_STATE_DIR", &state)
            .env(CHILD_KEY, key)
            .output()
            .unwrap();
        (
            output.status.code().unwrap(),
            fs::read(scratch.path().join("function-answer")).unwrap(),
            output.stderr,
        )
    } else {
        let mut args = vec![
            "host",
            "hosted-function-call",
            "draft-notice",
            "--caller",
            file.to_str().unwrap(),
        ];
        if !generated_key {
            args.extend(["--key", key]);
        }
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let result =
            registry_rstack_dev::run(Host::parse_from(args).hosted, &mut stdout, &mut stderr);
        (exit_code(result), stdout, stderr)
    };
    let sent_key = recorded_key
        .recv_timeout(Duration::from_secs(5))
        .expect("the function request reached the server");
    server.join().unwrap();
    let stderr = String::from_utf8(stderr).unwrap();
    let redirect = matches!(failure, AnswerFixture::TruncatedRedirect);
    if let AnswerFixture::Marked {
        status, unknown, ..
    } = failure
    {
        assert_eq!(
            actual,
            if !unknown && status.starts_with('4') {
                1
            } else {
                3
            },
            "{stderr}"
        );
        assert_eq!(stdout, CUSTOM_PROBLEM.as_bytes());
    } else if matches!(failure, AnswerFixture::Identity) {
        assert_eq!(actual, 0);
        assert!(stdout == b"plain");
    } else {
        assert_eq!(actual, if redirect { 0 } else { 3 });
        assert!(stdout.is_empty());
    }
    if generated_key {
        assert!(sent_key
            .strip_prefix("draft-notice-")
            .unwrap()
            .parse::<u64>()
            .is_ok());
    } else {
        assert_eq!(sent_key, key);
    }
    const UNAVAILABLE: &str =
        "the function answer could not be read within the 4 MiB response bound";
    match failure {
        AnswerFixture::Identity => assert!(stderr.is_empty()),
        AnswerFixture::Encoded | AnswerFixture::EncodedError => {
            let status = if matches!(failure, AnswerFixture::Encoded) {
                200
            } else {
                403
            };
            let diagnostic = format!(
                "rstack: function-answer-encoded: the function answered HTTP {status} with \
                 Content-Encoding gzip. rstack function call prints only an unencoded answer.\n"
            );
            assert!(stderr == diagnostic);
        }
        AnswerFixture::TruncatedRedirect => assert_eq!(
            stderr,
            format!("HTTP 303\nLocation: {origin}\nrstack: redirect response body unavailable. {UNAVAILABLE}\n")
        ),
        AnswerFixture::ReflectedCredential => {
            assert_eq!(stderr, "rstack: the function answer contained the caller credential\n");
        }
        AnswerFixture::Marked { unknown: false, .. } => {
            let key_line = if generated_key {
                format!("Idempotency-Key: {sent_key}\n")
            } else {
                String::new()
            };
            assert_eq!(stderr, format!("{key_line}rstack: nothing was written.\n"));
        }
        _ => {
            let mut diagnostic = format!("Idempotency-Key: {sent_key}\n{UNKNOWN_OUTCOME}\n");
            if !matches!(
                failure,
                AnswerFixture::Missing | AnswerFixture::Marked { .. } | AnswerFixture::EncodedUnknown
            ) {
                diagnostic.push_str(&format!("rstack: {UNAVAILABLE}\n"));
            }
            assert!(stderr == diagnostic);
        }
    }
}

#[test]
fn invocation_uses_the_generated_credential_and_reports_only_the_function_answer() {
    const UNKNOWN: &str = "Registry-Function-Outcome: unknown\r\n";
    check_invocations(&[
        ("200 OK", 0, false, false, "", None),
        ("200 OK", 0, false, true, "", None),
        ("403 Forbidden", 1, false, false, "", None),
        ("403 Forbidden", 3, false, false, UNKNOWN, None),
        ("403 Forbidden", 3, false, true, UNKNOWN, None),
        ("403 Forbidden", 3, true, false, UNKNOWN, None),
        ("503 Service Unavailable", 3, false, false, "", None),
        ("200 OK", 3, true, false, "", None),
    ]);
}

#[test]
fn recognizes_normalized_outcome_markers() {
    check_invocations(&[
        (
            "403 Forbidden",
            3,
            false,
            false,
            "rEgIsTrY-fUnCtIoN-oUtCoMe: \tUnKnOwN \t\r\n",
            None,
        ),
        (
            "403 Forbidden",
            3,
            false,
            false,
            "Registry-Function-Outcome: settled, UNKNOWN , pending\r\n",
            None,
        ),
        (
            "403 Forbidden",
            3,
            false,
            false,
            "Registry-Function-Outcome: settled\r\nregistry-function-outcome: Unknown\r\n",
            None,
        ),
        (
            "403 Forbidden",
            1,
            false,
            false,
            "Registry-Function-Outcome: known, unknown-result\r\n",
            None,
        ),
    ]);
}

#[test]
fn reports_only_safe_redirect_origins() {
    let cases = [
        (
            "Location: https://fixture-user:fixture-password@example.test:8443/private/token?key=fixture-token#fragment\r\n",
            Some("https://example.test:8443"),
        ),
        ("Location: /private/token?key=fixture-token#fragment\r\n", Some("{origin}")),
        ("Location: //example.test/private/token\r\n", Some("http://example.test")),
        ("Location: /synthetic-function-token-canary\r\n", Some("[omitted]")),
        ("Location: ftp://example.test/private\r\n", Some("[omitted]")),
        ("Location: https://[invalid\r\n", Some("[omitted]")),
        ("Location: https://exa\tmple.test/private\r\n", Some("[omitted]")),
        ("Location: https://example.test/\u{0080}\r\n", Some("[omitted]")),
        ("", None),
    ];
    let cases = cases
        .map(|(header, location)| ("307 Temporary Redirect", 0, false, false, header, location));
    check_invocations(&cases);
}

type InvocationCase = (
    &'static str,
    u8,
    bool,
    bool,
    &'static str,
    Option<&'static str>,
);

fn check_invocations(cases: &[InvocationCase]) {
    for &(status, expected, reflected, generated_key, extra_headers, redirect_location) in cases {
        let unknown = status == "403 Forbidden" && expected == 3;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let redirect_location =
            redirect_location.map(|location| location.replace("{origin}", &origin));
        let scratch = tempfile::tempdir().unwrap();
        let (file, kid) = caller_file(scratch.path(), &origin);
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
            let assertion = url::form_urlencoded::parse(&body)
                .find_map(|(name, value)| (name == "client_assertion").then_some(value))
                .expect("client assertion");
            let mut jwt = assertion.split('.');
            let decode = |part: &str| -> Value {
                serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
            };
            let header = decode(jwt.next().unwrap());
            let claims = decode(jwt.next().unwrap());
            assert_eq!(header["kid"], kid);
            assert_eq!(claims["iss"], "permits-functions-caller");
            assert_eq!(claims["sub"], "permits-functions-caller");
            assert_eq!(claims["aud"], format!("{origin}/"));
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let expiry = claims["exp"].as_u64().unwrap();
            assert_eq!(expiry - claims["iat"].as_u64().unwrap(), 60);
            assert!((now + 1..=now + 60).contains(&expiry));
            assert!(claims["jti"].as_str().is_some_and(|jti| jti.len() == 26
                && jti
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())));
            reply(
                socket,
                "200 OK",
                "",
                &format!(r#"{{"access_token":"{BEARER}","token_type":"Bearer","expires_in":300}}"#),
            );
            let (socket, headers, body) = next_request(&listener);
            assert!(headers
                .starts_with("PATCH /api/machine/functions/draft-notice/suffix HTTP/1.1\r\n"));
            assert!(headers.contains(&format!("authorization: Bearer {BEARER}\r\n")));
            let key = headers
                .lines()
                .find_map(|line| line.strip_prefix("idempotency-key: "))
                .unwrap();
            if generated_key {
                assert!(key
                    .strip_prefix("draft-notice-")
                    .is_some_and(|minute| minute.parse::<u64>().is_ok()));
            } else {
                assert_eq!(key, "nightly-2026-01-01");
            }
            assert_eq!(body, br#"{"reference":"example"}"#);
            reply(
                socket,
                status,
                extra_headers,
                if reflected {
                    BEARER
                } else {
                    r#"{"answer":"ready"}"#
                },
            );
            key.to_owned()
        });
        let mut args = vec![
            "host",
            "hosted-function-call",
            "draft-notice",
            "--caller",
            file.to_str().unwrap(),
            "--path",
            "/suffix",
            "--method",
            "PATCH",
            "--body",
            input.to_str().unwrap(),
        ];
        if !generated_key {
            args.extend(["--key", "nightly-2026-01-01"]);
        }
        let host = Host::parse_from(args);
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        // The Coordinator tool runs the shared host from an active runtime.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = runtime
            .block_on(async { registry_rstack_dev::run(host.hosted, &mut stdout, &mut stderr) });
        assert_eq!(
            outcome,
            ExitCode::from(expected),
            "{status}, outcome unknown: {unknown}: {}",
            String::from_utf8_lossy(&stderr)
        );
        if reflected {
            assert!(stdout.is_empty());
        } else {
            assert_eq!(stdout, br#"{"answer":"ready"}"#);
        }
        let stderr = String::from_utf8(stderr).unwrap();
        assert!(!stderr.contains(BEARER));
        let sent_key = server.join().unwrap();
        let keys: Vec<_> = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("Idempotency-Key: "))
            .collect();
        if generated_key || unknown {
            assert_eq!(keys, [sent_key.as_str()], "{stderr}");
        } else {
            assert!(keys.is_empty(), "{stderr}");
        }
        if unknown {
            assert!(stderr.contains(UNKNOWN_OUTCOME), "{stderr}");
        } else if status.starts_with('3') {
            let mut diagnostic = format!("HTTP {}\n", &status[..3]);
            if let Some(location) = redirect_location {
                diagnostic.push_str(&format!("Location: {location}\n"));
            }
            assert_eq!(stderr, diagnostic);
        } else if generated_key {
            assert_eq!(stderr, format!("Idempotency-Key: {sent_key}\n"));
        } else if !reflected {
            assert!(stderr.is_empty(), "{stderr}");
        }
    }
}

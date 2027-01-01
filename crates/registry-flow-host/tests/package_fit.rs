// SPDX-License-Identifier: Apache-2.0
//! An installation that does not fit its runtime file or package. The offline
//! check and startup must name the same setting and the same correction.
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const EXAMPLES: &str = "../../products/flow/examples";
const NESTED: &str = "../registry-flow-core/tests/nested_prepare";

struct Deployment {
    dir: tempfile::TempDir,
    root: PathBuf,
    installation: Value,
    runtime: Value,
}

impl Deployment {
    /// The built package of `project`, a runtime file that names it, and
    /// `installation` with a file provider for its secrets.
    fn new(project: &str, installation: impl FnOnce(&Path) -> Value) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let package = root.join("package");
        let digest = registry_flow_core::load(project)
            .unwrap()
            .build(&package)
            .unwrap();
        for name in ["audit", "hook"] {
            write_private(&root.join(name), &[b'a'; 32]);
        }
        fs::write(
            root.join("jwks.json"),
            include_bytes!(
                "../../../products/platform/examples/identity/keys/case-portal.jwks.json"
            ),
        )
        .unwrap();
        fs::write(
            root.join("service.yaml"),
            "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter: {actorKind: service, accessProfiles: {flow: [inspect]}}
  inspector: {actorKind: service, accessProfiles: {flow: [intake]}}
  address-notifier: {actorKind: service, accessProfiles: {breg: [notify]}}
",
        )
        .unwrap();
        let mut installation = installation(&root);
        installation["apiVersion"] =
            json!("id.registrystack.org/formats/flow/installation/v1alpha2");
        installation["kind"] = json!("FlowInstallation");
        installation["secretProviders"] = json!({"file": {"root": root}});
        let runtime = json!({
            "apiVersion": "id.registrystack.org/formats/flow/runtime/v1alpha1",
            "kind": "FlowRuntimeConfig",
            "secretProviders": {"file": {"root": root}},
            "database": {"runtimeUrlRef": "secret:file/database",
                "migrationUrlRef": "secret:file/database", "transport": "loopback-plaintext"},
            "databaseId": "address",
            "institution": "town",
            "package": {"root": package, "expectedDigest": digest},
            "service": root.join("service.yaml"),
            "listener": {"bind": "127.0.0.1:8129", "tlsTermination": "development-loopback"},
            "authentication": {"issuer": "https://issuer.example/flow", "audience": "flow",
                "jwksSource": {"type": "static", "documentRef": "secret:file/jwks.json"}},
            "clients": {"counter": {"role": "counter", "scopes": {"inspect": "read-all"}}},
            "audit": {"hashKeyRef": "secret:file/audit"},
            "auditFile": root.join("journal"),
            "sweepSeconds": 1,
            "maximumDelaySeconds": 10,
            "retention": {"payloadSeconds": 3600, "historySeconds": 3600,
                "auditSeconds": 86400, "backupSeconds": 86400}
        });
        Self {
            dir,
            root,
            installation,
            runtime,
        }
    }

    /// A package with one signed event and one registry read.
    fn notify() -> Self {
        Self::new("tests/fixtures/address-change", |root| {
            let contracts = "tests/fixtures/address-change/contracts/providers";
            write_private(&root.join("token"), b"fixture");
            let mut receiver = contract(root, &format!("{contracts}/breg.local_office.json"));
            receiver["endpoint"] = json!("http://127.0.0.1:8809");
            receiver["audience"] = json!("urn:office");
            receiver["operations"] = json!({"notify": {"role": "address-notifier",
                "profile": "notify", "tokenRef": "secret:file/token",
                "attemptTimeoutMilliseconds": 2000,
                "variants": [{"settings":{"projection":"receipt"},"register":{
                    "source":"local_office","registryRevision":format!("sha256:{}","a".repeat(64)),
                    "read":{"recordType":"receipt","route":"receipts","dataset":"receipts","recordId":"record",
                        "status":"current","fields":{"received":"received"}}}}]}});

            json!({
                "providers": {
                    "source": contract(root, &format!("{contracts}/breg.residents.json")),
                    "receiver": receiver,
                },
                "hooks": {"notify": {"provider": "source", "source": "residents",
                    "eventType": "address_changed", "schema": "urn:change",
                    "replaySeconds": 3600, "objectType": "resident",
                    "hmacSha256KeyRef": "secret:file/hook",
                    "projection": {"recordRef": "reference", "eventId": "id"}}}
            })
        })
    }

    /// A package whose local steps need work limits.
    fn nested() -> Self {
        Self::new(NESTED, |root| {
            json!({
                "workLimits": {"rows": 585, "predicates": 288, "tables": 1, "bytes": 426021},
                "providers": {"office":
                    contract(root, &format!("{NESTED}/contracts/providers/desk.facilities.json"))},
                "hooks": {}
            })
        })
    }

    fn write(&self) {
        for (name, document) in [
            ("installation.yaml", &self.installation),
            ("runtime.yaml", &self.runtime),
        ] {
            fs::write(self.root.join(name), document.to_string()).unwrap();
        }
    }

    fn host(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_flow-host"));
        command
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--posture", "development", "--installation"])
            .arg(self.root.join("installation.yaml"));
        command
    }

    fn with_runtime(&self, args: &[&str]) -> Output {
        self.host()
            .arg("--runtime")
            .arg(self.root.join("runtime.yaml"))
            .args(args)
            .output()
            .unwrap()
    }

    fn report(&self, args: &[&str], code: i32) -> Value {
        let output = self.with_runtime(&[&["check", "--format", "json"][..], args].concat());
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stderr.is_empty());
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn checked(&self, args: &[&str], code: i32) -> Vec<Value> {
        let mut report = self.report(args, code);
        serde_json::from_value(report["diagnostics"].take()).unwrap()
    }

    /// The one finding of the offline check, which startup must repeat.
    fn refused(&self) -> Value {
        self.write();
        let mut found = self.checked(&[], 1);
        assert_eq!(found.len(), 1, "{found:?}");
        let found = found.remove(0);
        let startup = self.with_runtime(&["capabilities"]);
        assert_eq!(startup.status.code(), Some(1));
        assert!(startup.stdout.is_empty());
        let refusal: Value = serde_json::from_slice(&startup.stderr).unwrap();
        assert!(!refusal.to_string().contains(self.root.to_str().unwrap()));
        let started = &refusal["diagnostic"];
        for member in ["code", "path", "artifact", "suggestedAction"] {
            assert_eq!(started[member], found[member], "{refusal}");
        }
        let file = Path::new(found["source"]["file"].as_str().unwrap())
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(started["source"]["file"], file);
        found
    }

    fn close(self) {
        self.dir.close().unwrap();
    }
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// Install the provider contract at `path` and approve its bytes.
fn contract(root: &Path, path: &str) -> Value {
    approve(root, path, fs::read(path).unwrap())
}

fn approve(root: &Path, path: &str, bytes: Vec<u8>) -> Value {
    let name = Path::new(path).file_name().unwrap().to_str().unwrap();
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    fs::write(root.join(name), &bytes).unwrap();
    json!({"provider": document["provider"], "contractRef": format!("secret:file/{name}"),
        "expectedDigest": sha256_uri(&bytes)})
}

fn assert_finding(found: &Value, code: &str, path: &str, action: &str) {
    assert_eq!(found["code"], code, "{found}");
    assert_eq!(found["path"], path, "{found}");
    assert!(
        found["suggestedAction"].as_str().unwrap().contains(action),
        "{found}"
    );
}

fn last_line(output: &Output) -> String {
    let text = String::from_utf8(output.stdout.clone()).unwrap();
    text.lines().last().unwrap().to_owned()
}

#[test]
fn a_fitting_installation_passes_the_check_and_starts() {
    for deployment in [Deployment::notify(), Deployment::nested()] {
        deployment.write();
        let report = deployment.report(&["--deny-warnings"], 0);
        assert_eq!(report["diagnostics"], json!([]));
        assert_eq!(report["packageCompared"], true);
        let compared = deployment.with_runtime(&["check"]);
        assert_eq!(last_line(&compared), "0 errors, 0 warnings in 2 files");
        let started = deployment.with_runtime(&["capabilities"]);
        assert_eq!(started.status.code(), Some(0), "{started:?}");
        let report: Value = serde_json::from_slice(&started.stdout).unwrap();
        assert!(report.get("capabilityVersion").is_none());
        assert!(report["processes"].is_object());
        assert!(report["operations"].is_array());
        deployment.close();
    }
}

#[test]
fn a_check_without_a_runtime_file_ends_by_saying_what_it_did_not_compare() {
    let mut deployment = Deployment::nested();
    deployment
        .installation
        .as_object_mut()
        .unwrap()
        .remove("workLimits");
    deployment.write();
    let output = deployment.host().arg("check").output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let last = last_line(&output);
    assert!(last.contains("package was not compared"), "{last}");
    assert!(last.contains("--runtime FILE"), "{last}");

    let output = deployment
        .host()
        .args(["check", "--format", "json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["packageCompared"], false);
    deployment.close();
}

#[test]
fn one_check_finds_a_key_source_and_the_missing_work_limits() {
    let mut deployment = Deployment::nested();
    deployment
        .installation
        .as_object_mut()
        .unwrap()
        .remove("workLimits");
    let limits = deployment.refused();
    assert_finding(
        &limits,
        "flow.installation.work-limits",
        "",
        "workLimits: {rows: 585, predicates: 288, tables: 1, bytes: 426021}",
    );
    deployment.runtime["authentication"]["jwksSource"]["type"] = json!("test-issuer");
    deployment.write();
    let report = deployment.report(&[], 1);
    assert_eq!(report["packageCompared"], true);
    let found: Vec<Value> = serde_json::from_value(report["diagnostics"].clone()).unwrap();
    let codes: Vec<&Value> = found
        .iter()
        .filter(|finding| finding["severity"] == "error")
        .map(|finding| &finding["code"])
        .collect();
    assert_eq!(
        codes,
        [
            "flow.installation.work-limits",
            "flow.runtime.key-source-not-static"
        ]
    );
    let startup = deployment.with_runtime(&["capabilities"]);
    let refusal: Value = serde_json::from_slice(&startup.stderr).unwrap();
    assert_eq!(refusal["code"], "flow.deployment.incompatible");
    let started = &refusal["diagnostic"];
    assert_finding(
        started,
        "flow.runtime.key-source-not-static",
        "/authentication/jwksSource/type",
        "type: static",
    );
    assert_eq!(started["source"]["file"], "runtime.yaml");
    deployment.close();
}

#[test]
fn a_mistake_in_the_service_file_is_named_with_its_place() {
    let deployment = Deployment::nested();
    let service = deployment.root.join("service.yaml");
    let good = fs::read_to_string(&service).unwrap();
    for (roles, code, path, action) in [
        (
            format!(
                "{good}  officer: {{actorKind: human, claims: [registry_actor_kind], accessProfiles: {{flow: [inspect]}}}}\n"
            ),
            "rstack.service.invalid-roles",
            "/roles/officer/claims",
            "List holder claim names",
        ),
        (
            good.replace("flow: [inspect]", "flow: []"),
            "rstack.service.invalid-roles",
            "/roles/counter/accessProfiles",
            "Use local identifiers",
        ),
    ] {
        fs::write(&service, roles).unwrap();
        let found = deployment.refused();
        assert_finding(&found, code, path, action);
        assert_eq!(found["source"]["file"], service.to_str().unwrap());
        assert!(found["source"]["line"].is_number(), "{found}");
    }
    deployment.close();
}

#[test]
fn a_service_file_that_cannot_be_used_is_named_at_its_setting() {
    let deployment = Deployment::nested();
    deployment.write();
    fs::remove_file(deployment.root.join("service.yaml")).unwrap();
    let found = deployment.checked(&[], 1);
    assert_eq!(found.len(), 1, "{found:?}");
    let startup = deployment.with_runtime(&["capabilities"]);
    let refusal: Value = serde_json::from_slice(&startup.stderr).unwrap();
    for (finding, action) in [
        (&found[0], "Name the service definition"),
        (&refusal["diagnostic"], "Check that the file exists"),
    ] {
        assert_finding(finding, "flow.runtime.service-invalid", "/service", action);
    }
    assert_eq!(refusal["diagnostic"]["source"]["file"], "runtime.yaml");
    deployment.close();
}

/// A command that starts with these files must refuse. Its words, and that the
/// marked secret and its beginning appear in none of them.
fn refused_secret(deployment: &Deployment, command: &str) -> Value {
    let output = deployment.with_runtime(&[command]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty());
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(!text.contains(&MARKED[..4]), "{text}");
    let refusal: Value = serde_json::from_str(&text).unwrap();
    let found = refusal["diagnostic"].clone();
    assert_eq!(found["source"]["file"], "runtime.yaml", "{refusal}");
    found
}

const MARKED: &str = "Zq7vMarkedSecret";

#[test]
fn a_secret_that_cannot_be_used_is_named_at_its_setting_without_its_value() {
    let mut deployment = Deployment::nested();
    deployment.write();
    let audit = "/audit/hashKeyRef";
    let keys = "/authentication/jwksSource/documentRef";
    let database = "/database/runtimeUrlRef";
    let private_key = json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "one",
        "x": "AQAB", "y": "AQAB", "d": MARKED}]});
    let long = format!("{MARKED}{MARKED}{MARKED}");
    let random = "openssl rand -hex 32";
    for (name, bytes, command, path, action) in [
        ("audit", MARKED.into(), "capabilities", audit, random),
        ("audit", format!("{long}\0"), "capabilities", audit, random),
        ("audit", String::new(), "capabilities", audit, random),
        (
            "jwks.json",
            long.clone(),
            "capabilities",
            keys,
            "public keys",
        ),
        (
            "jwks.json",
            private_key.to_string(),
            "capabilities",
            keys,
            "public keys",
        ),
        (
            "database",
            format!("postgres://flow:{MARKED}@database.example/registry"),
            "migrate",
            database,
            "postgres://USER:PASSWORD@HOST:PORT/DATABASE",
        ),
        ("database", long.clone(), "migrate", database, "postgres://"),
    ] {
        let file = deployment.root.join(name);
        let good = fs::read(&file).ok();
        write_private(&file, bytes.as_bytes());
        let found = refused_secret(&deployment, command);
        assert_finding(&found, "flow.runtime.secret-unusable", path, action);
        assert!(!found.to_string().contains("database.example"), "{found}");
        match good {
            Some(good) => write_private(&file, &good),
            None => fs::remove_file(&file).unwrap(),
        }
    }
    // The file of a secret is missing.
    let found = refused_secret(&deployment, "migrate");
    assert_finding(
        &found,
        "flow.runtime.secret-unusable",
        database,
        "Create the secret",
    );

    write_private(&deployment.root.join("session.json"), long.as_bytes());
    deployment.runtime["authentication"]["callContext"] = json!({
        "trustDomain": "https://permits.example",
        "jwksSource": {"type": "static", "documentRef": "secret:file/session.json"}});
    deployment.write();
    let found = refused_secret(&deployment, "capabilities");
    assert_finding(
        &found,
        "flow.runtime.secret-unusable",
        "/authentication/callContext/jwksSource/documentRef",
        "public keys of Session",
    );
    deployment.close();
}

const UNUSABLE: &str = "flow.runtime.database-unusable";

#[test]
fn a_database_that_does_not_answer_is_named_without_its_address() {
    let deployment = Deployment::nested();
    deployment.write();
    // Reserve the port without listening so both connection attempts are refused.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = socket.local_addr().unwrap().port();
    let address = format!("postgres://{MARKED}:{MARKED}@127.0.0.1:{port}/{MARKED}");
    write_private(&deployment.root.join("database"), address.as_bytes());
    for (command, path) in [
        ("migrate", "/database/migrationUrlRef"),
        ("plan", "/database/runtimeUrlRef"),
    ] {
        let found = refused_secret(&deployment, command);
        assert_finding(&found, UNUSABLE, path, "Check that the server runs");
        assert!(!found.to_string().contains(&port.to_string()), "{found}");
    }
    deployment.close();
}

#[test]
#[ignore = "fresh loopback FLOW_TEST_DATABASE_URL that demands a password"]
fn a_database_that_refuses_the_start_is_named_with_the_reason() {
    let mut deployment = Deployment::nested();
    deployment.write();
    let good = url::Url::parse(&std::env::var("FLOW_TEST_DATABASE_URL").unwrap()).unwrap();
    let mut wrong_password = good.clone();
    wrong_password.set_password(Some(MARKED)).unwrap();
    let mut unknown_login = good.clone();
    unknown_login.set_username(MARKED).unwrap();
    let mut no_database = good.clone();
    no_database.set_path(&format!("/{MARKED}"));
    let refused = |deployment: &Deployment, address: &url::Url, action: &str| {
        write_private(
            &deployment.root.join("database"),
            address.as_str().as_bytes(),
        );
        let found = refused_secret(deployment, "plan");
        assert_finding(&found, UNUSABLE, "/database/runtimeUrlRef", action);
        let secret = good.password().unwrap();
        assert!(!found.to_string().contains(secret));
    };
    refused(&deployment, &wrong_password, "Check the user");
    refused(&deployment, &unknown_login, "Check the user");
    refused(&deployment, &no_database, "Create the database");
    refused(&deployment, &good, "Run migrate");
    // This server offers no TLS.
    deployment.runtime["database"]["transport"] = json!("verified-tls");
    deployment.write();
    refused(&deployment, &good, "The server must offer TLS");
    // After the migration the same start finds its tables.
    deployment.runtime["database"]["transport"] = json!("loopback-plaintext");
    deployment.write();
    for command in ["migrate", "plan"] {
        let output = deployment.with_runtime(&[command]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
    }
    deployment.close();
}

#[test]
fn a_client_whose_role_may_not_call_is_named_by_the_check_and_the_start() {
    let deployment = Deployment::nested();
    let service = deployment.root.join("service.yaml");
    let good = fs::read_to_string(&service).unwrap();
    let role = "  counter: {actorKind: service, accessProfiles: {flow: [inspect]}}\n";
    for (written, message, action) in [
        ("", "has no role counter", "add the role there"),
        (
            "  counter: {actorKind: human, accessProfiles: {flow: [inspect]}}\n",
            "is not for programs",
            "actorKind: service",
        ),
        (
            "  counter: {actorKind: service, accessProfiles: {partner: [notify]}}\n",
            "no access profile for Flow",
            "accessProfiles",
        ),
    ] {
        assert!(good.contains(role));
        fs::write(&service, good.replace(role, written)).unwrap();
        let found = deployment.refused();
        assert_finding(
            &found,
            "flow.runtime.client-role",
            "/clients/counter/role",
            action,
        );
        assert!(
            found["message"].as_str().unwrap().contains(message),
            "{found}"
        );
        assert!(found["source"]["line"].is_number(), "{found}");
    }
    deployment.close();
}

#[test]
fn work_limits_below_the_package_name_what_is_too_low() {
    let mut deployment = Deployment::nested();
    deployment.installation["workLimits"]["rows"] = json!(584);
    let found = deployment.refused();
    assert_finding(
        &found,
        "flow.installation.work-limits",
        "/workLimits",
        "rows: 585, predicates: 288, tables: 1, bytes: 426021",
    );
    assert!(found["source"]["line"].is_number());
    let message = found["message"].as_str().unwrap();
    assert!(message.ends_with("for rows."), "{message}");
    deployment.close();
}

#[test]
fn the_providers_must_be_those_of_the_package() {
    let permit = format!("{EXAMPLES}/permit/contracts/providers");
    let mut deployment = Deployment::notify();
    let installation = deployment.installation.clone();

    deployment.installation["providers"]
        .as_object_mut()
        .unwrap()
        .remove("source");
    let missing = deployment.refused();
    assert_finding(
        &missing,
        "flow.installation.missing-provider",
        "/providers",
        "under providers",
    );
    assert!(missing["message"]
        .as_str()
        .unwrap()
        .contains("source (breg.residents)"));

    deployment.installation = installation.clone();
    deployment.installation["providers"]["spare"] =
        contract(&deployment.root, &format!("{permit}/breg.events.json"));
    assert_finding(
        &deployment.refused(),
        "flow.installation.unused-provider",
        "/providers/spare",
        "Remove spare",
    );

    deployment.installation = installation.clone();
    deployment.installation["providers"]["receiver"] = contract(
        &deployment.root,
        &format!("{permit}/casework.municipal.json"),
    );
    assert_finding(
        &deployment.refused(),
        "flow.installation.other-provider",
        "/providers/receiver/provider",
        "provider: breg.local_office",
    );

    deployment.installation = installation;
    let receiver = "tests/fixtures/address-change/contracts/providers/breg.local_office.json";
    let mut bytes = fs::read(receiver).unwrap();
    bytes.push(b'\n');
    let approved = approve(&deployment.root, receiver, bytes);
    deployment.installation["providers"]["receiver"]["expectedDigest"] =
        approved["expectedDigest"].clone();
    assert_finding(
        &deployment.refused(),
        "flow.installation.other-contract",
        "/providers/receiver/expectedDigest",
        "approved",
    );
    deployment.close();
}

/// An update also opens the installation that open runs started with. The
/// refusal names the connection and the file of that earlier installation.
#[test]
fn an_update_names_the_provider_that_the_earlier_installation_lacks() {
    let permit = format!("{EXAMPLES}/permit/contracts/providers");
    let deployment = Deployment::notify();
    deployment.write();
    let mut missing = deployment.installation.clone();
    missing["providers"]
        .as_object_mut()
        .unwrap()
        .remove("source");
    let mut other = deployment.installation.clone();
    other["providers"]["receiver"] = contract(
        &deployment.root,
        &format!("{permit}/casework.municipal.json"),
    );
    let earlier = deployment.root.join("earlier.yaml");
    for (installation, code, path, named) in [
        (
            missing,
            "missing-provider",
            "/providers",
            "source (breg.residents)",
        ),
        (
            other,
            "other-provider",
            "/providers/receiver/provider",
            "breg.local_office",
        ),
    ] {
        fs::write(&earlier, installation.to_string()).unwrap();
        let output = deployment
            .host()
            .arg("--prior-installation")
            .arg(&earlier)
            .arg("--runtime")
            .arg(deployment.root.join("runtime.yaml"))
            .args(["plan", "--prior"])
            .arg(deployment.root.join("runtime.yaml"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let refusal: Value = serde_json::from_slice(&output.stderr).unwrap();
        let found = &refusal["diagnostic"];
        assert_finding(found, &format!("flow.installation.{code}"), path, "");
        let text = found.to_string();
        assert!(text.contains(named), "{refusal}");
        assert_eq!(found["source"]["file"], "earlier.yaml", "{refusal}");
    }
    deployment.close();
}

#[test]
fn the_hooks_must_be_those_of_the_package() {
    let mut deployment = Deployment::notify();
    let hook = deployment.installation["hooks"]["notify"].clone();
    let changed = |member: &str, value: Value| {
        let mut hook = hook.clone();
        hook[member] = value;
        json!({"notify": hook})
    };
    for (hooks, code, path, action) in [
        (json!({}), "missing-hook", "/hooks", "hook named notify"),
        (
            json!({"other": hook}),
            "unused-hook",
            "/hooks/other",
            "remove the hook",
        ),
        (
            changed("provider", json!("receiver")),
            "hook-provider",
            "/hooks/notify/provider",
            "provider: source",
        ),
        (
            changed("eventType", json!("address_deleted")),
            "hook-event",
            "/hooks/notify/eventType",
            "eventType: address_changed",
        ),
        (
            changed("objectType", json!("proposal")),
            "hook-event",
            "/hooks/notify/eventType",
            "omit actionId",
        ),
        (
            changed("projection", json!({"recordRef": "reference"})),
            "hook-projection",
            "/hooks/notify/projection",
            "eventId, recordRef",
        ),
    ] {
        deployment.installation["hooks"] = hooks;
        let code = format!("flow.installation.{code}");
        assert_finding(&deployment.refused(), &code, path, action);
    }
    deployment.close();
}

#[test]
fn a_package_that_is_not_the_approved_one_is_named_in_the_runtime_file() {
    let mut deployment = Deployment::notify();
    deployment.runtime["package"]["expectedDigest"] = json!(format!("sha256:{}", "0".repeat(64)));
    assert_finding(
        &deployment.refused(),
        "flow.runtime.package-mismatch",
        "/package/root",
        "approved digest",
    );
    assert_eq!(deployment.report(&[], 1)["packageCompared"], false);
    deployment.close();
}

/// The files and the digest of each package are right, so its digest is not
/// the thing to correct.
#[test]
fn an_intact_package_that_this_release_refuses_says_why() {
    use registry_platform_config::package::{write_package, PackageLimits};
    let limits = PackageLimits {
        max_files: 64,
        max_file_bytes: 1 << 20,
        max_total_bytes: 1 << 23,
        max_depth: 3,
        max_path_bytes: 256,
    };
    let mut deployment = Deployment::notify();
    let project = registry_flow_core::load("tests/fixtures/address-change").unwrap();
    let version = project.plan.project.version.to_string();
    let plan = fs::read(deployment.root.join("package/plan.json")).unwrap();
    let source = String::from_utf8(project.sources()["flow.yaml"].clone()).unwrap();
    let retired = source.replace("flow/project/v1alpha2", "flow/project/v1alpha1");
    for (name, changed, code, action) in [
        (
            "retired",
            retired,
            "config.retired-api-version",
            "build the package again from a v1alpha2 project",
        ),
        (
            "unknown",
            format!("{source}\nlater: true\n"),
            "config.unknown-key",
            "",
        ),
    ] {
        assert_ne!(source, changed);
        let mut files = project.sources().clone();
        files.insert("flow.yaml".into(), changed.into_bytes());
        files.insert("plan.json".into(), plan.clone());
        let package = deployment.root.join(name);
        let written = write_package(&package, &files, Some(&version), &limits, "").unwrap();
        let verified = registry_flow_core::verify(&package, written.digest()).unwrap_err();
        deployment.runtime["package"] =
            json!({"root": package, "expectedDigest": written.digest()});
        let found = deployment.refused();
        assert_finding(&found, code, "/package/root", action);
        assert_eq!(found["message"], json!(verified[0].message));

        // A changed file of the same package is no approved package at all.
        fs::write(package.join("flow.yaml"), &source).unwrap();
        assert_finding(
            &deployment.refused(),
            "flow.runtime.package-mismatch",
            "/package/root",
            "approved digest",
        );
    }
    deployment.close();
}

#[test]
fn a_comparison_that_did_not_run_is_never_reported_as_passed() {
    let mut deployment = Deployment::nested();
    let package = deployment.runtime["package"]["root"].take();
    deployment.runtime["package"]["root"] = json!("${FLOW_PACKAGE_PATH}");
    deployment.write();
    let found = deployment.checked(&[], 0);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["severity"], "warning");
    assert_finding(
        &found[0],
        "flow.installation.not-compared",
        "",
        "--environment",
    );
    let denied = deployment.report(&["--deny-warnings"], 1);
    assert_eq!(denied["packageCompared"], false);
    let filled = deployment
        .host()
        .env("FLOW_PACKAGE_PATH", package.as_str().unwrap())
        .arg("--runtime")
        .arg(deployment.root.join("runtime.yaml"))
        .args(["check", "--environment", "--deny-warnings"])
        .output()
        .unwrap();
    assert_eq!(filled.status.code(), Some(0), "{filled:?}");

    deployment.installation["workLimits"]["rows"] = json!(0);
    deployment.write();
    let broken = deployment.with_runtime(&["check"]);
    assert_eq!(broken.status.code(), Some(1));
    assert!(last_line(&broken).contains("package was not compared"));
    assert_eq!(deployment.report(&[], 1)["packageCompared"], false);
    deployment.close();
}

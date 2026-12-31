// SPDX-License-Identifier: Apache-2.0
use std::{path::Path, process::Command};

#[cfg(unix)]
#[tokio::test]
async fn production_bootstrap_checks_role_and_path_before_returning_a_pool() {
    use registry_flow::{Database, Error};
    use std::{fs, os::unix::fs::PermissionsExt};
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let runtime = root.join("runtime.yaml");
    let service = root.join("service.yaml");
    let example = include_str!("../../../products/flow/examples/runtime/runtime.yaml");
    let text: String = example
        .lines()
        .map(|line| match line.split_once("\"${") {
            Some((before, rest)) if rest.starts_with("FLOW_APPROVED_DIGEST") => {
                format!("{before}\"sha256:{}\"\n", "0".repeat(64))
            }
            Some((before, rest)) if rest.starts_with("FLOW_SERVICE_FILE") => {
                format!("{before}{}\n", service.display())
            }
            Some((before, rest)) if rest.starts_with("FLOW_AUDIT_FILE") => {
                format!("{before}{}\n", root.join("audit.jsonl").display())
            }
            Some((before, _)) => format!("{before}{}\n", root.display()),
            None => format!("{line}\n"),
        })
        .collect();
    let config = text
        .replace("development-loopback", "loopback-plaintext")
        .replace(
            "  environment: {}",
            &format!("  file: {{root: {}}}", root.display()),
        )
        .replace("secret:env/FLOW_DATABASE_URL", "secret:file/runtime")
        .replace("secret:env/FLOW_MIGRATION_URL", "secret:file/migration")
        .replace("secret:env/FLOW_JWKS", "secret:file/jwks")
        .replace("secret:env/FLOW_AUDIT_KEY", "secret:file/audit");
    fs::write(&runtime, config).unwrap();
    let connection = root.join("runtime");
    fs::write(&connection, "postgres://flow_runtime@127.0.0.1/unused").unwrap();
    fs::set_permissions(&connection, fs::Permissions::from_mode(0o600)).unwrap();
    let roles = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  counter-intake: {actorKind: service, accessProfiles: {flow: [intake]}}
  flow-operator: {actorKind: service, accessProfiles: {flow: [operations]}}
";
    let load = || Database::from_runtime(&runtime, Some("production"), false);
    fs::write(&service, roles).unwrap();
    assert!(load().await.is_ok());
    fs::set_permissions(&service, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(matches!(load().await, Err(Error::Invalid)));
    fs::set_permissions(&service, fs::Permissions::from_mode(0o600)).unwrap();
    for bad in [
        roles.replace("actorKind: service", "actorKind: human"),
        roles.replace("flow: [operations]", "breg: [operations]"),
    ] {
        fs::write(&service, bad).unwrap();
        assert!(matches!(load().await, Err(Error::Denied)));
    }
    fs::write(&service, roles).unwrap();
    // The runtime file, the service file and the secrets lie here. The package
    // and the secrets get a folder of their own that others may write.
    let open = root.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o770)).unwrap();
    let text = fs::read_to_string(&runtime).unwrap();
    let place = |line: &str| line.replace(root.to_str().unwrap(), open.to_str().unwrap());
    let package = text
        .lines()
        .find(|line| line.trim_start().starts_with("root:"))
        .unwrap();
    let secrets = format!("file: {{root: {}}}", root.display());
    assert!(text.contains(&secrets));
    for (from, code, path) in [
        (package, "flow.runtime.package-unusable", "/package/root"),
        (
            secrets.as_str(),
            "platform.secret-root.unsafe-directory",
            "/secretProviders/file/root",
        ),
    ] {
        fs::write(&runtime, text.replace(from, &place(from))).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_flow-runtime"))
            .args(["--posture", "production", "--runtime"])
            .arg(&runtime)
            .arg("capabilities")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let refusal: serde_json::Value = serde_json::from_slice(&output.stderr).unwrap();
        let found = &refusal["diagnostic"];
        assert_eq!(found["code"], code, "{refusal}");
        assert_eq!(found["path"], path, "{refusal}");
        assert_eq!(found["source"]["file"], "runtime.yaml");
        assert!(!found["suggestedAction"].as_str().unwrap().is_empty());
    }
}

#[test]
fn production_is_the_default_and_checks_listener_roles_and_scopes_offline() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    let example = include_str!("../../../products/flow/examples/runtime/runtime.yaml");
    let production = example.replace("development-loopback", "operator-controlled-upstream");
    let inspect = |text: &str| {
        std::fs::write(&file, text).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_flow-runtime"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .arg("--runtime")
            .arg(&file)
            .args(["check", "--format", "json"])
            .output()
            .unwrap();
        assert!(out.stderr.is_empty());
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(out.status.success(), report["ok"].as_bool().unwrap());
        report
    };
    for valid in [
        production.clone(),
        production.replace("127.0.0.1", "10.0.0.4"),
        production.replace("operator-controlled-upstream", "loopback-plaintext"),
        production.replace("127.0.0.1", "0.0.0.0").replace(
            "  tlsTermination:",
            "  networkExposure: container-private\n  tlsTermination:",
        ),
    ] {
        let report = inspect(&valid);
        assert_eq!(report["ok"], true, "{report}");
    }
    let kinds = |text: &str| production.replace("\nclients:\n", &format!("\n{text}\nclients:\n"));
    for declared in [
        "  actorKind: service",
        "  clientActorKinds: {counter: service}",
        "  clientActorKinds: {counter: service, supervisor: service}",
    ] {
        let report = inspect(&kinds(declared));
        assert_eq!(report["ok"], true, "{declared} {report}");
    }
    for (text, pointer) in [
        (kinds("  actorKinds: service"), "/authentication/actorKinds"),
        (kinds("  actorKind: human"), "/authentication/actorKind"),
        (kinds("  actorKind: agent"), "/authentication/actorKind"),
        (
            kinds("  clientActorKinds: {counter: human}"),
            "/authentication/clientActorKinds/counter",
        ),
        (
            kinds("  clientActorKinds: {another: service}"),
            "/authentication/clientActorKinds/another",
        ),
        (
            kinds("  actorKind: service\n  clientActorKinds: {counter: service}"),
            "/authentication/clientActorKinds",
        ),
        (example.to_string(), "/listener/tlsTermination"),
        (production.replace("127.0.0.1", "0.0.0.0"), "/listener/bind"),
        (
            production.replace("FLOW_MIGRATION_URL", "FLOW_DATABASE_URL"),
            "/database/migrationUrlRef",
        ),
        (
            production.replace("role: counter-intake", "role: page:person"),
            "/clients/counter/role",
        ),
        (
            production.replace("role: counter-intake", "role: \"\""),
            "/clients/counter/role",
        ),
        (
            production.replace("quote:start", "quote start"),
            "/clients/counter/scopes",
        ),
        (
            production.replace("https://issuer.example", "http://issuer.example"),
            "/authentication/issuer",
        ),
    ] {
        let report = inspect(&text);
        assert_eq!(report["ok"], false, "{pointer} {report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["path"] == pointer && d["severity"] == "error"),
            "{report}"
        );
    }
}

fn check(path: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_flow-runtime"));
    command
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("FLOW_PACKAGE_PATH")
        .args(["--posture", "development", "--runtime"])
        .arg(path)
        .arg("check");
    command
}

#[test]
fn runtime_check_reads_only_the_requested_file_and_locates_refusals() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    let example = include_str!("../../../products/flow/examples/runtime/runtime.yaml");
    std::fs::write(&file, example).unwrap();
    let output = check(&file).args(["--format", "json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "complete");
    assert_eq!(report["kind"], "FlowReport");
    assert_eq!(
        report["apiVersion"],
        "id.registrystack.org/formats/flow/report/v1alpha2"
    );
    assert!(report.get("packageCompared").is_none());
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(diagnostics
        .iter()
        .all(|d| d["severity"] == "warning" && d["code"].as_str().unwrap().contains(".posture.")));
    let strict = check(&file).arg("--deny-warnings").output().unwrap();
    assert_eq!(
        strict.status.code(),
        Some(i32::from(!diagnostics.is_empty()))
    );

    let substituted = check(&file)
        .args(["--format", "json", "--environment"])
        .output()
        .unwrap();
    assert_eq!(substituted.status.code(), Some(1));
    let refused: serde_json::Value = serde_json::from_slice(&substituted.stdout).unwrap();
    assert!(refused["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "config.substitution" && d["path"] == "/package/root"));

    std::fs::write(&file, format!("{example}\nextraKey: PRIVATE_MARKER\n")).unwrap();
    let output = check(&file).args(["--format", "json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    assert!(!report.to_string().contains("PRIVATE_MARKER"));
    let errors = report["diagnostics"].as_array().unwrap();
    assert!(errors.iter().any(|d| d["code"] == "config.unknown-key"
        && d["path"] == "/extraKey"
        && d["source"]["file"] == file.to_str().unwrap()));
    let human = check(&file).output().unwrap();
    assert_eq!(human.status.code(), Some(1));
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(
        text.trim_end().ends_with("with the service file."),
        "{text}"
    );
    assert!(text.contains("error[config.unknown-key]"));
    assert!(text.contains("1 error, "));
    assert!(!text.contains("PRIVATE_MARKER"));
}

/// Each change startup refuses, as the check must report it.
#[test]
fn runtime_check_refuses_what_startup_refuses() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let file = root.join("runtime.yaml");
    let example = include_str!("../../../products/flow/examples/runtime/runtime.yaml");
    let filled: String = example
        .lines()
        .map(|line| match line.split_once("\"${") {
            Some((before, rest)) if rest.starts_with("FLOW_APPROVED_DIGEST") => {
                format!("{before}\"sha256:{}\"\n", "0".repeat(64))
            }
            Some((before, _)) => format!("{before}{}\n", root.join("absent").display()),
            None => format!("{line}\n"),
        })
        .collect();
    let codes = |text: &str| {
        std::fs::write(&file, text).unwrap();
        let output = check(&file).args(["--format", "json"]).output().unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let found: Vec<(String, String)> = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["severity"] == "error")
            .map(|finding| {
                assert!(finding["source"]["line"].is_u64(), "{finding}");
                (
                    finding["path"].as_str().unwrap().to_owned(),
                    finding["code"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            output.status.code(),
            Some(i32::from(!found.is_empty())),
            "{report}"
        );
        found
    };
    assert_eq!(codes(&filled), []);
    let digest = format!("  expectedDigest: \"sha256:{}\"\n", "0".repeat(64));
    for (from, to, pointer, code) in [
        (
            "runtimeUrlRef: secret:env/",
            "runtimeUrlRef: secret:other/",
            "/database/runtimeUrlRef",
            "invalid-secret-reference",
        ),
        (
            "migrationUrlRef: secret:env/FLOW_MIGRATION_URL",
            "migrationUrlRef: secret:file/migration-url",
            "/database/migrationUrlRef",
            "secret-provider-disabled",
        ),
        (
            "transport: loopback-plaintext",
            "transport: private-network-plaintext",
            "/database/transport",
            "database-transport",
        ),
        (
            "transport: loopback-plaintext",
            "transport: loopback-plaintext\n  caBundleRef: secret:env/CA",
            "/database/caBundleRef",
            "unused-ca-bundle",
        ),
        (&digest, "", "/package", "package-not-pinned"),
        ("service: /", "service: ", "/service", "relative-path"),
        ("auditFile: /", "auditFile: ", "/auditFile", "relative-path"),
        (
            "bind: \"127.0.0.1:",
            "bind: \"10.0.0.1:",
            "/listener/bind",
            "listener-not-loopback",
        ),
        (
            "type: static",
            "type: test-issuer",
            "/authentication/jwksSource/type",
            "key-source-not-static",
        ),
        (
            "documentRef: secret:env/FLOW_JWKS",
            "documentRef: secret:file/jwks.json",
            "/authentication/jwksSource/documentRef",
            "secret-provider-disabled",
        ),
        (
            "maximumDelaySeconds: 30",
            "maximumDelaySeconds: 1",
            "/maximumDelaySeconds",
            "delay-within-sweep",
        ),
    ] {
        assert_eq!(filled.matches(from).count(), 1, "{from}");
        assert_eq!(
            codes(&filled.replace(from, to)),
            [(pointer.to_owned(), format!("flow.runtime.{code}"))],
            "{to}"
        );
    }
    // A service names a person only through a context that can be verified.
    let naming = filled.replace(
        "    role: counter-intake\n",
        "    role: counter-intake\n    mayNamePerson: true\n",
    );
    let verified = |keys: &str| {
        naming.replace(
            "authentication:\n",
            &format!(
                "authentication:\n  callContext:\n    trustDomain: https://permits.example\n    \
                 jwksSource: {{type: static, documentRef: {keys}}}\n"
            ),
        )
    };
    assert_eq!(
        codes(&naming),
        [(
            "/clients/counter/mayNamePerson".to_owned(),
            "flow.runtime.person-without-call-context".to_owned()
        )]
    );
    assert_eq!(
        codes(&verified("secret:file/session-jwks")),
        [(
            "/authentication/callContext/jwksSource/documentRef".to_owned(),
            "flow.runtime.secret-provider-disabled".to_owned()
        )]
    );
    let mounted = verified("secret:file/session-jwks").replace(
        "  environment: {}",
        &format!("  environment: {{}}\n  file: {{root: {}}}", root.display()),
    );
    assert_eq!(codes(&mounted), []);

    // The client of Session proves a person on every call, and may use nothing
    // that a page does not need.
    let page = naming
        .replace("mayNamePerson: true", "pageCalls: true")
        .replace(
            r#""quote:result": read-result"#,
            r#""quote:result": read-all"#,
        );
    assert!(page.contains("read-all\n  supervisor"));
    assert_eq!(
        codes(&page),
        [
            (
                "/clients/counter/role".to_owned(),
                "flow.runtime.page-role".to_owned()
            ),
            (
                "/clients/counter/pageCalls".to_owned(),
                "flow.runtime.page-without-call-context".to_owned()
            ),
            (
                "/clients/counter/scopes".to_owned(),
                "flow.runtime.page-permission".to_owned()
            )
        ]
    );

    // flow-page-calls.yaml, as the identity generation writes it.
    let generated = r#"authentication:
  callContext:
    jwksSource:
      documentRef: secret:file/session-call-context.jwks.json
      type: static
    trustDomain: https://permits.example
clients:
  flow-pages:
    pageCalls: true
    scopes:
      flow:read-own: read-own
      flow:read-result: read-result
      flow:start: start
"#;
    let (context, client) = generated.split_once("clients:\n").unwrap();
    let joined = filled
        .replace("authentication:\n", context)
        .replace("\nclients:\n", &format!("\nclients:\n{client}"))
        .replace(
            "  environment: {}",
            &format!("  environment: {{}}\n  file: {{root: {}}}", root.display()),
        );
    assert_eq!(codes(&joined), []);
    // Only a page client goes without a role.
    assert_eq!(
        codes(&filled.replace("    role: counter-intake\n", "")),
        [(
            "/clients/counter".to_owned(),
            "flow.runtime.no-role".to_owned()
        )]
    );

    let clients = filled.find("clients:\n").unwrap();
    let audit = filled.find("audit:\n").unwrap();
    let with_clients =
        |clients_block: &str| format!("{}{clients_block}{}", &filled[..clients], &filled[audit..]);
    let none = with_clients("clients: {}\n");
    let unscoped = with_clients("clients:\n  counter:\n    role: counter-intake\n    scopes: {}\n");
    assert_eq!(
        codes(&none),
        [("/clients".to_owned(), "flow.runtime.no-client".to_owned())]
    );
    assert_eq!(
        codes(&unscoped),
        [(
            "/clients/counter/scopes".to_owned(),
            "flow.runtime.no-scope".to_owned()
        )]
    );

    // Startup applies the same rules, and before it looks for the service file,
    // which is absent here. It prints the finding with the name of the runtime
    // file and not its path.
    for (text, code, finding) in [
        (
            filled.clone(),
            "flow.request.invalid",
            (
                "/service",
                "flow.runtime.service-invalid",
                "Check that the file exists",
            ),
        ),
        (
            format!("{filled}extra: 1\n"),
            "flow.request.invalid",
            ("/extra", "config.unknown-key", ""),
        ),
        (
            unscoped,
            "flow.access.denied",
            ("/clients/counter/scopes", "flow.runtime.no-scope", "scope"),
        ),
        (
            filled.replace("type: static", "type: test-issuer"),
            "flow.deployment.incompatible",
            (
                "/authentication/jwksSource/type",
                "flow.runtime.key-source-not-static",
                "type: static",
            ),
        ),
        (
            filled.replace(
                "transport: loopback-plaintext",
                "transport: private-network-plaintext",
            ),
            "flow.deployment.incompatible",
            (
                "/database/transport",
                "flow.runtime.database-transport",
                "verified-tls",
            ),
        ),
    ] {
        std::fs::write(&file, text).unwrap();
        let started = Command::new(env!("CARGO_BIN_EXE_flow-runtime"))
            .args(["--posture", "development", "--runtime"])
            .arg(&file)
            .arg("capabilities")
            .output()
            .unwrap();
        assert_eq!(started.status.code(), Some(1));
        let answer: serde_json::Value = serde_json::from_slice(&started.stderr).unwrap();
        assert_eq!(answer["code"], code);
        assert!(!answer.to_string().contains(root.to_str().unwrap()));
        let (pointer, code, action) = finding;
        let diagnostic = &answer["diagnostic"];
        assert_eq!(diagnostic["path"], pointer, "{answer}");
        assert_eq!(diagnostic["code"], code);
        assert_eq!(diagnostic["source"]["file"], "runtime.yaml");
        let suggested = diagnostic["suggestedAction"].as_str().unwrap();
        assert!(suggested.contains(action), "{answer}");
    }
}

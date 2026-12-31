// SPDX-License-Identifier: Apache-2.0
//! The `registry-session` binary's offline `check` and its receipt
//! cross-check.

mod support;

use std::path::PathBuf;
use std::process::Command;

use registry_platform_testing::{RefusingPort, ReservedPort};
use serde_json::json;
use support::{Harness, Options, CASEWORK_AUDIENCE, PERSON_AUDIENCE};

/// How often a test asks, 50 ms apart, whether the gateway it started answers.
const GATEWAY_START_POLLS: usize = 1200;

fn runtime_file(harness: &Harness) -> PathBuf {
    harness
        .directory
        .path()
        .canonicalize()
        .expect("canonical")
        .join("runtime.yaml")
}

fn receipt(directory: &std::path::Path, casework: &str) -> PathBuf {
    let path = directory.join("identity-receipt.json");
    std::fs::write(
        &path,
        json!({
            "personAudience": {"audience": PERSON_AUDIENCE, "products": ["breg", "documents"]},
            "sessionApps": {
                "citizen-app": {"products": ["breg", "documents"], "audiences": [PERSON_AUDIENCE]},
                "staff-app": {
                    "products": ["breg", "casework", "documents"],
                    "audiences": [PERSON_AUDIENCE, casework]
                }
            }
        })
        .to_string(),
    )
    .expect("write receipt");
    path
}

fn runtime_command(runtime: &std::path::Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_registry-session"));
    command
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--runtime-config")
        .arg(runtime);
    command
}

fn run_command(command: &mut Command) -> (i32, String, String) {
    let output = command.output().expect("run the binary");
    (
        output.status.code().expect("exit code"),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn run(runtime: &std::path::Path, extra: &[&str]) -> (i32, String, String) {
    run_command(
        runtime_command(runtime)
            .env("REGISTRY_STACK_POSTURE", "development")
            .arg("check")
            .args(extra),
    )
}

#[test]
fn every_session_example_passes_the_runtime_check() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for example in [
        "products/platform/examples/session/runtime.yaml",
        "deploy/examples/business-registration/session.yaml",
        "deploy/examples/business-registration/reviewed-source/session.yaml",
        "crates/registry-session/tests/gateway/runtime.yaml",
        "crates/registry-session/tests/gateway/runtime-functions.yaml",
        "crates/registry-session/tests/gateway/runtime-machine.yaml",
        "crates/registry-session/tests/gateway/runtime-review.yaml",
        "products/platform/fixtures/service-preview-loopback/session-runtime.json",
    ] {
        let mut command = runtime_command(&root.join(example));
        if example.ends_with("service-preview-loopback/session-runtime.json") {
            command.args(["--posture", "development"]);
        }
        let (status, stdout, stderr) = run_command(command.args(["check", "--format", "json"]));
        assert_eq!(status, 0, "{example}: {stdout} {stderr}");
        let report: serde_json::Value = serde_json::from_str(&stdout).expect("Session report");
        assert_eq!(report["ok"], true, "{example}");
    }
}

#[tokio::test]
async fn the_runtime_file_requires_development_posture_for_loopback_http() {
    let harness = Harness::start().await;
    let runtime = runtime_file(&harness);
    let finding = "platform.posture.session-development-loopback";

    let (code, _, stderr) = run_command(runtime_command(&runtime).arg("check"));
    assert_eq!(code, 1);
    assert!(stderr.contains(finding), "{stderr}");
    assert!(stderr.contains("/listener/tlsTermination"), "{stderr}");

    let (code, _, stderr) =
        run_command(runtime_command(&runtime).env("REGISTRY_STACK_POSTURE", "production"));
    assert_eq!(code, 1);
    assert!(stderr.contains(finding), "{stderr}");

    let (code, stdout, stderr) = run_command(runtime_command(&runtime).args([
        "--posture",
        "development",
        "check",
        "--format",
        "json",
    ]));
    assert_eq!(code, 0, "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json report");
    assert_eq!(report["warnings"], 1);
    assert!(stdout.contains(finding));

    let (code, _, stderr) = run(&runtime, &["--deny-warnings"]);
    assert_eq!(code, 1);
    assert!(stderr.contains(finding), "{stderr}");

    let (code, _, stderr) = run_command(
        runtime_command(&runtime)
            .env("REGISTRY_STACK_POSTURE", "production")
            .args(["--posture", "development", "check"]),
    );
    assert_eq!(code, 2);
    assert!(stderr.contains("platform.posture.conflict"), "{stderr}");
}

#[tokio::test]
async fn the_offline_check_passes_a_good_file_and_reports_json() {
    let harness = Harness::start().await;
    let (code, stdout, stderr) = run(&runtime_file(&harness), &["--format", "json"]);
    assert_eq!(code, 0, "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json report");
    assert_eq!(report["ok"], true);
    assert_eq!(report["kind"], "PlatformSessionCtlReport");
}

#[tokio::test]
async fn the_offline_check_reports_the_explicit_production_settings() {
    let harness = Harness::start().await;
    let runtime = runtime_file(&harness);
    let (code, stdout, stderr) = run(&runtime, &["--format", "json"]);
    assert_eq!(code, 0, "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json report");
    assert_eq!(report["explicitProductionSettings"], json!([]));

    let text = std::fs::read_to_string(&runtime).expect("runtime file");
    let stated = text.replacen(
        "secretProviders:\n  file:\n",
        "secretProviders:\n  file:\n    mountPolicy: compose-native\n",
        1,
    );
    assert_ne!(stated, text, "the member is written");
    std::fs::write(&runtime, stated).expect("rewrite the runtime file");
    let (code, stdout, stderr) = run(&runtime, &["--format", "json"]);
    assert_eq!(code, 0, "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json report");
    let settings = report["explicitProductionSettings"].as_array().unwrap();
    assert!(
        settings.iter().any(|setting| setting["code"]
            == "platform.posture.compose-native-secret-mount"
            && setting["pointer"] == "/secretProviders/file/mountPolicy"),
        "{report}"
    );
    let (code, _, stderr) = run(&runtime, &[]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stderr.contains(
            "Explicit production setting platform.posture.compose-native-secret-mount at /secretProviders/file/mountPolicy."
        ),
        "{stderr}"
    );
}

#[tokio::test]
async fn a_receipt_that_matches_passes_and_a_typo_fails_naming_the_kind() {
    let harness = Harness::start().await;
    let runtime = runtime_file(&harness);
    let directory = tempfile::tempdir().expect("directory");
    let good = receipt(directory.path(), CASEWORK_AUDIENCE);
    let (code, _, stderr) = run(
        &runtime,
        &["--identity-receipt", good.to_str().expect("utf-8")],
    );
    assert_eq!(code, 0, "{stderr}");

    let typo = receipt(directory.path(), "https://casework.example/apj");
    let (code, _, stderr) = run(
        &runtime,
        &["--identity-receipt", typo.to_str().expect("utf-8")],
    );
    assert_eq!(code, 1);
    assert!(stderr.contains("audience-set-mismatch"), "{stderr}");
    assert!(stderr.contains("staff"), "{stderr}");
}

#[tokio::test]
async fn a_person_module_that_is_not_a_member_product_fails_the_receipt_check() {
    // The module id does not decide which product the receipt must list.
    let harness = Harness::start_with(Options {
        edit: Box::new(|document| document.replace("- id: breg\n", "- id: registry-api\n")),
        ..Options::default()
    })
    .await;
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("identity-receipt.json");
    std::fs::write(
        &path,
        json!({
            "personAudience": {"audience": PERSON_AUDIENCE, "products": ["breg"]},
            "sessionApps": {
                "citizen-app": {"products": ["breg", "documents"], "audiences": [PERSON_AUDIENCE]},
                "staff-app": {
                    "products": ["breg", "casework", "documents"],
                    "audiences": [PERSON_AUDIENCE, CASEWORK_AUDIENCE]
                }
            }
        })
        .to_string(),
    )
    .expect("write receipt");
    let (code, _, stderr) = run(
        &runtime_file(&harness),
        &["--identity-receipt", path.to_str().expect("utf-8")],
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("person-module-not-a-member"), "{stderr}");
    assert!(stderr.contains("/modules/1/product"), "{stderr}");
    assert!(stderr.contains("documents"), "{stderr}");
}

#[tokio::test]
async fn a_receipt_entry_that_is_not_a_string_fails_the_receipt_check() {
    let harness = Harness::start().await;
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("identity-receipt.json");
    std::fs::write(
        &path,
        json!({
            "personAudience": {"audience": PERSON_AUDIENCE, "products": ["breg", "documents"]},
            "sessionApps": {
                "citizen-app": {"products": ["breg", "documents"], "audiences": [PERSON_AUDIENCE, 7]},
                "staff-app": {
                    "products": ["breg", "casework", "documents"],
                    "audiences": [PERSON_AUDIENCE, CASEWORK_AUDIENCE]
                }
            }
        })
        .to_string(),
    )
    .expect("write receipt");
    let (code, _, stderr) = run(
        &runtime_file(&harness),
        &["--identity-receipt", path.to_str().expect("utf-8")],
    );
    assert_eq!(code, 1, "{stderr}");
    assert!(stderr.contains("receipt-malformed"), "{stderr}");
}

#[tokio::test]
async fn an_unreadable_receipt_is_an_operational_failure() {
    let harness = Harness::start().await;
    let (code, _, _) = run(
        &runtime_file(&harness),
        &["--identity-receipt", "/nonexistent/receipt.json"],
    );
    assert_eq!(code, 3);
}

#[tokio::test]
async fn the_check_reports_a_refused_file_without_serving() {
    let harness = Harness::start().await;
    let broken = harness
        .directory
        .path()
        .canonicalize()
        .expect("canonical")
        .join("broken.yaml");
    std::fs::write(
        &broken,
        "apiVersion: nope\nkind: PlatformSessionRuntimeConfig\n",
    )
    .expect("write");
    let (code, _, stderr) = run(&broken, &[]);
    assert_eq!(code, 1);
    assert!(stderr.contains("refused"), "{stderr}");
}

const GATEWAY_FIXTURE: &str = include_str!("gateway/runtime.yaml");

#[test]
fn gateway_writes_a_deterministic_checked_standalone_configuration() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    std::fs::write(&runtime, standalone_runtime()).expect("runtime");
    let config = root.path().join("envoy.json");

    generate_standalone(&runtime, &config);
    let first = std::fs::read(&config).expect("read Envoy configuration");
    generate_standalone(&runtime, &config);
    assert_eq!(
        std::fs::read(&config).expect("read regenerated configuration"),
        first
    );

    let verified = runtime_command(&runtime)
        .args(["gateway", "envoy", "--verify-assembled"])
        .arg(&config)
        .output()
        .expect("check complete Envoy configuration");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );

    let document: serde_json::Value = serde_json::from_slice(&first).expect("JSON configuration");
    assert_eq!(
        document.pointer("/static_resources/listeners/0/address/socket_address/address"),
        Some(&serde_json::json!("127.0.0.1"))
    );
    // The routes match the path as the browser sent it, and the file says so
    // rather than leave it to Envoy's defaults and runtime keys.
    let manager = document
        .pointer("/static_resources/listeners/0/filter_chains/0/filters/0/typed_config")
        .expect("the connection manager");
    assert_eq!(manager["normalize_path"], serde_json::json!(false));
    assert_eq!(manager["merge_slashes"], serde_json::json!(false));
    assert_eq!(
        manager["path_with_escaped_slashes_action"],
        serde_json::json!("KEEP_UNCHANGED")
    );
    assert_eq!(
        document
            .pointer("/static_resources/clusters")
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(4)
    );
}

#[test]
fn gateway_inventory_requires_the_exact_verified_assembly() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    let runtime_source = standalone_runtime()
        .replace("https://app.example", "https://127.0.0.1:8080")
        .replace(
            "session:\n",
            "  reviewer:\n    clientId: reviewer-app\n    clientSecretRef: secret:file/reviewer-secret\n    scopes: [registry:read]\nsession:\n",
        )
        .replace(
            "pages:\n",
            "  - id: functions\n    product: breg\n    prefix: /api/extension/\n    audience: person\n    upstream: {cluster: functions, prefixRewrite: /functions/}\npages:\n",
        );
    std::fs::write(&runtime, &runtime_source).expect("runtime");
    let assembly = root.path().join("envoy.json");
    let routes = root.path().join("routes.json");
    let certificate = root.path().join("cert.pem");
    let key = root.path().join("key.pem");
    std::fs::write(&key, "synthetic key placeholder").expect("key placeholder");
    let export = |output: &std::path::Path| {
        run_command(
            runtime_command(&runtime)
                .args(["gateway", "envoy", "--verify-assembled"])
                .arg(&assembly)
                .arg("--route-inventory-out")
                .arg(output)
                .args(["--checked-route", "breg"]),
        )
    };
    let verify = || export(&routes);
    let assemble = |tls| {
        let mut command = runtime_command(&runtime);
        command
            .args(["gateway", "envoy", "--standalone-out"])
            .arg(&assembly)
            .args([
                "--listen",
                "127.0.0.1:8080",
                "--upstream",
                "registry=127.0.0.1:8100",
                "--upstream",
                "pages=127.0.0.1:8200",
                "--upstream",
                "functions=127.0.0.1:8300",
            ]);
        if tls {
            command
                .arg("--tls-certificate")
                .arg(&certificate)
                .arg("--tls-key")
                .arg(&key);
        }
        run_command(&mut command)
    };
    assert_eq!(assemble(false).0, 0);
    assert_eq!(verify().0, 1, "ordinary plaintext assembly must not export");
    assert!(!routes.exists());
    let (exit, _, stderr) = assemble(true);
    assert_eq!(exit, 0, "{stderr}");
    let assembled: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&assembly).expect("assembly")).expect("Envoy JSON");
    assert_eq!(
        assembled.pointer(concat!(
            "/static_resources/listeners/0/filter_chains/0/transport_socket/typed_config",
            "/common_tls_context/tls_params/tls_minimum_protocol_version"
        )),
        Some(&json!("TLSv1_2"))
    );
    // Browsers that support it get the hybrid post-quantum group first.
    assert_eq!(
        assembled.pointer(concat!(
            "/static_resources/listeners/0/filter_chains/0/transport_socket/typed_config",
            "/common_tls_context/tls_params/ecdh_curves"
        )),
        Some(&json!(["X25519MLKEM768", "X25519", "P-256"]))
    );
    let (exit, _, stderr) = verify();
    assert_eq!(exit, 0, "{stderr}");
    let first = std::fs::read(&routes).expect("route inventory");
    let inventory: serde_json::Value = serde_json::from_slice(&first).expect("JSON inventory");
    assert_eq!(inventory["kind"], "PlatformSessionRouteInventory");
    assert_eq!(inventory["publicOrigin"], "https://127.0.0.1:8080");
    assert_eq!(inventory["selectedModule"], "breg");
    let digest = |file: &std::path::Path| {
        let bytes = std::fs::read(file).expect("assembly bytes");
        registry_platform_config::sha256_uri(&bytes)
    };
    assert_eq!(inventory["gatewayDigest"], digest(&assembly));
    #[cfg(feature = "schema")]
    {
        use registry_session::schema::{schema_documents, ROUTE_INVENTORY_SCHEMA_FILE};
        let schemas = schema_documents().expect("Session schemas");
        let schema = serde_json::from_str(&schemas[ROUTE_INVENTORY_SCHEMA_FILE])
            .expect("inventory schema is JSON");
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .expect("inventory schema compiles");
        assert!(
            validator.is_valid(&inventory),
            "native inventory violates its schema"
        );
    }
    assert_eq!(
        inventory["modules"],
        json!([
            {"id": "breg", "product": "breg", "prefix": "/api/registry/",
             "prefixRewrite": "/", "signIns": ["citizen", "reviewer"]},
            {"id": "functions", "product": "breg", "prefix": "/api/extension/",
             "prefixRewrite": "/functions/", "signIns": ["citizen", "reviewer"]}
        ])
    );
    assert_eq!(
        inventory["pages"],
        json!([{"prefix": "/apply/", "signIn": "citizen"}])
    );
    let output = String::from_utf8_lossy(&first);
    for private in [
        ":8100",
        ":8121",
        "secret:",
        "https://id.example",
        "clientId",
        "key.pem",
    ] {
        assert!(!output.contains(private), "{output}");
    }

    let (exit, _, stderr) = verify();
    assert_eq!(exit, 0, "{stderr}");
    assert_eq!(std::fs::read(&routes).expect("regenerated routes"), first);

    let changed_sign_in = runtime_source.replace("    signIn: citizen", "    signIn: reviewer");
    assert_ne!(changed_sign_in, runtime_source);
    std::fs::write(&runtime, changed_sign_in).expect("changed sign-in");
    assert_eq!(verify().0, 0);
    let changed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&routes).expect("updated inventory")).unwrap();
    assert_eq!(changed["gatewayDigest"], inventory["gatewayDigest"]);
    assert_ne!(changed["signInDigest"], inventory["signInDigest"]);
    assert_eq!(changed["pages"][0]["signIn"], "reviewer");

    let restricted_function = runtime_source.replace(
        "    prefix: /api/extension/\n    audience: person",
        "    prefix: /api/extension/\n    audience: person\n    signIns: [reviewer]",
    );
    assert_ne!(restricted_function, runtime_source);
    std::fs::write(&runtime, restricted_function).expect("changed function admission");
    let (exit, _, stderr) = verify();
    assert_eq!(exit, 0, "{stderr}");
    let changed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&routes).expect("changed function inventory"))
            .unwrap();
    assert_eq!(changed["gatewayDigest"], inventory["gatewayDigest"]);
    assert_eq!(changed["pages"], inventory["pages"]);
    assert_eq!(changed["modules"][1]["signIns"], json!(["reviewer"]));
    assert_ne!(changed["signInDigest"], inventory["signInDigest"]);

    let restricted_module = runtime_source.replace(
        "    prefix: /api/extension/",
        "    prefix: /api/extension/\n    directBrowserAccess: false",
    );
    std::fs::write(&runtime, restricted_module).expect("restricted module");
    let (exit, _, stderr) = verify();
    assert_eq!(exit, 0, "{stderr}");
    let restricted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&routes).expect("restricted inventory")).unwrap();
    assert_eq!(restricted["modules"][1]["signIns"], json!([]));
    assert_eq!(restricted["modules"][0], inventory["modules"][0]);
    assert_ne!(restricted["signInDigest"], inventory["signInDigest"]);

    std::fs::write(&runtime, &runtime_source).expect("restore literal test fixture");
    assert_eq!(verify().0, 0);
    assert_eq!(std::fs::read(&routes).expect("restored inventory"), first);

    for (field, deferred) in [
        (
            "module sign-ins",
            runtime_source.replace(
                "    audience: person\n",
                "    audience: person\n    signIns: [citizen, reviewer, '${MODULE_SIGN_IN}']\n",
            ),
        ),
        (
            "page sign-in",
            runtime_source.replace("    signIn: citizen", "    signIn: '${PAGE_SIGN_IN}'"),
        ),
    ] {
        assert_ne!(deferred, runtime_source);
        std::fs::write(&runtime, deferred).expect("deferred runtime");
        let (exit, _, error) = verify();
        assert_eq!(exit, 1, "refuse deferred {field}");
        let pointer = if field == "module sign-ins" {
            "/modules/0/signIns"
        } else {
            "/pages/0/signIn"
        };
        assert!(error.contains(pointer), "{error}");
        assert_eq!(std::fs::read(&routes).expect("retained inventory"), first);
    }
    std::fs::write(&runtime, &runtime_source).expect("restore literal test fixture");

    assert_eq!(export(&key).0, 1, "refuse to overwrite the gateway TLS key");
    assert_eq!(
        std::fs::read_to_string(&key).expect("original key placeholder"),
        "synthetic key placeholder"
    );
    assert_eq!(
        export(&certificate).0,
        1,
        "refuse to create output at the declared certificate filename"
    );
    let child = root.path().join("child");
    std::fs::create_dir(&child).expect("nested directory");
    assert_eq!(
        export(&child.join("../cert.pem")).0,
        1,
        "refuse an alternate spelling of the declared certificate filename"
    );
    assert!(!certificate.exists());

    let contents = std::fs::read_to_string(&assembly).expect("Envoy configuration");
    std::fs::write(&assembly, format!("{contents}\n")).expect("reformat assembly");
    assert_eq!(verify().0, 0, "whitespace remains valid JSON");
    let reformatted = std::fs::read(&routes).expect("new inventory digest");
    let changed: serde_json::Value = serde_json::from_slice(&reformatted).expect("JSON inventory");
    assert_eq!(changed["gatewayDigest"], digest(&assembly));
    assert_ne!(changed["gatewayDigest"], inventory["gatewayDigest"]);
    std::fs::write(&assembly, &contents).expect("restore original assembly bytes");
    assert_eq!(verify().0, 0);

    std::fs::write(
        &assembly,
        contents.replacen("\"static_resources\"", "static_resources", 1),
    )
    .expect("convert assembly to flow YAML");
    assert_eq!(verify().0, 1, "the checked exporter requires JSON");
    assert_eq!(std::fs::read(&routes).expect("retained inventory"), first);

    assert!(contents.contains("/api/registry/"));
    std::fs::write(&assembly, contents.replace("/api/registry/", "/api/other/"))
        .expect("mutate assembled route");
    let (exit, _, _) = verify();
    assert_eq!(exit, 1);
    assert_eq!(std::fs::read(&routes).expect("retained inventory"), first);

    let mut remote: serde_json::Value = serde_json::from_str(&contents).expect("assembly JSON");
    let clusters = remote["static_resources"]["clusters"]
        .as_array_mut()
        .expect("clusters");
    let registry = clusters
        .iter_mut()
        .find(|cluster| cluster["name"] == "registry")
        .expect("BReg cluster");
    registry["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
        ["socket_address"]["address"] = json!("192.0.2.1");
    std::fs::write(&assembly, remote.to_string()).expect("mutate upstream address");
    assert_eq!(verify().0, 1);
    assert_eq!(std::fs::read(&routes).expect("retained inventory"), first);

    for (prefix, changed) in [
        ("page", runtime_source.replace("/apply/", "/apply;/")),
        (
            "module",
            runtime_source.replace("/api/extension/", "/api/extension;/"),
        ),
    ] {
        assert_ne!(changed, runtime_source);
        std::fs::write(&runtime, changed).expect("runtime with a broader route prefix");
        let (exit, _, stderr) = assemble(true);
        assert_eq!(exit, 0, "{stderr}");
        assert_eq!(verify().0, 1, "refuse unsafe {prefix} path");
        assert_eq!(std::fs::read(&routes).expect("retained inventory"), first);
    }
}

#[test]
#[ignore = "requires Docker and the pinned Envoy image"]
fn envoy_validates_the_generated_standalone_configuration() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    std::fs::write(&runtime, standalone_runtime()).expect("runtime");
    let config = root.path().join("envoy.json");
    generate_standalone(&runtime, &config);
    envoy_validates(&config);
}

#[test]
#[ignore = "requires Docker and the pinned Envoy image"]
fn envoy_validates_a_page_route_with_hashed_assets() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    let page = "    signIn: citizen\n    upstream: {cluster: pages}\n";
    let text = standalone_runtime().replacen(
        page,
        "    signIn: citizen\n    hashedAssetPrefix: /apply/assets/\n    upstream: {cluster: pages}\n",
        1,
    );
    assert!(text.contains("hashedAssetPrefix"));
    std::fs::write(&runtime, text).expect("runtime");
    let config = root.path().join("envoy.json");
    generate_standalone(&runtime, &config);
    let generated = std::fs::read_to_string(&config).expect("configuration");
    assert!(
        generated.contains("\"hashed-assets-apply-assets\"")
            && generated.contains("private, max-age=31536000, immutable"),
        "the asset route is in the configuration"
    );
    envoy_validates(&config);
}

/// Run the pinned Envoy's validator on the configuration at `config`.
fn envoy_validates(config: &std::path::Path) {
    let image = "envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed";
    let mount = format!(
        "type=bind,source={},target=/envoy.json,readonly",
        config.display()
    );
    let output = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--mount",
            &mount,
            "--entrypoint",
            "/usr/local/bin/envoy",
            image,
            "--mode",
            "validate",
            "--config-path",
            "/envoy.json",
        ])
        .output()
        .expect("run the pinned Envoy validator");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// [`standalone_runtime`] with a function the citizen may call from a page,
/// reaching BReg, its pass listener, the gateway's internal door and the
/// function host, both on loopback.
fn functions_standalone_runtime() -> String {
    standalone_runtime()
        .replace(
            "checkListener: 127.0.0.1:8121\n",
            "checkListener: 127.0.0.1:8121\npassCheckListener: 127.0.0.1:8124\n",
        )
        .replace(
            "checkPort: 8121}\n",
            "checkPort: 8121, passCheckPort: 8124}\n  \
             internalDoors: {functions: 10.0.0.9:8130}\n  \
             functionHost: {address: 127.0.0.1:8300}\n",
        )
        .replace(
            "pages:\n",
            "functions:\n  serviceId: permits\n  declarationDigest: sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n  entries:\n    renew:\n      prefix: /api/functions/renew\n      \
             asCaller: [{product: permits, module: breg}]\n      \
             callers: {page: {roles: [], signIns: [citizen]}}\npages:\n",
        )
        + support::CALL_CONTEXT_BLOCK
}

/// [`functions_standalone_runtime`] with the internal door and the function
/// host on Unix sockets.
fn functions_unix_standalone_runtime() -> String {
    functions_standalone_runtime()
        .replace(
            "internalDoors: {functions: 10.0.0.9:8130}",
            "internalDoors: {functions: \"unix:/tmp/registry/doors/functions.sock\"}",
        )
        .replace(
            "functionHost: {address: 127.0.0.1:8300}",
            "functionHost: {address: \"unix:/tmp/registry/functions/host.sock\"}",
        )
}

/// Write the standalone configuration for [`functions_standalone_runtime`]
/// and return it, parsed.
fn functions_standalone(root: &std::path::Path) -> (std::path::PathBuf, serde_json::Value) {
    functions_standalone_from(root, &functions_standalone_runtime())
}

/// Write the standalone configuration for `runtime_text` and return it,
/// parsed.
fn functions_standalone_from(
    root: &std::path::Path,
    runtime_text: &str,
) -> (std::path::PathBuf, serde_json::Value) {
    let runtime = root.join("runtime.yaml");
    std::fs::write(&runtime, runtime_text).expect("runtime");
    let config = root.join("envoy.json");
    let output = runtime_command(&runtime)
        .args(["gateway", "envoy", "--standalone-out"])
        .arg(&config)
        .args([
            "--listen",
            "127.0.0.1:8080",
            "--upstream",
            "registry=127.0.0.1:8100",
            "--upstream",
            "pages=[::1]:8200",
        ])
        .output()
        .expect("write complete Envoy configuration");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document =
        serde_json::from_slice(&std::fs::read(&config).expect("configuration")).expect("JSON");
    (config, document)
}

#[test]
fn a_standalone_configuration_with_a_function_holds_the_internal_listener() {
    let root = tempfile::tempdir().expect("directory");
    let (_, document) = functions_standalone(root.path());
    let listeners = document
        .pointer("/static_resources/listeners")
        .and_then(serde_json::Value::as_array)
        .expect("listeners");
    let names: Vec<&str> = listeners
        .iter()
        .filter_map(|listener| listener["name"].as_str())
        .collect();
    assert_eq!(names, ["registry-session", "registry-session.internal"]);
    assert_eq!(
        listeners[1]["address"],
        json!({"socket_address": {"address": "10.0.0.9", "port_value": 8130}})
    );
    let clusters = document
        .pointer("/static_resources/clusters")
        .and_then(serde_json::Value::as_array)
        .expect("clusters");
    assert!(clusters
        .iter()
        .any(|cluster| cluster["name"] == "registry-session-pass"));
    let host = clusters
        .iter()
        .find(|cluster| cluster["name"] == "registry-session-functions")
        .expect("the function host cluster");
    assert_eq!(
        host.pointer("/load_assignment/endpoints/0/lb_endpoints/0/endpoint/address"),
        Some(&json!({"socket_address": {"address": "127.0.0.1", "port_value": 8300}}))
    );

    // Unix sockets for both, which no TCP socket can take.
    let root = tempfile::tempdir().expect("directory");
    let (_, document) =
        functions_standalone_from(root.path(), &functions_unix_standalone_runtime());
    assert_eq!(
        document.pointer("/static_resources/listeners/1/address"),
        Some(&json!({"pipe": {"path": "/tmp/registry/doors/functions.sock"}}))
    );
    let host = document
        .pointer("/static_resources/clusters")
        .and_then(serde_json::Value::as_array)
        .expect("clusters")
        .iter()
        .find(|cluster| cluster["name"] == "registry-session-functions")
        .expect("the function host cluster")
        .clone();
    assert_eq!(
        host.pointer("/load_assignment/endpoints/0/lb_endpoints/0/endpoint/address"),
        Some(&json!({"pipe": {"path": "/tmp/registry/functions/host.sock"}}))
    );
}

#[test]
fn a_standalone_functions_door_can_bind_in_a_private_container_network() {
    for (address, exposure) in [
        ("0.0.0.0", "container-private"),
        ("10.0.0.9", "private-address"),
    ] {
        let root = tempfile::tempdir().expect("directory");
        let text = functions_standalone_runtime()
            .replace(
                "  tlsTermination:",
                &format!("  networkExposure: {exposure}\n  tlsTermination:"),
            )
            .replace(
                "functions: 10.0.0.9:8130",
                &format!("functions: {address}:8130"),
            );
        let (config, document) = functions_standalone_from(root.path(), &text);
        assert_eq!(
            document["static_resources"]["listeners"][1]["address"],
            json!({"socket_address": {"address": address, "port_value": 8130}})
        );
        let (exit, _, stderr) = run_command(
            runtime_command(&root.path().join("runtime.yaml"))
                .args(["gateway", "envoy", "--verify-assembled"])
                .arg(config),
        );
        assert_eq!(exit, 0, "{stderr}");
    }
}

#[test]
fn a_standalone_internal_listener_is_private_and_its_own() {
    let door = |address: &str| {
        functions_standalone_runtime().replace(
            "internalDoors: {functions: 10.0.0.9:8130}",
            &format!("internalDoors: {{functions: \"{address}\"}}"),
        )
    };
    let host = |address: &str| {
        functions_standalone_runtime().replace(
            "functionHost: {address: 127.0.0.1:8300}",
            &format!("functionHost: {{address: \"{address}\"}}"),
        )
    };
    for (text, member) in [
        (door("127.0.0.1:8130"), "internal-door-loopback"),
        (door("[::1]:8130"), "internal-door-loopback"),
        (door("0.0.0.0:8130"), "internalDoors"),
        (
            door("0.0.0.0:8130").replace(
                "  tlsTermination:",
                "  networkExposure: private-address\n  tlsTermination:",
            ),
            "internalDoors",
        ),
        (
            door("192.0.2.3:8130").replace(
                "  tlsTermination:",
                "  networkExposure: container-private\n  tlsTermination:",
            ),
            "internalDoors",
        ),
        (
            door("0.0.0.0:8100").replace(
                "  tlsTermination:",
                "  networkExposure: container-private\n  tlsTermination:",
            ),
            "internalDoors",
        ),
        (door("127.0.0.1:8080"), "internalDoors"),
        (door("127.0.0.1:8100"), "internalDoors"),
        (host("10.0.0.9:8300"), "functionHost"),
        (host("function-host:8300"), "functionHost"),
        (host("127.0.0.1:8080"), "functionHost"),
        (host("127.0.0.1:8100"), "functionHost"),
    ] {
        let root = tempfile::tempdir().expect("directory");
        let runtime = root.path().join("runtime.yaml");
        std::fs::write(&runtime, &text).expect("runtime");
        let (exit, _, stderr) = run_command(
            runtime_command(&runtime)
                .args(["gateway", "envoy", "--standalone-out"])
                .arg(root.path().join("envoy.json"))
                .args([
                    "--listen",
                    "127.0.0.1:8080",
                    "--upstream",
                    "registry=127.0.0.1:8100",
                    "--upstream",
                    "pages=127.0.0.1:8200",
                ]),
        );
        assert_eq!(exit, 1, "{text}: {stderr}");
        assert!(stderr.contains(member), "{member}: {stderr}");
    }
}

#[test]
fn assembly_verification_refuses_a_loopback_functions_door() {
    let root = tempfile::tempdir().expect("directory");
    let (config, _) = functions_standalone(root.path());
    let runtime = root.path().join("runtime.yaml");
    std::fs::write(
        &runtime,
        functions_standalone_runtime()
            .replace("functions: 10.0.0.9:8130", "functions: 127.0.0.1:8130"),
    )
    .expect("loopback runtime");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args(["gateway", "envoy", "--verify-assembled"])
            .arg(config),
    );
    assert_eq!(exit, 1, "{stderr}");
    assert!(stderr.contains("internal-door-loopback"), "{stderr}");
}

#[test]
fn a_checked_assembly_matches_the_pass_socket_to_the_runtime_file() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    let text = functions_standalone_runtime()
        .replace("https://app.example", "https://127.0.0.1:8080")
        .replace(
            "passCheckListener: 127.0.0.1:8124",
            "passCheckListener: 127.0.0.1:8125",
        );
    std::fs::write(&runtime, text).expect("runtime");
    let certificate = root.path().join("cert.pem");
    let key = root.path().join("key.pem");
    std::fs::write(&key, "synthetic key placeholder").expect("key placeholder");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args(["gateway", "envoy", "--standalone-out"])
            .arg(root.path().join("envoy.json"))
            .args([
                "--listen",
                "127.0.0.1:8080",
                "--upstream",
                "registry=127.0.0.1:8100",
                "--upstream",
                "pages=127.0.0.1:8200",
            ])
            .arg("--tls-certificate")
            .arg(&certificate)
            .arg("--tls-key")
            .arg(&key),
    );
    assert_eq!(exit, 1, "{stderr}");
    assert!(
        stderr.contains("gateway-pass-check-port-mismatch"),
        "{stderr}"
    );
}

#[test]
#[ignore = "requires Docker and the pinned Envoy image"]
fn envoy_validates_the_generated_standalone_configuration_with_a_function() {
    for runtime_text in [
        functions_standalone_runtime(),
        functions_unix_standalone_runtime(),
    ] {
        validate_functions_standalone(&runtime_text);
    }
}

#[test]
#[ignore = "requires Docker and the pinned Envoy image"]
fn envoy_validates_the_generated_standalone_configuration_with_a_public_function() {
    let base = functions_unix_standalone_runtime();
    let runtime = base
        .replace(
            "functions:\n  serviceId: permits\n  declarationDigest:",
            "functions:\n  serviceId: permits\n  serviceIdentities:\n    - role: lookup\n      clientId: permits-functions-lookup\n      signingKeyRef: secret:file/lookup-key\n  declarationDigest:",
        )
        .replace(
            "pages:\n",
            "    find:\n      prefix: /api/functions/find\n      callers: {public: {}}\n      asService:\n        role: lookup\n        products: [{product: permits, module: breg}]\npages:\n  - prefix: /find/\n    public: true\n    upstream: {cluster: pages}\n",
        );
    assert!(
        runtime.contains("serviceIdentities:") && runtime.contains("prefix: /api/functions/find"),
        "public function fixture edits must apply"
    );
    validate_functions_standalone(&runtime);
}

/// Validate the standalone configuration for `runtime_text` in the pinned
/// Envoy.
fn validate_functions_standalone(runtime_text: &str) {
    let root = tempfile::tempdir().expect("directory");
    let (config, _) = functions_standalone_from(root.path(), runtime_text);
    let image = "envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed";
    let mount = format!(
        "type=bind,source={},target=/envoy.json,readonly",
        config.display()
    );
    let output = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--mount",
            &mount,
            "--entrypoint",
            "/usr/local/bin/envoy",
            image,
            "--mode",
            "validate",
            "--config-path",
            "/envoy.json",
        ])
        .output()
        .expect("run the pinned Envoy validator");
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A listener inside the gateway's Envoy that answers every path with a
/// direct response, standing in for the service or an upstream.
fn stub_listener(name: &str, port: u16, routes: serde_json::Value) -> serde_json::Value {
    json!({
        "name": name,
        "address": {"socket_address": {"address": "127.0.0.1", "port_value": port}},
        "filter_chains": [{"filters": [{
            "name": "envoy.filters.network.http_connection_manager",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                "stat_prefix": name,
                "route_config": {"name": name, "virtual_hosts": [
                    {"name": name, "domains": ["*"], "routes": routes}
                ]},
                "http_filters": [{
                    "name": "envoy.filters.http.router",
                    "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"}
                }],
            },
        }]}],
    })
}

fn stub_route(prefix: &str, status: u16, headers: &[(&str, &str)]) -> serde_json::Value {
    stub_answer(prefix, status, headers, "{}")
}

/// [`stub_route`] with `body` as the answer's body.
fn stub_answer(
    prefix: &str,
    status: u16,
    headers: &[(&str, &str)],
    body: &str,
) -> serde_json::Value {
    json!({
        "match": {"prefix": prefix},
        "direct_response": {"status": status, "body": {"inline_string": body}},
        "response_headers_to_add": headers
            .iter()
            .map(|(key, value)| json!({
                "header": {"key": key, "value": value},
                "append_action": "APPEND_IF_EXISTS_OR_ADD",
            }))
            .collect::<Vec<_>>(),
    })
}

/// Stops the container when the test ends, passed or not.
struct Container(String);

impl Container {
    fn pinned_envoy(config: &std::path::Path, networking: &[&str]) -> Self {
        let image = "envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed";
        let mount = format!(
            "type=bind,source={},target=/envoy.json,readonly",
            config.display()
        );
        let output = Command::new("docker")
            .args(["run", "--detach", "--rm", "--pull=never"])
            .args(networking)
            .args([
                "--mount",
                &mount,
                "--entrypoint",
                "/usr/local/bin/envoy",
                image,
                "--config-path",
                "/envoy.json",
                // Independent smoke tests share the host network namespace.
                "--disable-hot-restart",
                "--log-level",
                "warn",
            ])
            .output()
            .expect("start pinned Envoy");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Self(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }

    fn published_address(&self, port: &str) -> String {
        let output = Command::new("docker")
            .args(["port", &self.0, port])
            .output()
            .expect("look up the published port");
        assert!(output.status.success(), "Envoy did not publish port {port}");
        String::from_utf8_lossy(&output.stdout).trim().to_owned()
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let stopped = Command::new("docker")
            .args(["stop", "--time", "1", &self.0])
            .output();
        if !matches!(&stopped, Ok(output) if output.status.success()) {
            eprintln!("could not stop container {}: {stopped:?}", self.0);
        }
    }
}

#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn pinned_envoy_serves_an_exact_root_page_and_functions_on_one_origin() {
    root_page_and_function(true).await;
    root_page_and_function(false).await;
}

async fn root_page_and_function(direct_browser_access: bool) {
    use axum::{extract::Request, http::StatusCode, Router};
    use std::time::Duration;

    let public = ReservedPort::new();
    let listen = public.address().to_string();
    let origin = public.origin();
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let functions = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let function_address = functions.local_addr().unwrap();
    let stub = Router::new().fallback(|request: Request| async move {
        let headers = request.headers();
        let bearer = headers.contains_key("authorization");
        let pass = headers.contains_key("registry-call-pass");
        if !headers.contains_key("cookie") {
            match (request.uri().path(), bearer, pass) {
                ("/", false, false) => return (StatusCode::OK, "root page"),
                ("/api/functions/renew", false, true) => return (StatusCode::OK, "function"),
                ("/v1/registry", true, false) => return (StatusCode::OK, "product"),
                _ => {}
            }
        }
        (StatusCode::BAD_GATEWAY, "unexpected upstream request")
    });
    let function_stub = stub.clone();
    tokio::spawn(async move { axum::serve(upstream, stub).await.unwrap() });
    tokio::spawn(async move { axum::serve(functions, function_stub).await.unwrap() });

    let harness = Harness::start_with(Options {
        gateway_origin: Some(origin.clone()),
        functions: true,
        source_reads: true,
        edit: Box::new(move |text| {
            text.replace("prefix: /apply/", "prefix: /\n    match: exact")
                .replace(
                    "    product: breg\n",
                    &format!(
                        "    product: breg\n    directBrowserAccess: {direct_browser_access}\n"
                    ),
                )
                .replace(
                    "unix:/run/registry/doors/functions.sock",
                    "unix:/tmp/root-functions.sock",
                )
                .replace(
                    "unix:/run/registry/doors/review.sock",
                    "unix:/tmp/root-review.sock",
                )
                .replace(
                    "unix:/run/registry/functions/host.sock",
                    &function_address.to_string(),
                )
        }),
        ..Options::default()
    })
    .await;
    let config = harness.directory.path().join("envoy.json");
    let runtime = runtime_file(&harness);
    let mut command = runtime_command(&runtime);
    command
        .args([
            "gateway",
            "envoy",
            "--posture",
            "development",
            "--standalone-out",
        ])
        .arg(&config)
        .args(["--listen", &listen]);
    for cluster in ["registry", "documents", "casework", "pages"] {
        command.args(["--upstream", &format!("{cluster}={upstream_address}")]);
    }
    let (exit, _, stderr) = run_command(&mut command);
    assert_eq!(exit, 0, "{stderr}");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args([
                "gateway",
                "envoy",
                "--posture",
                "development",
                "--verify-assembled",
            ])
            .arg(&config),
    );
    assert_eq!(exit, 0, "{stderr}");
    let _container = Container::pinned_envoy(&config, &["--network", "host"]);
    let get = |path: &str| harness.http.get(format!("{origin}{path}"));
    let mut home = None;
    for _ in 0..GATEWAY_START_POLLS {
        if let Ok(answer) = get("/?view=home").send().await {
            home = Some(support::page(answer).await);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let home = home.expect("gateway answers");
    assert_eq!(home.status, StatusCode::FOUND);
    let start = support::page(get(home.location()).send().await.unwrap()).await;
    assert_eq!(start.status, StatusCode::FOUND);
    let flow = start
        .cookie_pair(support::FLOW_COOKIE)
        .expect("a flow cookie");
    let callback = harness.authorize_as(start.location(), "root-reader").await;
    assert!(callback.starts_with(&format!("{origin}/session/callback?")));
    let signed_in = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(signed_in.status, StatusCode::OK);
    assert_eq!(signed_in.continue_path().as_deref(), Some("/?view=home"));
    let cookie = signed_in
        .cookie_pair(support::SESSION_COOKIE)
        .expect("a session cookie");

    for (path, body) in [
        ("/?view=home", "root page"),
        ("/api/functions/renew", "function"),
        ("/api/registry/v1/registry", "product"),
    ] {
        let response = get(path)
            .header("cookie", &cookie)
            .header("registry-client", "page")
            .send()
            .await
            .unwrap();
        if body == "product" && !direct_browser_access {
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(!response.headers().contains_key("authorization"));
            assert!(!response.headers().contains_key("registry-call-pass"));
            continue;
        }
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(response.text().await.unwrap(), body);
    }
    for path in [
        "/assets/home.js",
        "/session/unknown",
        "/products/permits/v1/registry",
        "/registry-call-pass",
    ] {
        let response = get(path).header("cookie", &cookie).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let unknown = support::page(
        get("/api/functions/absent")
            .header("cookie", &cookie)
            .header("registry-client", "page")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.json()["code"], "session.not-found");
    assert!(unknown.header("registry-call-id").is_none());
}

/// Real Session behind the pinned gateway, with the `/apply/` page declaring
/// `/apply/assets/` as its hashed asset prefix and `stub` as the page host.
struct HashedAssetGateway {
    harness: Harness,
    origin: String,
    _container: Container,
    /// The gateway's port, kept for it as long as it runs.
    _public: ReservedPort,
}

impl HashedAssetGateway {
    /// `name` keeps the socket paths of tests that run at once apart.
    async fn start(name: &str, stub: axum::Router) -> Self {
        let public = ReservedPort::new();
        let listen = public.address().to_string();
        let origin = public.origin();
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let functions = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let function_address = functions.local_addr().unwrap();
        let function_stub = stub.clone();
        tokio::spawn(async move { axum::serve(upstream, stub).await.unwrap() });
        tokio::spawn(async move { axum::serve(functions, function_stub).await.unwrap() });

        let functions_socket = format!("unix:/tmp/{name}-functions.sock");
        let review_socket = format!("unix:/tmp/{name}-review.sock");
        let harness = Harness::start_with(Options {
            gateway_origin: Some(origin.clone()),
            functions: true,
            source_reads: true,
            edit: Box::new(move |text| {
                text.replacen(
                    "  - prefix: /apply/\n",
                    "  - prefix: /apply/\n    hashedAssetPrefix: /apply/assets/\n",
                    1,
                )
                .replace("unix:/run/registry/doors/functions.sock", &functions_socket)
                .replace("unix:/run/registry/doors/review.sock", &review_socket)
                .replace(
                    "unix:/run/registry/functions/host.sock",
                    &function_address.to_string(),
                )
            }),
            ..Options::default()
        })
        .await;
        let config = harness.directory.path().join("envoy.json");
        let runtime = runtime_file(&harness);
        assert!(std::fs::read_to_string(&runtime)
            .unwrap()
            .contains("hashedAssetPrefix: /apply/assets/"));
        let mut command = runtime_command(&runtime);
        command
            .args([
                "gateway",
                "envoy",
                "--posture",
                "development",
                "--standalone-out",
            ])
            .arg(&config)
            .args(["--listen", &listen]);
        for cluster in ["registry", "documents", "casework", "pages"] {
            command.args(["--upstream", &format!("{cluster}={upstream_address}")]);
        }
        let (exit, _, stderr) = run_command(&mut command);
        assert_eq!(exit, 0, "{stderr}");
        let (exit, _, stderr) = run_command(
            runtime_command(&runtime)
                .args([
                    "gateway",
                    "envoy",
                    "--posture",
                    "development",
                    "--verify-assembled",
                ])
                .arg(&config),
        );
        assert_eq!(exit, 0, "{stderr}");
        let container = Container::pinned_envoy(&config, &["--network", "host"]);
        Self {
            harness,
            origin,
            _container: container,
            _public: public,
        }
    }
}

/// Through the pinned gateway and real Session, only the page host's 200
/// answer with a content type other than HTML under a page's hashed asset
/// prefix carries the long-lived header. A 404 (a file a deploy has not
/// reached yet), an HTML fallback page served with 200 for a missing file, a
/// redirect and the sign-in answer keep a header the browser revalidates.
#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn pinned_envoy_keeps_only_a_200_non_html_hashed_asset_answer() {
    use axum::{extract::Request, http::StatusCode, response::IntoResponse, Router};
    use std::time::Duration;

    const KEPT: &str = "private, max-age=31536000, immutable";
    let stub = Router::new().fallback(|request: Request| async move {
        match request.uri().path() {
            "/apply/assets/app-3f9a.js" | "/apply/"
                if request.headers().contains_key("if-none-match") =>
            {
                StatusCode::NOT_MODIFIED.into_response()
            }
            "/apply/" => (StatusCode::OK, "page").into_response(),
            "/apply/assets/app-3f9a.js" => (
                StatusCode::OK,
                [
                    ("cache-control", "no-cache"),
                    ("content-type", "text/javascript"),
                ],
                "asset",
            )
                .into_response(),
            "/apply/assets/fallback-9c2e.js" => (
                StatusCode::OK,
                [("content-type", "text/html; charset=utf-8")],
                "<!doctype html>",
            )
                .into_response(),
            "/apply/assets/moved.js" => {
                (StatusCode::FOUND, [("location", "/apply/")], "").into_response()
            }
            _ => (StatusCode::NOT_FOUND, "missing").into_response(),
        }
    });
    let gateway = HashedAssetGateway::start("hashed-assets", stub).await;
    let HashedAssetGateway {
        harness, origin, ..
    } = &gateway;
    let get = |path: &str| harness.http.get(format!("{origin}{path}"));
    let cache = |response: &reqwest::Response| {
        response
            .headers()
            .get("cache-control")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    let mut unsigned = None;
    for _ in 0..GATEWAY_START_POLLS {
        if let Ok(answer) = get("/apply/assets/app-3f9a.js").send().await {
            unsigned = Some(answer);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let unsigned = unsigned.expect("gateway answers");
    assert_ne!(unsigned.status(), StatusCode::OK);
    assert_ne!(
        cache(&unsigned).as_deref(),
        Some(KEPT),
        "the sign-in answer"
    );

    let home = support::page(get("/apply/").send().await.unwrap()).await;
    assert_eq!(home.status, StatusCode::FOUND);
    let start = support::page(get(home.location()).send().await.unwrap()).await;
    assert_eq!(start.status, StatusCode::FOUND);
    let flow = start
        .cookie_pair(support::FLOW_COOKIE)
        .expect("a flow cookie");
    let callback = harness.authorize_as(start.location(), "asset-reader").await;
    let signed_in = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(signed_in.status, StatusCode::OK);
    let cookie = signed_in
        .cookie_pair(support::SESSION_COOKIE)
        .expect("a session cookie");

    for (path, status, header) in [
        ("/apply/assets/app-3f9a.js", StatusCode::OK, KEPT),
        (
            "/apply/assets/missing-77b1.js",
            StatusCode::NOT_FOUND,
            "no-cache",
        ),
        ("/apply/assets/fallback-9c2e.js", StatusCode::OK, "no-cache"),
        ("/apply/assets/moved.js", StatusCode::FOUND, "no-cache"),
        ("/apply/", StatusCode::OK, "no-cache"),
    ] {
        let response = get(path).header("cookie", &cookie).send().await.unwrap();
        assert_eq!(response.status(), status, "{path}");
        assert_eq!(cache(&response).as_deref(), Some(header), "{path}");
    }

    // A 304 updates the stored copy's headers, so naming no cache header
    // leaves the long-lived one the browser stored with the asset.
    for (path, header) in [
        ("/apply/assets/app-3f9a.js", None),
        ("/apply/", Some("no-cache")),
    ] {
        let response = get(path)
            .header("cookie", &cookie)
            .header("if-none-match", "\"3f9a\"")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_MODIFIED, "{path}");
        assert_eq!(cache(&response).as_deref(), header, "{path}");
    }
}

/// A browser's second load of a signed-in page, by ordinary navigation, asks
/// the page host for the page and for what lies outside the hashed asset
/// prefix, and for no hashed asset. An HTML fallback page answered with 200
/// under the prefix is asked for again too. A 304 for a hashed asset between
/// two loads changes none of this. The count is taken at the page host, behind
/// real Session and the pinned gateway.
#[tokio::test]
#[ignore = "requires Docker, the pinned Envoy image, Node and Chromium"]
async fn a_browsers_second_page_load_fetches_no_hashed_asset_through_pinned_envoy() {
    use axum::{extract::Request, http::StatusCode, response::IntoResponse, Router};
    use std::sync::{Arc, Mutex};

    const PAGE: &str = r#"<!doctype html><title>apply</title><link rel="icon" href="data:,">
<link rel="stylesheet" href="/apply/assets/app-7c1e.css">
<script src="/apply/config.js"></script>
<script src="/apply/assets/app-3f9a.js"></script>"#;
    const SCRIPT: &str = r#"addEventListener('load', async () => {
  const fallback = await fetch('/apply/assets/fallback-9c2e.js')
  await fallback.text()
  const styled = getComputedStyle(document.documentElement).getPropertyValue('--styled')
  if (fallback.ok && styled.trim() === 'yes' && window.configured) {
    document.documentElement.dataset.ready = 'yes'
  }
})"#;

    let playwright = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../clients/typescript/node_modules/playwright-core/index.mjs");
    assert!(
        playwright.is_file(),
        "install the pinned Playwright first: npm --prefix clients/typescript ci"
    );
    let asked = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = asked.clone();
    let stub = Router::new().fallback(move |request: Request| {
        let path = request.uri().path().to_owned();
        let current = request.headers().contains_key("if-none-match");
        log.lock().expect("lock").push(if current {
            format!("304 {path}")
        } else {
            path.clone()
        });
        async move {
            if current {
                return StatusCode::NOT_MODIFIED.into_response();
            }
            let (content_type, body) = match path.as_str() {
                "/apply/" => ("text/html; charset=utf-8", PAGE),
                "/apply/config.js" => ("text/javascript", "window.configured = true"),
                "/apply/assets/app-3f9a.js" => ("text/javascript", SCRIPT),
                "/apply/assets/app-7c1e.css" => ("text/css", ":root { --styled: yes }"),
                "/apply/assets/fallback-9c2e.js" => ("text/html; charset=utf-8", "<!doctype html>"),
                _ => return (StatusCode::NOT_FOUND, "missing").into_response(),
            };
            let mut answer = ([("content-type", content_type)], body).into_response();
            if path == "/apply/assets/app-3f9a.js" {
                let tag = axum::http::HeaderValue::from_static("\"3f9a\"");
                answer.headers_mut().insert("etag", tag);
            }
            answer
        }
    });
    let gateway = HashedAssetGateway::start("second-load", stub).await;

    let url = format!("{}/apply/", gateway.origin);
    for _ in 0..GATEWAY_START_POLLS {
        if gateway.harness.http.get(&url).send().await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        asked.lock().expect("lock").is_empty(),
        "an unsigned request reached the page host"
    );

    // The browser needs this runtime to keep serving while it runs.
    let output = tokio::task::spawn_blocking(move || {
        Command::new("node")
            .arg(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/browser/second-load.mjs"),
            )
            .arg(playwright)
            .arg(url)
            .output()
            .expect("start Node")
    })
    .await
    .expect("the browser task");
    let asked = asked.lock().expect("lock").clone();
    assert!(
        output.status.success(),
        "{}\nasked of the page host: {asked:?}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Each load starts where the page host is asked for the page.
    let mut loads: Vec<Vec<&str>> = Vec::new();
    for path in &asked {
        if path == "/apply/" {
            loads.push(Vec::new());
        }
        loads.last_mut().expect("the page first").push(path);
    }
    for load in &mut loads {
        load.sort_unstable();
    }
    assert_eq!(
        loads,
        [
            vec![
                "/apply/",
                "/apply/assets/app-3f9a.js",
                "/apply/assets/app-7c1e.css",
                "/apply/assets/fallback-9c2e.js",
                "/apply/config.js",
            ],
            vec![
                "/apply/",
                "/apply/assets/fallback-9c2e.js",
                "/apply/config.js",
                // The browser asks whether its copy is current, and hears 304.
                "304 /apply/assets/app-3f9a.js",
            ],
            // That answer leaves the copy as long-lived as it was.
            vec![
                "/apply/",
                "/apply/assets/fallback-9c2e.js",
                "/apply/config.js",
            ],
        ],
        "asked of the page host: {asked:?}"
    );
}

/// A function answer fed chunk by chunk from a channel. It ends when the
/// sender is dropped.
struct Chunks(tokio::sync::mpsc::Receiver<axum::body::Bytes>);

impl http_body::Body for Chunks {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        self.0
            .poll_recv(context)
            .map(|chunk| chunk.map(|bytes| Ok(http_body::Frame::data(bytes))))
    }
}

/// The one chunk the stub host writes each time.
const TICK: &[u8] = b"tick\n";

/// How the stub host writes its answer: one chunk at once, then one every
/// `every` until `chunks` are out, then it holds the answer open for `hold`
/// before it ends it.
#[derive(Clone, Copy)]
struct Writes {
    chunks: usize,
    every: std::time::Duration,
    hold: std::time::Duration,
}

/// Real Session, the pinned gateway in front of it, and a stub function
/// host behind it that answers `renew` as `writes` says. `renew` declares
/// `timeoutSeconds: 1` and `stream`.
struct StreamGateway {
    origin: String,
    cookie: String,
    harness: Harness,
    _container: Container,
    /// The gateway's port, kept for it as long as it runs.
    _public: ReservedPort,
}

impl StreamGateway {
    async fn start(stream: &str, writes: Writes) -> Self {
        use axum::{extract::Request, http::StatusCode, response::IntoResponse, Router};
        use std::time::Duration;

        let public = ReservedPort::new();
        let listen = public.address().to_string();
        let origin = public.origin();
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let functions = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let function_address = functions.local_addr().unwrap();
        let host = Router::new().fallback(move |request: Request| async move {
            if !request.headers().contains_key("registry-call-pass") {
                return (StatusCode::BAD_GATEWAY, "no call pass").into_response();
            }
            let (sender, receiver) = tokio::sync::mpsc::channel(1);
            tokio::spawn(async move {
                for index in 0..writes.chunks {
                    if index > 0 {
                        tokio::time::sleep(writes.every).await;
                    }
                    if sender.send(TICK.into()).await.is_err() {
                        return;
                    }
                }
                tokio::time::sleep(writes.hold).await;
                drop(sender);
            });
            axum::response::Response::builder()
                .header("content-type", "text/plain")
                .body(axum::body::Body::new(Chunks(receiver)))
                .unwrap()
        });
        let product = Router::new().fallback(|| async { (StatusCode::BAD_GATEWAY, "unexpected") });
        tokio::spawn(async move { axum::serve(upstream, product).await.unwrap() });
        tokio::spawn(async move { axum::serve(functions, host).await.unwrap() });

        let callers = "          signIns: [citizen, staff]\npages:\n";
        let declared =
            format!("          signIns: [citizen, staff]\n      timeoutSeconds: 1\n      stream: {stream}\npages:\n");
        let harness = Harness::start_with(Options {
            gateway_origin: Some(origin.clone()),
            functions: true,
            source_reads: true,
            edit: Box::new(move |text| {
                assert!(text.contains(callers), "the function fixture holds renew");
                text.replace(callers, &declared)
                    .replace(
                        "unix:/run/registry/doors/functions.sock",
                        "unix:/tmp/stream-functions.sock",
                    )
                    .replace(
                        "unix:/run/registry/doors/review.sock",
                        "unix:/tmp/stream-review.sock",
                    )
                    .replace(
                        "unix:/run/registry/functions/host.sock",
                        &function_address.to_string(),
                    )
            }),
            ..Options::default()
        })
        .await;
        let config = harness.directory.path().join("envoy.json");
        let runtime = runtime_file(&harness);
        let mut command = runtime_command(&runtime);
        command
            .args([
                "gateway",
                "envoy",
                "--posture",
                "development",
                "--standalone-out",
            ])
            .arg(&config)
            .args(["--listen", &listen]);
        for cluster in ["registry", "documents", "casework", "pages"] {
            command.args(["--upstream", &format!("{cluster}={upstream_address}")]);
        }
        let (exit, _, stderr) = run_command(&mut command);
        assert_eq!(exit, 0, "{stderr}");
        let container = Container::pinned_envoy(&config, &["--network", "host"]);
        let mut start = None;
        for _ in 0..GATEWAY_START_POLLS {
            if let Ok(answer) = harness.http.get(format!("{origin}/apply/")).send().await {
                start = Some(support::page(answer).await);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let start = start.expect("gateway answers");
        assert_eq!(start.status, StatusCode::FOUND);
        let start = support::page(
            harness
                .http
                .get(format!("{origin}{}", start.location()))
                .send()
                .await
                .expect("sign-in start"),
        )
        .await;
        assert_eq!(start.status, StatusCode::FOUND);
        let flow = start
            .cookie_pair(support::FLOW_COOKIE)
            .expect("a flow cookie");
        let callback = harness
            .authorize_as(start.location(), "stream-reader")
            .await;
        let signed_in = harness.callback(&callback, Some(&flow)).await;
        assert_eq!(signed_in.status, StatusCode::OK);
        let cookie = signed_in
            .cookie_pair(support::SESSION_COOKIE)
            .expect("a session cookie");
        Self {
            origin,
            cookie,
            harness,
            _container: container,
            _public: public,
        }
    }

    /// Call `renew` from the page and read its answer to the end: the bytes
    /// read, whether the answer ended cleanly, and how long after its first
    /// byte it ended.
    async fn read(&self) -> (usize, bool, std::time::Duration) {
        let mut response = self
            .harness
            .http
            .get(format!("{}/api/functions/renew", self.origin))
            .header("cookie", &self.cookie)
            .header("registry-client", "page")
            .send()
            .await
            .expect("the function answers");
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let mut read = 0;
        let mut first = None;
        let clean = loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    first.get_or_insert_with(std::time::Instant::now);
                    read += chunk.len();
                }
                Ok(None) => break true,
                Err(_) => break false,
            }
        };
        let first = first.expect("a first chunk");
        (read, clean, first.elapsed())
    }
}

/// The gateway's first-byte wait (`timeoutSeconds + 2`) stops counting once
/// the answer has started: a stream runs past it to its own end.
#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn stream_runs_past_the_first_byte_wait_through_the_gateway() {
    use std::time::Duration;
    let gateway = StreamGateway::start(
        "{idleSeconds: 2, maximumSeconds: 10}",
        Writes {
            chunks: 13,
            every: Duration::from_millis(500),
            hold: Duration::ZERO,
        },
    )
    .await;
    let (read, clean, after_first) = gateway.read().await;
    assert!(clean, "the stream ended cleanly");
    assert_eq!(read, 13 * TICK.len());
    assert!(
        after_first >= Duration::from_millis(5_500),
        "the stream ran past the 3 s first-byte wait: {after_first:?}"
    );
}

/// A stream that falls silent is cut by the gateway two seconds after its
/// `idleSeconds`, and the caller sees an answer that did not end cleanly.
#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn gateway_cuts_a_silent_stream_two_seconds_after_idle() {
    use std::time::Duration;
    let gateway = StreamGateway::start(
        "{idleSeconds: 1, maximumSeconds: 30}",
        Writes {
            chunks: 1,
            every: Duration::ZERO,
            hold: Duration::from_secs(60),
        },
    )
    .await;
    let (read, clean, after_first) = gateway.read().await;
    assert!(!clean, "a cut answer never looks complete");
    assert_eq!(read, TICK.len());
    assert!(
        (Duration::from_millis(2_500)..Duration::from_secs(8)).contains(&after_first),
        "cut at idleSeconds + 2: {after_first:?}"
    );
}

/// A stream that keeps writing is cut by the gateway two seconds after its
/// `maximumSeconds`, and the caller sees an answer that did not end cleanly.
#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn gateway_cuts_a_stream_two_seconds_after_max() {
    use std::time::Duration;
    let gateway = StreamGateway::start(
        "{idleSeconds: 2, maximumSeconds: 4}",
        Writes {
            chunks: 120,
            every: Duration::from_millis(500),
            hold: Duration::ZERO,
        },
    )
    .await;
    let (read, clean, after_first) = gateway.read().await;
    assert!(!clean, "a cut answer never looks complete");
    assert!(read < 120 * TICK.len(), "{read}");
    assert!(
        (Duration::from_millis(5_500)..Duration::from_secs(10)).contains(&after_first),
        "cut at maximumSeconds + 2: {after_first:?}"
    );
}

#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn envoy_marks_an_unreachable_function_check_and_removes_the_carrier_header() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = functions_standalone_runtime().replace(
        "functions: 10.0.0.9:8130",
        "functions: unix:/tmp/envoy-unused-functions.sock",
    );
    let (config, mut document) = functions_standalone_from(root.path(), &runtime);
    let public = &mut document["static_resources"]["listeners"][0];
    public["address"]["socket_address"]["address"] = json!("0.0.0.0");
    let manager = &mut public["filter_chains"][0]["filters"][0]["typed_config"];
    let mut injected = 0;
    for mapper in manager["local_reply_config"]["mappers"]
        .as_array_mut()
        .expect("mappers")
    {
        let check_failed = mapper
            .pointer("/filter/and_filter/filters")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|filters| {
                filters
                    .iter()
                    .any(|filter| filter["response_flag_filter"]["flags"] == json!(["UAEX"]))
            });
        if check_failed
            && mapper["body_format_override"]["json_format"]["code"] == "session.unavailable"
        {
            injected += 1;
            // An unreachable check cannot send the carrier. Inject a canary
            // into the local reply to make removal observable on this path.
            mapper["headers_to_add"]
                .as_array_mut()
                .expect("response headers")
                .push(json!({
                    "header": {"key": "registry-session-status", "value": "503"},
                    "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"
                }));
        }
    }
    assert_eq!(
        injected, 1,
        "one unavailable mapper must carry the strip canary"
    );
    std::fs::write(&config, serde_json::to_vec(&document).expect("JSON")).expect("configuration");
    // This container serves no Session listener, including the configured
    // check endpoint on 8121. Nothing can supply a call id for either reply.
    let container = Container::pinned_envoy(&config, &["--publish", "127.0.0.1::8080"]);
    let address = container.published_address("8080/tcp");
    let url = format!("http://{address}/api/functions/renew");
    let http = registry_platform_httputil::reqwest_client();
    let mut answer = None;
    for _ in 0..GATEWAY_START_POLLS {
        if let Ok(response) = http.get(&url).header("host", "app.example").send().await {
            answer = Some(response);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let answer = answer.expect("Envoy answers");
    assert_eq!(answer.status(), 503);
    assert_eq!(answer.headers()["content-type"], "application/problem+json");
    assert_eq!(answer.headers()["registry-session-answer"], "1");
    assert!(!answer.headers().contains_key("registry-session-status"));
    assert!(!answer.headers().contains_key("registry-call-id"));
    let problem: serde_json::Value = answer.json().await.expect("Session problem");
    assert_eq!(problem["status"], 503);
    assert_eq!(problem["code"], "session.unavailable");

    let csrf = http
        .post(&url)
        .header("host", "app.example")
        .header("origin", "https://elsewhere.example")
        .send()
        .await
        .expect("Envoy refuses a cross-site POST");
    assert_eq!(csrf.status(), 403);
    assert!(!csrf.headers().contains_key("registry-call-id"));
    assert!(!csrf.headers().contains_key("registry-session-answer"));
}

#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn pinned_envoy_routes_review_reads_through_real_session() {
    use axum::{extract::Request, http::StatusCode, Router};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let journal = support::AuditSink::default();
    let harness = Harness::start_with(Options {
        source_reads: true,
        audit_sink: Some(journal.clone()),
        edit: Box::new(|text| {
            text.replace(
                "unix:/run/registry/doors/review.sock",
                "unix:/tmp/registry-review.sock",
            )
        }),
        ..Options::default()
    })
    .await;
    let staff = harness.sign_in("/staff/", "reviewer").await;
    let check = support::page(
        harness
            .http
            .get(format!(
                "{}/check/api/casework/v1/review-tasks",
                harness.check
            ))
            .header("cookie", &staff.cookie)
            .header("registry-client", "page")
            .send()
            .await
            .expect("Casework check"),
    )
    .await;
    assert_eq!(check.status, StatusCode::OK);
    let casework = check.header("authorization").expect("Casework bearer");
    assert_eq!(
        support::audience_of(casework.strip_prefix("Bearer ").expect("bearer")),
        CASEWORK_AUDIENCE
    );

    let registry = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("registry socket");
    let registry_address = registry.local_addr().expect("registry address");
    let reached = Arc::new(AtomicUsize::new(0));
    let requests = reached.clone();
    tokio::spawn(async move {
        let source = Router::new().fallback(move |request: Request| {
            let requests = requests.clone();
            async move {
                requests.fetch_add(1, Ordering::Relaxed);
                let headers = request.headers();
                let correct_audience = headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .is_some_and(|bearer| support::audience_of(bearer) == PERSON_AUDIENCE);
                if correct_audience
                    && request
                        .uri()
                        .path_and_query()
                        .is_some_and(|path| path.as_str() == "/v1/registry?accessProfile=reviewer")
                    && !headers.contains_key("cookie")
                    && !headers.contains_key("registry-source-authorization")
                {
                    StatusCode::OK
                } else {
                    StatusCode::BAD_GATEWAY
                }
            }
        });
        axum::serve(registry, source)
            .await
            .expect("stub BReg serves");
    });

    let [public, relay] = std::array::from_fn(|_| ReservedPort::new());
    let [documents, casework_upstream, pages] =
        std::array::from_fn(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("local socket"));
    let listen = public.address().to_string();
    let relay_port = relay.port();
    let config = harness.directory.path().join("envoy.json");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime_file(&harness))
            .args([
                "gateway",
                "envoy",
                "--posture",
                "development",
                "--standalone-out",
            ])
            .arg(&config)
            .args(["--listen", &listen])
            .args(["--upstream", &format!("registry={registry_address}")])
            .args([
                "--upstream",
                &format!("documents={}", documents.local_addr().expect("documents")),
            ])
            .args([
                "--upstream",
                &format!(
                    "casework={}",
                    casework_upstream.local_addr().expect("casework")
                ),
            ])
            .args([
                "--upstream",
                &format!("pages={}", pages.local_addr().expect("pages")),
            ]),
    );
    assert_eq!(exit, 0, "{stderr}");
    let mut document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).expect("assembly")).expect("JSON");
    let resources = &mut document["static_resources"];
    // The Docker fixture makes the generated Unix listener reachable from
    // the test process while serving that listener's exact generated routes.
    resources["listeners"]
        .as_array_mut()
        .expect("listeners")
        .push(stub_listener(
            "test-review-relay",
            relay_port,
            json!([{
                "match": {"prefix": "/"}, "route": {"cluster": "test-review-relay"}
            }]),
        ));
    resources["clusters"].as_array_mut().expect("clusters").push(json!({
        "name": "test-review-relay", "type": "STATIC", "connect_timeout": "1s",
        "load_assignment": {
            "cluster_name": "test-review-relay", "endpoints": [{
                "lb_endpoints": [{"endpoint": {"address": {"pipe": {"path": "/tmp/registry-review.sock"}}}}]
            }]
        }
    }));
    std::fs::write(&config, serde_json::to_vec(&document).expect("JSON")).expect("configuration");
    let _container = Container::pinned_envoy(&config, &["--network", "host"]);
    let review = |profile| {
        harness
            .http
            .get(format!(
                "http://127.0.0.1:{relay_port}/source/v1/registry?accessProfile={profile}"
            ))
            .header("authorization", casework)
            .header("cookie", "example=review")
            .send()
    };
    let mut denied = None;
    for _ in 0..GATEWAY_START_POLLS {
        if let Ok(answer) = review("unassigned").await {
            denied = Some(answer);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let denied = denied.expect("the review door answers");
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(denied.headers()["registry-session-answer"], "1");
    let body: serde_json::Value = denied.json().await.expect("Session problem");
    assert_eq!(body["code"], "session.refused");
    assert_eq!(reached.load(Ordering::Relaxed), 0);

    let allowed = review("reviewer").await.expect("allowed review read");
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_eq!(reached.load(Ordering::Relaxed), 1);
    let audit = journal.text();
    assert_eq!(audit.matches("\"action\":\"source-swap\"").count(), 4);
    assert!(audit.contains("\"outcome\":\"refused\""));
    assert!(audit.contains("\"outcome\":\"ok\""));
}

/// What the function host received for one call.
#[derive(Clone, Debug)]
struct Received {
    target: String,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

/// A request written by hand, so its body can go in chunks: the answer's
/// status line and body.
async fn raw_request(address: &str, head: &str, chunks: &[&[u8]]) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("the gateway");
    stream.write_all(head.as_bytes()).await.expect("head");
    for chunk in chunks {
        stream
            .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
            .await
            .expect("chunk size");
        stream.write_all(chunk).await.expect("chunk");
        stream.write_all(b"\r\n").await.expect("chunk end");
    }
    stream.write_all(b"0\r\n\r\n").await.expect("last chunk");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("the answer");
    let answer = String::from_utf8_lossy(&answer).into_owned();
    let status = answer
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok())
        .expect("a status line");
    (status, answer)
}

#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn pinned_envoy_hands_real_session_each_webhook_delivery_byte_for_byte() {
    use axum::{body::to_bytes, extract::Request, http::StatusCode, Router};
    use registry_platform_crypto::delivery_signature::{self, DeliveryKey, DeliveryKeys};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let public = ReservedPort::new();
    let listen = public.address().to_string();
    let origin = public.origin();
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let functions = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let function_address = functions.local_addr().unwrap();
    let received: Arc<Mutex<Vec<Received>>> = Arc::default();
    let seen = received.clone();
    let host = Router::new().fallback(move |request: Request| {
        let seen = seen.clone();
        async move {
            let (parts, body) = request.into_parts();
            let body = to_bytes(body, 4 << 20).await.expect("the body").to_vec();
            seen.lock().expect("lock").push(Received {
                target: parts.uri.to_string(),
                headers: parts.headers,
                body,
            });
            (StatusCode::OK, "delivered")
        }
    });
    tokio::spawn(async move { axum::serve(functions, host).await.unwrap() });
    let product = Router::new().fallback(|| async { (StatusCode::OK, "product") });
    tokio::spawn(async move { axum::serve(upstream, product).await.unwrap() });

    let harness = Harness::start_with(Options {
        gateway_origin: Some(origin.clone()),
        functions: true,
        source_reads: true,
        webhook: true,
        edit: Box::new(move |text| {
            text.replace(
                "unix:/run/registry/doors/functions.sock",
                "unix:/tmp/webhook-functions.sock",
            )
            .replace(
                "unix:/run/registry/doors/review.sock",
                "unix:/tmp/webhook-review.sock",
            )
            .replace(
                "unix:/run/registry/functions/host.sock",
                &function_address.to_string(),
            )
        }),
        ..Options::default()
    })
    .await;
    let config = harness.directory.path().join("envoy.json");
    let runtime = runtime_file(&harness);
    let mut command = runtime_command(&runtime);
    command
        .args([
            "gateway",
            "envoy",
            "--posture",
            "development",
            "--standalone-out",
        ])
        .arg(&config)
        .args(["--listen", &listen]);
    for cluster in ["registry", "documents", "casework", "pages"] {
        command.args(["--upstream", &format!("{cluster}={upstream_address}")]);
    }
    let (exit, _, stderr) = run_command(&mut command);
    assert_eq!(exit, 0, "{stderr}");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args([
                "gateway",
                "envoy",
                "--posture",
                "development",
                "--verify-assembled",
            ])
            .arg(&config),
    );
    assert_eq!(exit, 0, "{stderr}");
    let container = Container::pinned_envoy(&config, &["--network", "host"]);
    let post = |path: &str| harness.http.post(format!("{origin}{path}"));
    let mut ready = false;
    for _ in 0..GATEWAY_START_POLLS {
        if post("/api/webhooks/functions/absent").send().await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ready, "the gateway answers");

    let keys = DeliveryKeys::new(DeliveryKey::new(&support::WEBHOOK_KEY).expect("key"), None)
        .expect("keys");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs();
    let body: &[u8] = b"{\"amount\":\"12.50\"}\xff\xfe\x00\x80 tail";
    let signed = |id: &str, at: u64, body: &[u8]| -> Vec<(&'static str, String)> {
        vec![
            ("webhook-id", id.to_owned()),
            ("webhook-timestamp", at.to_string()),
            (
                "webhook-signature",
                delivery_signature::sign(&keys, id, at, body).expect("signature"),
            ),
        ]
    };
    let deliver = |path: &str, headers: Vec<(&'static str, String)>, body: Vec<u8>| {
        let mut request = post(path).body(body);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request.send()
    };
    let host_calls = || received.lock().expect("lock").len();

    // 1. A signed delivery in chunks, with a forged call key, a cookie and a
    // bearer the host must never see.
    let mut head = format!(
        "POST /api/webhooks/functions/receive?x=1 HTTP/1.1\r\nhost: {listen}\r\n\
         transfer-encoding: chunked\r\nconnection: close\r\n\
         registry-call-key: webhook:forged\r\ncookie: registry-session=forged\r\n\
         authorization: Bearer forged\r\n"
    );
    for (name, value) in signed("msg_chunked", now, body) {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let (status, answer) = raw_request(&listen, &head, &[&body[..7], &body[7..]]).await;
    assert_eq!(status, 200, "{answer}");
    assert!(answer.ends_with("delivered"), "{answer}");
    {
        let calls = received.lock().expect("lock");
        assert_eq!(calls.len(), 1);
        let call = &calls[0];
        assert_eq!(call.target, "/api/functions/receive?x=1");
        assert_eq!(call.body, body, "the host reads the exact bytes");
        let header = |name: &str| call.headers.get(name).and_then(|value| value.to_str().ok());
        assert_eq!(header("registry-call-key"), Some("webhook:msg_chunked"));
        assert_eq!(header("registry-call-webhook-event"), Some("msg_chunked"));
        assert!(header("registry-call-webhook-received-at").is_some());
        assert!(header("registry-call-pass").is_some());
        assert_eq!(header("cookie"), None);
        assert_eq!(header("authorization"), None);
    }

    // 2. The same delivery with a length, and again: each is admitted.
    for _ in 0..2 {
        let answer = deliver(
            "/api/webhooks/functions/receive",
            signed("msg_length", now, body),
            body.to_vec(),
        )
        .await
        .expect("an answer");
        assert_eq!(answer.status(), StatusCode::OK);
    }
    assert_eq!(host_calls(), 3);

    // 3. What fails verification never reaches the host.
    let mut changed = body.to_vec();
    changed[2] ^= 1;
    let mut repeated = signed("msg_bad", now, body);
    repeated.push(repeated[2].clone());
    type Headers = Vec<(&'static str, String)>;
    let refusals: Vec<(&str, Headers, Vec<u8>)> = vec![
        ("a changed byte", signed("msg_bad", now, body), changed),
        (
            "301 seconds old",
            signed("msg_bad", now - 301, body),
            body.to_vec(),
        ),
        (
            "an absent signature",
            signed("msg_bad", now, body)[..2].to_vec(),
            body.to_vec(),
        ),
        ("a repeated signature", repeated, body.to_vec()),
    ];
    for (label, headers, sent) in refusals {
        let answer = support::page(
            deliver("/api/webhooks/functions/receive", headers, sent)
                .await
                .expect("an answer"),
        )
        .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "{label}");
        assert_eq!(answer.json()["code"], "session.refused", "{label}");
    }
    assert_eq!(host_calls(), 3);

    // 4. A path token reaches Session alone.
    let token = support::WEBHOOK_PATH_TOKEN;
    let answer = deliver(
        &format!("/api/webhooks/functions/notify/{token}?y=2"),
        Vec::new(),
        body.to_vec(),
    )
    .await
    .expect("an answer");
    assert_eq!(answer.status(), StatusCode::OK);
    {
        let calls = received.lock().expect("lock");
        let call = calls.last().expect("the token call");
        assert_eq!(call.target, "/api/functions/notify?y=2");
        assert_eq!(call.body, body);
        for (name, value) in &call.headers {
            assert!(
                !value
                    .as_bytes()
                    .windows(token.len())
                    .any(|window| window == token.as_bytes()),
                "{name} carries the token"
            );
        }
    }
    let mut other = token.to_owned();
    other.replace_range(0..1, "d");

    // 5. Status parity with the preview gateway.
    for (method, path, status, code) in [
        (
            "POST",
            format!("/api/webhooks/functions/notify/{other}"),
            401,
            Some("session.refused"),
        ),
        (
            "POST",
            "/api/webhooks/functions/notify".to_owned(),
            404,
            Some("session.not-found"),
        ),
        (
            "POST",
            "/api/webhooks/functions/notify/".to_owned(),
            404,
            Some("session.not-found"),
        ),
        (
            "POST",
            format!("/api/webhooks/functions/notify/{token}/extra"),
            404,
            Some("session.not-found"),
        ),
        (
            "POST",
            "/api/webhooks/functions/absent".to_owned(),
            404,
            Some("session.not-found"),
        ),
        (
            "POST",
            "/api/webhooks/functions".to_owned(),
            404,
            Some("session.not-found"),
        ),
        (
            "POST",
            "/api/webhooks/functions/receive/extra".to_owned(),
            404,
            Some("session.not-found"),
        ),
        (
            "GET",
            "/api/webhooks/functions/receive".to_owned(),
            405,
            Some("session.method-not-allowed"),
        ),
    ] {
        let answer = support::page(
            harness
                .http
                .request(method.parse().unwrap(), format!("{origin}{path}"))
                .body(body.to_vec())
                .send()
                .await
                .expect("an answer"),
        )
        .await;
        assert_eq!(answer.status.as_u16(), status, "{method} {path}");
        if let Some(code) = code {
            assert_eq!(answer.json()["code"], code, "{method} {path}");
        }
        if status == 405 {
            assert_eq!(answer.header("allow"), Some("POST"));
        }
    }
    // The signer refuses a body over the limit too: the gateway answers
    // before any signature is read.
    let large = vec![b'a'; 1_048_577];
    let mut over = signed("msg_large", now, b"");
    over[2].1 = "v1,unsigned".to_owned();
    let answer = support::page(
        deliver("/api/webhooks/functions/receive", over, large)
            .await
            .expect("an answer"),
    )
    .await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(answer.json()["code"], "function.body-too-large");
    // An oversized delivery with another method gets the size refusal: the
    // gateway buffers the body for the check before the check reads the
    // method. Session's own check and the rstack dev gateway answer 405
    // first; function-parity.test.mjs records the difference.
    let answer = support::page(
        harness
            .http
            .put(format!("{origin}/api/webhooks/functions/receive"))
            .body(vec![b'a'; 1_048_577])
            .send()
            .await
            .expect("an answer"),
    )
    .await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(answer.json()["code"], "function.body-too-large");
    assert_eq!(answer.header("allow"), None);
    let limit = vec![b'a'; 1_048_576];
    let answer = deliver(
        "/api/webhooks/functions/receive",
        signed("msg_limit", now, &limit),
        limit.clone(),
    )
    .await
    .expect("an answer");
    assert_eq!(answer.status(), StatusCode::OK);
    assert_eq!(
        received.lock().expect("lock").last().expect("call").body,
        limit
    );
    assert_eq!(host_calls(), 5);

    // 6. The access log names the door and the function, never the token,
    // the query or the signature.
    let mut lines: Vec<serde_json::Value> = Vec::new();
    for _ in 0..50 {
        let output = Command::new("docker")
            .args(["logs", &container.0])
            .output()
            .expect("the gateway's output");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        for secret in [
            token,
            &other[..],
            "x=1",
            "y=2",
            "v1,",
            "forged",
            "registry-call-pass",
        ] {
            assert!(!stdout.contains(secret), "{secret} in the access log");
        }
        lines = stdout
            .lines()
            .filter(|line| line.starts_with('{'))
            .map(|line| serde_json::from_str(line).expect("a JSON line"))
            .collect();
        if lines
            .iter()
            .filter(|line| line["door"] == "webhook")
            .count()
            >= 19
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let webhook_lines: Vec<_> = lines
        .iter()
        .filter(|line| line["door"] == "webhook")
        .collect();
    for route in ["/receive", "/notify"] {
        assert!(
            webhook_lines
                .iter()
                .any(|line| line["route"] == route && line["status"] == 200),
            "no 200 line for {route}: {webhook_lines:#?}"
        );
    }
    // Both refusals for size name the function's route.
    let too_large: Vec<_> = webhook_lines
        .iter()
        .filter(|line| line["status"] == 413)
        .map(|line| line["route"].clone())
        .collect();
    assert_eq!(
        too_large,
        [json!("/receive"), json!("/receive")],
        "{webhook_lines:#?}"
    );
    // Each webhook call is logged once, under its own door: the readiness
    // probe, 3 admitted, 4 refused, 1 by token, 9 of the parity checks
    // (the bare prefix names no function and is the host's to log) and the
    // oversized PUT.
    assert_eq!(webhook_lines.len(), 19, "{webhook_lines:#?}");
    assert!(
        !lines.iter().any(|line| line["door"] != "webhook"
            && ["/receive", "/notify"].contains(&line["route"].as_str().unwrap_or(""))),
        "{lines:#?}"
    );

    // 7. An unreachable webhook check tells the provider when to retry: the
    // same configuration, its check cluster aimed at a closed port, served
    // once the first gateway has stopped and freed its listeners.
    drop(container);
    let closed = RefusingPort::new();
    let mut document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).expect("configuration")).expect("JSON");
    let cluster = document["static_resources"]["clusters"]
        .as_array_mut()
        .expect("clusters")
        .iter_mut()
        .find(|cluster| cluster["name"] == "registry-session-webhook")
        .expect("the webhook check cluster");
    cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
        ["socket_address"]["port_value"] = json!(closed.port());
    let unreachable = harness.directory.path().join("envoy-unreachable.json");
    std::fs::write(&unreachable, serde_json::to_vec(&document).expect("JSON"))
        .expect("configuration");
    let _second = Container::pinned_envoy(&unreachable, &["--network", "host"]);
    let mut answer = None;
    for _ in 0..GATEWAY_START_POLLS {
        let delivery = deliver(
            "/api/webhooks/functions/receive",
            signed("msg_unreachable", now, body),
            body.to_vec(),
        );
        if let Ok(response) = delivery.await {
            answer = Some(support::page(response).await);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let answer = answer.expect("the second gateway answers");
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.header("retry-after"), Some("1"));
    assert_eq!(answer.json()["code"], "session.unavailable");
    assert!(answer.header("registry-session-status").is_none());
    assert_eq!(host_calls(), 5);
}

fn review_standalone_runtime(address: &str) -> String {
    functions_standalone_runtime()
        .replace("passCheckListener: 127.0.0.1:8124\n",
            "passCheckListener: 127.0.0.1:8124\nreviewCheckListener: 127.0.0.1:8125\n")
        .replace("passCheckPort: 8124}", "passCheckPort: 8124, reviewCheckPort: 8125}")
        .replace("functions: 10.0.0.9:8130}", &format!("functions: 10.0.0.9:8130, review: \"{address}\"}}"))
        .replace("functions:\n",
            "  - id: casework\n    product: casework\n    prefix: /api/casework/\n    audience: https://casework.example/api\n    signIns: [citizen]\n    upstream: {cluster: pages, prefixRewrite: /}\n    sourceReads:\n      sourceAudience: person\n      sourceProfiles: {citizen: reviewer}\n      upstream: registry\nfunctions:\n")
}

#[test]
fn runtime_check_accepts_only_the_scoped_advisory_warning() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    let acceptances = root.path().join("check-acceptances.yaml");
    let reason = "A network policy restricts the functions port.";
    let function_warning = "platform.session-runtime.internal-door-unspecified";
    let functions_pointer = "/gateway/internalDoors/functions";
    let runtime_text = review_standalone_runtime("unix:/tmp/registry-review.sock")
        .replace("functions: 10.0.0.9:8130", "functions: 0.0.0.0:8130")
        .replace(
            "  tlsTermination:",
            "  networkExposure: container-private\n  tlsTermination:",
        );
    let accept = |file, path| {
        std::fs::write(
            &acceptances,
            format!(
                "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: {function_warning}\n    scope: {{file: {file}, path: {path}}}\n    reason: {reason}\n"
            ),
        )
        .expect("project acceptances");
    };
    let check = |format| {
        run_command(runtime_command(&runtime).args([
            "--posture",
            "production",
            "check",
            "--deny-warnings",
            "--format",
            format,
        ]))
    };
    std::fs::write(&runtime, &runtime_text).expect("runtime");
    accept("runtime.yaml", functions_pointer);
    let (exit, out, err) = check("json");
    assert_eq!(exit, 0, "{out}{err}");
    let report: serde_json::Value = serde_json::from_str(&out).expect("check report");
    assert_eq!(report["warnings"], 0);
    let warning = &report["diagnostics"][0];
    assert_eq!(warning["code"], function_warning);
    assert_eq!(
        warning["scope"],
        json!({"file": "runtime.yaml", "path": functions_pointer})
    );
    assert_eq!(warning["acceptedReason"], reason);
    let (exit, out, _) = check("human");
    assert_eq!(exit, 0);
    assert!(out.contains(reason));

    for (file, path) in [
        ("runtime.yaml", "/gateway/internalDoors/review"),
        ("other.yaml", functions_pointer),
    ] {
        accept(file, path);
        let (exit, out, _) = check("json");
        assert_eq!(exit, 1, "{out}");
        let report: serde_json::Value = serde_json::from_str(&out).expect("check report");
        assert_eq!(report["warnings"], 1);
        assert!(report["diagnostics"][0].get("acceptedReason").is_none());
    }

    accept("runtime.yaml", functions_pointer);
    std::fs::write(
        &runtime,
        runtime_text.replace("unix:/tmp/registry-review.sock", "0.0.0.0:8131"),
    )
    .expect("runtime with a second warning");
    let (exit, out, _) = check("json");
    assert_eq!(exit, 1, "{out}");
    let report: serde_json::Value = serde_json::from_str(&out).expect("check report");
    assert_eq!(report["warnings"], 1);
    assert!(report["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .any(|warning| {
            warning["code"] == "platform.session-runtime.review-door-unspecified"
                && warning.get("acceptedReason").is_none()
        }));

    std::fs::write(
        &runtime,
        runtime_text.replace("0.0.0.0:8130", "10.0.0.9:8130"),
    )
    .expect("runtime without the warning");
    let (exit, out, _) = check("json");
    assert_eq!(exit, 0, "{out}");
    let report: serde_json::Value = serde_json::from_str(&out).expect("check report");
    assert_eq!(report["diagnostics"], json!([]));
}

#[test]
fn standalone_tls_accepts_both_chart_doors_on_the_pod_address() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    let assembly = root.path().join("envoy.json");
    let routes = root.path().join("routes.json");
    let text = review_standalone_runtime("0.0.0.0:8131")
        .replace("functions: 10.0.0.9:8130", "functions: 0.0.0.0:8130")
        .replace(
            "  tlsTermination:",
            "  networkExposure: container-private\n  tlsTermination:",
        )
        .replace("https://app.example", "https://127.0.0.1:8080")
        .replace(
            "upstream: {cluster: pages, prefixRewrite: /}",
            "upstream: {cluster: casework, prefixRewrite: /}",
        );
    std::fs::write(&runtime, text).expect("runtime");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args([
                "gateway",
                "envoy",
                "--posture",
                "production",
                "--standalone-out",
            ])
            .arg(&assembly)
            .args([
                "--listen",
                "127.0.0.1:8080",
                "--upstream",
                "registry=127.0.0.1:8100",
                "--upstream",
                "pages=127.0.0.1:8200",
                "--upstream",
                "casework=127.0.0.1:8500",
                "--tls-certificate",
                "/run/tls/app.crt",
                "--tls-key",
                "/run/tls/app.key",
            ]),
    );
    assert_eq!(exit, 0, "{stderr}");
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&assembly).expect("assembly")).expect("JSON");
    for (index, port) in [(1, 8130), (2, 8131)] {
        assert_eq!(
            document["static_resources"]["listeners"][index]["address"],
            json!({"socket_address": {"address": "0.0.0.0", "port_value": port}})
        );
    }
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args([
                "gateway",
                "envoy",
                "--posture",
                "production",
                "--verify-assembled",
            ])
            .arg(&assembly)
            .arg("--route-inventory-out")
            .arg(&routes)
            .args(["--checked-route", "breg"]),
    );
    assert_eq!(exit, 0, "{stderr}");
    for (functions, review, refused) in [
        ("8130", "8131", None),
        ("8132", "8131", Some("gateway.internalDoors.functions")),
        ("8130", "8132", Some("gateway.internalDoors.review")),
    ] {
        let (exit, _, stderr) = run_command(
            runtime_command(&runtime)
                .args([
                    "gateway",
                    "envoy",
                    "--posture",
                    "production",
                    "--verify-assembled",
                ])
                .arg(&assembly)
                .args([
                    "--functions-door-port",
                    functions,
                    "--review-door-port",
                    review,
                ]),
        );
        if let Some(field) = refused {
            assert_eq!(exit, 1, "{stderr}");
            assert!(stderr.contains(field), "{stderr}");
        } else {
            assert_eq!(exit, 0, "{stderr}");
        }
    }
}

#[test]
fn a_standalone_review_door_uses_the_runtime_bind_policy() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    let config_path = root.path().join("envoy.json");
    let verify = || {
        run_command(
            runtime_command(&runtime)
                .args(["gateway", "envoy", "--verify-assembled"])
                .arg(&config_path),
        )
    };
    for (address, container, diagnostic) in [
        ("unix:/tmp/registry-review.sock", false, None),
        ("10.0.0.9:8131", false, None),
        ("0.0.0.0:8131", true, None),
        ("127.0.0.1:8131", false, Some("review-door-loopback")),
        ("0.0.0.0:8131", false, Some("review-door-private")),
        ("192.0.2.3:8131", true, Some("review-door-private")),
    ] {
        let mut text = review_standalone_runtime(address);
        if container {
            text = text.replace(
                "  tlsTermination:",
                "  networkExposure: container-private\n  tlsTermination:",
            );
        }
        if let Some(code) = diagnostic {
            std::fs::write(&runtime, &text).expect("runtime");
            let (exit, _, stderr) = run_command(
                runtime_command(&runtime)
                    .args(["gateway", "envoy", "--standalone-out"])
                    .arg(&config_path)
                    .args([
                        "--listen",
                        "127.0.0.1:8080",
                        "--upstream",
                        "registry=127.0.0.1:8100",
                        "--upstream",
                        "pages=[::1]:8200",
                    ]),
            );
            assert_eq!(exit, 1, "{address}: {stderr}");
            assert!(stderr.contains(code), "{address}: {stderr}");
            assert_eq!(verify().0, 1, "{address}");
        } else {
            let (_, document) = functions_standalone_from(root.path(), &text);
            let expected = address.strip_prefix("unix:").map_or_else(
                || json!({"socket_address": {"address": address.split(':').next(), "port_value": 8131}}),
                |path| json!({"pipe": {"path": path}}),
            );
            assert_eq!(
                document["static_resources"]["listeners"][2]["address"],
                expected
            );
            let (exit, _, stderr) = verify();
            assert_eq!(exit, 0, "{address}: {stderr}");
        }
    }
}

/// The generated gateway, run in the pinned Envoy with the service and the
/// upstreams stood in by direct responses: every answer to a function call
/// carries the call id the check gave it, and no other, and a host's call at
/// `/products/<product>/...` on the internal listener reaches the product's
/// module with the path its public route gives it.
#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn envoy_puts_the_checks_call_id_on_every_answer_to_a_function_call() {
    let parity: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/function-problem-markers.json"))
            .expect("shared function problem markers");
    let outcome_header = parity["header"].as_str().expect("function outcome header");
    let outcome_row = |case: &str| parity["cases"].get(case).expect("function outcome case");
    let ok_id = "0".repeat(31) + "a";
    let refused_id = "0".repeat(31) + "b";
    let forged = "0".repeat(31) + "f";
    let traceparent = format!("00-{ok_id}-00f067aa0ba902b7-01");
    let pass_id = "0".repeat(31) + "c";
    let pass_traceparent = format!("00-{pass_id}-00f067aa0ba902b7-01");
    let root = tempfile::tempdir().expect("directory");
    let runtime = review_standalone_runtime("unix:/tmp/registry-review.sock")
        .replace(
            "passCheckListener:",
            "machineCheckListener: 127.0.0.1:8123\npassCheckListener:",
        )
        .replace("passCheckPort: 8124,", "passCheckPort: 8124, machineCheckPort: 8123,")
        .replace(
            "functions:\n  serviceId: permits\n  declarationDigest:",
            "functions:\n  serviceId: permits\n  machineAudience: urn:registry:service:permits:functions\n  declarationDigest:",
        )
        .replace(
            "callers: {page: {roles: [], signIns: [citizen]}}",
            "callers: {page: {roles: [], signIns: [citizen]}, machine: [{clientId: permits-functions-caller}]}",
        );
    assert!(
        runtime.contains("machineAudience:")
            && runtime.contains("machine: [{clientId: permits-functions-caller}]"),
        "machine caller fixture edits must apply"
    );
    let (config, mut document) = functions_standalone_from(root.path(), &runtime);
    let listeners = document
        .pointer_mut("/static_resources/listeners")
        .and_then(serde_json::Value::as_array_mut)
        .expect("listeners");
    listeners[0]["address"] = json!({"socket_address": {"address": "0.0.0.0", "port_value": 8080}});
    listeners[1]["address"] = json!({"socket_address": {"address": "0.0.0.0", "port_value": 8130}});
    listeners[0]["per_connection_buffer_limit_bytes"] = json!(1024);
    let ingress = &mut listeners[0]["filter_chains"][0]["filters"][0]["typed_config"];
    for logger in ingress["access_log"].as_array_mut().expect("ingress logs") {
        logger["typed_config"]["log_format"]["json_format"]["responseDetails"] =
            json!("%RESPONSE_CODE_DETAILS%");
    }
    // Force these three failures through the generated flag-based mappers.
    // The other routes still exercise the earlier upstream-ready mapper.
    let mut upstream_ready_mappers = 0;
    for mapper in ingress["local_reply_config"]["mappers"]
        .as_array_mut()
        .unwrap()
    {
        for filter in mapper["filter"]["and_filter"]["filters"]
            .as_array_mut()
            .unwrap()
        {
            if let Some(expression) = filter
                .pointer_mut("/extension_filter/typed_config/expression")
                .filter(|expression| expression.as_str() == Some("has(upstream.local_address)"))
            {
                *expression = json!("has(upstream.local_address) && !request.url_path.matches('/(reset|slow|protocol)$')");
                upstream_ready_mappers += 1;
            }
        }
    }
    assert_eq!(upstream_ready_mappers, 2, "one mapper per function door");
    let filters = ingress["http_filters"]
        .as_array_mut()
        .expect("ingress filters");
    let router = filters.len() - 1;
    // The test filters hold selected request or response bodies so Envoy
    // can time out before dispatch or exhaust a buffer after dispatch.
    filters.splice(
        router..router,
        [
            json!({
                "name": "envoy.filters.http.buffer",
                "disabled": true,
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.Buffer",
                    "max_request_bytes": 1024,
                },
            }),
            json!({
                "name": "envoy.filters.http.fault",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                    "delay": {"fixed_delay": "5s", "percentage": {"numerator": 100, "denominator": "HUNDRED"}},
                    "headers": [{"name": ":path", "string_match": {"suffix": "/before"}}],
                },
            }),
            json!({
                "name": "envoy.filters.http.lua",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua",
                    "default_source_code": {
                        "inline_string": "function envoy_on_response(handle) if handle:headers():get('x-test-overflow') then handle:body() end end",
                    },
                },
            }),
        ],
    );
    // Reach the actual Unix listener from a host that may run Docker in a VM.
    listeners.push(stub_listener(
        "test-review-relay",
        8131,
        json!([
            {"match": {"prefix": "/"}, "route": {"cluster": "test-review-socket"}}
        ]),
    ));
    listeners.last_mut().expect("relay")["address"]["socket_address"]["address"] = json!("0.0.0.0");
    let problem = [
        ("content-type", "application/problem+json"),
        ("cache-control", "no-store"),
        ("registry-session-answer", "1"),
    ];
    let mut refusal = problem.to_vec();
    refusal.push(("registry-call-id", refused_id.as_str()));
    // What the check would see of a browser's bearer, in a header the
    // gateway hands back.
    refusal.push(("location", "%REQ(authorization)%"));
    // The service's own 503 as its check listener gives it: the carrier
    // status, with the real one beside it.
    let mut busy = problem.to_vec();
    busy.push(("registry-call-id", refused_id.as_str()));
    busy.push(("retry-after", "1"));
    busy.push(("registry-session-status", "503"));
    let session_problem = |code: &str, title: &str| {
        json!({
            "type": format!("https://id.registrystack.org/problems/registry-platform/session/{code}"),
            "title": title,
            "status": 503,
            "code": format!("session.{code}"),
        })
        .to_string()
    };
    listeners.push(stub_listener(
        "stub-check",
        8121,
        json!([
            stub_route("/check/api/functions/renew/refuse", 401, &refusal),
            stub_answer(
                "/check/api/functions/renew/busy",
                424,
                &busy,
                &session_problem("busy", "Busy"),
            ),
            // A check that fails: a 5xx it did not carry, which Envoy's
            // check client drops.
            stub_route("/check/api/functions/renew/fail", 500, &problem),
            stub_route("/check/api/functions/missing", 404, &problem),
            stub_route(
                "/check/api/functions/renew",
                200,
                &[
                    ("registry-call-pass", "rcp_stub"),
                    ("registry-call-id", &ok_id),
                    ("registry-call-caller", "e30"),
                    ("registry-call-timeout", "10000"),
                    ("traceparent", &traceparent),
                    ("x-envoy-auth-headers-to-remove", "authorization"),
                ],
            ),
            stub_route(
                "/check/api/registry/",
                200,
                &[("authorization", "Bearer stub")]
            ),
        ]),
    ));
    listeners.push(stub_listener(
        "stub-machine-check",
        8123,
        json!([
            stub_answer(
                "/machine/api/machine/functions/renew/busy",
                424,
                &busy,
                &session_problem("busy", "Busy"),
            ),
            stub_route(
                "/machine/api/machine/functions/renew",
                200,
                &[
                    ("registry-call-pass", "rcp_stub"),
                    ("registry-call-id", &ok_id),
                    ("registry-call-caller", "e30"),
                    ("registry-call-timeout", "10000"),
                    ("traceparent", &traceparent),
                    ("x-envoy-auth-headers-to-remove", "authorization"),
                ],
            ),
        ]),
    ));
    let upstream = [
        ("registry-call-id", forged.as_str()),
        ("registry-call-pass", "rcp_back"),
        ("registry-session-answer", "1"),
        ("set-cookie", "__Host-registry-session=forged; Path=/"),
        ("set-cookie", "kept=1; Path=/"),
        ("x-seen-pass", "%REQ(registry-call-pass)%"),
        ("x-seen-call-id", "%REQ(registry-call-id)%"),
        ("x-seen-authorization", "%REQ(authorization)%"),
        ("x-seen-traceparent", "%REQ(traceparent)%"),
        ("x-seen-caller", "%REQ(registry-call-caller)%"),
        ("x-seen-timeout", "%REQ(registry-call-timeout)%"),
        ("x-seen-path", "%REQ(:PATH)%"),
        ("x-seen-cookie", "%REQ(cookie)%"),
        ("x-seen-source-profile", "%REQ(registry-source-profile)%"),
        ("x-seen-access-reason", "%REQ(registry-access-reason)%"),
        ("x-seen-outcome", "%REQ(registry-function-outcome)%"),
    ];
    // The pass door allows every swap but two, so only the internal
    // listener's own routes decide where a call goes: a pass from before a
    // restart, carried as the door gives it, and a door that fails.
    let mut restarted = problem.to_vec();
    restarted.push(("retry-after", "1"));
    restarted.push(("registry-session-status", "503"));
    listeners.push(stub_listener(
        "stub-pass",
        8124,
        json!([
            stub_answer(
                "/pass/products/permits/restarted",
                424,
                &restarted,
                &session_problem("restarted", "Session service restarted"),
            ),
            stub_route("/pass/products/permits/fail", 500, &problem),
            stub_route(
                "/pass/",
                200,
                &[
                    ("authorization", "Bearer swapped"),
                    ("traceparent", &pass_traceparent),
                ]
            )
        ]),
    ));
    let mut unknown_outcome = upstream.to_vec();
    unknown_outcome.push(("registry-function-outcome", "unknown"));
    let mut not_written = upstream.to_vec();
    not_written.push(("registry-function-outcome", "not-written"));
    listeners.push(stub_listener(
        "stub-functions",
        8300,
        json!([
            stub_route("/api/functions/renew/outcome", 409, &unknown_outcome),
            stub_route("/api/functions/renew/not-written", 502, &not_written),
            stub_route("/", 200, &upstream),
        ]),
    ));
    listeners.push(stub_listener(
        "stub-registry",
        8100,
        json!([stub_route("/", 200, &upstream)]),
    ));
    let mut accepted_review = stub_route(
        "/review/source/v1/",
        200,
        &[
            ("authorization", "Bearer review-source"),
            ("x-envoy-auth-headers-to-remove", "cookie"),
        ],
    );
    accepted_review["match"]["headers"] = json!([{
        "name": "authorization", "string_match": {"exact": "Bearer casework-stub"}
    }]);
    listeners.push(stub_listener(
        "stub-review",
        8125,
        json!([accepted_review, stub_route("/", 401, &problem),]),
    ));
    // Function hosts that close the connection, send an invalid response,
    // answer after a deadline, or overflow an encoder's response buffer.
    for (name, port, response) in [
        ("stub-reset", 8301, ""),
        ("stub-protocol", 8303, "invalid HTTP response\r\n\r\n"),
    ] {
        listeners.push(json!({
            "name": name,
            "address": {"socket_address": {"address": "127.0.0.1", "port_value": port}},
            "filter_chains": [{"filters": [{
                "name": "envoy.filters.network.direct_response",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.network.direct_response.v3.Config",
                    "response": {"inline_string": response},
                },
            }]}],
        }));
    }
    listeners.push(stub_listener(
        "stub-overflow",
        8304,
        json!([stub_answer(
            "/",
            200,
            &[("x-test-overflow", "1")],
            &"x".repeat(4096)
        )]),
    ));
    let mut slow = stub_listener("stub-slow", 8302, json!([stub_route("/", 200, &[])]));
    slow["filter_chains"][0]["filters"][0]["typed_config"]["http_filters"]
        .as_array_mut()
        .expect("filters")
        .insert(
            0,
            json!({
                "name": "envoy.filters.http.fault",
                "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.fault.v3.HTTPFault",
                    "delay": {
                        "fixed_delay": "5s",
                        "percentage": {"numerator": 100, "denominator": "HUNDRED"},
                    },
                },
            }),
        );
    listeners.push(slow);
    let down = [
        ("down", 8999, "22s"),
        ("reset", 8301, "22s"),
        ("slow", 8302, "1s"),
        ("protocol", 8303, "22s"),
        ("idle", 8302, "22s"),
        ("deadline", 8302, "22s"),
        ("upstream-duration", 8302, "22s"),
        ("overflow", 8304, "22s"),
        ("before", 8302, "22s"),
    ];
    let clusters = document
        .pointer_mut("/static_resources/clusters")
        .and_then(serde_json::Value::as_array_mut)
        .expect("clusters");
    let host = clusters
        .iter()
        .find(|cluster| cluster["name"] == "registry-session-functions")
        .expect("the function host cluster")
        .clone();
    let mut relay = host.clone();
    relay["name"] = json!("test-review-socket");
    relay["type"] = json!("STATIC");
    relay["load_assignment"]["cluster_name"] = json!("test-review-socket");
    relay["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"] =
        json!({"pipe": {"path": "/tmp/registry-review.sock"}});
    clusters.push(relay);
    for (name, port, _) in down {
        let mut cluster = host.clone();
        cluster["name"] = json!(format!("stub-{name}"));
        cluster["load_assignment"]["cluster_name"] = json!(format!("stub-{name}"));
        cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"] =
            json!({"socket_address": {"address": "127.0.0.1", "port_value": port}});
        if name == "upstream-duration" {
            cluster["typed_extension_protocol_options"] = json!({
                "envoy.extensions.upstreams.http.v3.HttpProtocolOptions": {
                    "@type": "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
                    "common_http_protocol_options": {"max_stream_duration": "1s"},
                    "explicit_http_config": {"http_protocol_options": {}},
                },
            });
        }
        clusters.push(cluster);
    }
    let routes = document
        .pointer_mut(
            "/static_resources/listeners/0/filter_chains/0/filters/0/typed_config/route_config/virtual_hosts/0/routes",
        )
        .and_then(serde_json::Value::as_array_mut)
        .expect("routes");
    for prefix in ["/api/functions/renew", "/api/machine/functions/renew"] {
        let at = routes
            .iter()
            .position(|route| route["match"]["path_separated_prefix"] == prefix)
            .expect("the function route");
        let function_route = routes[at].clone();
        for (name, _, timeout) in down {
            let mut route = function_route.clone();
            route["name"] = json!(format!("{prefix}/{name}"));
            route["match"] = json!({"path_separated_prefix": format!("{prefix}/{name}")});
            route["route"]["cluster"] = json!(format!("stub-{name}"));
            route["route"]["timeout"] = json!(timeout);
            if matches!(name, "idle" | "before") {
                route["route"]["idle_timeout"] = json!("1s");
            }
            match name {
                "deadline" => {
                    route["route"]["max_stream_duration"] = json!({"max_stream_duration": "1s"});
                }
                // Let the upstream timer win without a downstream duration cap.
                "upstream-duration" => {
                    route["route"]["max_stream_duration"] = json!({"max_stream_duration": "0s"});
                }
                _ => {}
            }
            if name == "before" {
                route["typed_per_filter_config"]["envoy.filters.http.buffer"] = json!({
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.buffer.v3.BufferPerRoute",
                    "buffer": {"max_request_bytes": 1024},
                });
            }
            routes.insert(at, route);
        }
    }
    std::fs::write(&config, serde_json::to_vec(&document).expect("JSON")).expect("configuration");

    let image = "envoyproxy/envoy:v1.39.6@sha256:1fde8efee875e4e4f6a39a90fe49d9338e1caacce5762034ef9fb4bbb9ad6aed";
    let mount = format!(
        "type=bind,source={},target=/envoy.json,readonly",
        config.display()
    );
    let output = Command::new("docker")
        .args([
            "run",
            "--detach",
            "--rm",
            "--pull=never",
            "--publish",
            "127.0.0.1::8080",
            "--publish",
            "127.0.0.1::8130",
            "--publish",
            "127.0.0.1::8131",
            "--mount",
            &mount,
            "--entrypoint",
            "/usr/local/bin/envoy",
            image,
            "--config-path",
            "/envoy.json",
            "--log-level",
            "warn",
        ])
        .output()
        .expect("start the pinned Envoy");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let container = Container(String::from_utf8_lossy(&output.stdout).trim().to_owned());
    let published = |port: &str| {
        let output = Command::new("docker")
            .args(["port", &container.0, port])
            .output()
            .expect("published port");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .next()
            .expect("an address")
            .trim()
            .to_owned()
    };
    let address = published("8080/tcp");
    let internal = published("8130/tcp");
    let review = published("8131/tcp");
    let http = registry_platform_httputil::reqwest_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("client");
    let get = |path: &str| {
        http.get(format!("http://{address}{path}"))
            .header("host", "app.example")
            .header("registry-client", "page")
            .header(
                "cookie",
                "__Host-registry-session=fixture; kept=1; __HOST-REGISTRY-SIGNIN = fixture",
            )
            .header("registry-call-pass", "rcp_browser")
            .header("registry-call-id", forged.as_str())
            .header("registry-function-outcome", "not-written")
            .header("authorization", "Bearer browser")
            .header("traceparent", format!("00-{forged}-0000000000000001-01"))
            .send()
    };
    let mut ready = false;
    for _ in 0..GATEWAY_START_POLLS {
        if get("/api/registry/ready").await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(ready, "the gateway did not start");
    let header = |response: &reqwest::Response, name: &str| {
        let values: Vec<String> = response
            .headers()
            .get_all(name)
            .iter()
            .map(|value| value.to_str().expect("ascii").to_owned())
            .collect();
        values
    };

    // The host's answer leaves with the check's call id only.
    let answer = get("/api/functions/renew/step").await.expect("answer");
    assert_eq!(answer.status(), 200);
    assert_eq!(header(&answer, "registry-call-id"), [ok_id.as_str()]);
    assert_eq!(header(&answer, "x-seen-call-id"), [ok_id.as_str()]);
    assert_eq!(header(&answer, "x-seen-pass"), ["rcp_stub"]);
    // The check's trace context replaces the browser's.
    assert_eq!(
        header(&answer, "x-seen-traceparent"),
        [traceparent.as_str()]
    );
    assert_eq!(header(&answer, "x-seen-caller"), ["e30"]);
    assert_eq!(header(&answer, "x-seen-timeout"), ["10000"]);
    assert_eq!(
        header(&answer, "x-seen-authorization"),
        Vec::<String>::new()
    );
    for name in ["registry-call-pass", "registry-session-answer"] {
        assert_eq!(header(&answer, name), Vec::<String>::new(), "{name}");
    }
    // A function may set its own cookies; never one of the service's.
    assert_eq!(header(&answer, "set-cookie"), ["kept=1; Path=/"]);
    assert_eq!(header(&answer, "x-seen-cookie"), ["kept=1"]);
    assert_eq!(header(&answer, "x-content-type-options"), ["nosniff"]);

    // The binding's outcome survives the response path. The request's
    // value reaches neither the page nor the machine route's upstream.
    for (path, status, marker) in [
        ("outcome", 409, "unknown"),
        ("not-written", 502, "not-written"),
    ] {
        let page_outcome = get(&format!("/api/functions/renew/{path}"))
            .await
            .expect("answer");
        let machine_outcome = http
            .post(format!(
                "http://{address}/api/machine/functions/renew/{path}"
            ))
            .header("host", "app.example")
            .header("registry-function-outcome", "not-written")
            .bearer_auth("fixture")
            .send()
            .await
            .expect("machine answer");
        for reply in [page_outcome, machine_outcome] {
            assert_eq!(reply.status(), status);
            assert!(header(&reply, "x-seen-outcome").is_empty());
            assert_eq!(header(&reply, "registry-function-outcome"), [marker]);
        }
    }
    assert!(header(&answer, "registry-function-outcome").is_empty());

    // The service's refusal reaches the browser marked, with its call id.
    let refused = get("/api/functions/renew/refuse").await.expect("answer");
    assert_eq!(refused.status(), 401);
    assert_eq!(header(&refused, "registry-call-id"), [refused_id.as_str()]);
    assert_eq!(header(&refused, "registry-session-answer"), ["1"]);
    assert_eq!(
        header(&refused, "content-type"),
        ["application/problem+json"]
    );
    assert_eq!(
        header(&refused, "location"),
        Vec::<String>::new(),
        "the check saw a bearer"
    );

    // The check's own 503, carried as 424, reaches the page as the check
    // gave it: its status given back, with Retry-After, the call id, the
    // marker and its problem, and without the carried status.
    let busy = get("/api/functions/renew/busy").await.expect("answer");
    assert_eq!(busy.status(), 503);
    assert_eq!(header(&busy, "registry-session-answer"), ["1"]);
    assert_eq!(header(&busy, "retry-after"), ["1"]);
    assert_eq!(header(&busy, "registry-call-id"), [refused_id.as_str()]);
    assert_eq!(header(&busy, "content-type"), ["application/problem+json"]);
    assert_eq!(header(&busy, "cache-control"), ["no-store"]);
    assert_eq!(
        header(&busy, "registry-session-status"),
        Vec::<String>::new()
    );
    let problem: serde_json::Value = busy.json().await.expect("a problem");
    assert_eq!(problem["code"], "session.busy");
    assert_eq!(problem["status"], 503);

    // A check that fails is the gateway's marked session.unavailable,
    // without Retry-After or a call id.
    let failed = get("/api/functions/renew/fail").await.expect("answer");
    assert_eq!(failed.status(), 503);
    assert_eq!(header(&failed, "registry-session-answer"), ["1"]);
    assert_eq!(header(&failed, "retry-after"), Vec::<String>::new());
    assert_eq!(header(&failed, "registry-call-id"), Vec::<String>::new());
    let problem: serde_json::Value = failed.json().await.expect("a problem");
    assert_eq!(problem["code"], "session.unavailable");

    // The gateway's own function problems use the same outcome signal as
    // the other hosts. Both doors carry the check's call id.
    for (name, case) in [
        ("down", "notStarted"),
        ("reset", "upstreamFailure"),
        ("slow", "deadlineAfterDispatch"),
        ("protocol", "upstreamFailure"),
        ("idle", "deadlineAfterDispatch"),
        ("deadline", "deadlineAfterDispatch"),
        ("upstream-duration", "deadlineAfterDispatch"),
        ("overflow", "answerReadFailure"),
    ] {
        let row = outcome_row(case);
        let code = if name == "down" {
            "function.not-started"
        } else {
            "function.upstream-failed"
        };
        for machine in [false, true] {
            let answer = if machine {
                http.post(format!(
                    "http://{address}/api/machine/functions/renew/{name}"
                ))
                .header("host", "app.example")
                .bearer_auth("fixture")
                .send()
                .await
            } else {
                get(&format!("/api/functions/renew/{name}")).await
            }
            .expect("a gateway answer");
            let retry: &[&str] = if machine || name == "down" {
                &["1"]
            } else {
                &[]
            };
            let status = if machine || name == "down" { 503 } else { 502 };
            assert_eq!(answer.status(), status, "{name}");
            assert_eq!(
                header(&answer, "registry-call-id"),
                [ok_id.as_str()],
                "{name}"
            );
            assert!(
                header(&answer, "registry-session-answer").is_empty(),
                "{name}"
            );
            assert_eq!(
                header(&answer, "content-type"),
                ["application/problem+json"],
                "{name}"
            );
            assert_eq!(
                header(&answer, "cache-control"),
                ["private, no-store"],
                "{name}"
            );
            assert_eq!(
                header(&answer, "x-content-type-options"),
                ["nosniff"],
                "{name}"
            );
            assert_eq!(header(&answer, "retry-after"), retry, "{name}");
            assert_eq!(
                header(&answer, outcome_header),
                row["marker"].as_str().as_slice(),
                "{name}"
            );
            let problem: serde_json::Value = answer.json().await.expect("a problem");
            assert_eq!(problem["code"], code, "{name}");
            assert_eq!(problem["status"], status, "{name}");
            assert_eq!(problem["outcomeUnknown"], row["outcomeUnknown"], "{name}");
            assert_eq!(problem["traceId"], ok_id.as_str(), "{name}");
            assert_eq!(
                problem["type"],
                format!(
                    "https://id.registrystack.org/problems/registry-platform/{}",
                    code.replace('.', "/")
                ),
                "{name}"
            );
        }
    }

    let busy = http
        .post(format!("http://{address}/api/machine/functions/renew/busy"))
        .header("host", "app.example")
        .bearer_auth("fixture")
        .send()
        .await
        .expect("machine admission refusal");
    assert_eq!(busy.status(), 503);
    assert_eq!(header(&busy, "retry-after"), ["1"]);
    assert!(header(&busy, outcome_header).is_empty());
    let problem: serde_json::Value = busy.json().await.expect("a problem");
    assert_eq!(problem["code"], "session.busy");
    assert_eq!(problem["status"], 503);
    assert!(problem.get("outcomeUnknown").is_none());

    // The test fault filter holds a complete request before the router.
    // Envoy has an idle-timeout flag, but never forwarded the function call.
    let before_dispatch = outcome_row("deadlineBeforeDispatch");
    let before_page = get("/api/functions/renew/before")
        .await
        .expect("page timeout");
    let before_machine = http
        .post(format!(
            "http://{address}/api/machine/functions/renew/before"
        ))
        .header("host", "app.example")
        .bearer_auth("fixture")
        .send()
        .await
        .expect("machine timeout");
    for reply in [before_page, before_machine] {
        assert_eq!(reply.status(), 504);
        assert_eq!(
            header(&reply, outcome_header),
            before_dispatch["marker"].as_str().as_slice()
        );
    }

    // Sending a partial body while the host stalls gives Envoy a 408. The
    // buffering route has the same idle timer and has admitted the call,
    // but is still holding the request.
    for (door, status) in [("/api/functions", 502), ("/api/machine/functions", 503)] {
        for (name, expected, case) in [
            ("idle", status, "deadlineAfterDispatch"),
            ("before", 408, "deadlineBeforeDispatch"),
        ] {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            let mut socket = tokio::net::TcpStream::connect(&address)
                .await
                .expect("connect to the gateway");
            socket
                .write_all(
                    format!(
                        "GET {door}/renew/{name} HTTP/1.1\r\nHost: app.example\r\nRegistry-Client: page\r\nAuthorization: Bearer fixture\r\nContent-Length: 128\r\nConnection: close\r\n\r\nx"
                    )
                    .as_bytes(),
                )
                .await
                .expect("send a partial request");
            let (status, marker) = tokio::time::timeout(std::time::Duration::from_secs(6), async {
                let mut lines = BufReader::new(socket).lines();
                let status = lines.next_line().await.unwrap().expect("status line");
                let mut marker = None;
                while let Some(line) = lines.next_line().await.unwrap() {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((_, value)) = line
                        .split_once(':')
                        .filter(|(name, _)| name.eq_ignore_ascii_case(outcome_header))
                    {
                        marker = Some(value.trim().to_owned());
                    }
                }
                (status, marker)
            })
            .await
            .expect("the gateway enforces its idle deadline");
            assert_eq!(
                status.split_ascii_whitespace().nth(1),
                Some(expected.to_string().as_str()),
                "{door}/{name}: {status}"
            );
            assert_eq!(
                marker.as_deref(),
                outcome_row(case)["marker"].as_str(),
                "{door}/{name}"
            );
        }
    }

    // A path no function holds reaches the check, never the function host
    // or a page, and its answer passes as the check gave it.
    let missing = get("/api/functions/missing/step").await.expect("answer");
    assert_eq!(missing.status(), 404);
    assert_eq!(header(&missing, "registry-session-answer"), ["1"]);
    assert_eq!(header(&missing, "registry-call-id"), Vec::<String>::new());
    assert_eq!(header(&missing, "x-seen-path"), Vec::<String>::new());
    assert_eq!(
        header(&missing, "content-type"),
        ["application/problem+json"]
    );

    // The host sets no cookie, and its answer is private unless it says
    // otherwise.
    assert_eq!(header(&answer, "cache-control"), ["private, no-store"]);

    // A product's answer carries no call id.
    let product = get("/api/registry/records").await.expect("answer");
    assert_eq!(product.status(), 200);
    assert_eq!(header(&product, "x-seen-authorization"), ["Bearer stub"]);
    assert_eq!(header(&product, "x-seen-call-id"), Vec::<String>::new());
    // A product's own cookies pass; the service's are removed.
    assert_eq!(header(&product, "set-cookie"), ["kept=1; Path=/"]);
    for name in [
        "registry-call-id",
        "registry-call-pass",
        "registry-session-answer",
    ] {
        assert_eq!(header(&product, name), Vec::<String>::new(), "{name}");
    }
    assert_eq!(header(&product, "x-seen-path"), ["/records"]);
    assert!(header(&product, "x-seen-outcome").is_empty());

    // On the internal listener a host names the product, and the module
    // sees the path its public route gives it, with the swapped token.
    let host = |path: &str| {
        http.get(format!("http://{internal}{path}"))
            .header("authorization", "Bearer rsp1_stub")
            .header("registry-function-authority", "caller")
            .header("registry-function-outcome", "forged")
            .send()
    };
    let swapped = host("/products/permits/records?q=1").await.expect("answer");
    assert_eq!(swapped.status(), 200);
    assert_eq!(header(&swapped, "x-seen-path"), ["/records?q=1"]);
    assert_eq!(header(&swapped, "x-seen-authorization"), ["Bearer swapped"]);
    assert!(header(&swapped, "x-seen-outcome").is_empty());
    // The door's own 503, carried as 424, reaches the host as the door gave
    // it, and never the product.
    let restarted = host("/products/permits/restarted").await.expect("answer");
    assert_eq!(restarted.status(), 503);
    assert_eq!(header(&restarted, "retry-after"), ["1"]);
    assert_eq!(header(&restarted, "registry-session-answer"), ["1"]);
    assert_eq!(
        header(&restarted, "content-type"),
        ["application/problem+json"]
    );
    assert_eq!(
        header(&restarted, "registry-session-status"),
        Vec::<String>::new()
    );
    assert_eq!(header(&restarted, "x-seen-path"), Vec::<String>::new());
    let problem: serde_json::Value = restarted.json().await.expect("a problem");
    assert_eq!(problem["code"], "session.restarted");
    assert_eq!(problem["status"], 503);
    // A door that fails is the gateway's marked session.unavailable.
    let failed = host("/products/permits/fail").await.expect("answer");
    assert_eq!(failed.status(), 503);
    assert_eq!(header(&failed, "registry-session-answer"), ["1"]);
    assert_eq!(header(&failed, "retry-after"), Vec::<String>::new());
    assert_eq!(header(&failed, "x-seen-path"), Vec::<String>::new());
    let problem: serde_json::Value = failed.json().await.expect("a problem");
    assert_eq!(problem["code"], "session.unavailable");
    // A module's public path, or a product no function reaches, has no
    // route there.
    for path in ["/api/registry/records", "/products/breg/records"] {
        let answer = host(path).await.expect("answer");
        assert_eq!(answer.status(), 404, "{path}");
        assert_eq!(
            header(&answer, "x-seen-path"),
            Vec::<String>::new(),
            "{path}"
        );
    }

    let source_path = "/source/v1/registry?accessProfile=reviewer";
    let through_review = http
        .get(format!("http://{review}{source_path}"))
        .header("authorization", "Bearer casework-stub")
        .header("registry-access-reason", "review")
        .header("registry-function-outcome", "forged")
        .header("cookie", "review-test=1")
        .header("registry-source-profile", "reviewer")
        .send()
        .await
        .expect("the review route answers");
    assert_eq!(through_review.status(), 200);
    assert_eq!(
        header(&through_review, "x-seen-path"),
        ["/v1/registry?accessProfile=reviewer"]
    );
    assert_eq!(
        header(&through_review, "x-seen-authorization"),
        ["Bearer review-source"]
    );
    assert_eq!(header(&through_review, "x-seen-access-reason"), ["review"]);
    assert!(header(&through_review, "x-seen-outcome").is_empty());
    for name in [
        "x-seen-cookie",
        "x-seen-source-profile",
        "registry-session-answer",
    ] {
        assert!(
            header(&through_review, name).iter().all(String::is_empty),
            "{name}"
        );
    }
    let denied = http
        .get(format!("http://{review}{source_path}"))
        .header("authorization", "Bearer unrelated-stub")
        .send()
        .await
        .expect("marked refusal");
    assert_eq!(denied.status(), 401);
    assert_eq!(header(&denied, "registry-session-answer"), ["1"]);
    assert!(header(&denied, "x-seen-path").is_empty());
    assert_eq!(
        get(source_path)
            .await
            .expect("public gateway answers")
            .status(),
        404
    );

    // The access log: one JSON line per request on the function routes and
    // the internal door, with the route value and never the query, a
    // credential or a record id. A product route on the public listener
    // writes none. Envoy writes a metadata field it does not have as null.
    let mut lines: Vec<serde_json::Value> = Vec::new();
    for _ in 0..50 {
        let output = Command::new("docker")
            .args(["logs", &container.0])
            .output()
            .expect("the gateway's output");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        for secret in ["Bearer", "rcp_", "q=1", "x=1", "registry-call-pass"] {
            assert!(!stdout.contains(secret), "{secret} in {stdout}");
        }
        lines = stdout
            .lines()
            .filter(|line| line.starts_with('{'))
            .map(|line| serde_json::from_str(line).expect("a JSON line"))
            .collect();
        if lines
            .iter()
            .any(|line| line["door"] == "cookie" && line["route"] == "/missing/step")
            && lines
                .iter()
                .any(|line| line["door"] == "pass" && line["route"] == "/fail")
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let find = |door: &str, route: &str| {
        lines
            .iter()
            .find(|line| line["door"] == door && line["route"] == route)
            .unwrap_or_else(|| panic!("no line for {door} {route}: {lines:#?}"))
            .clone()
    };
    let allowed = find("cookie", "/renew/step");
    assert_eq!(allowed["callId"], ok_id.as_str());
    assert_eq!(allowed["method"], "GET");
    assert_eq!(allowed["status"], 200);
    assert!(allowed["checkStatus"].is_null(), "{allowed}");
    assert!(allowed["module"].is_null(), "{allowed}");
    for field in ["durationMs", "upstreamMs", "bytesIn", "bytesOut"] {
        assert!(allowed[field].is_u64(), "{field}: {allowed}");
    }
    let time = allowed["time"].as_str().expect("time");
    assert!(
        time.len() == 24 && time.ends_with('Z') && time.as_bytes()[10] == b'T',
        "{time}"
    );
    let refused = find("cookie", "/renew/refuse");
    assert_eq!(refused["callId"], refused_id.as_str());
    assert_eq!(refused["status"], 401);
    assert_eq!(refused["checkStatus"], 401);
    assert_eq!(refused["responseFlags"], "UAEX");
    // The carried answer is logged with the status it was given back, and
    // the call id the check gave the refusal.
    let busy = find("cookie", "/renew/busy");
    assert_eq!(busy["status"], 503);
    assert_eq!(busy["checkStatus"], 503);
    assert_eq!(busy["responseFlags"], "UAEX");
    assert_eq!(busy["callId"], refused_id.as_str());
    let failed = find("cookie", "/renew/fail");
    assert_eq!(failed["status"], 503);
    assert_eq!(failed["checkStatus"], 503);
    assert_eq!(failed["responseFlags"], "UAEX");
    assert!(failed["callId"].is_null(), "{failed}");
    for (route, status, flags) in [
        ("/renew/down", 503, "UF"),
        ("/renew/slow", 502, "UT"),
        ("/renew/protocol", 502, "UPE"),
        ("/renew/idle", 502, "SI"),
    ] {
        let line = find("cookie", route);
        assert_eq!(line["callId"], ok_id.as_str(), "{route}");
        assert_eq!(line["status"], status, "{route}");
        assert_eq!(line["responseFlags"], flags, "{route}");
        assert!(line["checkStatus"].is_null(), "{route}");
    }
    let reset = find("cookie", "/renew/reset");
    for door in ["cookie", "machine"] {
        assert!(
            lines.iter().any(|line| {
                line["door"] == door
                    && line["route"] == "/renew/before"
                    && line["status"] == 504
                    && line["responseDetails"] == "stream_idle_timeout"
            }),
            "{door} times out before forwarding"
        );
    }
    assert_eq!(reset["status"], 502);
    eprintln!("a host that closes its connection: {reset}");
    assert_eq!(reset["responseFlags"], "UC", "{reset}");
    assert_eq!(
        find("cookie", "/renew/deadline")["responseDetails"],
        "max_duration_timeout"
    );
    assert_eq!(
        find("cookie", "/renew/overflow")["responseDetails"],
        "response_payload_too_large"
    );
    let upstream_deadline = find("cookie", "/renew/upstream-duration");
    assert_eq!(upstream_deadline["responseFlags"], "UMSDR");
    assert_eq!(
        upstream_deadline["responseDetails"], "upstream_max_stream_duration_reached",
        "{upstream_deadline}"
    );
    let missing = find("cookie", "/missing/step");
    assert_eq!(missing["status"], 404);
    assert_eq!(missing["checkStatus"], 404);
    assert!(missing["callId"].is_null(), "{missing}");
    assert!(lines
        .iter()
        .all(|line| line["route"] != "/api/registry/records" || line["door"] == "pass"));
    let pass_lines = |route: &str| {
        lines
            .iter()
            .filter(|line| line["door"] == "pass" && line["route"] == route)
            .cloned()
            .collect::<Vec<_>>()
    };
    // The swap for the permits product reaches its breg module; a
    // product no function reaches has no module.
    let mut records = pass_lines("/records");
    records.sort_by_key(|line| line["status"].as_u64());
    assert_eq!(records.len(), 2, "{records:#?}");
    let swap = &records[0];
    assert_eq!(swap["callId"], pass_id.as_str());
    assert_eq!(swap["module"], "breg");
    assert_eq!(swap["status"], 200);
    assert!(swap["checkStatus"].is_null(), "{swap}");
    let unreached = &records[1];
    assert_eq!(unreached["status"], 404);
    assert!(unreached["module"].is_null(), "{unreached}");
    let public = pass_lines("/api/registry/records");
    assert_eq!(public.len(), 1, "{public:#?}");
    assert_eq!(public[0]["status"], 404);
    assert!(public[0]["module"].is_null());
    // The door's carried 503 and its failure are both logged as the 503 the
    // host got, refused by the check.
    for route in ["/restarted", "/fail"] {
        let refused = pass_lines(route);
        assert_eq!(refused.len(), 1, "{refused:#?}");
        assert_eq!(refused[0]["status"], 503, "{route}");
        assert_eq!(refused[0]["checkStatus"], 503, "{route}");
        assert_eq!(refused[0]["responseFlags"], "UAEX", "{route}");
    }
    drop(container);
}

#[tokio::test]
#[ignore = "requires Docker and the pinned Envoy image"]
async fn pinned_envoy_enforces_public_audit_and_access_log_policy_beside_signed_routes() {
    use axum::{
        extract::Request,
        http::{HeaderValue, StatusCode},
        response::IntoResponse,
        Router,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const DECLARATION: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const VISITOR_TRACEPARENT: &str = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";
    const FORGED_CALL_ID: &str = "0000000000000000000000000000000f";

    // Kept for the gateway as long as it runs.
    let [public_socket, relay_socket] = std::array::from_fn(|_| ReservedPort::new());
    let listen = public_socket.address().to_string();
    let relay_port = relay_socket.port();
    let origin = public_socket.origin();

    let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream_listener.local_addr().unwrap();
    let function_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let function_address = function_listener.local_addr().unwrap();

    let breg_observations: Arc<Mutex<Vec<(String, bool, bool)>>> = Arc::default();
    let breg_seen = breg_observations.clone();
    let upstream_router = Router::new().fallback(move |request: Request| {
        let breg_seen = breg_seen.clone();
        async move {
            let path = request.uri().path().to_owned();
            let headers = request.headers();
            if path.starts_with("/find/") {
                for forbidden in [
                    "cookie",
                    "authorization",
                    "traceparent",
                    "tracestate",
                    "baggage",
                    "user-agent",
                    "x-forwarded-for",
                    "x-request-id",
                ] {
                    assert!(
                        !headers.contains_key(forbidden),
                        "public page upstream received forbidden header {forbidden}"
                    );
                }
                return (
                    StatusCode::OK,
                    [
                        ("cache-control", "public, max-age=600"),
                        ("set-cookie", "upstream=1; Path=/"),
                        ("registry-call-id", FORGED_CALL_ID),
                        ("registry-session-answer", "1"),
                        ("traceparent", VISITOR_TRACEPARENT),
                    ],
                    "public page",
                )
                    .into_response();
            }
            if path.starts_with("/v1/records") {
                let bearer = headers
                    .get("authorization")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "));
                assert!(
                    bearer.is_some_and(|jwt| support::audience_of(jwt) == PERSON_AUDIENCE),
                    "BReg upstream expected a bearer for {PERSON_AUDIENCE} on {path}"
                );
                assert!(!headers.contains_key("cookie"));
                assert!(!headers.contains_key("registry-function-authority"));
                assert!(!headers.contains_key("registry-declaration-digest"));
                let has_trace = headers.contains_key("traceparent");
                if path.contains("public-") {
                    for forbidden in [
                        "traceparent",
                        "tracestate",
                        "baggage",
                        "x-request-id",
                        "user-agent",
                        "x-forwarded-for",
                        "forwarded",
                    ] {
                        assert!(
                            !headers.contains_key(forbidden),
                            "public pass swap leaked {forbidden} to BReg on {path}"
                        );
                    }
                }
                breg_seen
                    .lock()
                    .expect("observations")
                    .push((path.clone(), has_trace, true));
                if path.ends_with("/public-denied") {
                    return (StatusCode::FORBIDDEN, "product refused").into_response();
                }
                return (
                    StatusCode::OK,
                    [
                        ("registry-call-id", FORGED_CALL_ID),
                        ("registry-session-answer", "1"),
                    ],
                    "record ok",
                )
                    .into_response();
            }
            (StatusCode::BAD_GATEWAY, format!("unexpected path {path}")).into_response()
        }
    });
    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_router)
            .await
            .unwrap()
    });

    let door_http = support::browser();
    let door_base = format!("http://127.0.0.1:{relay_port}");
    let function_router = Router::new().fallback(move |request: Request| {
        let door_http = door_http.clone();
        let door_base = door_base.clone();
        async move {
            let path = request.uri().path().to_owned();
            let headers = request.headers();
            let pass = headers
                .get("registry-call-pass")
                .and_then(|value| value.to_str().ok())
                .expect("call pass")
                .to_owned();
            let call_id = headers
                .get("registry-call-id")
                .and_then(|value| value.to_str().ok())
                .expect("call id")
                .to_owned();
            let caller = headers
                .get("registry-call-caller")
                .and_then(|value| value.to_str().ok())
                .expect("caller header")
                .to_owned();
            assert!(!headers.contains_key("authorization"));
            assert!(!headers.contains_key("cookie"));
            if path.starts_with("/api/functions/find/") {
                assert_eq!(caller, "eyJraW5kIjoicHVibGljIiwidmlhIjoicHVibGljIn0");
                for forbidden in [
                    "user-agent",
                    "x-forwarded-for",
                    "x-request-id",
                    "tracestate",
                    "baggage",
                    "forwarded",
                ] {
                    assert!(
                        !headers.contains_key(forbidden),
                        "public function host saw {forbidden}"
                    );
                }
                assert_ne!(
                    headers
                        .get("traceparent")
                        .and_then(|value| value.to_str().ok()),
                    Some(VISITOR_TRACEPARENT)
                );
                let swap = |product_path: &str, authority: &str, digest: &str| {
                    door_http
                        .get(format!("{door_base}{product_path}"))
                        .header("authorization", format!("Bearer {pass}"))
                        .header("registry-function-authority", authority)
                        .header("registry-declaration-digest", digest)
                        .header("traceparent", VISITOR_TRACEPARENT)
                        .header("user-agent", "host-agent")
                        .header("x-forwarded-for", "192.0.2.99")
                        .send()
                };
                let release = |status: &str, product_refused: bool| {
                    let mut req = door_http
                        .delete(format!("{door_base}/registry-call-pass"))
                        .header("authorization", format!("Bearer {pass}"))
                        .header("registry-function-status", status);
                    if product_refused {
                        req = req.header("registry-function-product-refused", "true");
                    }
                    req.send()
                };
                if path.ends_with("/served") {
                    let answer = swap(
                        "/products/permits/v1/records/public-ok",
                        "service",
                        DECLARATION,
                    )
                    .await
                    .expect("public service swap");
                    assert_eq!(answer.status(), StatusCode::OK);
                    assert!(!answer.headers().contains_key("registry-public-pass"));
                    let released = release("200", false).await.expect("public release");
                    assert_eq!(released.status(), StatusCode::NO_CONTENT);
                    assert!(!released.headers().contains_key("registry-public-pass"));
                    return (
                        StatusCode::OK,
                        [
                            ("cache-control", "public, max-age=60"),
                            ("set-cookie", "host=1; Path=/"),
                            ("registry-call-id", FORGED_CALL_ID),
                            ("registry-session-answer", "1"),
                            ("registry-function-outcome", "unknown"),
                            ("traceparent", VISITOR_TRACEPARENT),
                        ],
                        "public served",
                    )
                        .into_response();
                }
                if path.ends_with("/product-refused") {
                    let answer = swap(
                        "/products/permits/v1/records/public-denied",
                        "service",
                        DECLARATION,
                    )
                    .await
                    .expect("public denied swap");
                    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
                    let released = release("403", true).await.expect("public release");
                    assert_eq!(released.status(), StatusCode::NO_CONTENT);
                    return (StatusCode::FORBIDDEN, "public product refused").into_response();
                }
                if path.ends_with("/failed") {
                    for (target, authority, digest, expected) in [
                        (
                            "/products/permits/v1/records/public-ok",
                            "caller",
                            DECLARATION,
                            StatusCode::FORBIDDEN,
                        ),
                        (
                            "/products/casework/v1/tasks",
                            "service",
                            DECLARATION,
                            StatusCode::FORBIDDEN,
                        ),
                        (
                            "/products/permits/v1/records/public-ok",
                            "service",
                            &"e".repeat(64),
                            StatusCode::CONFLICT,
                        ),
                    ] {
                        let refused = swap(target, authority, digest)
                            .await
                            .expect("refused public swap");
                        assert_eq!(refused.status(), expected, "{target} {authority}");
                        assert!(!refused.headers().contains_key("registry-public-pass"));
                    }
                    let released = release("500", false).await.expect("public release");
                    assert_eq!(released.status(), StatusCode::NO_CONTENT);
                    return (StatusCode::INTERNAL_SERVER_ERROR, "public failed").into_response();
                }
            }
            if path == "/api/functions/renew/step" {
                let answer = door_http
                    .get(format!("{door_base}/products/permits/v1/records/bn-20261"))
                    .header("authorization", format!("Bearer {pass}"))
                    .header("registry-function-authority", "caller")
                    .header("registry-declaration-digest", DECLARATION)
                    .send()
                    .await
                    .expect("signed caller swap");
                assert_eq!(answer.status(), StatusCode::OK);
                assert!(!answer.headers().contains_key("registry-public-pass"));
                let released = door_http
                    .delete(format!("{door_base}/registry-call-pass"))
                    .header("authorization", format!("Bearer {pass}"))
                    .header("registry-function-status", "200")
                    .send()
                    .await
                    .expect("signed release");
                assert_eq!(released.status(), StatusCode::NO_CONTENT);
                let mut response = (StatusCode::OK, "signed served").into_response();
                response.headers_mut().insert(
                    "x-seen-call-id",
                    HeaderValue::from_str(&call_id).expect("call id header"),
                );
                response
                    .headers_mut()
                    .insert("registry-call-id", HeaderValue::from_static(FORGED_CALL_ID));
                return response;
            }
            (
                StatusCode::BAD_GATEWAY,
                format!("unexpected function {path}"),
            )
                .into_response()
        }
    });
    tokio::spawn(async move {
        axum::serve(function_listener, function_router)
            .await
            .unwrap()
    });

    let journal = support::AuditSink::default();
    let harness = Harness::start_with(Options {
        gateway_origin: Some(origin.clone()),
        audit_sink: Some(journal.clone()),
        functions: true,
        source_reads: true,
        service_identity: true,
        edit: Box::new(move |text| {
            let edited = text
                .replace(
                    "unix:/run/registry/doors/functions.sock",
                    "unix:/tmp/public-audit-functions.sock",
                )
                .replace(
                    "unix:/run/registry/doors/review.sock",
                    "unix:/tmp/public-audit-review.sock",
                )
                .replace(
                    "unix:/run/registry/functions/host.sock",
                    &function_address.to_string(),
                )
                .replace(
                    "functions:\n  serviceId: permits\n",
                    "functions:\n  serviceId: permits\n  serviceIdentities:\n    - {role: lookup, clientId: permits-functions-lookup, signingKeyRef: secret:file/lookup-key}\n",
                )
                .replace(
                    "pages:\n",
                    "    find:\n      prefix: /api/functions/find\n      callers: {public: {}}\n      asService:\n        role: lookup\n        products: [{product: permits, module: breg}]\npages:\n  - prefix: /find/\n    public: true\n    upstream: {cluster: pages}\n",
                );
            assert!(
                edited.contains("serviceIdentities:")
                    && edited.contains("prefix: /api/functions/find"),
                "public audit fixture edits must apply"
            );
            edited
        }),
        ..Options::default()
    })
    .await;

    let runtime = runtime_file(&harness);
    let config = harness.directory.path().join("envoy.json");
    let mut command = runtime_command(&runtime);
    command
        .args([
            "gateway",
            "envoy",
            "--posture",
            "development",
            "--standalone-out",
        ])
        .arg(&config)
        .args(["--listen", &listen]);
    for cluster in ["registry", "documents", "casework", "pages"] {
        command.args(["--upstream", &format!("{cluster}={upstream_address}")]);
    }
    let (exit, _, stderr) = run_command(&mut command);
    assert_eq!(exit, 0, "{stderr}");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args([
                "gateway",
                "envoy",
                "--posture",
                "development",
                "--verify-assembled",
            ])
            .arg(&config),
    );
    assert_eq!(exit, 0, "{stderr}");

    // Add a test-only TCP relay into the generated Unix internal listener so
    // the Rust stub host can drive the exact generated pass-door routes.
    let mut document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&config).expect("assembly")).expect("JSON");
    let resources = &mut document["static_resources"];
    resources["listeners"]
        .as_array_mut()
        .expect("listeners")
        .push(stub_listener(
            "test-functions-relay",
            relay_port,
            json!([{"match": {"prefix": "/"}, "route": {"cluster": "test-functions-relay"}}]),
        ));
    resources["clusters"].as_array_mut().expect("clusters").push(json!({
        "name": "test-functions-relay",
        "type": "STATIC",
        "connect_timeout": "1s",
        "load_assignment": {
            "cluster_name": "test-functions-relay",
            "endpoints": [{
                "lb_endpoints": [{
                    "endpoint": {"address": {"pipe": {"path": "/tmp/public-audit-functions.sock"}}}
                }]
            }]
        }
    }));
    std::fs::write(&config, serde_json::to_vec(&document).expect("JSON")).expect("configuration");

    let container = Container::pinned_envoy(&config, &["--network", "host"]);
    let get = |path: &str| harness.http.get(format!("{origin}{path}"));
    let mut ready = None;
    for _ in 0..GATEWAY_START_POLLS {
        if let Ok(answer) = get("/find/catalog").send().await {
            ready = Some(support::page(answer).await);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ready = ready.expect("public page answers");
    assert_eq!(ready.status, StatusCode::OK);

    // Sign in as a citizen through the gateway to exercise signed-in routes
    // alongside the generated public page and public function routes.
    let sign_in_redirect = support::page(get("/apply/").send().await.unwrap()).await;
    assert_eq!(sign_in_redirect.status, StatusCode::FOUND);
    let start = support::page(get(sign_in_redirect.location()).send().await.unwrap()).await;
    assert_eq!(start.status, StatusCode::FOUND);
    let flow = start
        .cookie_pair(support::FLOW_COOKIE)
        .expect("a flow cookie");
    let callback = harness
        .authorize_as(start.location(), "public-reader")
        .await;
    let signed_in = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(signed_in.status, StatusCode::OK);
    let cookie = signed_in
        .cookie_pair(support::SESSION_COOKIE)
        .expect("a session cookie");

    let assert_public_headers = |page: &support::Page, label: &str| {
        assert_eq!(page.header("cache-control"), Some("no-store"), "{label}");
        for forbidden in [
            "set-cookie",
            "registry-call-id",
            "registry-session-answer",
            "registry-session-status",
            "registry-function-outcome",
            "traceparent",
        ] {
            assert_eq!(page.header(forbidden), None, "{label}: {forbidden}");
        }
        assert!(
            page.headers
                .keys()
                .all(|name| !name.as_str().starts_with("x-envoy-")),
            "{label}: leaked x-envoy header"
        );
    };

    // 1. Public page: unsigned GET and HEAD succeed (even with visitor/cookie
    // headers present); POST is refused.
    let public_get = support::page(
        get("/find/catalog?visitor=secret-query")
            .header("cookie", &cookie)
            .header("traceparent", VISITOR_TRACEPARENT)
            .header("user-agent", "visitor-agent")
            .header("x-forwarded-for", "192.0.2.55")
            .header("x-request-id", "visitor-req-id")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(public_get.status, StatusCode::OK);
    assert_eq!(public_get.body, "public page");
    assert_public_headers(&public_get, "public page GET");

    let public_head = support::page(
        harness
            .http
            .head(format!("{origin}/find/catalog"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(public_head.status, StatusCode::OK);
    assert_public_headers(&public_head, "public page HEAD");

    let public_post = support::page(
        harness
            .http
            .post(format!("{origin}/find/catalog"))
            .header("origin", &origin)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(public_post.status, StatusCode::FORBIDDEN);
    assert_public_headers(&public_post, "public page POST");

    // 2. Public function: served, refused-by-product, failed (with pass-door
    // refusals), and refused-at-admission (cross-origin GET + originless POST).
    let public_served = support::page(
        get("/api/functions/find/served?visitor=secret-query")
            .header("cookie", &cookie)
            .header("traceparent", VISITOR_TRACEPARENT)
            .header("user-agent", "visitor-agent")
            .header("x-forwarded-for", "192.0.2.55")
            .header("x-request-id", "visitor-req-id")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(public_served.status, StatusCode::OK);
    assert_eq!(public_served.body, "public served");
    assert_public_headers(&public_served, "public function served");
    assert_eq!(
        public_served.header("x-content-type-options"),
        Some("nosniff")
    );

    let public_product_refused = support::page(
        get("/api/functions/find/product-refused")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(public_product_refused.status, StatusCode::FORBIDDEN);
    assert_public_headers(&public_product_refused, "public function product-refused");

    let public_failed =
        support::page(get("/api/functions/find/failed").send().await.unwrap()).await;
    assert_eq!(public_failed.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_public_headers(&public_failed, "public function failed");

    let cross_origin_refused = support::page(
        get("/api/functions/find/admit-refuse")
            .header("origin", "https://other.example")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(cross_origin_refused.status, StatusCode::FORBIDDEN);
    assert_public_headers(&cross_origin_refused, "public function cross-origin");
    assert_eq!(cross_origin_refused.json()["code"], "session.refused");

    let post_no_origin = support::page(
        harness
            .http
            .post(format!("{origin}/api/functions/find/admit-refuse"))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(post_no_origin.status, StatusCode::FORBIDDEN);
    assert_public_headers(&post_no_origin, "public function POST without origin");
    assert_eq!(post_no_origin.json()["code"], "session.refused");

    // Wait for the non-awaited service-token acquisition record to reach the sink.
    journal
        .wait_for(|text| {
            text.contains("\"action\":\"service-token\"") && text.contains("\"phase\":\"response\"")
        })
        .await;

    // 3. Signed-in routes alongside them in the same Envoy configuration.
    let signed_served = support::page(
        get("/api/functions/renew/step")
            .header("cookie", &cookie)
            .header("registry-client", "page")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(signed_served.status, StatusCode::OK);
    let renew_call_id = signed_served
        .header("registry-call-id")
        .expect("signed function call id")
        .to_owned();
    assert_eq!(renew_call_id.len(), 32);
    assert_ne!(renew_call_id, FORGED_CALL_ID);
    assert_eq!(
        signed_served.header("x-seen-call-id"),
        Some(renew_call_id.as_str())
    );

    let signed_refused = support::page(
        get("/api/functions/renew/step")
            .header("registry-client", "page")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(signed_refused.status, StatusCode::UNAUTHORIZED);
    assert!(signed_refused.marked());
    assert_eq!(signed_refused.json()["code"], "session.expired");
    let refused_call_id = signed_refused
        .header("registry-call-id")
        .expect("signed refusal call id")
        .to_owned();
    assert_eq!(refused_call_id.len(), 32);
    assert_ne!(refused_call_id, renew_call_id);

    let unknown = support::page(
        get("/api/functions/missing/step")
            .header("cookie", &cookie)
            .header("registry-client", "page")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert!(unknown.marked());
    assert_eq!(unknown.json()["code"], "session.not-found");
    assert_eq!(unknown.header("registry-call-id"), None);

    let product = support::page(
        get("/api/registry/v1/records")
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(product.status, StatusCode::OK);
    assert_eq!(product.header("registry-call-id"), None);

    // Check BReg upstream observations: public swaps omitted traceparent,
    // signed swap carried it.
    let seen = breg_observations.lock().expect("observations").clone();
    assert!(
        seen.iter()
            .any(|(path, trace, _)| path == "/v1/records/public-ok" && !trace),
        "{seen:?}"
    );
    assert!(
        seen.iter()
            .any(|(path, trace, _)| path == "/v1/records/public-denied" && !trace),
        "{seen:?}"
    );
    assert!(
        seen.iter()
            .any(|(path, trace, _)| path == "/v1/records/bn-20261" && *trace),
        "{seen:?}"
    );

    // 4. Flush Session's pending ends and aggregate public minute counts.
    harness.calls.end_all(Duration::from_secs(5)).await;
    let audit_text = journal.text();
    for (index, forbidden) in [
        "secret-query",
        "visitor-agent",
        "192.0.2.55",
        "visitor-req-id",
        "bn-20261",
        "rsp1_",
        "/find/",
        "missing",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !audit_text.contains(forbidden),
            "forbidden canary at index {index} appeared in audit journal"
        );
    }
    let audit_entries: Vec<serde_json::Value> = audit_text
        .lines()
        .map(|line| serde_json::from_str(line).expect("audit entry JSON"))
        .collect();
    let mut public_totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut service_token_responses = 0usize;
    let mut signed_admits = 0usize;
    let mut signed_swaps = 0usize;
    let mut signed_ends = 0usize;
    for entry in &audit_entries {
        match entry["schema"].as_str() {
            Some("registry-session-public-audit/v1") => {
                assert_eq!(entry["phase"], "response");
                let record = entry["record"].as_object().expect("public audit record");
                let keys: BTreeSet<&str> = record.keys().map(String::as_str).collect();
                assert_eq!(
                    keys,
                    [
                        "windowStart",
                        "windowEnd",
                        "function",
                        "declarationDigest",
                        "outcome",
                        "count",
                    ]
                    .into_iter()
                    .collect()
                );
                assert_eq!(record["function"], "find");
                assert_eq!(record["declarationDigest"], DECLARATION);
                assert_eq!(
                    record["windowEnd"].as_i64().unwrap() - record["windowStart"].as_i64().unwrap(),
                    60
                );
                let outcome = record["outcome"].as_str().expect("outcome").to_owned();
                *public_totals.entry(outcome).or_default() +=
                    record["count"].as_u64().expect("count");
            }
            Some("registry-session-audit/v1") => {
                let record = &entry["record"];
                assert_ne!(
                    record["function"].as_str(),
                    Some("find"),
                    "public function must not write per-call records: {entry}"
                );
                if entry["phase"] == "response" {
                    match record["action"].as_str() {
                        Some("service-token") => {
                            service_token_responses += 1;
                            assert_eq!(record["serviceRole"], "lookup");
                            assert_eq!(record["audience"], PERSON_AUDIENCE);
                        }
                        Some("function-admit") => {
                            signed_admits += 1;
                            assert_eq!(record["function"], "renew");
                            assert_eq!(record["callId"], renew_call_id);
                        }
                        Some("function-swap") => {
                            signed_swaps += 1;
                            assert_eq!(record["function"], "renew");
                            assert_eq!(record["callId"], renew_call_id);
                            assert_eq!(record["route"], "/v1/records/{id}");
                        }
                        Some("function-end") => {
                            signed_ends += 1;
                            assert_eq!(record["function"], "renew");
                            assert_eq!(record["callId"], renew_call_id);
                            assert_eq!(record["status"], 200);
                        }
                        _ => {}
                    }
                }
            }
            other => panic!("unexpected audit schema {other:?}: {entry}"),
        }
    }
    assert_eq!(
        public_totals,
        BTreeMap::from([
            ("failed".to_owned(), 1),
            ("refused-at-admission".to_owned(), 2),
            ("refused-by-product".to_owned(), 1),
            ("served".to_owned(), 1),
        ])
    );
    assert_eq!(service_token_responses, 1);
    assert_eq!(signed_admits, 1);
    assert_eq!(signed_swaps, 1);
    assert_eq!(signed_ends, 1);

    // 5. Inspect Envoy stdout JSON access logs: public page, public function,
    // public pass swaps/releases, and signed product routes emit none; signed
    // function routes, unknown function 404, and signed pass swap/release do.
    let mut lines: Vec<serde_json::Value> = Vec::new();
    for _ in 0..50 {
        let output = Command::new("docker")
            .args(["logs", &container.0])
            .output()
            .expect("Envoy stdout");
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        for forbidden in [
            "secret-query",
            "visitor-agent",
            "192.0.2.55",
            "visitor-req-id",
            "bn-20261",
            "Bearer",
            "rsp1_",
            "/find",
            "catalog",
            "public-ok",
            "public-denied",
            "admit-refuse",
            "product-refused",
            "/api/registry",
        ] {
            assert!(!stdout.contains(forbidden), "{forbidden} in {stdout}");
        }
        lines = stdout
            .lines()
            .filter(|line| line.starts_with('{'))
            .map(|line| serde_json::from_str(line).expect("JSON access log line"))
            .collect();
        if lines
            .iter()
            .any(|line| line["door"] == "cookie" && line["route"] == "/missing/step")
            && lines
                .iter()
                .any(|line| line["door"] == "pass" && line["route"] == "/registry-call-pass")
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let cookie_lines: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|line| line["door"] == "cookie")
        .collect();
    assert_eq!(cookie_lines.len(), 3, "{cookie_lines:#?}");
    assert!(cookie_lines.iter().any(|line| {
        line["route"] == "/renew/step"
            && line["status"] == 200
            && line["callId"] == renew_call_id
            && line["checkStatus"].is_null()
    }));
    assert!(cookie_lines.iter().any(|line| {
        line["route"] == "/renew/step"
            && line["status"] == 401
            && line["checkStatus"] == 401
            && line["callId"] == refused_call_id
    }));
    assert!(cookie_lines.iter().any(|line| {
        line["route"] == "/missing/step"
            && line["status"] == 404
            && line["checkStatus"] == 404
            && line["callId"].is_null()
    }));

    let pass_lines: Vec<&serde_json::Value> =
        lines.iter().filter(|line| line["door"] == "pass").collect();
    assert_eq!(pass_lines.len(), 2, "{pass_lines:#?}");
    assert!(pass_lines.iter().any(|line| {
        line["route"] == "/v1/records/{id}"
            && line["module"] == "breg"
            && line["status"] == 200
            && line["callId"] == renew_call_id
    }));
    assert!(pass_lines.iter().any(|line| {
        line["route"] == "/registry-call-pass"
            && line["status"] == 204
            && line["checkStatus"] == 204
    }));

    drop(container);
}

#[test]
fn gateway_inventory_lists_the_function_routes_apart() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    let checked = |text: String| {
        text.replace("https://app.example", "https://127.0.0.1:8080")
            .replace("prefix: /apply/", "prefix: /\n    match: exact")
    };
    std::fs::write(&runtime, checked(functions_standalone_runtime())).expect("runtime");
    let assembly = root.path().join("envoy.json");
    let routes = root.path().join("routes.json");
    let certificate = root.path().join("cert.pem");
    let key = root.path().join("key.pem");
    std::fs::write(&key, "synthetic key placeholder").expect("key placeholder");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args(["gateway", "envoy", "--standalone-out"])
            .arg(&assembly)
            .args([
                "--listen",
                "127.0.0.1:8080",
                "--upstream",
                "registry=127.0.0.1:8100",
                "--upstream",
                "pages=127.0.0.1:8200",
            ])
            .arg("--tls-certificate")
            .arg(&certificate)
            .arg("--tls-key")
            .arg(&key),
    );
    assert_eq!(exit, 0, "{stderr}");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args(["gateway", "envoy", "--verify-assembled"])
            .arg(&assembly)
            .arg("--route-inventory-out")
            .arg(&routes)
            .args(["--checked-route", "breg"]),
    );
    assert_eq!(exit, 0, "{stderr}");
    let inventory: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&routes).expect("route inventory")).expect("JSON");
    assert_eq!(
        inventory["functions"],
        json!([{"id": "renew", "prefix": "/api/functions/renew", "signIns": ["citizen"],
                "modules": ["breg"]}])
    );
    assert_eq!(
        inventory["pages"][0],
        json!({"prefix":"/", "match":"exact", "signIn":"citizen"})
    );
    let modules = inventory["modules"].as_array().expect("modules");
    assert!(modules.iter().all(|module| !module["prefix"]
        .as_str()
        .expect("prefix")
        .starts_with("/api/functions")));
    #[cfg(feature = "schema")]
    {
        use registry_session::schema::{schema_documents, ROUTE_INVENTORY_SCHEMA_FILE};
        let schemas = schema_documents().expect("Session schemas");
        let schema = serde_json::from_str(&schemas[ROUTE_INVENTORY_SCHEMA_FILE])
            .expect("inventory schema is JSON");
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .expect("inventory schema compiles");
        assert!(
            validator.is_valid(&inventory),
            "the inventory with function routes violates its schema"
        );
        let mut marked_as_module = inventory.clone();
        marked_as_module["functions"][0]["prefix"] = json!("/api/registry/");
        assert!(!validator.is_valid(&marked_as_module));
        let mut ambiguous_root = inventory.clone();
        ambiguous_root["pages"][0]
            .as_object_mut()
            .unwrap()
            .remove("match");
        assert!(!validator.is_valid(&ambiguous_root));
    }

    // Session enforces a module's browser restriction even though the gateway
    // assembly is unchanged. It cannot be selected as a browser binding.
    let restricted = checked(functions_standalone_runtime())
        .replace("directBrowserAccess: true", "directBrowserAccess: false");
    std::fs::write(&runtime, restricted).expect("runtime");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args(["gateway", "envoy", "--verify-assembled"])
            .arg(&assembly)
            .arg("--route-inventory-out")
            .arg(&routes)
            .args(["--checked-route", "breg"]),
    );
    assert_ne!(exit, 0);
    assert!(stderr.contains("direct browser access"), "{stderr}");

    // The sign-in digest binds who may call a function: the same modules and
    // pages without it digest differently.
    std::fs::write(&runtime, checked(standalone_runtime())).expect("runtime");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args(["gateway", "envoy", "--standalone-out"])
            .arg(&assembly)
            .args([
                "--listen",
                "127.0.0.1:8080",
                "--upstream",
                "registry=127.0.0.1:8100",
                "--upstream",
                "pages=127.0.0.1:8200",
            ])
            .arg("--tls-certificate")
            .arg(&certificate)
            .arg("--tls-key")
            .arg(&key),
    );
    assert_eq!(exit, 0, "{stderr}");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args(["gateway", "envoy", "--verify-assembled"])
            .arg(&assembly)
            .arg("--route-inventory-out")
            .arg(&routes)
            .args(["--checked-route", "breg"]),
    );
    assert_eq!(exit, 0, "{stderr}");
    let without: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&routes).expect("route inventory")).expect("JSON");
    assert_eq!(without.get("functions"), None);
    assert_eq!(without["modules"], inventory["modules"]);
    assert_eq!(without["pages"], inventory["pages"]);
    assert_ne!(without["signInDigest"], inventory["signInDigest"]);
}

/// A checked assembly takes the internal door and the function host on Unix
/// sockets, and refuses a function host it cannot pin to loopback.
#[test]
fn a_checked_assembly_takes_unix_sockets_for_the_function_members() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    let assembly = root.path().join("envoy.json");
    let certificate = root.path().join("cert.pem");
    let key = root.path().join("key.pem");
    std::fs::write(&key, "synthetic key placeholder").expect("key placeholder");
    let checked = |text: String| text.replace("https://app.example", "https://127.0.0.1:8080");
    let assemble = || {
        run_command(
            runtime_command(&runtime)
                .args(["gateway", "envoy", "--standalone-out"])
                .arg(&assembly)
                .args([
                    "--listen",
                    "127.0.0.1:8080",
                    "--upstream",
                    "registry=127.0.0.1:8100",
                    "--upstream",
                    "pages=127.0.0.1:8200",
                ])
                .arg("--tls-certificate")
                .arg(&certificate)
                .arg("--tls-key")
                .arg(&key),
        )
    };
    std::fs::write(&runtime, checked(functions_unix_standalone_runtime())).expect("runtime");
    let (exit, _, stderr) = assemble();
    assert_eq!(exit, 0, "{stderr}");
    let (exit, _, stderr) = run_command(
        runtime_command(&runtime)
            .args(["gateway", "envoy", "--verify-assembled"])
            .arg(&assembly)
            .arg("--route-inventory-out")
            .arg(root.path().join("routes.json"))
            .args(["--checked-route", "breg"]),
    );
    assert_eq!(exit, 0, "{stderr}");
    std::fs::write(
        &runtime,
        checked(functions_standalone_runtime()).replace(
            "functionHost: {address: 127.0.0.1:8300}",
            "functionHost: {address: 127.0.0.1:8200}",
        ),
    )
    .expect("runtime");
    let (exit, _, stderr) = assemble();
    assert_eq!(exit, 1, "{stderr}");
    assert!(stderr.contains("functionHost"), "{stderr}");
}

fn generate_standalone(runtime: &std::path::Path, config: &std::path::Path) {
    let output = runtime_command(runtime)
        .args(["gateway", "envoy", "--standalone-out"])
        .arg(config)
        .args([
            "--listen",
            "127.0.0.1:8080",
            "--upstream",
            "registry=127.0.0.1:8100",
            "--upstream",
            "pages=[::1]:8200",
        ])
        .output()
        .expect("write complete Envoy configuration");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn standalone_generation_refuses_missing_or_undeclared_clusters_and_public_binds() {
    let root = tempfile::tempdir().expect("directory");
    let runtime = root.path().join("runtime.yaml");
    std::fs::write(&runtime, standalone_runtime()).expect("runtime");
    let config = root.path().join("envoy.json");

    for (listen, upstreams, expected) in [
        ("127.0.0.1:8080", vec!["registry=127.0.0.1:8100"], "pages"),
        (
            "127.0.0.1:8080",
            vec!["registry=127.0.0.1:8100", "bogus=127.0.0.1:8200"],
            "configured module or page cluster",
        ),
        ("0.0.0.0:8080", vec![], "loopback"),
        (
            "127.0.0.1:8080",
            vec!["registry=127.0.0.1:8100", "registry=127.0.0.1:8101"],
            "more than once",
        ),
    ] {
        let mut command = runtime_command(&runtime);
        command
            .args(["gateway", "envoy", "--standalone-out"])
            .arg(&config)
            .args(["--listen", listen]);
        for upstream in upstreams {
            command.args(["--upstream", upstream]);
        }
        let output = command.output().expect("run standalone generator");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!config.exists());
    }
}

/// Serves with its sessions in a schema of the PostgreSQL test server.
#[cfg(feature = "postgres-test")]
#[tokio::test]
async fn serving_reports_interrupted_audit_publication_to_operators() {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::process::{Child, Stdio};
    use std::time::Duration;

    struct Running(Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            self.0.wait().expect("reap Session");
        }
    }

    let directory = tempfile::tempdir().expect("temporary directory");
    let root = directory
        .path()
        .canonicalize()
        .expect("canonical directory");
    // Kept for Session as long as it runs.
    let [public, check] = std::array::from_fn(|_| ReservedPort::new());
    let public_address = public.address();
    let check_address = check.address();
    let active = root.join("audit.jsonl");
    let archive = root.join("audit.jsonl.torn");
    let staging = root.join(".audit-torn-00000000-0000-4000-8000-000000000001");
    let unmatched = root.join("audit.jsonl.torn-stage-00000000-0000-4000-8000-000000000002");
    let tail = b"{\"schema\":\"registry-session-audit/v1\",\"eventId\":";
    let owner_only = |path: &std::path::Path, bytes: &[u8]| {
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .expect("create fixture")
            .write_all(bytes)
            .expect("write fixture");
    };
    use registry_platform_audit::{AuditDestination, AuditEntry, AuditWriter, FileDestination};
    let writer = AuditWriter::open_without_posture(AuditDestination::File(
        FileDestination::new(&active).expect("audit destination"),
    ))
    .await
    .expect("create a journal in the released format");
    writer
        .append(AuditEntry::request(
            "registry-session-audit/v1",
            "fixture",
            json!({}),
        ))
        .await
        .expect("write a complete line");
    drop(writer);
    let complete = fs::read(&active).expect("complete journal");
    OpenOptions::new()
        .append(true)
        .open(&active)
        .expect("active file")
        .write_all(tail)
        .expect("append torn line");
    owner_only(&archive, tail);
    owner_only(&unmatched, b"unmatched tail");
    fs::hard_link(&archive, &staging).expect("interrupted publication link");
    owner_only(&root.join("citizen-secret"), b"fixture-client-secret");

    let schema = support::StoreSchema::create().await;
    // Use the harness's loopback database and secret files in place of
    // the example's TLS connection.
    let text = EXAMPLE_RUNTIME
        .replace(
            "secret:file/session-runtime-url",
            "secret:file/session-store-runtime-url",
        )
        .replace(
            "secret:file/session-migration-url",
            "secret:file/session-store-migration-url",
        )
        .replace("      caBundleRef: secret:file/session-database-ca\n", "")
        .replace("10.0.0.5:8120", &public_address.to_string())
        .replace("10.0.0.5:8121", &check_address.to_string())
        .replace("/run/secrets", root.to_str().expect("fixture directory"))
        .replace(
            "/var/lib/session/audit.jsonl",
            active.to_str().expect("audit path"),
        );
    let text = schema.configure(&root, &[0x33; 32], &text);
    let runtime = root.join("runtime.yaml");
    fs::write(&runtime, text).expect("runtime file");
    let stderr = root.join("stderr.log");
    let stdout = root.join("stdout.log");
    let _session = Running(
        runtime_command(&runtime)
            .env_remove("REGISTRY_SESSION_LOG")
            .env(
                "SESSION_AUDIT_KEY",
                "fixture-key-long-enough-for-a-production-audit-profile",
            )
            .stderr(Stdio::from(File::create(&stderr).expect("stderr log")))
            .stdout(Stdio::from(File::create(&stdout).expect("stdout log")))
            .spawn()
            .expect("start Session"),
    );

    let http = support::browser();
    tokio::time::timeout(Duration::from_secs(60), async {
        let ready = format!("http://{check_address}/readyz");
        loop {
            if http
                .get(&ready)
                .send()
                .await
                .is_ok_and(|reply| reply.status() == 200)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "Session did not become ready: {}",
            fs::read_to_string(&stderr).unwrap()
        )
    });

    assert!(!staging.exists());
    assert_eq!(
        fs::read(&unmatched).expect("preserved stage"),
        b"unmatched tail"
    );
    assert_eq!(fs::metadata(&archive).expect("archive").nlink(), 1);
    assert_eq!(fs::read(&archive).expect("archive bytes"), tail);
    assert_eq!(fs::read(&active).expect("active bytes"), complete);
    let log = fs::read_to_string(&stderr).expect("operational log");
    let repair = log
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|line| {
            line["fields"]["message"]
                == "reclaimed legacy audit tail staging link to the canonical archive"
        })
        .expect("the staging repair reached the operational log");
    assert_eq!(repair["fields"]["archive_file"].as_str(), archive.to_str());
    assert_eq!(repair["fields"]["bytes"], tail.len());
    assert!(log.contains("audit file ended in a torn final line"));
    assert!(log.contains("preserved audit tail staging file"));
    assert!(!fs::read_to_string(stdout)
        .expect("stdout log")
        .contains("audit tail staging"));
    drop(_session);
    schema.drop_schema().await;
}

const EXAMPLE_RUNTIME: &str =
    include_str!("../../../products/platform/examples/session/runtime.yaml");

fn standalone_runtime() -> String {
    EXAMPLE_RUNTIME
        .replace("10.0.0.5", "127.0.0.1")
        .replace(
            "modules:\n",
            "gateway:\n  service: {host: 127.0.0.1, publicPort: 8120, checkPort: 8121}\nmodules:\n",
        )
        .replace(
            "    audience: person\n",
            "    audience: person\n    upstream: {cluster: registry, prefixRewrite: /}\n",
        )
        .replace(
            "    signIn: citizen\n",
            "    signIn: citizen\n    upstream: {cluster: pages}\n",
        )
}

/// Run `gateway envoy` on `runtime_text`, with the sentinel secrets in the
/// process environment and in the file provider's directory. Returns the exit
/// code, everything the command printed, and the content of every file it
/// wrote.
fn gateway_with_secrets(runtime_text: &str, extra: &[&str]) -> (i32, String, String) {
    let directory = tempfile::tempdir().expect("directory");
    let root = directory.path().canonicalize().expect("canonical");
    let secrets = root.join("secrets");
    std::fs::create_dir(&secrets).expect("secrets directory");
    for name in ["citizen-secret", "staff-secret"] {
        std::fs::write(secrets.join(name), "SENTINEL-FILE-SECRET").expect("secret file");
    }
    let runtime = root.join("runtime.yaml");
    std::fs::write(
        &runtime,
        runtime_text.replacen(
            "root: /run/secrets",
            &format!("root: {}", secrets.display()),
            1,
        ),
    )
    .expect("runtime file");
    let out = root.join("out");
    let output = runtime_command(&runtime)
        .args(["gateway", "envoy", "--out"])
        .arg(&out)
        .args(extra)
        .env("SESSION_AUDIT_KEY", "SENTINEL-ENVIRONMENT-SECRET")
        .env("SESSION_TEST_GATEWAY_HOST", "SENTINEL-ENVIRONMENT-HOST")
        .output()
        .expect("run the binary");
    let mut written = String::new();
    if let Ok(entries) = std::fs::read_dir(&out) {
        for entry in entries {
            written.push_str(
                &std::fs::read_to_string(entry.expect("entry").path()).expect("generated file"),
            );
        }
    }
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().expect("exit code"), printed, written)
}

#[test]
fn gateway_generation_refuses_an_unknown_module_member() {
    let runtime = GATEWAY_FIXTURE.replace(
        "product: casework\n",
        "product: casework\n    sourceModule: registry\n",
    );
    let (code, printed, written) = gateway_with_secrets(&runtime, &[]);
    assert_eq!(code, 1, "{printed}");
    assert!(printed.contains("config.unknown-key"), "{printed}");
    assert!(printed.contains("/modules/4/sourceModule"), "{printed}");
    assert!(written.is_empty(), "nothing was written");
}

#[test]
fn gateway_generation_checks_the_same_posture_as_the_service() {
    let text = GATEWAY_FIXTURE
        .replace("10.0.0.5", "127.0.0.1")
        .replace("operator-controlled-upstream", "development-loopback")
        .replace("https://app.example", "http://127.0.0.1:8120");
    let finding = "platform.posture.session-development-loopback";

    let (code, printed, written) = gateway_with_secrets(&text, &[]);
    assert_eq!(code, 1, "{printed}");
    assert!(printed.contains(finding), "{printed}");
    assert!(written.is_empty());

    let (code, printed, written) = gateway_with_secrets(&text, &["--posture", "development"]);
    assert_eq!(code, 0, "{printed}");
    assert!(printed.contains(finding), "{printed}");
    assert!(written.contains("registry-session.check"));
}

#[test]
fn the_gateway_fragments_carry_no_secret_the_process_can_reach() {
    let (code, printed, written) = gateway_with_secrets(GATEWAY_FIXTURE, &[]);
    assert_eq!(code, 0, "{printed}");
    assert!(
        written.contains("registry-session.check"),
        "files were written"
    );
    for text in [&printed, &written] {
        for needle in [
            "SENTINEL-FILE-SECRET",
            "SENTINEL-ENVIRONMENT-SECRET",
            "citizen-secret",
            "SESSION_AUDIT_KEY",
        ] {
            assert!(!text.contains(needle), "{needle} reached the output");
        }
    }
}

#[test]
fn an_environment_value_never_reaches_the_fragments_through_a_gateway_member() {
    let text = GATEWAY_FIXTURE.replacen(
        "host: registry-session",
        "host: ${SESSION_TEST_GATEWAY_HOST}",
        1,
    );
    let (code, printed, written) = gateway_with_secrets(&text, &[]);
    assert_eq!(code, 1, "{printed}");
    assert!(printed.contains("/gateway"), "{printed}");
    assert!(written.is_empty(), "nothing was written");
    assert!(!printed.contains("SENTINEL"), "{printed}");
}

#[test]
fn verifying_an_assembled_file_needs_the_runtime_file() {
    let output = Command::new(env!("CARGO_BIN_EXE_registry-session"))
        .args([
            "gateway",
            "envoy",
            "--verify-assembled",
            "/nonexistent/envoy.yaml",
        ])
        .output()
        .expect("run the binary");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--runtime-config is required"));
}

fn write_owner_only_secret(directory: &std::path::Path, name: &str, contents: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    let path = directory.join(name);
    std::fs::write(&path, contents).expect("write synthetic secret fixture");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("owner-only synthetic secret permissions");
    path
}

fn private_jwk_json(key: &registry_platform_crypto::PrivateJwk) -> serde_json::Value {
    let mut doc = serde_json::to_value(key.public()).expect("public key JSON");
    doc["d"] = json!(key.d.as_deref().expect("synthetic private scalar"));
    doc
}

fn call_context_fixture_root() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("fixture directory");
    let root = dir.path().canonicalize().expect("canonical fixture root");
    let secrets = root.join("secrets");
    std::fs::create_dir(&secrets).expect("secrets directory");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700))
        .expect("owner-only secrets directory");
    let audit_path = root.join("audit-must-not-be-created").join("audit.jsonl");
    (dir, root, secrets, audit_path)
}

fn call_context_runtime_text(
    base: &str,
    secrets: &std::path::Path,
    audit_path: &std::path::Path,
) -> String {
    base.replacen(
        "root: /run/secrets",
        &format!("root: {}", secrets.display()),
        1,
    )
    .replacen(
        "path: /var/lib/session/audit.jsonl",
        &format!("path: {}", audit_path.display()),
        1,
    )
}

fn gateway_fixture_ip() -> std::net::Ipv4Addr {
    let bind = GATEWAY_FIXTURE
        .lines()
        .find_map(|line| line.strip_prefix("  bind: "))
        .expect("gateway listener");
    *bind
        .parse::<std::net::SocketAddrV4>()
        .expect("IPv4 listener")
        .ip()
}

#[tokio::test]
async fn call_context_public_jwks_prints_only_verified_public_set_without_unrelated_secrets_or_side_effects(
) {
    use registry_platform_crypto::{
        generate_private_jwk, GeneratedKeyAlgorithm, PRIVATE_JWK_MEMBERS,
    };
    use registry_platform_oidc::call_context::{
        ActingForContext, CallContextCall, CallContextKeySet, CallContextPerson, CallContextSigner,
        CallContextSigningInput, CallContextVerifier,
    };
    use registry_platform_oidc::public_jwks_document;

    let (_dir, root, secrets, audit_path) = call_context_fixture_root();
    let context_key =
        generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("synthetic call-context key");
    let context_doc = private_jwk_json(&context_key);
    let context_d = context_key.d.as_deref().expect("synthetic private scalar");

    // A second, distinct signer key configured on an unrelated service identity.
    // Its file is absent on the first pass (proving unrelated signer keys are
    // never resolved) and present on the second pass (proving other signers'
    // material never enters stdout or stderr).
    let service_key =
        generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("synthetic service key");
    let service_kid = service_key.kid.as_deref().expect("service key kid");
    let service_x = service_key.x.as_deref().expect("service key x");

    write_owner_only_secret(&secrets, "call-context-key", &context_doc.to_string());

    // Omit citizen-secret and staff-secret files and leave SESSION_AUDIT_KEY
    // unset so any attempt to resolve unrelated secrets fails immediately.
    let [a, b, c, _] = gateway_fixture_ip().octets();
    let door = std::net::Ipv4Addr::new(a, b, c, 9);
    let host = std::net::Ipv4Addr::new(a, b, c, 8);
    let loopback = std::net::Ipv4Addr::LOCALHOST;
    let runtime_text = call_context_runtime_text(
        &format!(
            "{}passCheckListener: {loopback}:8124\nfunctions:\n  serviceId: permits\n  declarationDigest: sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n  serviceIdentities:\n    - role: lookup\n      clientId: permits-functions-lookup\n      signingKeyRef: secret:file/service-key\n  entries:\n    renew:\n      prefix: /api/functions/renew\n      asCaller: [{{product: permits, module: registry}}]\n      asService:\n        role: lookup\n        products: [{{product: permits, module: registry}}]\n      callers:\n        page:\n          roles: []\n          signIns: [citizen]\n{}",
            GATEWAY_FIXTURE
                .replace(
                    "checkPort: 8121\n",
                    &format!("checkPort: 8121\n    passCheckPort: 8124\n  internalDoors:\n    functions: {door}:8130\n  functionHost:\n    address: {host}:8300\n"),
                ),
            support::CALL_CONTEXT_BLOCK
        ),
        &secrets,
        &audit_path,
    );
    let runtime = root.join("runtime.yaml");
    std::fs::write(&runtime, &runtime_text).expect("write runtime");

    let (code, stdout, stderr) = run_command(
        runtime_command(&runtime)
            .env_remove("SESSION_AUDIT_KEY")
            .env("REGISTRY_SESSION_LOG", "info")
            .args(["call-context", "public-jwks"]),
    );
    assert_eq!(code, 0, "expected exit 0; stderr: {stderr}");
    assert!(stderr.is_empty(), "expected empty stderr, got: {stderr}");
    assert!(
        stdout.ends_with('\n'),
        "expected trailing newline on stdout"
    );

    // Public-only JWKS validation through both shared platform validators.
    let parsed = public_jwks_document(stdout.as_bytes()).expect("strict public JWKS");
    let keys = parsed["keys"].as_array().expect("keys array");
    assert_eq!(
        keys.len(),
        1,
        "must contain only the configured call-context key"
    );
    let expected_public = serde_json::to_value(context_key.public()).expect("expected public JWK");
    assert_eq!(keys[0], expected_public);
    let key_object = keys[0].as_object().expect("key object");
    for private_member in PRIVATE_JWK_MEMBERS {
        assert!(
            !key_object.contains_key(private_member),
            "stdout JWKS leaked private member {private_member}"
        );
    }
    assert!(
        !stdout.contains(context_d),
        "stdout leaked private scalar value"
    );
    assert!(
        !audit_path.parent().expect("audit dir").exists(),
        "command must not create audit directory or file"
    );

    // Cryptographic verification against a token signed with the configured private key.
    let key_set = CallContextKeySet::from_jwks_bytes(stdout.as_bytes())
        .expect("CallContextKeySet accepts emitted JWKS");
    assert_eq!(key_set.len(), 1);
    let trust_domain = "https://app.example";
    let signer = CallContextSigner::from_private_jwk(trust_domain, context_key)
        .expect("signer from synthetic pair");
    let verifier = CallContextVerifier::from_jwks_bytes(trust_domain, stdout.as_bytes())
        .expect("verifier from emitted JWKS");
    let synthetic_bearer = format!("synthetic-bearer-{}", support::random(16));
    let synthetic_input = CallContextSigningInput {
        call_id: "0123456789abcdef0123456789abcdef".to_owned(),
        audience: PERSON_AUDIENCE.to_owned(),
        call: CallContextCall::DirectPageParty {
            person: CallContextPerson {
                sign_in_issuer: "https://id.example".to_owned(),
                subject: "synthetic-person-subject".to_owned(),
                sign_in: "citizen".to_owned(),
            },
            acting_for: ActingForContext {
                register: PERSON_AUDIENCE.to_owned(),
                party: "11111111-1111-4111-8111-111111111111".to_owned(),
            },
        },
    };
    let signed = signer
        .sign_at(
            &synthetic_input,
            &synthetic_bearer,
            1_700_000_000,
            1_700_000_060,
        )
        .await
        .expect("sign synthetic call context");
    assert_eq!(signed.key_id(), signer.key_id());
    let token = signed.into_token();
    let verified = verifier
        .verify_token_at(&token, PERSON_AUDIENCE, &synthetic_bearer, 1_700_000_010)
        .expect("emitted JWKS verifies signature from configured private key");
    assert_eq!(verified.call_id, synthetic_input.call_id);
    assert_eq!(verified.trust_domain, trust_domain);
    assert_eq!(verified.audience, PERSON_AUDIENCE);

    // Second pass with unrelated secrets and another signer key present on disk
    // and in env: output is byte-identical and includes no unrelated material.
    let env_canary = format!("env-canary-{}", support::random(16));
    let file_canary = format!("file-canary-{}", support::random(16));
    write_owner_only_secret(&secrets, "citizen-secret", &file_canary);
    write_owner_only_secret(
        &secrets,
        "service-key",
        &private_jwk_json(&service_key).to_string(),
    );
    let (code2, stdout2, stderr2) = run_command(
        runtime_command(&runtime)
            .env("SESSION_AUDIT_KEY", &env_canary)
            .args(["call-context", "public-jwks"]),
    );
    assert_eq!(
        code2, 0,
        "expected exit 0 on second pass; stderr: {stderr2}"
    );
    assert!(stderr2.is_empty(), "expected empty stderr on second pass");
    assert_eq!(stdout2, stdout, "public JWKS output must be deterministic");
    for text in [&stdout2, &stderr2] {
        for forbidden in [
            service_kid,
            service_x,
            env_canary.as_str(),
            file_canary.as_str(),
        ] {
            assert!(
                !text.contains(forbidden),
                "command output must not contain unrelated signer or secret material"
            );
        }
    }
}

/// `call-context generate-key` needs no runtime file, writes an owner-only
/// private JWK that `call-context public-jwks` then reads, names the key only
/// by its kid and path, and refuses to replace an existing file.
#[test]
fn call_context_generate_key_writes_a_key_public_jwks_reads_and_never_replaces_it() {
    use std::os::unix::fs::PermissionsExt as _;

    use registry_platform_crypto::PrivateJwk;
    use registry_platform_oidc::call_context::CallContextKeySet;

    let session = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_registry-session"));
        command.env_remove("REGISTRY_STACK_POSTURE");
        command
    };
    for (choice, alg, private_member) in [
        (None, "ES256", "d"),
        (Some("es256"), "ES256", "d"),
        (Some("ml-dsa-65"), "ML-DSA-65", "priv"),
    ] {
        let (_dir, root, secrets, audit_path) = call_context_fixture_root();
        let output = secrets.join("call-context-key");
        let mut generate = session();
        generate
            .args(["call-context", "generate-key", "--output"])
            .arg(&output);
        if let Some(choice) = choice {
            generate.args(["--algorithm", choice]);
        }
        let (code, stdout, stderr) = run_command(&mut generate);
        assert_eq!(code, 0, "{alg}: stderr: {stderr}");
        assert!(stderr.is_empty(), "{alg}: {stderr}");

        let mode = std::fs::metadata(&output)
            .expect("key file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{alg}: owner-only key file");
        let text = std::fs::read_to_string(&output).expect("key text");
        let key = PrivateJwk::parse(&text).expect("a private JWK");
        assert_eq!(key.alg.as_deref(), Some(alg));
        let kid = key.kid.clone().expect("kid");
        let document: serde_json::Value = serde_json::from_str(&text).expect("JSON key");
        let secret = document[private_member]
            .as_str()
            .expect("private member")
            .to_owned();
        assert!(stdout.contains(&kid) && stdout.contains(alg), "{stdout}");
        assert!(!stdout.contains(&secret) && !stderr.contains(&secret));

        let runtime = root.join("runtime.yaml");
        let text_runtime = format!(
            "{}{}",
            call_context_runtime_text(GATEWAY_FIXTURE, &secrets, &audit_path),
            support::CALL_CONTEXT_BLOCK
        );
        std::fs::write(&runtime, text_runtime).expect("write runtime");
        let (code, jwks, stderr) =
            run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
        assert_eq!(code, 0, "{alg}: stderr: {stderr}");
        let parsed: serde_json::Value = serde_json::from_str(&jwks).expect("JWKS");
        assert_eq!(
            parsed["keys"][0],
            serde_json::to_value(key.public()).expect("public key")
        );
        assert!(!jwks.contains(&secret));
        CallContextKeySet::from_jwks_bytes(jwks.as_bytes()).expect("verifiers accept the set");

        let mut again = session();
        again
            .args(["call-context", "generate-key", "--output"])
            .arg(&output);
        if let Some(choice) = choice {
            again.args(["--algorithm", choice]);
        }
        let (code, stdout, stderr) = run_command(&mut again);
        assert_eq!(code, 1, "{alg}: an existing file is refused");
        assert!(stdout.is_empty());
        assert!(stderr.contains("already exists"), "{stderr}");
        assert!(!stderr.contains(&secret));
        assert_eq!(std::fs::read_to_string(&output).expect("key text"), text);
    }

    for refused in [
        vec!["call-context", "generate-key"],
        vec![
            "call-context",
            "generate-key",
            "--output",
            "/tmp/k",
            "--algorithm",
            "es384",
        ],
        vec![
            "call-context",
            "generate-key",
            "--output",
            "/tmp/k",
            "--algorithm",
            "ml-dsa-87",
        ],
    ] {
        let (code, stdout, _) = run_command(session().args(&refused));
        assert_eq!(code, 2, "{refused:?}");
        assert!(stdout.is_empty());
    }
}

#[test]
fn call_context_public_jwks_refuses_missing_or_invalid_config_with_empty_stdout() {
    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
    use registry_platform_oidc::call_context::CallContextKeySet;

    let (_dir, root, secrets, audit_path) = call_context_fixture_root();
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("synthetic key");
    write_owner_only_secret(
        &secrets,
        "call-context-key",
        &private_jwk_json(&key).to_string(),
    );

    // 1. Missing --runtime-config -> exit 2, empty stdout.
    let (code, stdout, stderr) = run_command(
        Command::new(env!("CARGO_BIN_EXE_registry-session"))
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["call-context", "public-jwks"]),
    );
    assert_eq!(code, 2);
    assert!(stdout.is_empty(), "stdout must be empty on usage error");
    assert!(stderr.contains("--runtime-config is required"), "{stderr}");

    // 2. Missing leaf subcommand -> exit 2, empty stdout.
    let runtime = root.join("runtime.yaml");
    let (code, stdout, _stderr) = run_command(runtime_command(&runtime).arg("call-context"));
    assert_eq!(code, 2);
    assert!(
        stdout.is_empty(),
        "stdout must be empty when subcommand is missing"
    );

    // 3. Unreadable / missing runtime file -> exit 1, empty stdout.
    let missing_runtime = root.join("does-not-exist.yaml");
    let (code, stdout, stderr) =
        run_command(runtime_command(&missing_runtime).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1);
    assert!(
        stdout.is_empty(),
        "stdout must be empty for missing runtime file"
    );
    assert!(!stderr.is_empty());

    // 4. Invalid runtime YAML -> exit 1, empty stdout.
    let broken = root.join("broken.yaml");
    std::fs::write(
        &broken,
        "apiVersion: nope\nkind: PlatformSessionRuntimeConfig\n",
    )
    .expect("write broken runtime");
    let (code, stdout, stderr) =
        run_command(runtime_command(&broken).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1);
    assert!(
        stdout.is_empty(),
        "stdout must be empty on invalid runtime config"
    );
    assert!(stderr.contains("refused"), "{stderr}");

    // 5. Valid runtime file without callContext block -> exit 1, empty stdout.
    let without_call_context = call_context_runtime_text(GATEWAY_FIXTURE, &secrets, &audit_path);
    std::fs::write(&runtime, &without_call_context).expect("write runtime without callContext");
    let (code, stdout, stderr) =
        run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1);
    assert!(
        stdout.is_empty(),
        "stdout must be empty when callContext is absent"
    );
    assert!(stderr.contains("callContext.signingKeyRef"), "{stderr}");

    // 6. Non-file callContext.signingKeyRef -> exit 1, empty stdout.
    let env_ref_runtime = format!(
        "{without_call_context}callContext:\n  signingKeyRef: secret:env/CALL_CONTEXT_KEY\n"
    );
    std::fs::write(&runtime, &env_ref_runtime).expect("write env-ref runtime");
    let (code, stdout, stderr) =
        run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1);
    assert!(
        stdout.is_empty(),
        "stdout must be empty for non-file signingKeyRef"
    );
    assert!(
        stderr.contains("platform.session-runtime.call-context-key-file-required"),
        "{stderr}"
    );

    // 7. Reused signing key reference string -> exit 1, empty stdout.
    let reused_runtime = format!(
        "{}callContext:\n  signingKeyRef: secret:file/shared-key\n",
        without_call_context.replace(
            "    clientSecretRef: secret:file/citizen-secret\n",
            "    clientSigningKeyRef: secret:file/shared-key\n    identityProvider:\n      id: https://external.example\n      authorization: https://external.example/authorize\n      token: https://external.example/token\n      jwks: https://external.example/jwks\n    productTokens:\n      clientId: citizen-exchange\n      signingKeyRef: secret:file/exchange-key\n      scopes: []\n",
        )
    );
    std::fs::write(&runtime, &reused_runtime).expect("write reused-ref runtime");
    let (code, stdout, stderr) =
        run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1);
    assert!(
        stdout.is_empty(),
        "stdout must be empty on reused key reference"
    );
    assert!(
        stderr.contains("platform.session-runtime.reused-sign-in-key-reference"),
        "{stderr}"
    );

    // 8. Posture enforcement: development-loopback refused in production,
    // conflict exits 2, accepted in development posture with clean JWKS stdout.
    let loopback = std::net::Ipv4Addr::LOCALHOST;
    let dev_runtime = format!(
        "{}{}",
        without_call_context
            .replace(&gateway_fixture_ip().to_string(), &loopback.to_string())
            .replace("operator-controlled-upstream", "development-loopback")
            .replace("https://app.example", &format!("http://{loopback}:8120")),
        support::CALL_CONTEXT_BLOCK
    );
    std::fs::write(&runtime, &dev_runtime).expect("write dev runtime");
    let (code, stdout, stderr) =
        run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1);
    assert!(stdout.is_empty(), "stdout must be empty on posture refusal");
    assert!(
        stderr.contains("platform.posture.session-development-loopback"),
        "{stderr}"
    );

    let (code, stdout, stderr) = run_command(
        runtime_command(&runtime)
            .env("REGISTRY_STACK_POSTURE", "production")
            .args(["--posture", "development", "call-context", "public-jwks"]),
    );
    assert_eq!(code, 2);
    assert!(
        stdout.is_empty(),
        "stdout must be empty on posture conflict"
    );
    assert!(stderr.contains("platform.posture.conflict"), "{stderr}");

    let (code, stdout, stderr) = run_command(runtime_command(&runtime).args([
        "--posture",
        "development",
        "call-context",
        "public-jwks",
    ]));
    assert_eq!(
        code, 0,
        "development posture should succeed; stderr: {stderr}"
    );
    assert!(
        stderr.contains("platform.posture.session-development-loopback"),
        "development posture warning must go to stderr, got: {stderr}"
    );
    assert!(
        !stdout.contains("platform.posture"),
        "posture warning must never appear on stdout"
    );
    CallContextKeySet::from_jwks_bytes(stdout.as_bytes())
        .expect("development posture stdout must be valid public JWKS only");
}

#[test]
fn call_context_public_jwks_refuses_unusable_key_with_empty_stdout_and_value_free_diagnostics() {
    use std::os::unix::fs::PermissionsExt as _;

    use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};

    let (_dir, root, secrets, audit_path) = call_context_fixture_root();
    let runtime_text = format!(
        "{}{}",
        call_context_runtime_text(GATEWAY_FIXTURE, &secrets, &audit_path),
        support::CALL_CONTEXT_BLOCK
    );
    let runtime = root.join("runtime.yaml");
    std::fs::write(&runtime, &runtime_text).expect("write runtime");

    // 1. Missing key file.
    let (code, stdout, stderr) =
        run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1);
    assert!(
        stdout.is_empty(),
        "stdout must be empty for missing key file"
    );
    assert!(stderr.contains("callContext.signingKeyRef"), "{stderr}");

    // 2. Non-JSON garbage file must not leak its contents.
    let garbage_canary = format!("not-json-canary-{}", support::random(16));
    write_owner_only_secret(&secrets, "call-context-key", &garbage_canary);
    let (code, stdout, stderr) =
        run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1);
    assert!(stdout.is_empty(), "stdout must be empty for non-JSON key");
    assert!(stderr.contains("callContext.signingKeyRef"), "{stderr}");
    assert!(
        !stderr.contains(&garbage_canary),
        "diagnostic leaked raw unreadable key bytes"
    );

    // 3. Invalid JWK shapes (public-only, missing alg/kid, blank/control kid,
    // wrong key type/curve/alg).
    let es256 = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("synthetic ES256 key");
    let es256_doc = private_jwk_json(&es256);
    let without = |field: &str| {
        let mut doc = es256_doc.clone();
        doc.as_object_mut().expect("key object").remove(field);
        doc
    };
    let with_field = |field: &str, value: &str| {
        let mut doc = es256_doc.clone();
        doc[field] = json!(value);
        doc
    };

    for (label, doc) in [
        (
            "public-only JWK",
            serde_json::to_value(es256.public()).expect("public JWK"),
        ),
        ("missing alg", without("alg")),
        ("missing kid", without("kid")),
        ("blank kid", with_field("kid", "   ")),
        ("control-char kid", with_field("kid", "bad\nkid")),
        (
            "wrong key type Ed25519",
            private_jwk_json(
                &generate_private_jwk(GeneratedKeyAlgorithm::Ed25519).expect("synthetic Ed25519"),
            ),
        ),
        (
            "wrong curve ES384",
            private_jwk_json(
                &generate_private_jwk(GeneratedKeyAlgorithm::Es384).expect("synthetic ES384"),
            ),
        ),
        ("wrong alg on P-256", with_field("alg", "ES384")),
    ] {
        let raw = doc.to_string();
        write_owner_only_secret(&secrets, "call-context-key", &raw);
        let (code, stdout, stderr) =
            run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
        assert_eq!(code, 1, "must refuse unusable key case: {label}");
        assert!(
            stdout.is_empty(),
            "stdout must be empty for unusable key case: {label}"
        );
        assert!(
            stderr.contains("callContext.signingKeyRef"),
            "diagnostic for {label} must name callContext.signingKeyRef"
        );
        assert!(
            !stderr.contains(&raw),
            "diagnostic for {label} leaked raw JWK"
        );
        for field in ["d", "kid"] {
            if let Some(value) = doc
                .get(field)
                .and_then(serde_json::Value::as_str)
                .filter(|v| !v.is_empty())
            {
                assert!(
                    !stderr.contains(value),
                    "diagnostic for {label} leaked JWK {field}"
                );
            }
        }
    }

    // 4. World-readable key file refused in production posture with empty stdout.
    let key_path = write_owner_only_secret(&secrets, "call-context-key", &es256_doc.to_string());
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
        .expect("relax permissions for negative test");
    let (code, stdout, stderr) =
        run_command(runtime_command(&runtime).args(["call-context", "public-jwks"]));
    assert_eq!(code, 1, "production posture must refuse mode 0644 secret");
    assert!(
        stdout.is_empty(),
        "stdout must be empty on file mode refusal"
    );
    assert!(stderr.contains("callContext.signingKeyRef"), "{stderr}");
    assert!(
        !stderr.contains(es256.d.as_deref().expect("synthetic scalar")),
        "diagnostic leaked private scalar on mode refusal"
    );
}

// SPDX-License-Identifier: Apache-2.0
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

fn simulator_provider_pack(id: &str) -> String {
    format!(
        "apiVersion: id.registrystack.org/formats/adapter/payment-provider-pack/v1alpha1\n\
kind: AdapterPaymentProviderPack\nid: {id}\nversion: '1'\nconnector: simulator-p2g/v1\n\
capabilities: [collection]\n"
    )
}

fn write_simulator_provider_pack(directory: &Path, id: &str) -> (PathBuf, String) {
    let bytes = simulator_provider_pack(id);
    let path = directory.join(format!("{id}.yaml"));
    std::fs::write(&path, &bytes).unwrap();
    let digest = registry_platform_config::sha256_uri(bytes.as_bytes());
    (path, digest)
}

fn registry_binding() -> Value {
    json!({
        "baseUrl": "http://127.0.0.1:8080/",
        "recordType": "service-fee-bill",
        "recordRoute": "service-fee-bills",
        "readProfile": "payment-adapter-reporter",
        "bindProfile": "payment-adapter-binder",
        "receiptProfile": "payment-adapter-reporter",
        "bindAction": "bind-payment-attempt",
        "receiptAction": "record-payment-receipt",
        "credentialRef": "secret:env/PAYMENT_REPORTER_TOKEN",
        "credentialIdentity": "payment-adapter"
    })
}

fn mapped_collection(id: &str, pack_id: &str, digest: &str) -> Value {
    json!({
        "id": id,
        "institutionId": "ministry",
        "serviceId": id,
        "allowedClients": ["payment-coordinator"],
        "requiredScope": "payments:collections",
        "binding": {
            "providerPack": {"id": pack_id, "version": "1", "digest": digest},
            "simulation": false,
            "currency": "USD",
            "currencyScale": 2,
            "providerCredentialRef": "secret:env/PROVIDER_TOKEN",
            "providerCredentialIdentity": "provider-client",
            "replayWindowSeconds": 3600,
            "provider": {
                "type": "http",
                "submitBaseUrl": "https://submit.example.test/",
                "statusBaseUrl": "https://status.example.test/",
                "settings": {"tenant": "pilot"}
            },
            "registry": registry_binding()
        }
    })
}

fn pinned_simulator_collection(id: &str, pack_id: &str, digest: &str) -> Value {
    let mut connection = mapped_collection(id, pack_id, digest);
    connection["binding"]["simulation"] = json!(true);
    connection["binding"]["provider"] = json!({
        "type": "simulator",
        "connection": {
            "baseUrl": "http://127.0.0.1:8099/",
            "tenant": "pilot",
            "biller": "ministry",
            "billerName": "Ministry",
            "callbackUrl": "https://programme.example.test/callback",
            "payerFiBic": "SIMBANK"
        }
    });
    connection
}

fn write_payments(directory: &Path, connections: Vec<Value>) -> PathBuf {
    let path = directory.join("payments.json");
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&json!({
            "apiVersion": "id.registrystack.org/formats/adapter/payments/v1alpha1",
            "kind": "AdapterPayments",
            "connections": connections
        }))
        .unwrap(),
    )
    .unwrap();
    path
}

fn run_json(args: Vec<String>) -> (ExitCode, Value) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = registry_adapterctl::main_entry_from(args, &mut stdout, &mut stderr);
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    (code, serde_json::from_slice(&stdout).unwrap())
}

fn payment_example(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/payment-collections")
        .canonicalize()
        .unwrap()
        .join(file)
}

#[test]
fn payment_connections_can_be_checked_without_secrets_a_registry_project_or_network() {
    let path = payment_example("payments.example.yaml");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = registry_adapterctl::main_entry_from(
        [
            "adapterctl",
            "--format",
            "json",
            "payments",
            "check",
            "--posture",
            "development",
            path.to_str().unwrap(),
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(
        code,
        ExitCode::SUCCESS,
        "{}",
        String::from_utf8_lossy(&stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["connectionCount"], 1);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "adapter.posture.payment-simulator"
    );
    assert!(stderr.is_empty());
    assert!(!String::from_utf8(stdout)
        .unwrap()
        .contains("PAYMENT_SIMULATOR_TOKEN"));
}

fn payment_check_in(directory: &Path, args: &[&str], expected: i32) -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .current_dir(directory)
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format=json", "payments", "check"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(expected), "{report}");
    report
}

#[cfg(unix)]
#[test]
fn payments_check_refuses_a_runtime_file_writable_by_others() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = "payment settings.yaml";
    let args = [file, "--posture", "development"];
    let runtime = root.path().canonicalize().unwrap().join(file);
    std::fs::write(&runtime, collection_example()).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    let report = payment_check_in(root.path(), &args, 0);
    assert_eq!(report["diagnostics"][0]["source"]["file"], file, "{report}");

    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o602)).unwrap();
    let report = payment_check_in(root.path(), &args, 1);
    let finding = &report["diagnostics"][0];
    assert_eq!(
        finding["code"], "platform.runtime-config.unsafe-file",
        "{report}"
    );
    assert_eq!(finding["source"]["file"], file, "{report}");
    let action = finding["suggestedAction"].as_str().unwrap();
    assert!(
        action.contains(&format!("chmod o-w -- '{}'", runtime.display())),
        "{action}"
    );
}

#[test]
fn payment_check_keeps_the_parent_component_in_a_refused_path() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("payments.yaml"), collection_example()).unwrap();
    let report = payment_check_in(directory.path(), &["./missing/../payments.yaml"], 1);
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["code"], "platform.runtime-config.path", "{report}");
    assert_eq!(
        finding["source"]["file"], "./missing/../payments.yaml",
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn payment_check_drops_dot_components_before_the_path_rule() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let directory = root.path().canonicalize().unwrap();
    let file = directory.join("payments.yaml");
    std::fs::write(&file, collection_example()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let plain = payment_check_in(
        &directory,
        &["payments.yaml", "--posture", "development"],
        0,
    );
    let dotted = payment_check_in(
        &directory,
        &["./payments.yaml", "--posture", "development"],
        0,
    );
    // The same findings, each still naming the file as the operator spelled it.
    let mut expected = plain["diagnostics"].clone();
    for diagnostic in expected.as_array_mut().unwrap() {
        assert_eq!(diagnostic["source"]["file"], "payments.yaml", "{plain}");
        diagnostic["source"]["file"] = "./payments.yaml".into();
    }
    assert_eq!(dotted["diagnostics"], expected, "{dotted}");
}

#[test]
fn payment_check_keeps_the_shared_reader_diagnostic_and_position() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("payments.yaml");
    std::fs::write(&file, "apiVersion: [\n").unwrap();
    let report = payment_check_in(directory.path(), &["payments.yaml"], 1);
    assert!(report["diagnostics"][0]["code"]
        .as_str()
        .unwrap()
        .starts_with("yaml."));
    let source = &report["diagnostics"][0]["source"];
    assert_eq!(source["file"], "payments.yaml", "{report}");
    assert!(source["line"].is_number(), "{report}");
    assert!(source["column"].is_number(), "{report}");
}

#[test]
fn payment_check_keeps_companion_paths_as_supplied() {
    let directory = tempfile::tempdir().unwrap();
    let pack = "apiVersion: id.registrystack.org/formats/adapter/payment-provider-pack/v1alpha1\nkind: AdapterPaymentProviderPack\nid: legacy\nversion: '1'\nconnector: mifos-ph-ee-legacy/v1\ncapabilities: [collection]\n";
    let pack_path = directory.path().join("pack.yaml");
    std::fs::write(&pack_path, format!("{pack}unexpected: true\n")).unwrap();
    let fixture = "apiVersion: id.registrystack.org/formats/adapter/payment-provider-fixture/v1alpha1\nkind: AdapterPaymentProviderFixture\ntype: 42\n";
    std::fs::write(directory.path().join("fixture.yaml"), fixture).unwrap();
    let payments = payment_example("payments.example.yaml");
    let check = |additional: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
            .current_dir(directory.path())
            .args(["--format", "json", "payments", "check"])
            .arg(&payments)
            .args(["--provider-pack", "pack.yaml"])
            .args(additional)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stderr.is_empty());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let report = check(&[]);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] != "adapter.posture.payment-simulator")
        .unwrap();
    assert_eq!(diagnostic["code"], "config.unknown-key");
    assert_eq!(diagnostic["artifact"], "AdapterPaymentProviderPack");
    assert_eq!(diagnostic["path"], "/unexpected");
    assert_eq!(
        diagnostic["source"],
        json!({"file": "pack.yaml", "line": 7, "column": 1})
    );

    std::fs::write(&pack_path, pack).unwrap();
    let report = check(&["--fixtures", "fixture.yaml"]);
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] != "adapter.posture.payment-simulator")
        .unwrap();
    assert_eq!(diagnostic["code"], "config.invalid-type");
    assert_eq!(diagnostic["artifact"], "AdapterPaymentProviderFixture");
    assert_eq!(diagnostic["path"], "/type");
    assert_eq!(
        diagnostic["source"],
        json!({"file": "fixture.yaml", "line": 3, "column": 7})
    );
}

#[test]
fn payment_provider_variants_keep_nested_source_positions() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("payments.yaml");
    let example = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/examples/payment-collections/payments.example.yaml"),
    )
    .unwrap();
    let marker = "          tenant: pilot\n";
    let marker_end = example.find(marker).unwrap() + marker.len();
    let line = example[..marker_end].lines().count() as u64 + 1;
    std::fs::write(
        &file,
        example.replacen(
            marker,
            &format!("{marker}          conformanceUnknown: true\n"),
            1,
        ),
    )
    .unwrap();
    let report = payment_check_in(directory.path(), &["payments.yaml"], 1);
    assert_eq!(report["diagnostics"][0]["code"], "config.unknown-key");
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/connections/0/binding/provider/connection/conformanceUnknown"
    );
    assert_eq!(
        report["diagnostics"][0]["source"],
        json!({"file": "payments.yaml", "line": line, "column": 11}),
        "{report}"
    );
}

#[test]
fn payment_check_consumes_the_exact_pinned_provider_pack() {
    let directory = tempfile::tempdir().unwrap();
    let pack_file = directory.path().join("pack.yaml");
    let pack = "apiVersion: id.registrystack.org/formats/adapter/payment-provider-pack/v1alpha1\nkind: AdapterPaymentProviderPack\nid: simulator\nversion: '1'\nconnector: simulator-p2g/v1\ncapabilities: [collection]\n";
    std::fs::write(&pack_file, pack).unwrap();
    let example = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/examples/payment-collections/payments.example.yaml"),
    )
    .unwrap();
    let pin = format!(
        "    binding:\n      providerPack: {{id: simulator, version: '1', digest: {}}}\n",
        registry_platform_config::sha256_uri(pack.as_bytes())
    );
    let file = directory.path().join("payments.yaml");
    std::fs::write(&file, example.replacen("    binding:\n", &pin, 1)).unwrap();

    let check = |pack: &std::path::Path| {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = registry_adapterctl::main_entry_from(
            [
                "adapterctl",
                "--format",
                "json",
                "payments",
                "check",
                "--posture",
                "development",
                file.to_str().unwrap(),
                "--provider-pack",
                pack.to_str().unwrap(),
            ],
            &mut stdout,
            &mut stderr,
        );
        assert!(stderr.is_empty());
        (
            code,
            serde_json::from_slice::<serde_json::Value>(&stdout).unwrap(),
        )
    };
    let (code, report) = check(&pack_file);
    assert_eq!(code, ExitCode::SUCCESS, "{report}");
    std::fs::write(
        &pack_file,
        pack.replace("simulator-p2g/v1", "mifos-ph-ee-legacy/v1"),
    )
    .unwrap();
    let (code, report) = check(&pack_file);
    assert_eq!(code, ExitCode::from(1));
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "adapter.payment.provider-pack-pin"),
        "{report}"
    );
}

#[test]
fn payment_check_and_contract_accept_distinct_active_provider_pins() {
    let directory = tempfile::tempdir().unwrap();
    let (alpha_path, alpha_digest) =
        write_simulator_provider_pack(directory.path(), "provider-alpha");
    let (beta_path, beta_digest) = write_simulator_provider_pack(directory.path(), "provider-beta");
    let file = write_payments(
        directory.path(),
        vec![
            pinned_simulator_collection("alpha-fees", "provider-alpha", &alpha_digest),
            pinned_simulator_collection("beta-fees", "provider-beta", &beta_digest),
        ],
    );

    for command in ["check", "contract"] {
        let (code, report) = run_json(vec![
            "adapterctl".into(),
            "--format".into(),
            "json".into(),
            "payments".into(),
            command.into(),
            "--posture".into(),
            "development".into(),
            file.display().to_string(),
            "--provider-pack".into(),
            alpha_path.display().to_string(),
            "--provider-pack".into(),
            beta_path.display().to_string(),
        ]);
        assert_eq!(code, ExitCode::SUCCESS, "{command}: {report}");
        assert_eq!(
            report["diagnostics"][0]["code"],
            "adapter.posture.payment-simulator"
        );
        if command == "contract" {
            assert!(report["contract"].is_object(), "{report}");
        }
    }
}

#[test]
fn payment_check_fails_closed_for_a_missing_or_mismatched_active_pack() {
    let directory = tempfile::tempdir().unwrap();
    let (alpha_path, alpha_digest) =
        write_simulator_provider_pack(directory.path(), "provider-alpha");
    let (beta_path, beta_digest) = write_simulator_provider_pack(directory.path(), "provider-beta");
    let file = write_payments(
        directory.path(),
        vec![
            pinned_simulator_collection("alpha-fees", "provider-alpha", &alpha_digest),
            pinned_simulator_collection("beta-fees", "provider-beta", &beta_digest),
        ],
    );

    let base = vec![
        "adapterctl".into(),
        "--format".into(),
        "json".into(),
        "payments".into(),
        "check".into(),
        "--posture".into(),
        "development".into(),
        file.display().to_string(),
        "--provider-pack".into(),
        alpha_path.display().to_string(),
    ];
    let (code, report) = run_json(base.clone());
    assert_eq!(code, ExitCode::from(1), "{report}");
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| {
            item["code"] == "adapter.payment.provider-pack-required"
                && item["path"] == "/connections/1/binding/providerPack"
        }));

    std::fs::write(
        &beta_path,
        simulator_provider_pack("provider-beta").replace(
            "capabilities: [collection]",
            "capabilities: [collection]\ntestedVersions: [tampered]",
        ),
    )
    .unwrap();
    let mut mismatched = base;
    mismatched.extend(["--provider-pack".into(), beta_path.display().to_string()]);
    let (code, report) = run_json(mismatched);
    assert_eq!(code, ExitCode::from(1), "{report}");
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| {
            item["code"] == "adapter.payment.provider-pack-pin"
                && item["path"] == "/connections/1/binding/providerPack"
        }));
}

#[test]
fn payment_check_bounds_the_provider_pack_registry() {
    let directory = tempfile::tempdir().unwrap();
    let (pack_path, digest) = write_simulator_provider_pack(directory.path(), "provider-alpha");
    let file = write_payments(
        directory.path(),
        vec![pinned_simulator_collection(
            "alpha-fees",
            "provider-alpha",
            &digest,
        )],
    );
    let mut args = vec![
        "adapterctl".into(),
        "--format".into(),
        "json".into(),
        "payments".into(),
        "check".into(),
        "--posture".into(),
        "development".into(),
        file.display().to_string(),
    ];
    for _ in 0..33 {
        args.extend(["--provider-pack".into(), pack_path.display().to_string()]);
    }

    let (code, report) = run_json(args);
    assert_eq!(code, ExitCode::from(1), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "adapter.payment.provider-pack-limit"),
        "{report}"
    );
}

#[test]
fn payment_check_refuses_a_live_collection_as_simulation_only() {
    let directory = tempfile::tempdir().unwrap();
    let digest = format!("sha256:{}", "a".repeat(64));
    let file = write_payments(
        directory.path(),
        vec![mapped_collection("alpha-fees", "provider-alpha", &digest)],
    );
    let (code, report) = run_json(vec![
        "adapterctl".into(),
        "--format".into(),
        "json".into(),
        "payments".into(),
        "check".into(),
        file.display().to_string(),
    ]);
    assert_eq!(code, ExitCode::from(1), "{report}");
    assert_eq!(
        report["diagnostics"][0]["code"], "adapter.payment.collection-simulation-only",
        "{report}"
    );
}

#[test]
fn payment_check_refuses_ambiguous_multi_pack_fixture_replay() {
    let directory = tempfile::tempdir().unwrap();
    let (alpha_path, alpha_digest) =
        write_simulator_provider_pack(directory.path(), "provider-alpha");
    let (beta_path, beta_digest) = write_simulator_provider_pack(directory.path(), "provider-beta");
    let file = write_payments(
        directory.path(),
        vec![
            pinned_simulator_collection("alpha-fees", "provider-alpha", &alpha_digest),
            pinned_simulator_collection("beta-fees", "provider-beta", &beta_digest),
        ],
    );
    let fixture = directory.path().join("fixture.yaml");
    std::fs::write(&fixture, "not inspected when pack selection is ambiguous\n").unwrap();

    let (code, report) = run_json(vec![
        "adapterctl".into(),
        "--format".into(),
        "json".into(),
        "payments".into(),
        "check".into(),
        "--posture".into(),
        "development".into(),
        file.display().to_string(),
        "--provider-pack".into(),
        alpha_path.display().to_string(),
        "--provider-pack".into(),
        beta_path.display().to_string(),
        "--fixtures".into(),
        fixture.display().to_string(),
    ]);
    assert_eq!(code, ExitCode::from(1), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "adapter.payment.fixture-pack-ambiguous"),
        "{report}"
    );
}

fn collection_example() -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/examples/payment-collections/payments.example.yaml"),
    )
    .unwrap()
}

#[test]
fn payment_check_counts_collection_and_disbursement_connections() {
    let path = payment_example("payments.mifos.example.yaml");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = registry_adapterctl::main_entry_from(
        [
            "adapterctl",
            "--format",
            "json",
            "payments",
            "check",
            path.to_str().unwrap(),
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, ExitCode::from(1));
    let report: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(report["connectionCount"], 2);
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "adapter.payment.provider-pack-required"));
    assert!(stderr.is_empty());
}

#[test]
fn payment_check_skips_an_unpinned_synthetic_connection_when_a_pack_is_supplied() {
    let directory = tempfile::tempdir().unwrap();
    let pack_file = directory.path().join("pack.yaml");
    let pack = "apiVersion: id.registrystack.org/formats/adapter/payment-provider-pack/v1alpha1\nkind: AdapterPaymentProviderPack\nid: simulator\nversion: '1'\nconnector: simulator-p2g/v1\ncapabilities: [collection]\n";
    std::fs::write(&pack_file, pack).unwrap();
    let pinned = collection_example().replacen(
        "    binding:\n",
        &format!(
            "    binding:\n      providerPack: {{id: simulator, version: '1', digest: {}}}\n",
            registry_platform_config::sha256_uri(pack.as_bytes())
        ),
        1,
    );
    let synthetic = collection_example()
        .split_once("connections:\n")
        .unwrap()
        .1
        .replace("licence-fees", "other-fees")
        .replace("licence-issuance", "other-service")
        .replace("coordinator-payments", "other-coordinator");
    let file = directory.path().join("payments.yaml");
    std::fs::write(&file, format!("{pinned}\n{synthetic}")).unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = registry_adapterctl::main_entry_from(
        [
            "adapterctl",
            "--format",
            "json",
            "payments",
            "check",
            "--posture",
            "development",
            file.to_str().unwrap(),
            "--provider-pack",
            pack_file.to_str().unwrap(),
        ],
        &mut stdout,
        &mut stderr,
    );
    let report: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(code, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["connectionCount"], 2);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "adapter.posture.payment-simulator"
    );
    assert!(stderr.is_empty());
}

#[test]
fn payments_check_reports_default_explicit_and_invalid_postures() {
    let directory = tempfile::tempdir().unwrap();
    let file = write_payments(directory.path(), vec![]);
    let base = vec![
        "adapterctl".to_owned(),
        "--format=json".into(),
        "payments".into(),
        "check".into(),
        file.display().to_string(),
    ];
    let (_, report) = run_json(base.clone());
    assert_eq!(
        report["posture"],
        json!({"value": "production", "source": "default"})
    );
    let mut development = base.clone();
    development.extend(["--posture".into(), "development".into()]);
    let (_, report) = run_json(development);
    assert_eq!(
        report["posture"],
        json!({"value": "development", "source": "flag"})
    );
    let mut invalid = base;
    invalid.extend(["--posture".into(), "invalid".into()]);
    let (exit, report) = run_json(invalid);
    assert_eq!(exit, ExitCode::from(2));
    assert_eq!(report["status"], "usage-error");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "platform.posture.invalid-value"
    );
}

#[test]
fn payments_check_refuses_an_otherwise_valid_simulator_by_default() {
    let directory = tempfile::tempdir().unwrap();
    let (pack, digest) = write_simulator_provider_pack(directory.path(), "provider-alpha");
    let file = write_payments(
        directory.path(),
        vec![pinned_simulator_collection(
            "alpha-fees",
            "provider-alpha",
            &digest,
        )],
    );
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .args(["--format=json", "payments", "check"])
        .arg(file)
        .arg("--provider-pack")
        .arg(pack)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(1), "{report}");
    let errors = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["severity"] == "error")
        .collect::<Vec<_>>();
    assert_eq!(errors.len(), 1, "{report}");
    assert_eq!(
        errors[0]["code"], "adapter.posture.payment-simulator",
        "{report}"
    );
}

#[test]
fn payments_check_pack_ignores_posture_environment() {
    let directory = tempfile::tempdir().unwrap();
    let (pack, _) = write_simulator_provider_pack(directory.path(), "provider-alpha");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .args(["--format=json", "payments", "check-pack"])
        .arg(pack)
        .env("REGISTRY_STACK_POSTURE", "invalid")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn payments_check_pack_emits_pack_version_beside_cli_version_without_collision() {
    let directory = tempfile::tempdir().unwrap();
    let (synthetic_pack, synthetic_digest) =
        write_simulator_provider_pack(directory.path(), "provider-alpha");
    let fixture_pack = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/packs/payment-simulator/pack.yaml");
    let fixture_digest =
        registry_platform_config::sha256_uri(&std::fs::read(&fixture_pack).unwrap());

    for (pack, expected_id, expected_digest) in [
        (&synthetic_pack, "provider-alpha", synthetic_digest),
        (&fixture_pack, "payment-simulator", fixture_digest),
    ] {
        let (code, report) = run_json(vec![
            "adapterctl".into(),
            "--format=json".into(),
            "payments".into(),
            "check-pack".into(),
            pack.display().to_string(),
        ]);
        assert_eq!(code, ExitCode::SUCCESS, "check-pack should succeed");
        assert_eq!(report["ok"], true);
        assert_eq!(report["command"], "payments check-pack");
        assert_eq!(report["status"], "complete");
        assert_eq!(
            report["version"],
            registry_platform_buildinfo::DISPLAY_VERSION
        );
        assert_eq!(report["packId"], expected_id);
        assert_eq!(report["packVersion"], "1");
        assert_ne!(
            report["version"], report["packVersion"],
            "CLI version and packVersion must remain distinct"
        );
        assert_eq!(report["capabilities"], json!(["collection"]));
        assert_eq!(report["digest"], expected_digest);
        assert_eq!(report["diagnostics"], json!([]));
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = registry_adapterctl::main_entry_from(
        [
            "adapterctl",
            "payments",
            "check-pack",
            synthetic_pack.to_str().unwrap(),
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(stderr.is_empty(), "human check-pack stderr must be empty");
    let human = String::from_utf8(stdout).unwrap();
    assert!(human.contains("payments check-pack completed."));
    assert!(human.contains("packId: provider-alpha\n"));
    assert!(human.contains("packVersion: 1\n"));
    assert!(
        !human.contains(registry_platform_buildinfo::DISPLAY_VERSION),
        "human output must not inject the JSON envelope CLI version"
    );
}

#[test]
fn payment_check_names_the_identity_each_registry_operation_uses_without_credentials() {
    let directory = tempfile::tempdir().unwrap();
    let split = format!(
        "{}        bindCredential:\n          credentialRef: secret:env/PAYMENT_BINDER_TOKEN\n          credentialIdentity: payment-binder\n        receiptCredential:\n          credentialRef: secret:env/PAYMENT_REPORTER_TOKEN\n          credentialIdentity: payment-reporter\n",
        collection_example()
    );
    let file = directory.path().join("payments.yaml");
    std::fs::write(&file, split).unwrap();
    let report = payment_check_in(
        directory.path(),
        &["--posture", "development", file.to_str().unwrap()],
        0,
    );
    assert_eq!(
        report["registryIdentities"],
        json!([{
            "connection": "licence-fees",
            "read": "payment-adapter",
            "bind": "payment-binder",
            "receipt": "payment-reporter"
        }])
    );
    assert!(!report.to_string().contains("TOKEN"), "{report}");

    let incomplete = format!(
        "{}        bindCredential:\n          credentialIdentity: payment-binder\n",
        collection_example()
    );
    std::fs::write(&file, incomplete).unwrap();
    let report = payment_check_in(
        directory.path(),
        &["--posture", "development", file.to_str().unwrap()],
        1,
    );
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["path"]
                .as_str()
                .unwrap_or_default()
                .starts_with("/connections/0/binding/registry/bindCredential")),
        "{report}"
    );
    assert!(report.get("registryIdentities").is_none());
}

#[test]
fn payment_check_names_the_decision_identity_and_rejects_a_shared_grant() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("payments.yaml");
    let example = collection_example();
    let (base, report) = example.split_once("        # failureReport:").unwrap();
    let configured = format!(
        "{base}        failureReport:{}",
        report.replace("        # ", "        ")
    );
    std::fs::write(&file, &configured).unwrap();
    let args = ["--posture", "development", file.to_str().unwrap()];
    let report = payment_check_in(directory.path(), &args, 0);
    assert_eq!(
        report["registryIdentities"][0]["failure"],
        "payment-decision-reporter"
    );
    assert!(!report.to_string().contains("TOKEN"));

    let shared = configured.replace(
        "credentialIdentity: payment-decision-reporter",
        "credentialIdentity: payment-adapter",
    );
    std::fs::write(&file, shared).unwrap();
    let report = payment_check_in(directory.path(), &args, 1);
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "adapter.payment.failure-report-binding"));
    assert!(report.get("registryIdentities").is_none());
    assert!(!report.to_string().contains("TOKEN"));
}

#[test]
fn payment_check_shows_one_identity_for_every_operation_of_an_unsplit_binding() {
    let report = payment_check_in(
        payment_example("payments.example.yaml").parent().unwrap(),
        &[
            "--posture",
            "development",
            payment_example("payments.example.yaml").to_str().unwrap(),
        ],
        0,
    );
    assert_eq!(
        report["registryIdentities"][0],
        json!({"connection": "licence-fees", "read": "payment-adapter",
            "bind": "payment-adapter", "receipt": "payment-adapter"})
    );
}

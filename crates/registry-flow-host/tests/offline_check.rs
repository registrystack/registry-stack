// SPDX-License-Identifier: Apache-2.0
use std::{path::Path, process::Command};

fn check(file: &Path, code: i32) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_flow-host"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--posture", "development", "--installation"])
        .arg(file)
        .args(["check", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn check_source(source: &str, code: i32) -> serde_json::Value {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().canonicalize().unwrap().join("installation.yaml");
    std::fs::write(&file, source).unwrap();
    let report = check(&file, code);
    dir.close().unwrap();
    report
}

fn invalid(source: &str) -> serde_json::Value {
    check_source(source, 1)["diagnostics"][0].clone()
}

fn with_variant(variant: &str) -> String {
    let example = include_str!("../../../products/flow/examples/installation/installation.yaml");
    let (before, rest) = example.split_once("        variants:").unwrap();
    let (_, after) = rest.split_once("hooks:").unwrap();
    format!("{before}        variants:\n          - {variant}\nhooks:{after}")
}

#[test]
fn each_variant_and_register_must_choose_one_operation() {
    use serde_json::json;
    let source = |variant: serde_json::Value| with_variant(&variant.to_string());
    let digest = format!("sha256:{}", "a".repeat(64));
    let empty = json!({"source":"office","registryRevision":digest});
    let mut read = empty.clone();
    read["read"] = json!({"recordType":"family","route":"families","dataset":"data",
        "recordId":"record","fields":{}});
    let mut both = read.clone();
    both["action"] = json!({"name":"file","definitionRevision":digest,
        "inputs":{},"targets":{},"effects":{}});
    let path = "/providers/receiver/operations/notify/variants/0";
    for (variant, suffix, choice) in [
        (json!({"settings":{}}), "", "register"),
        (
            json!({"settings":{},"register":read,"external":{"allowedPrivateCidrs":[],"maximumResponseBytes":4096}}),
            "",
            "register",
        ),
        (json!({"settings":{},"register":empty}), "/register", "read"),
        (json!({"settings":{},"register":both}), "/register", "read"),
    ] {
        let problem = invalid(&source(variant));
        assert_eq!(problem["code"], "config.invalid-value", "{problem}");
        assert_eq!(problem["path"], format!("{path}{suffix}"));
        assert!(problem["source"]["line"].is_number());
        assert!(problem["message"].as_str().unwrap().contains("exactly one"));
        assert!(problem["suggestedAction"]
            .as_str()
            .unwrap()
            .contains(choice));
    }
    let valid = source(json!({"settings":{},"register":read}));
    assert_eq!(check_source(&valid, 0)["ok"], true);
    let null = invalid(&source(json!({"settings":{},"register":null})));
    assert_eq!(null["code"], "config.null-value");
    assert_eq!(null["path"], format!("{path}/register"));
}

#[test]
fn variant_checks_keep_the_location_of_invalid_members() {
    for (variant, member, code) in [
        (
            concat!(
                "settings: {expiryHours: '24'}\n            delivery: {type: render, ",
                "packageDigest: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa, ",
                "data: {}, unexpected: true}"
            ),
            "delivery/unexpected",
            "config.unknown-key",
        ),
        (
            "settings: {'': '24'}\n            register: {}",
            "settings/",
            "config.invalid-value",
        ),
        (
            "settings: {}\n            human: {answers: {badKey: approved}}",
            "human/answers/badKey",
            "config.unknown-key",
        ),
    ] {
        let source = with_variant(variant);
        let report = check_source(&source, 1);
        let path = format!("/providers/receiver/operations/notify/variants/0/{member}");
        // The read also names the required members a short variant leaves out.
        let problem = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|problem| problem["path"] == path)
            .unwrap_or_else(|| panic!("no problem at {path}: {report}"));
        assert_eq!(problem["code"], code, "{problem}");
        let line = problem["source"]["line"].as_u64().unwrap() as usize;
        assert!(source
            .lines()
            .nth(line - 1)
            .unwrap()
            .contains(member.split('/').next().unwrap()));
    }
}

#[test]
fn closed_maps_refuse_invalid_local_ids_at_the_key() {
    let example = include_str!("../../../products/flow/examples/installation/installation.yaml");
    for (key, pointer) in [
        ("  source:\n", "/providers/badKey"),
        ("      notify:\n", "/providers/receiver/operations/badKey"),
        ("\n  notify:\n", "/hooks/badKey"),
    ] {
        let problem = invalid(&example.replacen(
            key,
            &key.replace("source", "badKey").replace("notify", "badKey"),
            1,
        ));
        assert_eq!(problem["path"], pointer);
        assert_eq!(problem["code"], "config.unknown-key");
        assert!(problem["source"]["line"].is_number());
    }
}

#[test]
fn installation_check_needs_no_runtime_and_rejects_other_documents() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/flow/examples")
        .canonicalize()
        .unwrap();
    for (name, code) in [("installation", 0), ("runtime", 1), ("missing", 3)] {
        let report = check(&root.join(name).join(format!("{name}.yaml")), code);
        assert_eq!(report["ok"], code == 0);
        assert_eq!(report["command"], "check");
        let diagnostics = report["diagnostics"].as_array().unwrap();
        if code != 0 {
            assert!(diagnostics.iter().any(|d| d["severity"] == "error"));
        }
    }
}

#[test]
fn installation_check_accepts_the_published_second_version_only_with_its_declared_envelope() {
    let example = include_str!("../../../products/flow/examples/installation-v2/installation.yaml");
    assert_eq!(check_source(example, 0)["ok"], true);
    let unknown = example.replace("installation/v1alpha2", "installation/v9");
    assert_eq!(invalid(&unknown)["code"], "config.unsupported-api-version");
}

#[test]
#[cfg(unix)]
fn version_selection_keeps_the_trusted_file_and_size_rules() {
    use std::os::unix::fs::symlink;
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().canonicalize().unwrap();
    let file = directory.join("installation.yaml");
    let link = directory.join("link.yaml");
    let example = include_str!("../../../products/flow/examples/installation-v2/installation.yaml");
    std::fs::write(&file, example).unwrap();
    symlink(&file, &link).unwrap();
    let report = check(&link, 1);
    let error = &report["diagnostics"][0];
    assert_eq!(error["code"], "platform.runtime-config.unsafe-file");
    assert_eq!(error["source"]["file"], link.to_str().unwrap());
    std::fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_len(registry_platform_config::DEFAULT_MAX_RUNTIME_CONFIG_BYTES + 1)
        .unwrap();
    assert_eq!(check(&file, 1)["diagnostics"][0]["code"], "yaml.too-large");
}

#[test]
fn missing_variants_identify_the_grant_before_opening_any_provider() {
    let example = include_str!("../../../products/flow/examples/installation-v2/installation.yaml");
    let (prefix, _) = example.split_once("        variants:\n").unwrap();
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().canonicalize().unwrap();
    let installation = directory.join("installation.yaml");
    let service = directory.join("service.yaml");
    let target = directory.join("target.json");
    std::fs::write(&installation, format!("{prefix}hooks: {{}}\n")).unwrap();
    std::fs::write(
        &service,
        concat!(
            "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\n",
            "kind: RStackService\nroles:\n",
            "  hours-reader: {actorKind: service, accessProfiles: {partner: [hours]}}\n",
        ),
    )
    .unwrap();
    let grant = "/providers/directory/operations/hours";
    let offline = check(&installation, 1);
    assert_eq!(offline["diagnostics"].as_array().unwrap().len(), 1);
    let problem = &offline["diagnostics"][0];
    assert_eq!(problem["code"], "config.missing-key");
    assert_eq!(problem["path"], grant);
    let line = problem["source"]["line"].as_u64().unwrap() as usize;
    assert_eq!(prefix.lines().nth(line - 1).unwrap().trim(), "hours:");
    let host = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_flow-host"));
        command
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--posture", "development", "--installation"])
            .arg(&installation);
        command
    };
    let startup = host()
        .arg("--runtime")
        .arg(directory.join("runtime.yaml"))
        .arg("plan")
        .output()
        .unwrap();
    assert_eq!(startup.status.code(), Some(1));
    assert!(startup.stdout.is_empty());
    let refusal: serde_json::Value = serde_json::from_slice(&startup.stderr).unwrap();
    assert_eq!(refusal["code"], "flow.deployment.incompatible");
    let mut expected = problem.clone();
    expected["source"]["file"] = "installation.yaml".into();
    assert_eq!(refusal["diagnostic"], expected);
    assert!(!refusal.to_string().contains(directory.to_str().unwrap()));
    let export = host()
        .args(["catalogue", "--service"])
        .arg(service)
        .arg("--for-check")
        .arg(&target)
        .output()
        .unwrap();
    assert_eq!(export.status.code(), Some(1));
    assert!(export.stdout.is_empty() && !target.exists());
    let refusal: serde_json::Value = serde_json::from_slice(&export.stderr).unwrap();
    assert_eq!(refusal["code"], "flow.target.unsupported");
    assert_eq!(refusal["path"], grant);
    assert_eq!(refusal["source"]["line"], problem["source"]["line"]);
    assert!(!refusal.to_string().contains(directory.to_str().unwrap()));
}

#[test]
fn offline_grants_enforce_the_installed_limits_and_private_ranges() {
    let source = include_str!("../../../products/flow/examples/installation-v2/installation.yaml");
    assert_eq!(check_source(source, 0)["ok"], true);
    let (prefix, rest) = source.split_once("        variants:\n").unwrap();
    let (entry, suffix) = rest.split_once("hooks:").unwrap();
    let path = "/providers/directory/operations/hours/variants";
    for list in [" []\n".to_string(), format!("\n{}", entry.repeat(129))] {
        let report = check_source(&format!("{prefix}        variants:{list}hooks:{suffix}"), 1);
        let problems = report["diagnostics"].as_array().unwrap();
        assert_eq!(problems.iter().filter(|d| d["path"] == path).count(), 1);
        let problem = &problems[0];
        assert_eq!(problem["path"], path, "{problem}");
    }
    let report = check_source(&source.replace("172.29.183.3/32", "172.29.183.3/33"), 1);
    let problems = report["diagnostics"].as_array().unwrap();
    assert_eq!(problems.len(), 1);
    let problem = &problems[0];
    assert_eq!(
        problem["path"],
        format!("{path}/0/external/allowedPrivateCidrs/0")
    );
    assert!(problem["source"]["line"].is_number());
}

#[test]
fn the_removed_capability_key_has_a_specific_correction() {
    let source = include_str!("../../../products/flow/examples/installation/installation.yaml");
    let problem = invalid(&format!("{source}capabilityVersion: 2\n"));
    assert_eq!(problem["code"], "config.removed-key");
    assert_eq!(problem["path"], "/capabilityVersion");
    assert!(problem["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("Remove"));
}

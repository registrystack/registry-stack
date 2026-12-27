// SPDX-License-Identifier: Apache-2.0
use serde_json::Value;
use std::{path::PathBuf, process::Command};

fn private_fixture_directory() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt as _;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)
}

#[test]
fn help_and_version_answer_without_runtime_configuration() {
    for flag in ["--help", "--version"] {
        let result = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{flag}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(result.stderr.is_empty(), "{flag}");
        assert!(!result.stdout.is_empty(), "{flag}");
    }

    let result = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
        .arg("--version")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(result.stdout).unwrap(),
        format!(
            "registry-mcp {}\n",
            registry_platform_buildinfo::DISPLAY_VERSION
        )
    );
}

fn example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/platform/examples/mcp-runtime/runtime.example.yaml")
        .canonicalize()
        .unwrap()
}
fn stage_runtime(path: PathBuf, contents: &[u8]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::write(&path, contents).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

#[test]
fn offline_example_check_does_not_resolve_referenced_credentials() {
    let staff = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/platform/examples/mcp-runtime/casework.example.yaml")
        .canonicalize()
        .unwrap();
    let directory = private_fixture_directory().unwrap();
    for source in [example(), staff] {
        let path = stage_runtime(
            directory.path().join(source.file_name().unwrap()),
            &std::fs::read(&source).unwrap(),
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_registry-mcp"));
        command.env_clear();
        // Cargo supplies native linker paths on platforms with a shared FIPS module.
        for name in [
            "DYLD_LIBRARY_PATH",
            "DYLD_FALLBACK_LIBRARY_PATH",
            "LD_LIBRARY_PATH",
        ] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let result = command
            .args([
                "--runtime-config",
                path.to_str().unwrap(),
                "--posture",
                "development",
                "check",
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            result.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["status"], "complete");
        assert_eq!(report["errors"], 0);
        assert!(result.stderr.is_empty());
    }
}
#[test]
fn legacy_audit_basename_refusals_are_positioned_and_value_free() {
    let template = std::fs::read_to_string(example()).unwrap();
    let directory = private_fixture_directory().unwrap();
    for (basename, reason) in [
        ("legacy audit canary.jsonl", "ASCII letters"),
        ("legacy-audit-canary.seq", "sequence companion"),
    ] {
        let text = template.replace(
            "  destination: stdout",
            &format!("  destination: file\n  path: '/var/lib/{basename}'\n  retentionDays: 90"),
        );
        let path = stage_runtime(directory.path().join("runtime.yaml"), text.as_bytes());
        let report = registry_mcp::config::RuntimeConfig::check(&path, false);
        let finding = report
            .diagnostics()
            .iter()
            .find(|finding| finding.code == "platform.mcp-runtime.audit-invalid")
            .expect("audit refusal");
        assert_eq!(finding.path, "/audit/path");
        assert!(finding.message.contains(reason), "{}", finding.message);
        assert!(finding.suggested_action.contains("Choose"));
        assert!(!report.render_human().contains("canary"));
    }
}

#[test]
fn a_missing_audit_retention_names_the_setting_and_other_refusals_do_not() {
    let template = std::fs::read_to_string(example()).unwrap();
    let directory = private_fixture_directory().unwrap();
    for (audit, pointer, missing_retention) in [
        (
            "  destination: file\n  path: /var/lib/audit.jsonl",
            "/audit",
            true,
        ),
        ("  path: /var/lib/audit.jsonl", "/audit", true),
        (
            "  destination: file\n  path: audit.jsonl\n  retentionDays: 90",
            "/audit/path",
            false,
        ),
        (
            "  destination: stdout\n  retentionDays: 90",
            "/audit/retentionDays",
            false,
        ),
    ] {
        let text = template.replace("  destination: stdout", audit);
        let path = stage_runtime(directory.path().join("runtime.yaml"), text.as_bytes());
        let report = registry_mcp::config::RuntimeConfig::check(&path, false);
        let finding = report
            .diagnostics()
            .iter()
            .find(|finding| finding.code == "platform.mcp-runtime.audit-invalid")
            .expect("audit refusal");
        assert_eq!(finding.path, pointer, "{audit}");
        assert_eq!(
            finding.message.contains("is file or omitted"),
            missing_retention,
            "{audit}: {}",
            finding.message
        );
        assert_eq!(
            finding.suggested_action.contains("Add audit.retentionDays"),
            missing_retention,
            "{audit}: {}",
            finding.suggested_action
        );
    }
}

#[test]
fn unreadable_configuration_is_an_operational_failure_with_exit_three() {
    let directory = private_fixture_directory().unwrap();
    let path = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("missing.yaml");
    let result = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
        .args([
            "--runtime-config",
            path.to_str().unwrap(),
            "check",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "operational-failure");
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|diagnostic| diagnostic["code"] == "platform.runtime-config.unavailable"));
    assert!(result.stderr.is_empty());
}

#[test]
fn missing_staff_authority_is_refused_without_credentials() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/casework-missing-authority.yaml")
        .canonicalize()
        .unwrap();
    let directory = private_fixture_directory().unwrap();
    let path = stage_runtime(
        directory.path().join(path.file_name().unwrap()),
        &std::fs::read(&path).unwrap(),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_registry-mcp"));
    command.env_clear();
    // Only retain Cargo's native linker paths, not credential configuration.
    for name in [
        "DYLD_LIBRARY_PATH",
        "DYLD_FALLBACK_LIBRARY_PATH",
        "LD_LIBRARY_PATH",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let result = command
        .args([
            "--runtime-config",
            path.to_str().unwrap(),
            "check",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stderr.is_empty());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["errors"], 1);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "config.missing-key");
    assert_eq!(diagnostics[0]["path"], "/bindings/0/provider");
}
#[test]
fn human_check_refusals_use_stderr_and_a_headline() {
    let directory = private_fixture_directory().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
        .args([
            "--runtime-config",
            directory.path().join("missing.yaml").to_str().unwrap(),
            "check",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(3));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr)
        .contains("registry-mcp check could not read all of its input."));
}

#[test]
fn offline_check_resolves_a_relative_config_path_without_resolving_secrets() {
    let directory = private_fixture_directory().unwrap();
    stage_runtime(
        directory.path().join("runtime.yaml"),
        &std::fs::read(example()).unwrap(),
    );
    let result = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
        .current_dir(directory.path())
        .args([
            "--runtime-config",
            "runtime.yaml",
            "--posture",
            "development",
            "check",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["ok"],
        true
    );
    assert!(result.stderr.is_empty());
}

/// Run `registry-mcp check --format json` on `file` with `flags` and no
/// posture from the environment.
fn check_json(file: &std::path::Path, flags: &[&str]) -> (Option<i32>, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--runtime-config")
        .arg(file)
        .args(["check", "--format", "json"])
        .args(flags)
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {output:?}"));
    (output.status.code(), report)
}

#[test]
fn the_shipped_example_passes_a_production_check() {
    let directory = private_fixture_directory().unwrap();
    let path = stage_runtime(
        directory.path().join("runtime.example.yaml"),
        &std::fs::read(example()).unwrap(),
    );
    let (exit, report) = check_json(&path, &["--production"]);
    assert_eq!(exit, Some(0), "{report}");
    assert_eq!(report["status"], "complete", "{report}");
    assert_eq!(report["diagnostics"], serde_json::json!([]), "{report}");
}

#[test]
fn check_reports_the_explicit_production_settings_the_file_states() {
    let directory = private_fixture_directory().unwrap();
    let plain = std::fs::read_to_string(example()).unwrap();
    let path = stage_runtime(directory.path().join("plain.yaml"), plain.as_bytes());
    let (exit, report) = check_json(&path, &[]);
    assert_eq!(exit, Some(0), "{report}");
    assert_eq!(report["explicitProductionSettings"], serde_json::json!([]));

    let stated = plain.replace(
        "secretProviders:\n  environment: {}\n",
        "secretProviders:\n  environment: {}\n  file:\n    root: /run/registry-mcp/secrets\n    mountPolicy: compose-native\n",
    );
    assert_ne!(stated, plain, "the member is written");
    let path = stage_runtime(directory.path().join("stated.yaml"), stated.as_bytes());
    let (exit, report) = check_json(&path, &[]);
    assert_eq!(exit, Some(0), "{report}");
    let settings = report["explicitProductionSettings"].as_array().unwrap();
    assert!(
        settings.iter().any(|setting| setting["code"]
            == "platform.posture.compose-native-secret-mount"
            && setting["pointer"] == "/secretProviders/file/mountPolicy"),
        "{report}"
    );
}

#[test]
fn the_shipped_example_separates_the_public_resource_from_the_listener() {
    use registry_mcp::config::{ProviderConfig, RuntimeConfig};

    let directory = private_fixture_directory().unwrap();
    let path = stage_runtime(
        directory.path().join("runtime.yaml"),
        &std::fs::read(example()).unwrap(),
    );
    let config = RuntimeConfig::load(&path).expect("the shipped runtime loads offline");
    let issuer = &config
        .resource_server
        .issuers
        .iter()
        .next()
        .expect("the shipped example configures an issuer")
        .1
        .core
        .provider
        .issuer;
    let resource = config.resource_server.resource_url(None).unwrap().to_url();
    let ProviderConfig::Breg { exchange, .. } = &config.bindings[0].provider else {
        panic!("the shipped example binds BReg");
    };
    assert_eq!(exchange.assertion_audience.as_str(), issuer.as_str());
    assert_eq!(
        exchange.token_endpoint.to_url().origin(),
        issuer.to_url().origin()
    );
    assert_ne!(
        resource.host_str().unwrap(),
        config.listener.bind.ip().to_string()
    );
}

#[test]
fn check_requires_development_for_the_http_resource_and_reports_flag_conflicts() {
    // The shipped example publishes https URLs, so the check runs on a copy
    // that publishes a plain http resource.
    let shipped = std::fs::read_to_string(example()).unwrap();
    let copy: String = shipped
        .lines()
        .map(|line| {
            if line.trim_start().starts_with("resource: https://") {
                "  resource: http://127.0.0.1:8110/mcp".to_owned()
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert_ne!(copy.trim_end(), shipped.trim_end());
    let directory = private_fixture_directory().unwrap();
    let file = stage_runtime(directory.path().join("runtime.yaml"), copy.as_bytes());
    for (flags, exit, status, code) in [
        (
            vec![],
            1,
            "domain-refusal",
            "platform.posture.mcp-http-resource",
        ),
        (
            vec!["--production"],
            1,
            "domain-refusal",
            "platform.posture.mcp-http-resource",
        ),
        (
            vec!["--posture", "development"],
            0,
            "complete",
            "platform.posture.mcp-http-resource",
        ),
        (
            vec!["--production", "--posture", "development"],
            2,
            "usage-error",
            "platform.posture.conflict",
        ),
        (
            vec!["--posture", "Production"],
            2,
            "usage-error",
            "platform.posture.invalid-value",
        ),
    ] {
        let (code_of_exit, report) = check_json(&file, &flags);
        assert_eq!(code_of_exit, Some(exit), "{flags:?}: {report}");
        assert_eq!(report["status"], status);
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(diagnostic["code"], code);
        if exit == 1 {
            let action = diagnostic["suggestedAction"].as_str().unwrap();
            assert!(action.contains("rstack dev"));
            assert!(action.contains("--posture development"));
            assert!(action.contains("REGISTRY_STACK_POSTURE=development"));
        }
    }
}

#[test]
#[cfg(unix)]
fn runtime_file_ownership_follows_declared_posture() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let parent = private_fixture_directory().unwrap();
    let root = parent.path().canonicalize().unwrap();
    let path = root.join("runtime's config.yaml");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        &path,
        include_bytes!("../../../products/platform/examples/mcp-runtime/runtime.example.yaml"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
    let check = |path: &std::path::Path, posture: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
            .arg("--runtime-config")
            .arg(path)
            .args(posture)
            .arg("check")
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap()
    };
    let quoted = path.display().to_string().replace('\'', "'\\''");
    for flags in [&[][..], &["--posture", "production"][..]] {
        let output = check(&path, flags);
        let report = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(
            report.contains("platform.runtime-config.unsafe-file"),
            "{report}"
        );
        assert!(report.contains(&path.display().to_string()), "{report}");
        assert!(
            report.contains(&format!("chmod g-w -- '{quoted}'")),
            "{report}"
        );
    }
    let output = check(&path, &["--posture", "development"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let alias = root.join("alias.yaml");
    symlink(&path, &alias).unwrap();
    let output = check(&alias, &["--posture", "production"]);
    let report = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(
        report.contains("platform.runtime-config.unsafe-file"),
        "{report}"
    );
    assert!(report.contains(&alias.display().to_string()), "{report}");
}

#[test]
fn repeated_posture_flags_are_refused_before_loading_configuration() {
    for args in [
        &[
            "--posture",
            "production",
            "serve",
            "--posture",
            "development",
        ][..],
        &["--posture=production", "serve", "--posture=development"],
        &["--posture=production", "serve", "--posture=production"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
            .args(["--runtime-config", "/nonexistent/runtime.yaml"])
            .args(args)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(
            stderr.contains("platform.posture.conflict"),
            "{args:?}: {stderr}"
        );
    }
}

#[cfg(unix)]
#[test]
fn check_preserves_relative_paths_and_refuses_ambiguous_components() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let runtime = root.path().join("runtime.yaml");
    std::fs::copy(example(), &runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(root.path(), root.path().join("link")).unwrap();

    let check = |path: &str| {
        Command::new(env!("CARGO_BIN_EXE_registry-mcp"))
            .current_dir(root.path())
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--runtime-config", path, "check", "--format", "json"])
            .output()
            .unwrap()
    };
    assert!(check("runtime.yaml").status.success());
    for (path, code) in [
        ("./runtime.yaml", "platform.runtime-config.path"),
        ("link/../runtime.yaml", "platform.runtime-config.path"),
        ("link/runtime.yaml", "platform.runtime-config.unsafe-file"),
        ("missing.yaml", "platform.runtime-config.unavailable"),
    ] {
        let output = check(path);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            output.status.code(),
            Some(if path == "missing.yaml" { 3 } else { 1 }),
            "{report}"
        );
        assert_eq!(report["diagnostics"][0]["code"], code, "{report}");
        assert_eq!(report["diagnostics"][0]["source"]["file"], path, "{report}");
    }
}

// SPDX-License-Identifier: Apache-2.0
use std::process::Command;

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
        let output = Command::new(env!("CARGO_BIN_EXE_confirmation"))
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

#[test]
fn a_single_posture_flag_parses_on_either_side_of_serve() {
    for args in [
        ["--posture", "development", "serve"],
        ["serve", "--posture", "development"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_confirmation"))
            .args(["--runtime-config", "/nonexistent/runtime.yaml"])
            .args(args)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("runtime"), "{args:?}: {stderr}");
    }
}

#[test]
#[cfg(unix)]
fn runtime_file_ownership_follows_declared_posture() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let parent = tempfile::tempdir().unwrap();
    let root = parent.path().canonicalize().unwrap();
    let path = root.join("runtime's config.yaml");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        &path,
        include_bytes!("../../../products/breg/examples/confirmation-runtime/runtime.yaml"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
    let check = |path: &std::path::Path, posture: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_confirmation"))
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

#[cfg(unix)]
#[test]
fn check_preserves_relative_paths_and_refuses_ambiguous_components() {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let runtime = root.path().join("runtime.yaml");
    std::fs::copy(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../products/breg/examples/confirmation-runtime/runtime.yaml"
        ),
        &runtime,
    )
    .unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(root.path(), root.path().join("link")).unwrap();

    let check = |path: &str| {
        Command::new(env!("CARGO_BIN_EXE_confirmation"))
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

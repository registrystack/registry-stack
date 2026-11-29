// SPDX-License-Identifier: Apache-2.0

use clap::Parser;
use registry_adapter_job::cli::Cli;
#[cfg(all(feature = "direct-breg", feature = "signed-coordinator-event"))]
use std::path::PathBuf;
#[cfg(all(feature = "direct-breg", feature = "signed-coordinator-event"))]
use std::process::Command;

#[test]
fn dry_run_loop_is_rejected_before_opening_the_store() {
    let error = Cli::try_parse_from([
        "adapter-job",
        "pass",
        "job.yaml",
        "--pack",
        "pack.yaml",
        "--runtime",
        "runtime.yaml",
        "--loop",
        "--dry-run",
    ])
    .err()
    .expect("a preview cannot advance the persistent loop schedule");
    assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
}

#[test]
fn pass_and_rescan_accept_explicit_workspace_artifacts() {
    for command in ["pass", "rescan"] {
        Cli::try_parse_from([
            "adapter-job",
            command,
            "job.yaml",
            "--pack",
            "pack.yaml",
            "--runtime",
            "runtime.yaml",
            "--profile",
            "profile.yaml",
            "--project",
            "project.yaml",
            "--dry-run",
        ])
        .unwrap_or_else(|error| panic!("{command} must accept separate artifacts: {error}"));
    }
}

#[test]
#[cfg(all(feature = "direct-breg", feature = "signed-coordinator-event"))]
fn check_compiles_the_maintained_job_examples_with_explicit_artifacts() {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    for source in ["kobotoolbox", "odk-central"] {
        let example = root.join(format!("products/adapter/examples/{source}-job"));
        let runtime = directory.path().join("runtime.yaml");
        std::fs::copy(example.join("job-runtime.example.yaml"), &runtime).unwrap();
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_adapter-job"))
            .current_dir(directory.path())
            .env("KOBO_TOKEN", "canary-token")
            .env("ODK_EMAIL", "canary@example.invalid")
            .env("ODK_PASSWORD", "canary-password")
            .arg("check")
            .arg(example.join("job.yaml"))
            .arg("--pack")
            .arg(root.join(format!("products/adapter/packs/{source}/pack.yaml")))
            .arg("--runtime")
            .arg("runtime.yaml")
            .arg("--profile")
            .arg(example.join("profile.yaml"))
            .arg("--project")
            .arg(example.join("project.yaml"))
            .output()
            .expect("run adapter-job check");
        assert!(
            output.status.success(),
            "{source} check failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("the check report is JSON");
        assert_eq!(report["ok"], true);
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
    std::fs::write(&runtime, "{}").unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    symlink(root.path(), root.path().join("link")).unwrap();

    for (path, code) in [
        ("./runtime.yaml", "platform.runtime-config.path"),
        ("link/../runtime.yaml", "platform.runtime-config.path"),
        ("link/runtime.yaml", "platform.runtime-config.unsafe-file"),
        ("missing.yaml", "platform.runtime-config.unavailable"),
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapter-job"))
            .current_dir(root.path())
            .env_remove("REGISTRY_STACK_POSTURE")
            .args([
                "check",
                "job.yaml",
                "--pack",
                "pack.yaml",
                "--runtime",
                path,
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        assert!(stderr.contains(code), "{stderr}");
        assert!(stderr.contains(&format!(" {path}\n")), "{stderr}");
        assert!(
            !stderr.contains(&root.path().join(path).display().to_string()),
            "{stderr}"
        );
    }
}

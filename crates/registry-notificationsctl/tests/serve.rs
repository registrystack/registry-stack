// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Write an executable script through a child process. A concurrent test's
/// fork then never inherits a descriptor that is open for writing on it, which
/// would refuse its start with "Text file busy".
fn write_executable(path: &Path, script: &str) {
    use std::io::Write as _;
    let mut writer = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 700 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
}

fn runtime(path: &Path, name: &str, exit: u8) -> PathBuf {
    let binary = path.join(name);
    write_executable(
        &binary,
        &format!(
            "#!/usr/bin/env bash\nset -euo pipefail\nprintf 'runtime-stdout\\n'\nprintf 'runtime-stderr\\n' >&2\nprintf '%s\\n' \"$$\" \"$@\" > \"$RUNTIME_CAPTURE\"\nif [[ -n \"${{RUNTIME_LEASE_FD:-}}\" ]]; then printf 'lease-inherited\\n' >&\"$RUNTIME_LEASE_FD\"; fi\nexit {exit}\n"
        ),
    );
    binary
}

fn run(binary: &Path, capture: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_notificationsctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(arguments)
        .env("NOTIFICATIONS_BIN", binary)
        .env("RUNTIME_CAPTURE", capture)
        .env_remove("RSTACK_GENERATION_DIR")
        .output()
        .expect("notificationsctl starts")
}

#[test]
fn unmanaged_serve_preserves_runtime_arguments_streams_process_status_and_lease() {
    let temp = tempfile::tempdir().unwrap();
    let binary = runtime(temp.path(), "notifications", 17);
    let capture = temp.path().join("capture");
    let lease = temp.path().join("lease");
    let mut launcher = Command::new("/bin/bash");
    launcher
        .args([
            "-c",
            "exec 9>\"$RUNTIME_LEASE_CAPTURE\"; export RUNTIME_LEASE_FD=9; export DYLD_FALLBACK_LIBRARY_PATH=\"${RESTORE_DYLD_FALLBACK_LIBRARY_PATH:-}\"; export DYLD_LIBRARY_PATH=\"${RESTORE_DYLD_LIBRARY_PATH:-}\"; export LD_LIBRARY_PATH=\"${RESTORE_LD_LIBRARY_PATH:-}\"; exec \"$CTL_BIN\" \"$@\"",
            "notificationsctl-launcher",
            "serve",
            "--runtime-config",
            "/tmp/runtime.yaml",
        ])
        .env("CTL_BIN", env!("CARGO_BIN_EXE_notificationsctl"))
        .env("NOTIFICATIONS_BIN", &binary)
        .env("RUNTIME_CAPTURE", &capture)
        .env("RUNTIME_LEASE_CAPTURE", &lease)
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("RSTACK_GENERATION_DIR")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (source, backup) in [
        (
            "DYLD_FALLBACK_LIBRARY_PATH",
            "RESTORE_DYLD_FALLBACK_LIBRARY_PATH",
        ),
        ("DYLD_LIBRARY_PATH", "RESTORE_DYLD_LIBRARY_PATH"),
        ("LD_LIBRARY_PATH", "RESTORE_LD_LIBRARY_PATH"),
    ] {
        if let Some(value) = std::env::var_os(source) {
            launcher.env(backup, value);
        }
    }
    let child = launcher.spawn().expect("notificationsctl starts");
    let expected_pid = child.id().to_string();
    let output = child.wait_with_output().unwrap();

    assert_eq!(
        output.status.code(),
        Some(17),
        "status={:?}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"runtime-stdout\n");
    assert_eq!(output.stderr, b"runtime-stderr\n");
    assert_eq!(fs::read_to_string(lease).unwrap(), "lease-inherited\n");
    assert_eq!(
        fs::read_to_string(capture).unwrap(),
        format!(
            "{expected_pid}\n--runtime-config\n/tmp/runtime.yaml\n--posture\nproduction\nserve\n"
        )
    );
}

#[test]
fn unmanaged_serve_falls_back_to_path_without_a_binary_override() {
    let temp = tempfile::tempdir().unwrap();
    runtime(temp.path(), "notifications", 21);
    let capture = temp.path().join("capture");
    let path = std::env::join_paths(std::iter::once(temp.path().to_owned()).chain(
        std::env::split_paths(&std::env::var_os("PATH").expect("PATH is set")),
    ))
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_notificationsctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["serve", "--runtime-config", "/tmp/path.yaml"])
        .env("PATH", path)
        .env("RUNTIME_CAPTURE", &capture)
        .env_remove("NOTIFICATIONS_BIN")
        .env_remove("RSTACK_GENERATION_DIR")
        .output()
        .expect("notificationsctl starts");

    assert_eq!(output.status.code(), Some(21));
    assert_eq!(
        fs::read_to_string(capture)
            .unwrap()
            .lines()
            .skip(1)
            .collect::<Vec<_>>(),
        [
            "--runtime-config",
            "/tmp/path.yaml",
            "--posture",
            "production",
            "serve"
        ]
    );
}

#[test]
fn managed_serve_uses_the_selected_generation_instead_of_path() {
    let temp = tempfile::tempdir().unwrap();
    let generation = temp.path().join("generation");
    let selected_directory = generation.join("components/notifications/notifications");
    fs::create_dir_all(&selected_directory).unwrap();
    let selected = runtime(&selected_directory, "notifications", 19);
    let poisoned_directory = temp.path().join("poisoned");
    fs::create_dir(&poisoned_directory).unwrap();
    runtime(&poisoned_directory, "notifications", 97);
    let capture = temp.path().join("capture");
    let poisoned_path = std::env::join_paths(std::iter::once(poisoned_directory).chain(
        std::env::split_paths(&std::env::var_os("PATH").expect("PATH is set")),
    ))
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_notificationsctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["serve", "--runtime-config", "/tmp/managed.yaml"])
        .env("PATH", poisoned_path)
        .env("RUNTIME_CAPTURE", &capture)
        .env("RSTACK_GENERATION_DIR", &generation)
        .env("RSTACK_NOTIFICATIONS_BIN", &selected)
        .env("RSTACK_RELEASE_TAG", "v-test")
        .env_remove("NOTIFICATIONS_BIN")
        .output()
        .expect("notificationsctl starts");

    assert_eq!(output.status.code(), Some(19));
    assert_eq!(
        fs::read_to_string(capture)
            .unwrap()
            .lines()
            .skip(1)
            .collect::<Vec<_>>(),
        [
            "--runtime-config",
            "/tmp/managed.yaml",
            "--posture",
            "production",
            "serve"
        ]
    );
}

#[test]
fn serve_rejects_json_report_format_before_starting_the_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let binary = runtime(temp.path(), "notifications", 0);
    let capture = temp.path().join("capture");
    let output = run(
        &binary,
        &capture,
        &[
            "--format",
            "json",
            "serve",
            "--runtime-config",
            "/tmp/runtime.yaml",
        ],
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["command"], "usage");
    assert!(!capture.exists(), "the runtime must not start");
}

#[test]
fn serve_rejects_explicit_human_report_format_before_starting_the_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let binary = runtime(temp.path(), "notifications", 0);
    let capture = temp.path().join("capture");
    let output = run(
        &binary,
        &capture,
        &[
            "serve",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--format",
            "human",
        ],
    );

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("--format does not apply"));
    assert!(!capture.exists(), "the runtime must not start");
}

#[test]
fn unmanaged_serve_forwards_explicit_development_posture() {
    let temp = tempfile::tempdir().unwrap();
    let binary = runtime(temp.path(), "notifications", 0);
    let capture = temp.path().join("capture");
    let output = run(
        &binary,
        &capture,
        &[
            "serve",
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--posture",
            "development",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let captured = fs::read_to_string(capture).unwrap();
    assert_eq!(
        captured.lines().skip(1).collect::<Vec<_>>(),
        [
            "--runtime-config",
            "/tmp/runtime.yaml",
            "--posture",
            "development",
            "serve"
        ]
    );
}

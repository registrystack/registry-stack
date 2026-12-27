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
            "#!/usr/bin/env bash\nset -euo pipefail\nprintf 'runtime-stdout\\n'\nprintf 'runtime-stderr\\n' >&2\nprintf '%s\\n' \"$$\" \"$@\" > \"$RUNTIME_CAPTURE\"\nexit {exit}\n"
        ),
    );
    binary
}

fn run(binary: &Path, capture: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_caseworkctl"))
        .args(arguments)
        .env("CASEWORK_BIN", binary)
        .env("RUNTIME_CAPTURE", capture)
        .env_remove("RSTACK_GENERATION_DIR")
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .expect("caseworkctl starts")
}

#[test]
fn unmanaged_serve_preserves_runtime_arguments_streams_process_and_exit() {
    let temp = tempfile::tempdir().unwrap();
    let binary = runtime(temp.path(), "casework", 17);
    let capture = temp.path().join("capture");
    let child = Command::new(env!("CARGO_BIN_EXE_caseworkctl"))
        .args(["serve", "--runtime-config", "/tmp/runtime.yaml"])
        .env("CASEWORK_BIN", &binary)
        .env("RUNTIME_CAPTURE", &capture)
        .env_remove("RSTACK_GENERATION_DIR")
        .env_remove("REGISTRY_STACK_POSTURE")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("caseworkctl starts");
    let expected_pid = child.id().to_string();
    let output = child.wait_with_output().unwrap();

    assert_eq!(output.status.code(), Some(17));
    assert_eq!(output.stdout, b"runtime-stdout\n");
    assert_eq!(output.stderr, b"runtime-stderr\n");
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
    runtime(temp.path(), "casework", 21);
    let capture = temp.path().join("capture");
    let path = std::env::join_paths(std::iter::once(temp.path().to_owned()).chain(
        std::env::split_paths(&std::env::var_os("PATH").expect("PATH is set")),
    ))
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_caseworkctl"))
        .args(["serve", "--runtime-config", "/tmp/path.yaml"])
        .env("PATH", path)
        .env("RUNTIME_CAPTURE", &capture)
        .env_remove("CASEWORK_BIN")
        .env_remove("RSTACK_GENERATION_DIR")
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .expect("caseworkctl starts");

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
    let selected_directory = generation.join("components/casework/casework");
    fs::create_dir_all(&selected_directory).unwrap();
    let selected = runtime(&selected_directory, "casework", 19);
    let poisoned_directory = temp.path().join("poisoned");
    fs::create_dir(&poisoned_directory).unwrap();
    let poisoned = runtime(&poisoned_directory, "casework", 97);
    let capture = temp.path().join("capture");
    let poisoned_path = std::env::join_paths(std::iter::once(poisoned_directory.clone()).chain(
        std::env::split_paths(&std::env::var_os("PATH").expect("PATH is set")),
    ))
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_caseworkctl"))
        .args(["serve", "--runtime-config", "/tmp/managed.yaml"])
        .env("PATH", poisoned_path)
        .env("RUNTIME_CAPTURE", &capture)
        .env_remove("REGISTRY_STACK_POSTURE")
        .env("RSTACK_GENERATION_DIR", &generation)
        .env("RSTACK_CASEWORK_BIN", &selected)
        .env("RSTACK_RELEASE_TAG", "v-test")
        .env_remove("CASEWORK_BIN")
        .output()
        .expect("caseworkctl starts");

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
    assert_ne!(selected, poisoned);
}

#[test]
fn serve_rejects_json_report_format_before_starting_the_runtime() {
    let temp = tempfile::tempdir().unwrap();
    let binary = runtime(temp.path(), "casework", 0);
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
fn serve_forwards_explicit_and_environment_posture() {
    let temp = tempfile::tempdir().unwrap();
    let binary = runtime(temp.path(), "casework", 0);
    let capture = temp.path().join("capture");
    for from_environment in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_caseworkctl"));
        command
            .args(["serve", "--runtime-config", "/tmp/runtime.yaml"])
            .env("CASEWORK_BIN", &binary)
            .env("RUNTIME_CAPTURE", &capture)
            .env_remove("RSTACK_GENERATION_DIR")
            .env_remove("REGISTRY_STACK_POSTURE");
        if from_environment {
            command.env("REGISTRY_STACK_POSTURE", "development");
        } else {
            command.args(["--posture", "development"]);
        }
        let output = command.output().unwrap();
        assert!(output.status.success());
        assert!(fs::read_to_string(&capture)
            .unwrap()
            .ends_with("--posture\ndevelopment\nserve\n"));
    }
}

// SPDX-License-Identifier: Apache-2.0

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn provision(root: &Path) -> Command {
    let host = root.join("bregctl");
    fs::write(
        &host,
        r#"#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$@" > argv
cat
printf 'host diagnostic\n' >&2
exit "$TEST_HOST_EXIT"
"#,
    )
    .unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();

    // Only the host may resolve the missing paths and unset variable.
    let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
    command
        .current_dir(root)
        .arg("--install-root")
        .arg(root.join("no-installation"))
        .args([
            "service",
            "provision",
            "--manifest",
            "export bundle/manifest.json",
        ])
        .env("RSTACK_BREGCTL_BIN", host)
        .env_remove("TEST_PROVISION_ADMIN_URL")
        .env("TEST_HOST_EXIT", "0");
    command
}

#[test]
fn service_provision_help_explains_modes_exit_codes_and_kubernetes_job() {
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["service", "provision", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
    for phrase in [
        "Connect with --admin-url-file or --admin-url-env",
        "--print-sql to print SQL without connecting",
        "--store Provision the service store's database",
        "Kubernetes provisioning Job runs the same provisioner",
        "0 for success, including warnings",
        "1 for refusal",
        "2 for usage errors",
        "3 for operational failures",
    ] {
        assert!(help.contains(phrase), "missing {phrase:?} in {help}");
    }
}

#[test]
fn service_provision_runs_the_host_entry_and_returns_its_exit_code() {
    let cases: &[(i32, &[&str])] = &[
        (
            3,
            &[
                "--provided",
                "ledger",
                "--provided",
                "archive",
                "--admin-url-file",
                "admin files/database-url",
                "--ca-file",
                "trust roots/ca.pem",
                "--credential-directory",
                "connection files",
                "--format",
                "human",
            ],
        ),
        (
            1,
            &[
                "--admin-url-env",
                "TEST_PROVISION_ADMIN_URL",
                "--format",
                "json",
            ],
        ),
        (
            0,
            &["--provided", "ledger", "--print-sql", "--format", "json"],
        ),
        (
            0,
            &[
                "--provided",
                "store",
                "--store",
                "--admin-url-file",
                "admin files/database-url",
                "--credential-directory",
                "connection files",
            ],
        ),
        (
            2,
            &[
                "--provided",
                "ledger",
                "--print-sql",
                "--credential-directory",
                "connection files",
                "--format",
                "human",
            ],
        ),
    ];
    for &(code, args) in cases {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let input = root.join("stdin");
        fs::write(&input, b"host input\n").unwrap();
        let output = provision(root)
            .args(args)
            .stdin(fs::File::open(input).unwrap())
            .env("TEST_HOST_EXIT", code.to_string())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        assert_eq!(output.stdout, b"host input\n");
        assert_eq!(output.stderr, b"host diagnostic\n");
        let argv = fs::read_to_string(root.join("argv")).unwrap();
        let mut expected = vec![
            "rstack-dev",
            "hosted-service-provision",
            "--manifest",
            "export bundle/manifest.json",
        ];
        expected.extend_from_slice(args);
        assert_eq!(argv.lines().collect::<Vec<_>>(), expected);
        assert!(!root.join("connection files").exists());
    }
}

#[test]
fn service_provision_needs_exactly_one_of_admin_url_file_admin_url_env_print_sql() {
    let file: &[&str] = &["--admin-url-file", "admin-url"];
    let env: &[&str] = &["--admin-url-env", "TEST_PROVISION_ADMIN_URL"];
    let print: &[&str] = &["--print-sql"];
    for modes in [
        vec![],
        vec![file, env],
        vec![file, print],
        vec![env, print],
        vec![file, env, print],
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let output = provision(scratch.path())
            .args(modes.concat())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{modes:?}: {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(!scratch.path().join("argv").exists(), "{modes:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        for mode in [file, env, print] {
            if modes.is_empty() || modes.contains(&mode) {
                assert!(error.contains(mode[0]), "{modes:?}: {error}");
            }
        }
    }
}

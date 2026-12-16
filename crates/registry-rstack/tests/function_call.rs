// SPDX-License-Identifier: Apache-2.0

use std::process::Command;
use std::{fs, os::unix::fs::PermissionsExt};

fn assert_answer_guidance(help: &str) {
    assert!(help.contains("prints only unencoded answers up to 4 MiB"));
    assert!(help.contains("For encoded answers, it exits with code 3 and writes nothing to stdout"));
    assert!(help.contains("call the machine route directly with an HTTP client"));
}

#[test]
fn function_call_reference_explains_answer_limits() {
    let mut command = registry_rstack::command();
    command.build();
    let call = command
        .find_subcommand("function")
        .and_then(|function| function.find_subcommand("call"))
        .expect("rstack function call");
    let description = call.get_long_about().expect("function call description");
    assert_answer_guidance(&description.to_string());
}

#[test]
fn help_explains_answer_limits_and_how_redirect_locations_are_printed() {
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["function", "call", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert_answer_guidance(&help);
    assert!(
        help.contains("Redirect locations show only the HTTP(S) origin (scheme, host, and port)."),
        "{help}"
    );
}

#[test]
fn missing_caller_file_names_the_flag_and_environment_variable() {
    let scratch = tempfile::tempdir().unwrap();
    let host = scratch.path().join("bregctl");
    fs::write(
        &host,
        "#!/usr/bin/env bash\nprintf 'error: unrecognized subcommand\\n' >&2\nexit 2\n",
    )
    .unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .arg("--install-root")
        .arg(scratch.path().join("no-installation"))
        .args(["function", "call", "draft-notice"])
        .env("RSTACK_BREGCTL_BIN", host)
        .env("RSTACK_DEV_STATE_DIR", scratch.path().join("no-preview"))
        .env_remove("RSTACK_FUNCTION_CALLER")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("--caller"), "{error}");
    assert!(error.contains("RSTACK_FUNCTION_CALLER"), "{error}");
}

#[test]
fn callerless_function_keeps_installation_resolution_errors() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("not-a-directory");
    fs::write(&root, "not a directory").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .arg("--install-root")
        .arg(root)
        .args(["function", "call", "draft-notice"])
        .env_remove("RSTACK_FUNCTION_CALLER")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let diagnostic = String::from_utf8(output.stderr).unwrap();
    assert!(diagnostic.contains("must be a directory"), "{diagnostic}");
    assert!(
        !diagnostic.contains("RSTACK_FUNCTION_CALLER"),
        "{diagnostic}"
    );
}

#[test]
fn callerless_function_keeps_invalid_dev_state_errors() {
    let scratch = tempfile::tempdir().unwrap();
    let host = scratch.path().join("bregctl");
    // When a matching development host is available the public launcher must
    // preserve the host diagnostic and its operational exit.
    fs::write(
        &host,
        "#!/usr/bin/env bash\nprintf 'cannot inspect development state: expected an absolute path\\n' >&2\nexit 3\n",
    )
    .unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .arg("--install-root")
        .arg(scratch.path().join("no-installation"))
        .args(["function", "call", "draft-notice"])
        .env("RSTACK_BREGCTL_BIN", &host)
        .env_remove("RSTACK_FUNCTION_CALLER")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        output.stderr,
        b"cannot inspect development state: expected an absolute path\n"
    );
}

#[test]
fn callerless_requests_allow_the_host_to_find_a_preview_and_forward_the_role() {
    let scratch = tempfile::tempdir().unwrap();
    let host = scratch.path().join("bregctl");
    fs::write(
        &host,
        r#"#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == rstack-dev && "$2" == hosted-function-call ]]
if [[ "$3" == --as ]]; then
    [[ "$4" == scheduler ]]
    shift 2
fi
[[ "$3" == --method && "$4" == POST && "$5" == -- && "$6" == draft-notice ]]
printf '%s' '{"answer":"preview"}'
"#,
    )
    .unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    for args in [vec![], vec!["--as", "scheduler"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
            .arg("--install-root")
            .arg(scratch.path().join("no-installation"))
            .args(["function", "call", "draft-notice"])
            .args(args)
            .env_remove("RSTACK_FUNCTION_CALLER")
            .env("RSTACK_BREGCTL_BIN", &host)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert_eq!(output.stdout, br#"{"answer":"preview"}"#);
    }
}

#[test]
fn launcher_forwards_the_function_request_and_preserves_the_host_exit() {
    let scratch = tempfile::tempdir().unwrap();
    let host = scratch.path().join("bregctl");
    fs::write(
        &host,
        r#"#!/usr/bin/env bash
set -euo pipefail
[[ "$#" == 14 ]]
[[ "$1" == rstack-dev && "$2" == hosted-function-call ]]
[[ "$3" == --caller && "$4" == selected.yaml ]]
[[ "$5" == --method && "$6" == PATCH ]]
[[ "$7" == --path && "$8" == /suffix ]]
[[ "$9" == --body && "${10}" == request.json ]]
[[ "${11}" == --key && "${12}" == job-key ]]
[[ "${13}" == -- && "${14}" == draft-notice ]]
printf '%s' '{"answer":"ready"}'
exit "$TEST_HOST_EXIT"
"#,
    )
    .unwrap();
    fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).unwrap();
    for code in [0, 1, 3] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
        command
            .arg("--install-root")
            .arg(scratch.path().join("no-installation"))
            .args([
                "function",
                "call",
                "draft-notice",
                "--method",
                "PATCH",
                "--path",
                "/suffix",
                "--body",
                "request.json",
                "--key",
                "job-key",
            ])
            .env("RSTACK_BREGCTL_BIN", &host)
            .env("TEST_HOST_EXIT", code.to_string());
        if code == 0 {
            command
                .env("RSTACK_FUNCTION_CALLER", "unused.yaml")
                .args(["--caller", "selected.yaml"]);
        } else {
            command.env("RSTACK_FUNCTION_CALLER", "selected.yaml");
        }
        let output = command.output().unwrap();
        assert_eq!(output.status.code(), Some(code));
        assert_eq!(output.stdout, br#"{"answer":"ready"}"#);
        assert!(output.stderr.is_empty());
    }
}

//! Process-level contract for `evidencectl status`.
//!
//! `evidencectl status` delegates to the hidden `evidence runtime-status` mode
//! of the version-matched runtime binary and renders the public human and JSON
//! reports without duplicating runtime package or authority binding logic.

#![cfg(unix)]

use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::{json, Value};

#[path = "support/ctl_report.rs"]
mod ctl_report;
#[path = "support/executable.rs"]
mod executable;

use ctl_report::{object_keys, DOMAIN_REFUSAL, OPERATIONAL_FAILURE, SUCCESS, USAGE, VERSION};

const PKG_DIGEST_V1: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const PKG_DIGEST_V2: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const REV_1: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIG_1: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const REV_2: &str = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const DIG_2: &str = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

const ACTIVE_MISMATCH_WARNING: &str = "The newest activation is for another package or target. The runtime will not start until an authority is activated for this package.";
const AUTHORITY_UNAVAILABLE_GUIDANCE: &str = "No target authority is active for this runtime: none was activated yet, or its store could not be read. Activate an authority, then run status again.";
const PACKAGE_MISSING_STDERR: &str = "evidence: the package at package.root is missing or unreadable; `evidence authority history --runtime-config FILE` still reads committed activation history";
const POSTURE_REFUSAL_STDERR: &str = concat!(
    "evidence: the configuration reader refused the configuration\n",
    "error[evidence.posture.local-assurance] evidence.yaml /assuranceProfile\n",
    "  Local assurance permits locally held signing keys; it is accepted only when the process declares development\n",
    "  next: Build a production or evidence-grade package with a Transit signer. For a laptop or test run, start it with `rstack dev`, or declare development with REGISTRY_STACK_POSTURE=development or --posture development.\n",
    "1 error in 1 file",
);

const UNBOUND_REPORT_KEYS: [&str; 10] = [
    "apiVersion",
    "authority",
    "command",
    "diagnostics",
    "kind",
    "ok",
    "packageDigest",
    "posture",
    "status",
    "version",
];

fn expected_report_keys(bound: bool) -> BTreeSet<&'static str> {
    let mut keys: BTreeSet<&'static str> = UNBOUND_REPORT_KEYS.into_iter().collect();
    if bound {
        keys.extend(["activations", "activeBindsPackage"]);
    }
    keys
}

fn status_cmd(stub: &Path, format: Option<&str>, runtime: impl AsRef<Path>) -> Command {
    let mut command = ctl_report::evidencectl();
    command.env("EVIDENCE_BIN", stub);
    if let Some(format) = format {
        command.args(["--format", format]);
    }
    command
        .args(["status", "--runtime-config"])
        .arg(runtime.as_ref());
    command
}

fn run_status(stub: &Path, format: Option<&str>, runtime: impl AsRef<Path>) -> Output {
    status_cmd(stub, format, runtime)
        .output()
        .expect("run evidencectl status")
}

fn run_status_text(stub: &Path, runtime: &Path) -> String {
    let output = run_status(stub, None, runtime);
    assert_eq!(output.status.code(), Some(SUCCESS));
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout).expect("UTF-8 stdout")
}

fn write_stub(path: &Path, script: &str, probe_arg: &str) {
    fs::create_dir_all(path.parent().expect("stub parent")).expect("create stub directory");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(path)
        .expect("create evidence stub");
    file.write_all(script.as_bytes())
        .expect("write evidence stub");
    drop(file);
    executable::wait_until_executable_with(path, probe_arg);
}

fn write_version_stub(path: &Path, version_body: &str, body: &str) {
    let script = format!(
        "#!/bin/sh\nif [ \"${{1:-}}\" = \"probe\" ]; then exit 0; fi\nif [ \"${{1:-}}\" = \"--version\" ]; then\n{version_body}\nexit 0\nfi\n{body}\n"
    );
    write_stub(path, &script, "probe");
}

fn write_matching_stub(path: &Path, body: &str) {
    let script = format!(
        "#!/bin/sh\nif [ \"${{1:-}}\" = \"--version\" ]; then\n  printf 'evidence %s\\n' '{VERSION}'\n  exit 0\nfi\n{body}\n"
    );
    write_stub(path, &script, "--version");
}

fn write_payload_stub(path: &Path, payload: &str) {
    let payload_file = PathBuf::from(format!("{}.payload", path.display()));
    fs::create_dir_all(path.parent().expect("stub parent")).expect("create stub directory");
    fs::write(&payload_file, payload).expect("write stub payload");
    write_matching_stub(path, "cat \"$0.payload\"\nprintf '\\n'");
}

fn write_stderr_stub(path: &Path, stderr: &str, exit_code: i32) {
    let stderr_file = PathBuf::from(format!("{}.stderr", path.display()));
    fs::create_dir_all(path.parent().expect("stub parent")).expect("create stub dir");
    fs::write(&stderr_file, format!("{stderr}\n")).expect("write stub stderr");
    write_matching_stub(path, &format!("cat \"$0.stderr\" >&2\nexit {exit_code}"));
}

fn write_relative_runtime(root: &Path, rel: &str) -> PathBuf {
    let runtime = root.join(rel);
    fs::create_dir_all(runtime.parent().expect("runtime parent")).expect("create runtime dir");
    fs::write(
        &runtime,
        "apiVersion: id.registrystack.org/formats/evidence/runtime/v1\nkind: EvidenceRuntimeConfig\n",
    )
    .expect("write runtime fixture");
    runtime
}

fn bound_payload(package_digest: &str, active_binds_package: bool) -> String {
    json!({
        "packageDigest": package_digest,
        "authority": "bound",
        "activeBindsPackage": active_binds_package,
        "activations": [
            {"sequence": 1, "revision": REV_1, "digest": DIG_1, "packageDigest": PKG_DIGEST_V1},
            {"sequence": 2, "revision": REV_2, "digest": DIG_2, "packageDigest": PKG_DIGEST_V1},
        ],
    })
    .to_string()
}

fn unbound_payload(package_digest: &str) -> String {
    json!({"packageDigest": package_digest, "authority": "unbound"}).to_string()
}

fn parse_status_json(output: &Output, expected_exit: i32, expected_status: &str) -> Value {
    let report = ctl_report::assert_envelope(output, "status", expected_exit, expected_status);
    let diagnostics = report["diagnostics"]
        .as_array()
        .expect("status report carries diagnostics array");
    if expected_exit == SUCCESS {
        assert!(
            diagnostics.is_empty(),
            "successful report has diagnostics: {report}"
        );
    }
    report
}

fn assert_failure_output(
    output: &Output,
    format: &str,
    expected_exit: i32,
    expected_status: &str,
    context: &str,
) -> Option<Value> {
    if format == "json" {
        Some(parse_status_json(output, expected_exit, expected_status))
    } else {
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "{context} (human)"
        );
        assert!(output.stdout.is_empty(), "{context} (human) wrote stdout");
        assert!(
            !String::from_utf8_lossy(&output.stderr).trim().is_empty(),
            "{context} (human) wrote empty stderr"
        );
        None
    }
}

fn assert_no_forbidden(output: &Output, forbidden: &[&str], context: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for value in forbidden {
        assert!(
            !stdout.contains(value) && !stderr.contains(value),
            "{context}: output leaked `{value}`\nstdout={stdout}\nstderr={stderr}"
        );
    }
}

fn parse_delegated_status_args(args: &[String]) -> (String, Option<String>) {
    assert_eq!(
        args.first().map(String::as_str),
        Some("runtime-status"),
        "status must delegate to hidden `evidence runtime-status`: {args:?}"
    );
    let (mut runtime_config, mut posture) = (None, None);
    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        let (flag, target, value) = if arg == "--runtime-config" {
            (
                "--runtime-config",
                &mut runtime_config,
                iter.next()
                    .unwrap_or_else(|| panic!("missing --runtime-config value: {args:?}"))
                    .as_str(),
            )
        } else if let Some(value) = arg.strip_prefix("--runtime-config=") {
            ("--runtime-config", &mut runtime_config, value)
        } else if arg == "--posture" {
            (
                "--posture",
                &mut posture,
                iter.next()
                    .unwrap_or_else(|| panic!("missing --posture value: {args:?}"))
                    .as_str(),
            )
        } else if let Some(value) = arg.strip_prefix("--posture=") {
            ("--posture", &mut posture, value)
        } else {
            panic!("unexpected delegated runtime-status argument `{arg}`: {args:?}");
        };
        assert!(target.is_none(), "duplicate {flag}: {args:?}");
        *target = Some(value.to_owned());
    }
    (
        runtime_config.unwrap_or_else(|| panic!("missing --runtime-config in {args:?}")),
        posture,
    )
}

#[test]
fn status_delegates_relative_runtime_config_and_posture_to_hidden_runtime_status() {
    let workspace = tempfile::tempdir().expect("workspace");
    let rel_runtime = "canary-rel-dir/canary-runtime.yaml";
    let canonical_runtime =
        fs::canonicalize(write_relative_runtime(workspace.path(), rel_runtime)).expect("canonical");
    let stub_dir = workspace.path().join("bin");
    let stub = stub_dir.join("evidence");
    let (handshake_log, args_log, env_log) = (
        stub_dir.join("handshake.log"),
        stub_dir.join("args.log"),
        stub_dir.join("env.log"),
    );

    write_version_stub(
        &stub,
        &format!(
            "dir=$(dirname \"$0\")\nprintf 'checked\\n' > \"$dir/handshake.log\"\nprintf 'evidence %s\\n' '{VERSION}'"
        ),
        &format!(
            concat!(
                "dir=$(dirname \"$0\")\n",
                "if [ ! -f \"$dir/handshake.log\" ]; then printf 'version handshake skipped\\n' >&2; exit 99; fi\n",
                "if [ -n \"${{REGISTRY_EVIDENCE_RUNTIME+x}}\" ]; then printf 'REGISTRY_EVIDENCE_RUNTIME leaked\\n' >&2; exit 98; fi\n",
                "printf '%s\\n' \"$@\" > \"$dir/args.log\"\n",
                "printf '%s\\n' \"${{REGISTRY_STACK_POSTURE:-}}\" > \"$dir/env.log\"\n",
                "printf '%s\\n' '{}'",
            ),
            unbound_payload(PKG_DIGEST_V1),
        ),
    );

    let run_with_posture =
        |flag_posture: Option<&str>, env_posture: Option<&str>, set_retired: bool| {
            let mut command = status_cmd(&stub, Some("json"), rel_runtime);
            command.current_dir(workspace.path());
            if set_retired {
                command.env("REGISTRY_EVIDENCE_RUNTIME", "/retired/env/runtime.yaml");
            }
            if let Some(posture) = flag_posture {
                command.args(["--posture", posture]);
            }
            if let Some(posture) = env_posture {
                command.env("REGISTRY_STACK_POSTURE", posture);
            }
            command.output().expect("run status")
        };

    for (flag_posture, env_posture, expected_posture, expected_source) in [
        (None, None, "production", "default"),
        (Some("development"), None, "development", "flag"),
        (None, Some("development"), "development", "environment"),
        (Some("production"), None, "production", "flag"),
    ] {
        for log in [&handshake_log, &args_log, &env_log] {
            let _ = fs::remove_file(log);
        }
        let report = parse_status_json(
            &run_with_posture(flag_posture, env_posture, true),
            SUCCESS,
            "complete",
        );
        assert_eq!(
            report["posture"],
            json!({"value": expected_posture, "source": expected_source})
        );
        assert!(
            handshake_log.exists(),
            "version handshake must precede delegation"
        );

        let recorded_args: Vec<String> = fs::read_to_string(&args_log)
            .expect("read args.log")
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        let (delegated_runtime, delegated_posture) = parse_delegated_status_args(&recorded_args);
        let resolved = if Path::new(&delegated_runtime).is_relative() {
            workspace.path().join(&delegated_runtime)
        } else {
            PathBuf::from(&delegated_runtime)
        };
        assert_eq!(
            fs::canonicalize(&resolved).expect("delegated runtime resolves"),
            canonical_runtime
        );
        let recorded_env = fs::read_to_string(&env_log).expect("read env.log");
        let effective = delegated_posture.as_deref().unwrap_or_else(|| {
            let env = recorded_env.trim();
            if env.is_empty() {
                "production"
            } else {
                env
            }
        });
        assert_eq!(effective, expected_posture);
    }

    // Invalid or conflicting posture is refused up front without spawning `evidence`.
    for (flag_posture, env_posture, expected_code) in [
        (Some("bogus"), None, "platform.posture.invalid-value"),
        (None, Some("bogus"), "platform.posture.invalid-value"),
        (
            Some("development"),
            Some("production"),
            "platform.posture.conflict",
        ),
    ] {
        let _ = fs::remove_file(&handshake_log);
        let _ = fs::remove_file(&args_log);
        let report = parse_status_json(
            &run_with_posture(flag_posture, env_posture, false),
            USAGE,
            "usage-error",
        );
        assert_eq!(report["diagnostics"][0]["code"], expected_code);
        assert!(
            !handshake_log.exists() && !args_log.exists(),
            "posture usage error must refuse before invoking evidence"
        );
    }
}

#[test]
fn status_renders_unbound_and_bound_authority_shapes_in_json_and_text() {
    let workspace = tempfile::tempdir().expect("workspace");
    let runtime = write_relative_runtime(workspace.path(), "runtime.yaml");
    let unbound_stub = workspace.path().join("unbound/evidence");
    let bound_matching_stub = workspace.path().join("bound-match/evidence");
    let bound_mismatch_stub = workspace.path().join("bound-mismatch/evidence");
    write_payload_stub(&unbound_stub, &unbound_payload(PKG_DIGEST_V1));
    write_payload_stub(&bound_matching_stub, &bound_payload(PKG_DIGEST_V1, true));
    write_payload_stub(&bound_mismatch_stub, &bound_payload(PKG_DIGEST_V2, false));

    let expected_activations = json!([
        {"sequence": 1, "revision": REV_1, "digest": DIG_1, "packageDigest": PKG_DIGEST_V1},
        {"sequence": 2, "revision": REV_2, "digest": DIG_2, "packageDigest": PKG_DIGEST_V1},
    ]);

    // Unbound runtime omits activations and activeBindsPackage.
    let report = parse_status_json(
        &run_status(&unbound_stub, Some("json"), &runtime),
        SUCCESS,
        "complete",
    );
    assert_eq!(object_keys(&report), expected_report_keys(false));
    assert_eq!(report["packageDigest"], PKG_DIGEST_V1);
    assert_eq!(report["authority"], "unbound");
    assert_eq!(
        report["posture"],
        json!({"value": "production", "source": "default"})
    );

    let text = run_status_text(&unbound_stub, &runtime);
    assert!(
        text.contains(PKG_DIGEST_V1) && text.to_ascii_lowercase().contains("unbound"),
        "{text}"
    );
    assert!(!text.contains(ACTIVE_MISMATCH_WARNING), "{text}");

    // Bound runtime succeeds (exit 0) whether activeBindsPackage is true or false;
    // only false adds the exact warning line in text output.
    for (stub, expected_digest, active_binds) in [
        (&bound_matching_stub, PKG_DIGEST_V1, true),
        (&bound_mismatch_stub, PKG_DIGEST_V2, false),
    ] {
        let report = parse_status_json(
            &run_status(stub, Some("json"), &runtime),
            SUCCESS,
            "complete",
        );
        assert_eq!(object_keys(&report), expected_report_keys(true));
        assert_eq!(report["packageDigest"], expected_digest);
        assert_eq!(report["authority"], "bound");
        assert_eq!(report["activeBindsPackage"], active_binds);
        assert_eq!(report["activations"], expected_activations);

        let text = run_status_text(stub, &runtime);
        assert!(
            text.contains(expected_digest) && text.to_ascii_lowercase().contains("bound"),
            "{text}"
        );
        let rev1_pos = text.find(REV_1).expect("activation 1 revision in text");
        let rev2_pos = text.find(REV_2).expect("activation 2 revision in text");
        assert!(
            rev1_pos < rev2_pos,
            "activations must appear oldest first:\n{text}"
        );
        assert!(text.contains(DIG_1) && text.contains(DIG_2), "{text}");
        assert_eq!(
            text.contains(ACTIVE_MISMATCH_WARNING),
            !active_binds,
            "warning line mismatch for activeBindsPackage={active_binds}:\n{text}"
        );
    }
}

#[test]
fn status_never_leaks_paths_child_identity_or_arbitrary_payload_on_success() {
    let workspace = tempfile::tempdir().expect("workspace");
    let rel_runtime = "canary-rel-dir/canary-runtime.yaml";
    let _runtime = write_relative_runtime(workspace.path(), rel_runtime);
    let root_text = workspace.path().display().to_string();

    // Valid runtime-status JSON plus noisy child stderr: successful report omits
    // all paths, binary location, and child stderr noise.
    let noisy_stub = workspace.path().join("canary-child-bin-dir/evidence");
    write_matching_stub(
        &noisy_stub,
        &format!(
            "printf 'canary-child-stderr-noise\\n' >&2\nprintf '%s\\n' '{}'",
            bound_payload(PKG_DIGEST_V1, true)
        ),
    );
    let path_and_child_forbidden = [
        root_text.as_str(),
        "canary-rel-dir",
        "canary-runtime.yaml",
        "canary-child-bin-dir",
        "canary-child-stderr-noise",
    ];
    for format in ["human", "json"] {
        let output = status_cmd(&noisy_stub, Some(format), rel_runtime)
            .current_dir(workspace.path())
            .output()
            .expect("run status with noisy child");
        assert_eq!(output.status.code(), Some(SUCCESS), "{format}");
        assert!(output.stderr.is_empty(), "{format} wrote stderr on success");
        if format == "json" {
            let _ = parse_status_json(&output, SUCCESS, "complete");
        }
        assert_no_forbidden(&output, &path_and_child_forbidden, format);
    }

    // Extra child fields (timestamps, paths, authority document, identities,
    // arbitrary payload) must never pass through: either closed projection drops
    // them on exit 0 or deny_unknown_fields refuses operationally on exit 3.
    let extra_stub = workspace.path().join("extra-payload/evidence");
    let extra_payload = json!({
        "packageDigest": PKG_DIGEST_V1,
        "authority": "bound",
        "activeBindsPackage": true,
        "activatedAt": "2026-12-14T22:48:00Z",
        "runtimeConfig": "/canary/secret/runtime.yaml",
        "target": "canary-target-name",
        "arbitraryPayload": "canary-arbitrary-payload",
        "document": {
            "project": "canary-project",
            "accessProfiles": {"citizen": {"requesterTags": ["canary-requester-tag"]}}
        },
        "activations": [{
            "sequence": 1,
            "revision": REV_1,
            "digest": DIG_1,
            "packageDigest": PKG_DIGEST_V1,
            "activatedAt": "2026-12-14T22:48:00Z",
            "subject": "canary-subject-id",
            "document": {"project": "canary-project"}
        }]
    })
    .to_string();
    write_payload_stub(&extra_stub, &extra_payload);
    let extra_forbidden = [
        "2026-12-14T22:48:00Z",
        "activatedAt",
        "/canary/secret/runtime.yaml",
        "canary-target-name",
        "canary-arbitrary-payload",
        "arbitraryPayload",
        "canary-project",
        "canary-requester-tag",
        "canary-subject-id",
    ];
    for format in ["human", "json"] {
        let output = status_cmd(&extra_stub, Some(format), rel_runtime)
            .current_dir(workspace.path())
            .output()
            .expect("run status with extra child payload");
        assert_no_forbidden(&output, &extra_forbidden, format);
        match output.status.code() {
            Some(SUCCESS) => {
                assert!(output.stderr.is_empty(), "{format} wrote stderr on success");
                assert_no_forbidden(&output, &path_and_child_forbidden[..3], format);
                if format == "json" {
                    let report = parse_status_json(&output, SUCCESS, "complete");
                    assert_eq!(object_keys(&report), expected_report_keys(true));
                    assert_eq!(
                        object_keys(&report["activations"][0]),
                        ["digest", "packageDigest", "revision", "sequence"]
                            .into_iter()
                            .collect()
                    );
                }
            }
            Some(OPERATIONAL_FAILURE) => {
                let _ = assert_failure_output(
                    &output,
                    format,
                    OPERATIONAL_FAILURE,
                    "operational-failure",
                    "extra-payload",
                );
            }
            other => panic!("unexpected exit code {other:?} for extra payload in {format}"),
        }
    }
}

#[test]
fn status_fails_operationally_on_missing_or_mismatched_evidence_binary() {
    let workspace = tempfile::tempdir().expect("workspace");
    let runtime = write_relative_runtime(workspace.path(), "runtime.yaml");
    let missing_bin = workspace.path().join("missing-evidence");

    let stage_bad_version_stub = |name: &str, version_line: &str, extra_body: &str| {
        let dir = workspace.path().join(name);
        let (bin, marker) = (dir.join("evidence"), dir.join("delegated"));
        write_version_stub(
            &bin,
            &format!("printf '{version_line}\\n'"),
            &format!("dir=$(dirname \"$0\")\ntouch \"$dir/delegated\"\n{extra_body}"),
        );
        (bin, marker)
    };
    let (mismatch_bin, mismatch_marker) = stage_bad_version_stub(
        "mismatch",
        "evidence 0.0.0-mismatch",
        &format!("printf '%s\\n' '{}'", unbound_payload(PKG_DIGEST_V1)),
    );
    let (foreign_bin, foreign_marker) =
        stage_bad_version_stub("foreign", "not-an-evidence-binary", "");

    let cases: &[(&str, &Path, Option<&Path>, Option<&str>)] = &[
        ("missing-binary", missing_bin.as_path(), None, None),
        (
            "mismatched-version",
            mismatch_bin.as_path(),
            Some(mismatch_marker.as_path()),
            Some("0.0.0-mismatch"),
        ),
        (
            "non-identifying-binary",
            foreign_bin.as_path(),
            Some(foreign_marker.as_path()),
            None,
        ),
    ];

    for &(case, binary, marker, expected_fragment) in cases {
        for format in ["human", "json"] {
            let output = run_status(binary, Some(format), &runtime);
            if let Some(marker) = marker {
                assert!(
                    !marker.exists(),
                    "{case} ({format}) delegated despite handshake failure"
                );
            }
            let report = assert_failure_output(
                &output,
                format,
                OPERATIONAL_FAILURE,
                "operational-failure",
                case,
            );
            if let Some(fragment) = expected_fragment {
                let text = report
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).into_owned());
                assert!(text.contains(fragment), "{case} ({format}): {text}");
            }
        }
    }
}

#[test]
fn status_fails_operationally_on_malformed_runtime_status_output() {
    const MALFORMED_CANARY: &str = "malformed-status-canary-payload";
    let workspace = tempfile::tempdir().expect("workspace");
    let runtime = write_relative_runtime(workspace.path(), "runtime.yaml");

    let cases = [
        ("invalid-json", format!("{{malformed-{MALFORMED_CANARY}")),
        (
            "missing-package-digest",
            json!({"authority": "unbound", "note": MALFORMED_CANARY}).to_string(),
        ),
        (
            "unknown-authority-kind",
            json!({"packageDigest": PKG_DIGEST_V1, "authority": "other", "note": MALFORMED_CANARY})
                .to_string(),
        ),
        (
            "bound-missing-activations",
            json!({"packageDigest": PKG_DIGEST_V1, "authority": "bound", "activeBindsPackage": true})
                .to_string(),
        ),
        (
            "unbound-with-activations",
            json!({"packageDigest": PKG_DIGEST_V1, "authority": "unbound", "activations": []})
                .to_string(),
        ),
        (
            "activation-missing-fields",
            json!({
                "packageDigest": PKG_DIGEST_V1,
                "authority": "bound",
                "activeBindsPackage": true,
                "activations": [{"sequence": 1, "revision": MALFORMED_CANARY}],
            })
            .to_string(),
        ),
    ];

    for (case, payload) in cases {
        let stub = workspace.path().join(case).join("evidence");
        write_payload_stub(&stub, &payload);
        for format in ["human", "json"] {
            let output = run_status(&stub, Some(format), &runtime);
            assert_no_forbidden(&output, &[MALFORMED_CANARY], case);
            let _ = assert_failure_output(
                &output,
                format,
                OPERATIONAL_FAILURE,
                "operational-failure",
                case,
            );
        }
    }
}

#[test]
fn status_enforces_delegated_run_and_version_handshake_bounds_without_leaking_output() {
    const RUN_CANARY: &str = "delegated-status-output-canary";
    const VERSION_CANARY: &str = "delegated-status-version-canary";

    let workspace = tempfile::tempdir().expect("workspace");
    let runtime = write_relative_runtime(workspace.path(), "runtime.yaml");
    let safe_diagnostic_keys: BTreeSet<&str> = [
        "artifact",
        "code",
        "message",
        "path",
        "severity",
        "suggestedAction",
    ]
    .into_iter()
    .collect();

    let run_stdout = format!("yes {RUN_CANARY} | head -c 1050000");
    let run_stderr = format!("yes {RUN_CANARY} | head -c 1050000 >&2");
    let handshake_stdout = format!("yes {VERSION_CANARY} | head -c 100000");
    let cases = [
        (
            "run-timeout",
            false,
            RUN_CANARY,
            "sleep 60",
            Some("EVIDENCECTL_TEST_DOCTOR_DEADLINE_MS"),
        ),
        (
            "run-stdout-limit",
            false,
            RUN_CANARY,
            run_stdout.as_str(),
            None,
        ),
        (
            "run-stderr-limit",
            false,
            RUN_CANARY,
            run_stderr.as_str(),
            None,
        ),
        (
            "handshake-timeout",
            true,
            VERSION_CANARY,
            "sleep 60",
            Some("EVIDENCECTL_TEST_DOCTOR_VERSION_DEADLINE_MS"),
        ),
        (
            "handshake-output-limit",
            true,
            VERSION_CANARY,
            handshake_stdout.as_str(),
            None,
        ),
    ];

    for (case, is_handshake, canary, behavior, deadline_env) in cases {
        let stub = workspace.path().join(case).join("evidence");
        if is_handshake {
            write_version_stub(&stub, behavior, "exit 0");
        } else {
            write_matching_stub(&stub, behavior);
        }

        for format in ["human", "json"] {
            let mut command = status_cmd(&stub, Some(format), &runtime);
            if let Some(env_var) = deadline_env {
                command.env(env_var, "20");
            }
            let output = command.output().expect("run bounded status");
            assert_no_forbidden(&output, &[canary], case);
            if let Some(report) = assert_failure_output(
                &output,
                format,
                OPERATIONAL_FAILURE,
                "operational-failure",
                case,
            ) {
                let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
                assert_eq!(diagnostics.len(), 1, "{case}: {report}");
                assert!(
                    object_keys(&diagnostics[0]).is_subset(&safe_diagnostic_keys),
                    "{case}: bounded failure diagnostic must stay value-safe (no cause): {report}"
                );
            }
        }
    }
}

#[test]
fn status_distinguishes_runtime_domain_refusals_from_operational_failures_and_preserves_guidance() {
    let workspace = tempfile::tempdir().expect("workspace");
    let runtime = write_relative_runtime(workspace.path(), "runtime.yaml");
    let authority_unavailable_stderr = format!("evidence: {AUTHORITY_UNAVAILABLE_GUIDANCE}");
    let expected_digest_stderr = format!(
        "evidence: package.expectedDigest is {PKG_DIGEST_V2} but the package at package.root is {PKG_DIGEST_V1}; deploy the pinned package or update package.expectedDigest"
    );

    let cases: &[(&str, i32, &str, &str, &[&str])] = &[
        (
            "runtime-file-unavailable",
            OPERATIONAL_FAILURE,
            "operational-failure",
            "evidence: runtime configuration is unavailable",
            &["runtime configuration is unavailable"],
        ),
        (
            "package-missing-with-history-guidance",
            OPERATIONAL_FAILURE,
            "operational-failure",
            PACKAGE_MISSING_STDERR,
            &["package", "evidence authority history"],
        ),
        (
            "authority-unavailable-with-exact-guidance",
            OPERATIONAL_FAILURE,
            "operational-failure",
            authority_unavailable_stderr.as_str(),
            &[AUTHORITY_UNAVAILABLE_GUIDANCE],
        ),
        (
            "expected-digest-mismatch",
            DOMAIN_REFUSAL,
            "domain-refusal",
            expected_digest_stderr.as_str(),
            &["package.expectedDigest"],
        ),
        (
            "posture-refusal",
            DOMAIN_REFUSAL,
            "domain-refusal",
            POSTURE_REFUSAL_STDERR,
            &["evidence.posture.local-assurance", "/assuranceProfile"],
        ),
        (
            "unsafe-authority-store",
            DOMAIN_REFUSAL,
            "domain-refusal",
            "evidence: target authority storage is invalid; use an owned directory with no group or world write access",
            &["target authority storage is invalid"],
        ),
    ];

    for &(case, child_exit, expected_status, child_stderr, expected_fragments) in cases {
        let stub = workspace.path().join(case).join("evidence");
        write_stderr_stub(&stub, child_stderr, child_exit);

        for format in ["human", "json"] {
            let output = run_status(&stub, Some(format), &runtime);
            let report = assert_failure_output(&output, format, child_exit, expected_status, case);
            let surfaced = match report {
                Some(report) => {
                    let diagnostic = &report["diagnostics"][0];
                    format!(
                        "{} {}",
                        diagnostic["message"].as_str().unwrap_or(""),
                        diagnostic["suggestedAction"].as_str().unwrap_or("")
                    )
                }
                None => String::from_utf8_lossy(&output.stderr).into_owned(),
            };
            for fragment in expected_fragments {
                assert!(
                    surfaced.contains(fragment),
                    "{case} ({format}) missed `{fragment}`: {surfaced}"
                );
            }
        }
    }
}

#![cfg(unix)]

//! `evidencectl artifact inspect` over a real deployment project and
//! `evidencectl doctor --runtime-config` over delegated runtime preflight.
//!
//! Every filesystem assertion here is about a mode or an owner the Evidence
//! runtime refuses at startup. The filesystem is intentionally assembled as an
//! artifact-inspection fixture because `evidencectl init` no longer invents a runnable
//! deployment. No `evidence` binary is involved in the `artifact inspect` tests:
//! artifact inspection is a filesystem walk, and an adopter who cannot yet start the
//! service is exactly the one who needs it. Nothing here prints key material.

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt as _,
    path::Path,
    process::{Command, Output},
};

#[path = "support/executable.rs"]
mod executable;

const SECRET_FILES: [&str; 2] = ["audit-hmac-key", "subject-binding-hmac-key"];

/// A value planted inside the very requirement whose acquisition is rendered,
/// in a member the rendering does not read. A report that ever grows into
/// echoing document values fails loudly here instead of quietly.
const CANARY: &str = "s3cr3t-canary-value";

/// Three current single-Source acquisitions, one requirement each.
///
/// Source names are configuration an adopter writes and a report may state.
/// The derivation parameter beside them is not part of the acquisition, and
/// carries the canary that proves the projection stays narrow.
const DECLARED_ACQUISITIONS: &str = r#"requirements:
  - uri: urn:example:doctor:requirement:one-call:v1
    acquisition: {source: registry-lookup}
  - uri: urn:example:doctor:requirement:person-record:v1
    acquisition: {source: person-record}
  - uri: urn:example:doctor:requirement:civil-record:v1
    acquisition: {source: civil-record}
    derivation:
      parameters: {survivorship_policy: s3cr3t-canary-value}
"#;

const CURRENT_SOURCE_ACQUISITION: &str = "requirements:\n  - uri: urn:example:doctor:requirement:one-call:v1\n    acquisition: {source: registry-lookup}\n";

#[test]
fn doctor_passes_a_frozen_project_and_leaves_the_public_key_beside_it_alone() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);

    // `keygen signing` writes the public half into the secret root at 0644 by
    // design. The runtime never resolves it as a secret, so doctor must not
    // report it. A walk of the secret directory would; a walk of the secret
    // references the bundle actually names does not.
    let public_key = project.join("secrets/signing-p256-public.jwk.json");
    assert_eq!(
        mode_of(&public_key),
        0o644,
        "the scaffolded public key is no longer world-readable, so this test proves nothing"
    );

    set_mode(&project.join("secrets"), 0o750);
    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        output.status.success(),
        "doctor failed on a correctly provisioned project:\n{stdout}{}",
        stderr_of(&output)
    );
    assert!(
        stdout.contains("0 failed"),
        "unexpected doctor summary: {stdout}"
    );
    assert!(
        !stdout.contains("signing-p256-public.jwk.json"),
        "doctor reported the public key that sits beside the private one: {stdout}"
    );
}

#[test]
fn doctor_refuses_the_compose_mount_policy_as_the_runtime_does() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    set_mode(&project.join("secrets"), 0o750);
    let runtime = project.join("runtime.yaml");
    let text = fs::read_to_string(&runtime).expect("runtime fixture");
    let stated = text.replace(
        "    root: secrets\n",
        "    root: secrets\n    mountPolicy: compose-native\n",
    );
    assert_ne!(stated, text, "the member is written");
    fs::write(&runtime, stated).expect("runtime fixture");

    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        !output.status.success(),
        "doctor passed a mount policy the runtime refuses:\n{stdout}"
    );
    assert!(
        stdout.contains("/secretProviders/file/mountPolicy"),
        "{stdout}"
    );
}

#[test]
fn doctor_names_every_artifact_whose_mode_the_runtime_refuses() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    freeze(&project);

    // One artifact per rule the runtime enforces, each widened past it. A
    // `chmod -R` an operator runs over a project produces exactly this state.
    let refused = [
        "runtime.yaml",
        "bundle/evidence.yaml",
        "secrets",
        "secrets/audit-hmac-key",
        "audit/evidence.jsonl",
    ];
    fs::write(project.join("audit/evidence.jsonl"), "").expect("stage an audit file");
    for path in refused {
        set_mode(
            &project.join(path),
            if path == "secrets" { 0o775 } else { 0o755 },
        );
    }

    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        !output.status.success(),
        "doctor passed a project the runtime would refuse:\n{stdout}"
    );
    assert!(stdout.contains("/secretProviders/file/root"), "{stdout}");
    assert!(stdout.contains("group and other write"), "{stdout}");
    for path in refused {
        assert!(
            stdout.contains(path),
            "doctor did not report {path}:\n{stdout}"
        );
    }
}

#[test]
fn doctor_reports_an_audit_directory_the_audit_writer_refuses() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    set_mode(&project.join("audit"), 0o777);

    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);
    set_mode(&project.join("audit"), 0o700);

    let stdout = stdout_of(&output);
    assert!(
        !output.status.success(),
        "doctor passed a world-writable audit directory:\n{stdout}"
    );
    assert!(
        stdout.contains("audit/evidence.jsonl"),
        "doctor did not name the audit destination:\n{stdout}"
    );
}

/// The service refuses a relative `audit.path`, so an inspection that resolved
/// it against the project would pass a runtime file that does not start.
#[test]
fn doctor_refuses_the_relative_audit_path_the_service_refuses() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    let absolute = runtime_document(&project, LOCAL_SIGNER);
    let relative = absolute.replace(
        &project.join("audit/evidence.jsonl").display().to_string(),
        "audit/evidence.jsonl",
    );

    for (document, passes) in [(absolute, true), (relative, false)] {
        fs::write(project.join("runtime.yaml"), document).expect("runtime fixture");
        freeze(&project);
        let output = evidencectl_in(Some(&project), &["artifact", "inspect", "."]);
        unfreeze(&project);
        let stdout = stdout_of(&output);
        assert_eq!(output.status.success(), passes, "{stdout}");
        assert_eq!(
            stdout.contains("audit.path must be absolute"),
            !passes,
            "{stdout}"
        );
    }
}

#[test]
fn doctor_passes_a_stdout_audit_destination_without_inspecting_a_file() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    fs::write(
        project.join("runtime.yaml"),
        runtime_document(&project, LOCAL_SIGNER)
            .replace(&audit_block(&project), "audit:\n  destination: stdout\n"),
    )
    .expect("runtime fixture");
    // A world-writable directory that no destination names is not a finding.
    set_mode(&project.join("audit"), 0o777);

    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);
    set_mode(&project.join("audit"), 0o700);

    let stdout = stdout_of(&output);
    assert!(
        output.status.success(),
        "doctor failed a stdout audit destination:\n{stdout}{}",
        stderr_of(&output)
    );
    assert!(
        stdout.contains("stdout"),
        "doctor did not say the audit destination is stdout:\n{stdout}"
    );
}

#[test]
fn doctor_refuses_audit_settings_the_service_refuses() {
    for audit in [
        "audit:\n  destination: stdout\n  path: audit/evidence.jsonl\n",
        "audit:\n  destination: stdout\n  rotateBytes: 1048576\n",
        "audit:\n  destination: stdout\n  retentionDays: 1\n",
        "audit:\n  destination: file\n",
        "audit:\n  destination: syslog\n  path: audit/evidence.jsonl\n",
        "audit:\n  path: audit/evidence.jsonl\n  retentionDays: 90\n  rotateBytes: 1024\n",
        "audit:\n  path: audit/evidence.jsonl\n  retentionDays: 90\n  rotateBytes: 4294967296\n",
        "audit:\n  path: audit/evidence.jsonl\n  retentionDays: 0\n",
        "audit:\n  path: audit/evidence.jsonl\n  retentionDays: 36501\n",
    ] {
        let workspace = tempfile::tempdir().expect("tempdir");
        let project = workspace.path().join("project");
        provision(&project);
        provision_bearer_token(&project);
        fs::write(
            project.join("runtime.yaml"),
            runtime_document(&project, LOCAL_SIGNER).replace(
                &audit_block(&project),
                &audit.replace(
                    "path: audit/",
                    &format!("path: {}/", project.join("audit").display()),
                ),
            ),
        )
        .expect("runtime fixture");

        freeze(&project);
        let output = doctor(&project, &[]);
        unfreeze(&project);

        let stdout = stdout_of(&output);
        assert!(
            !output.status.success(),
            "doctor passed audit settings the service refuses:\n{audit}\n{stdout}"
        );
        assert!(
            stdout.contains("audit"),
            "doctor did not name the audit check:\n{stdout}"
        );
    }
}

#[test]
fn doctor_accepts_only_the_runtime_owner_only_secret_modes() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    freeze(&project);
    let secret = project.join("secrets/audit-hmac-key");

    for mode in [0o400, 0o600] {
        set_mode(&secret, mode);
        let output = doctor(&project, &[]);
        assert!(
            output.status.success(),
            "doctor rejected runtime-supported secret mode {mode:04o}:\n{}{}",
            stdout_of(&output),
            stderr_of(&output)
        );
    }

    for mode in [0o000, 0o200, 0o440, 0o500, 0o604, 0o700] {
        set_mode(&secret, mode);
        let output = doctor(&project, &[]);
        let diagnostics = format!("{}{}", stdout_of(&output), stderr_of(&output));
        assert!(
            !output.status.success(),
            "doctor accepted unsupported secret mode {mode:04o}:\n{diagnostics}"
        );
        assert!(
            diagnostics.contains("secrets/audit-hmac-key")
                && diagnostics.contains("platform.secret-file.")
                && diagnostics.contains("0400 or 0600"),
            "doctor did not report unsupported secret mode {mode:04o}:\n{diagnostics}"
        );
    }

    set_mode(&secret, 0o600);
    unfreeze(&project);
}

#[test]
fn doctor_reports_a_secret_the_bundle_references_and_the_project_does_not_hold() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);

    // Every secret but the source bearer token, which the README tells an
    // adopter to obtain from the source system rather than generate. Forgetting
    // it is the ordinary way a project reaches this state.
    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        !output.status.success(),
        "doctor passed a project missing a secret the bundle references:\n{stdout}"
    );
    assert!(
        stdout.contains("secrets/source-bearer-token"),
        "doctor did not name the missing secret:\n{stdout}"
    );
}

#[test]
fn doctor_json_puts_one_envelope_on_stdout_and_nothing_on_stderr() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);

    freeze(&project);
    let output = doctor(&project, &["--format", "json"]);
    unfreeze(&project);

    assert!(
        output.status.success(),
        "artifact inspect JSON failed on a correctly provisioned project (exit {:?})",
        output.status.code()
    );
    let stdout = stdout_of(&output);
    let lines: Vec<&str> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(
        lines.len(),
        1,
        "stdout must carry exactly one JSON document: {stdout}"
    );
    assert!(
        lines[0].starts_with(r#"{"ok":true,"command":"artifact inspect","status":"complete","#),
        "the report opens with the shared envelope: {stdout}"
    );
    let report: serde_json::Value = serde_json::from_str(lines[0]).expect("parse the JSON report");
    assert_eq!(report["outcome"], "passed");
    assert_eq!(report["passed"], serde_json::Value::Bool(true));
    let checks = report["checks"].as_array().expect("checks array");
    assert!(
        checks.iter().all(|check| check["passed"] == true),
        "a check failed in the JSON report: {stdout}"
    );
    assert!(
        output.stderr.is_empty(),
        "stderr stays silent in JSON mode: {}",
        stderr_of(&output)
    );
}

/// Append rate limits and requirements to the fixture bundle.
fn declare_rate_limits(project: &Path, burst: u32, extra: &str) {
    let path = project.join("bundle/evidence.yaml");
    let mut document = fs::read_to_string(&path).expect("Evidence configuration");
    document.push_str(&format!(
        "rateLimits: {{requestsPerPrincipalPerMinute: 60, burstPerPrincipal: {burst}, failedSelectorAttemptsPerPrincipalAuthorityPerMinute: 10}}\n"
    ));
    document.push_str(extra);
    fs::write(&path, document).expect("declare rate limits");
}

const AUDIENCE_SCOPED_REQUIREMENT: &str = "requirements:\n  - uri: urn:example:doctor:requirement:one-call:v1\n    acquisition: {source: registry-lookup}\n";

const HOLDER_BOUND_RELEASE: &str = "responseFormats: [signed-jws, sd-jwt-vc, sd-jwt-vc-batch]\nmaximumHolderBoundBatchSize: 12\nrequirements:\n  - uri: urn:example:doctor:requirement:holder:v1\n    subjectBinding: holder-bound\n    acquisition: {source: registry-lookup}\n";

/// Run artifact inspect in both output forms over a frozen project.
fn doctor_both_forms(project: &Path) -> (Output, Output) {
    freeze(project);
    let text = doctor(project, &[]);
    let json = doctor(project, &["--format", "json"]);
    unfreeze(project);
    (text, json)
}

fn burst_warnings(report: &serde_json::Value) -> Vec<&serde_json::Value> {
    report["diagnostics"]
        .as_array()
        .map(|diagnostics| {
            diagnostics
                .iter()
                .filter(|diagnostic| {
                    diagnostic["code"] == "evidencectl.doctor.burst-below-request-cost"
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Doctor surfaces the same shortfall `evidence check` reports, as a warning:
/// the project still passes, the summary names both numbers and the key, and
/// the JSON report carries one warning diagnostic.
#[test]
fn doctor_warns_when_the_burst_cannot_hold_a_full_request_batch() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_rate_limits(&project, 10, AUDIENCE_SCOPED_REQUIREMENT);

    let (text, json) = doctor_both_forms(&project);
    let stdout = stdout_of(&text);
    assert!(
        text.status.success(),
        "a low burst is a warning, not a failure:\n{stdout}"
    );
    assert!(
        stdout.contains("WARN: rate limits (1 inspected)"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "bundle/evidence.yaml: rateLimits.burstPerPrincipal is below 16, the largest request cost this bundle admits"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("Raise rateLimits.burstPerPrincipal to at least 16"),
        "{stdout}"
    );
    // The configured burst is a value read from a file; no message repeats it.
    assert!(!stdout.contains("is 10"), "{stdout}");
    assert!(stdout.contains("0 failed"), "{stdout}");

    assert!(json.status.success());
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&json).trim()).expect("parse the JSON report");
    assert_eq!(report["command"], "artifact inspect");
    assert_eq!(report["passed"], true);
    let warnings = burst_warnings(&report);
    assert_eq!(warnings.len(), 1, "{report}");
    assert_eq!(warnings[0]["severity"], "finding");
    assert_eq!(warnings[0]["path"], "$.rateLimits.burstPerPrincipal");
}

#[test]
fn doctor_warns_when_the_burst_cannot_hold_the_holder_bound_ceiling() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_rate_limits(&project, 10, HOLDER_BOUND_RELEASE);

    let (text, _) = doctor_both_forms(&project);
    let stdout = stdout_of(&text);
    assert!(text.status.success(), "{stdout}");
    assert!(
        stdout.contains("rateLimits.burstPerPrincipal is below 12"),
        "no request batch can name a holder-bound requirement, so the release ceiling is the cost: {stdout}"
    );
}

#[test]
fn doctor_is_silent_once_the_burst_holds_the_largest_request_cost() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_rate_limits(&project, 16, AUDIENCE_SCOPED_REQUIREMENT);

    let (text, json) = doctor_both_forms(&project);
    let stdout = stdout_of(&text);
    assert!(text.status.success(), "{stdout}");
    assert!(
        stdout.contains("PASS: rate limits (1 inspected)"),
        "{stdout}"
    );
    assert!(!stdout.contains("WARN"), "{stdout}");
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&json).trim()).expect("parse the JSON report");
    assert!(burst_warnings(&report).is_empty(), "{report}");
}

#[test]
fn retired_mint_compatibility_option_is_not_accepted() {
    let runtime = "/nonexistent/runtime.yaml";
    for arguments in [
        vec![
            "doctor",
            "--runtime-config",
            runtime,
            "--mint-config",
            "retired-mint.yaml",
        ],
        vec![
            "artifact",
            "inspect",
            "deployment",
            "--mint-config",
            "retired-mint.yaml",
        ],
    ] {
        let output = evidencectl(&arguments);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            output.stdout.is_empty(),
            "human usage refusal wrote to stdout"
        );
        let stderr = stderr_of(&output);
        assert!(
            stderr.contains("error[evidencectl.usage]")
                && stderr.contains("unexpected argument --mint-config"),
            "retired Mint compatibility option was not refused by the parser"
        );
        assert!(
            !stderr.contains("retired-mint.yaml") && !stderr.contains(runtime),
            "usage refusal disclosed a configuration path"
        );
    }
}

/// A current acquisition selects one governed Source whose pinned pack route
/// may perform several bounded operations. It requires no retired capability
/// switch in either the bundle or runtime file.
#[test]
fn doctor_accepts_a_current_pack_route_without_a_runtime_capability_switch() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_acquisition_document(&project, CURRENT_SOURCE_ACQUISITION);

    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        output.status.success(),
        "doctor refused a current pack-route acquisition:\n{stdout}{}",
        stderr_of(&output)
    );
    assert!(
        stdout.contains("PLAN: urn:example:doctor:requirement:one-call:v1 (pack-route)")
            && stdout.contains("1. registry-lookup (source) reads no prior fact"),
        "doctor did not render the selected logical Source:\n{stdout}"
    );
    assert!(
        !stdout.contains("acquisitionCapabilities"),
        "doctor advised adding a retired capability switch:\n{stdout}"
    );
}

/// JSON preserves the report envelope while naming the current pack-route
/// projection and its one logical selected Source.
#[test]
fn doctor_json_projects_one_current_pack_route_source() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_acquisition_document(&project, CURRENT_SOURCE_ACQUISITION);

    freeze(&project);
    let output = doctor(&project, &["--format", "json"]);
    unfreeze(&project);

    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim()).expect("parse the JSON report");
    assert!(
        output.status.success(),
        "doctor refused a current pack-route acquisition:\n{}{}",
        stdout_of(&output),
        stderr_of(&output)
    );
    assert_eq!(report["command"], "artifact inspect");
    assert_eq!(
        report["acquisitionPlans"],
        serde_json::json!([{
            "requirement": "urn:example:doctor:requirement:one-call:v1",
            "kind": "pack-route",
            "stages": [{"source": "registry-lookup", "role": "source", "inputs": "none"}]
        }])
    );
}

/// Every requirement independently selects one logical Source. No bundle-wide
/// capability or cross-requirement source sequence is inferred.
#[test]
fn doctor_keeps_multiple_current_pack_route_sources_independent_and_ordered() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_acquisitions(&project);

    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        output.status.success(),
        "doctor refused independent current Source selections:\n{stdout}{}",
        stderr_of(&output)
    );
    for expected in ["registry-lookup", "person-record", "civil-record"] {
        assert!(
            stdout.contains(expected),
            "doctor omitted current Source {expected:?}:\n{stdout}"
        );
    }
    assert!(!stdout.contains("acquisitionCapabilities"), "{stdout}");
}

/// A Source is one local identifier, never an array whose members could turn
/// caller or source data into an undeclared route sequence.
#[test]
fn doctor_refuses_an_acquisition_whose_source_is_not_one_name() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_acquisition_document(
        &project,
        "requirements:\n  - uri: urn:example:doctor:requirement:malformed:v1\n    acquisition: {source: [registry-lookup, alternate]}\n",
    );

    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        !output.status.success(),
        "doctor projected a non-scalar Source selection:\n{stdout}"
    );
    assert!(
        stdout.contains("declares a requirement acquisition this check does not recognize")
            && !stdout.contains("acquisitionCapabilities")
            && !stdout.contains("alternate"),
        "doctor did not keep the malformed value closed:\n{stdout}"
    );
}

/// A requirement with no Source cannot be rendered as an empty plan that might
/// be mistaken for a valid acquisition.
#[test]
fn doctor_refuses_an_acquisition_that_omits_its_source() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_acquisition_document(
        &project,
        "requirements:\n  - uri: urn:example:doctor:requirement:missing-source:v1\n    acquisition: {}\n",
    );

    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        !output.status.success(),
        "doctor projected an acquisition with no Source:\n{stdout}"
    );
    assert!(
        stdout.contains("declares a requirement acquisition this check does not recognize")
            && !stdout.contains("acquisitionCapabilities"),
        "doctor gave obsolete remediation for a missing Source:\n{stdout}"
    );
}

/// A retired multistage shape is not projected as a current Source plan, and
/// the refusal never tells an adopter to restore its retired capability gate.
#[test]
fn doctor_refuses_a_retired_multistage_acquisition_without_obsolete_advice() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_acquisition_document(
        &project,
        "requirements:\n  - uri: urn:example:doctor:requirement:retired:v1\n    acquisition: {type: search-then-fetch, search: person-search, fetch: person-record}\n    derivation: {parameters: {private_policy: s3cr3t-canary-value}}\n",
    );

    freeze(&project);
    let output = doctor(&project, &[]);
    unfreeze(&project);

    let stdout = stdout_of(&output);
    assert!(
        !output.status.success(),
        "doctor projected a retired multistage acquisition:\n{stdout}"
    );
    assert!(
        stdout.contains("declares a requirement acquisition this check does not recognize")
            && !stdout.contains("acquisitionCapabilities")
            && !stdout.contains(CANARY),
        "doctor disclosed a value or gave obsolete remediation:\n{stdout}"
    );
}

/// An adopter reading a bundle needs to know which logical Source each
/// requirement selected. The pack route owns its bounded physical operations;
/// doctor reports neither those as a guessed call count nor unrelated values.
#[test]
fn doctor_renders_each_logical_source_selected_by_current_acquisitions() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    declare_acquisitions(&project);

    freeze(&project);
    let human = doctor(&project, &[]);
    let output = doctor(&project, &["--format", "json"]);
    unfreeze(&project);

    let rendered = stdout_of(&human);
    assert!(
        human.status.success() && output.status.success(),
        "doctor failed on an enabled project:\n{rendered}\n{}",
        stderr_of(&output)
    );
    for line in [
        "PLAN: urn:example:doctor:requirement:one-call:v1 (pack-route)",
        "    1. registry-lookup (source) reads no prior fact",
        "PLAN: urn:example:doctor:requirement:person-record:v1 (pack-route)",
        "    1. person-record (source) reads no prior fact",
        "PLAN: urn:example:doctor:requirement:civil-record:v1 (pack-route)",
        "    1. civil-record (source) reads no prior fact",
    ] {
        assert!(
            rendered.contains(line),
            "doctor did not render {line:?}:\n{rendered}"
        );
    }

    let stdout = stdout_of(&output);
    let report: serde_json::Value = serde_json::from_str(stdout.trim()).expect("the JSON report");
    assert_eq!(report["command"], "artifact inspect");
    assert_eq!(
        report["acquisitionPlans"],
        serde_json::json!([
            {
                "requirement": "urn:example:doctor:requirement:one-call:v1",
                "kind": "pack-route",
                "stages": [
                    {"source": "registry-lookup", "role": "source", "inputs": "none"}
                ]
            },
            {
                "requirement": "urn:example:doctor:requirement:person-record:v1",
                "kind": "pack-route",
                "stages": [
                    {"source": "person-record", "role": "source", "inputs": "none"}
                ]
            },
            {
                "requirement": "urn:example:doctor:requirement:civil-record:v1",
                "kind": "pack-route",
                "stages": [
                    {"source": "civil-record", "role": "source", "inputs": "none"}
                ]
            }
        ])
    );
    assert!(
        !stdout.contains(CANARY)
            && !rendered.contains(CANARY)
            && !stderr_of(&human).contains(CANARY)
            && output.stderr.is_empty(),
        "doctor echoed a document value"
    );
}

/// Assemble the smallest filesystem fixture that names every kind of artifact
/// doctor checks, then generate the private material through the public CLI.
/// The signer a local deployment declares, resolved from the same secret root
/// the bundle's other references use.
const LOCAL_SIGNER: &str =
    "signer:\n  type: local-jwk\n  privateKeyRef: secret:file/signing-p256-private-jwk\n";

/// The signer a production deployment declares, over a socket that belongs to
/// the target host and exists nowhere in this workspace.
const TRANSIT_SIGNER: &str = "signer:\n  type: transit\n  unixSocketPath: /run/registry-evidence/transit-proxy.sock\n  mount: transit\n  keyName: evidence-signing\n  keyVersion: 1\n  attemptTimeoutMilliseconds: 2000\n";

fn audit_block(project: &Path) -> String {
    format!(
        "audit:\n  path: {}\n  retentionDays: 90\n",
        project.join("audit/evidence.jsonl").display()
    )
}

fn runtime_document(project: &Path, signer: &str) -> String {
    let audit = audit_block(project);
    format!(
        "package:\n  root: bundle\nsecretProviders:\n  file:\n    root: secrets\n{signer}{audit}"
    )
}

fn rewrite_runtime(project: &Path, signer: &str) {
    let path = project.join("runtime.yaml");
    let mode = mode_of(&path);
    set_mode(&path, 0o600);
    fs::write(&path, runtime_document(project, signer)).expect("runtime fixture");
    set_mode(&path, mode);
}

fn use_transit_signer(project: &Path) {
    rewrite_runtime(project, TRANSIT_SIGNER);
}

fn remove_signer(project: &Path) {
    rewrite_runtime(project, "");
}

fn provision(project: &Path) {
    fs::create_dir_all(project.join("bundle")).expect("bundle directory");
    fs::create_dir_all(project.join("audit")).expect("audit directory");
    fs::write(
        project.join("runtime.yaml"),
        runtime_document(project, LOCAL_SIGNER),
    )
    .expect("runtime fixture");
    fs::write(
        project.join("bundle/evidence.yaml"),
        r#"authentication:
  oidc:
    issuers:
      primary:
        issuer: https://identity.invalid
        audience: evidence-scaffold
        jwksSource:
          type: uri
          uri: https://identity.invalid/.well-known/jwks.json
        algorithms: [ES256]
        allowedClients: [evidence-scaffold]
    principalClaim: sub
    requesterTagsClaim: evidence_tags
    evidenceAudienceClaim: evidence_audience
signing: secret:file/signing-p256-private-jwk
audit: secret:file/audit-hmac-key
subjectBinding: secret:file/subject-binding-hmac-key
sourceToken: secret:file/source-bearer-token
"#,
    )
    .expect("bundle fixture");

    let secrets = project.join("secrets");
    run_ok(&[
        "keygen",
        "signing",
        "--output-dir",
        secrets.to_str().expect("secret root"),
    ]);
    for name in SECRET_FILES {
        let out = secrets.join(name);
        run_ok(&[
            "keygen",
            "secret",
            "--output",
            out.to_str().expect("secret"),
        ]);
    }
}

/// Give the fixture bundle several current single-Source acquisitions.
fn declare_acquisitions(project: &Path) {
    declare_acquisition_document(project, DECLARED_ACQUISITIONS);
}

/// Append requirement declarations to the filesystem-only doctor fixture.
fn declare_acquisition_document(project: &Path, declarations: &str) {
    let path = project.join("bundle/evidence.yaml");
    let mut document = fs::read_to_string(&path).expect("Evidence configuration");
    document.push_str(declarations);
    fs::write(&path, document).expect("declare the acquisitions");
}

fn provision_bearer_token(project: &Path) {
    let out = project.join("secrets/source-bearer-token");
    run_ok(&["keygen", "token", "--output", out.to_str().expect("token")]);
}

/// Run artifact inspection over a deployment project.
fn doctor(project: &Path, extra: &[&str]) -> Output {
    let mut arguments = extra.to_vec();
    arguments.extend([
        "artifact",
        "inspect",
        project.to_str().expect("project path"),
    ]);
    evidencectl(&arguments)
}

fn run_ok(arguments: &[&str]) {
    let output = evidencectl(arguments);
    assert!(
        output.status.success(),
        "evidencectl {} failed: {}",
        arguments[0],
        stderr_of(&output)
    );
}

fn evidencectl(arguments: &[&str]) -> Output {
    evidencectl_in(None, arguments)
}

fn evidencectl_in(current_dir: Option<&Path>, arguments: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
    if let Some(directory) = current_dir {
        command.current_dir(directory);
    }
    command
        .args(arguments)
        .output()
        .expect("running evidencectl")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .expect("artifact metadata")
        .permissions()
        .mode()
        & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("setting a mode");
}

/// The documented freeze: no write bits anywhere in the bundle, and a read-only
/// runtime file. Evidence refuses a deployment input it could write.
fn freeze(project: &Path) {
    set_tree_mode(&project.join("bundle"), 0o555, 0o444);
    set_mode(&project.join("runtime.yaml"), 0o444);
}

/// Restore write permissions so the temporary directory can be removed.
fn unfreeze(project: &Path) {
    set_tree_mode(&project.join("bundle"), 0o755, 0o644);
    set_mode(&project.join("runtime.yaml"), 0o644);
    set_mode(&project.join("secrets"), 0o700);
}

fn set_tree_mode(path: &Path, directory_mode: u32, file_mode: u32) {
    let metadata = fs::symlink_metadata(path).expect("tree entry");
    if metadata.is_dir() {
        set_mode(path, 0o755);
        for entry in fs::read_dir(path).expect("reading a directory") {
            set_tree_mode(
                &entry.expect("tree entry").path(),
                directory_mode,
                file_mode,
            );
        }
        set_mode(path, directory_mode);
    } else {
        set_mode(path, file_mode);
    }
}

/// `doctor` is the command a newcomer reaches for first, and the project they
/// have just authored is not the shape it inspects. The refusal names the
/// shape it needs and both commands that move forward from an editable one.
#[test]
fn doctor_names_the_next_commands_when_the_project_is_still_editable() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("over18");
    let created = evidencectl(&[
        "init",
        project.to_str().expect("project path"),
        "--transport",
        "sqlite-extract",
        "--profile",
        "local",
    ]);
    assert!(created.status.success(), "{}", stderr_of(&created));

    let output = evidencectl_in(Some(&project), &["artifact", "inspect", "."]);

    assert!(
        !output.status.success(),
        "artifact inspect walks a deployment target only"
    );
    let message = stderr_of(&output);
    assert!(
        message.contains("editable project"),
        "the refusal must name the shape it was handed: {message}"
    );
    assert!(
        message.contains("evidencectl package"),
        "the refusal must name the command that produces a candidate: {message}"
    );
    assert!(
        message.contains("evidencectl test"),
        "the refusal must name the command that checks an editable project: {message}"
    );
}

#[test]
fn doctor_names_the_package_command_for_a_directory_that_is_neither_shape() {
    let workspace = tempfile::tempdir().expect("tempdir");

    let output = evidencectl_in(Some(workspace.path()), &["artifact", "inspect", "."]);

    assert!(!output.status.success());
    let message = stderr_of(&output);
    assert!(
        message.contains("deployment target"),
        "the refusal must name the shape it needs: {message}"
    );
    assert!(
        message.contains("evidencectl package"),
        "the refusal must name the command that produces one: {message}"
    );
}

#[test]
fn doctor_project_shape_refusal_is_one_value_safe_json_diagnostic() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let output = evidencectl_in(
        Some(workspace.path()),
        &["--format", "json", "artifact", "inspect", "."],
    );

    assert_eq!(output.status.code(), Some(1));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("artifact inspect refusal JSON");
    assert_eq!(report["command"], "artifact inspect");
    assert_eq!(report["status"], "domain-refusal");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics array");
    assert_eq!(diagnostics.len(), 1);
    let diagnostic = diagnostics[0].as_object().expect("diagnostic object");
    assert_eq!(
        diagnostic
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        [
            "artifact",
            "code",
            "message",
            "path",
            "severity",
            "suggestedAction",
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(diagnostic["code"], "evidence.doctor.project-shape");
    assert!(diagnostic["message"]
        .as_str()
        .expect("message")
        .contains("deployment target"));
    assert!(diagnostic["suggestedAction"]
        .as_str()
        .expect("suggested action")
        .contains("evidencectl package"));
}

#[test]
fn runtime_doctor_reports_unsafe_secret_root_as_a_configuration_refusal() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let runtime = workspace.path().join("runtime.yaml");
    fs::write(&runtime, "version: 1\n").expect("runtime");
    let binary = workspace.path().join("evidence");
    fs::write(
        &binary,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then printf 'evidence {}\n'; exit 0; fi
case " $* " in
  *" --require-runtime-dependencies "*)
    printf '%s\n' '{{"diagnostics":[{{"severity":"error","code":"platform.secret-root.unsafe-directory","path":"/secretProviders/file/root","message":"the secret root is writable by group or other","suggestedAction":"Clear group and other write permissions on the secret root."}}]}}'
    exit 1 ;;
  *) printf '%s\n' '{{"diagnostics":[]}}' ;;
esac
"#,
            registry_platform_buildinfo::DISPLAY_VERSION,
        ),
    )
    .expect("Evidence stub");
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).expect("Evidence stub mode");
    executable::wait_until_executable(&binary);
    let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["--format", "json", "doctor", "--runtime-config"])
        .arg(&runtime)
        .arg("--evidence-bin")
        .arg(&binary)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .expect("runtime doctor");
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON report");
    assert_eq!(report["status"], "domain-refusal");
    assert!(String::from_utf8_lossy(&output.stdout).contains("/secretProviders/file/root"));
}

#[test]
fn delegated_runtime_bounds_are_operational_and_never_disclose_child_output() {
    const CHILD_CANARY: &str = "delegated-runtime-output-canary";
    let cases = [
        ("timeout", "sleep 60", Some("20")),
        (
            "output-limit",
            "yes delegated-runtime-output-canary | head -c 1050000",
            None,
        ),
    ];

    for (case, behavior, deadline) in cases {
        for format in ["human", "json"] {
            let workspace = tempfile::tempdir().expect("tempdir");
            let runtime = workspace.path().join("runtime.yaml");
            fs::write(&runtime, "version: 1\n").expect("runtime");
            let binary = workspace.path().join("evidence");
            fs::write(
                &binary,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'evidence {}\\n'; exit 0; fi\n{behavior}\n",
                    registry_platform_buildinfo::DISPLAY_VERSION
                ),
            )
            .expect("Evidence stub");
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))
                .expect("Evidence stub mode");
            executable::wait_until_executable(&binary);

            let mut command = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
            command
                .args(["--format", format, "doctor", "--runtime-config"])
                .arg(&runtime)
                .arg("--evidence-bin")
                .arg(&binary);
            if let Some(deadline) = deadline {
                command.env("EVIDENCECTL_TEST_DOCTOR_DEADLINE_MS", deadline);
            }
            let output = command.output().expect("runtime doctor");
            assert_eq!(output.status.code(), Some(3), "{case} in {format}");
            let rendered = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                !rendered.contains(CHILD_CANARY),
                "{case} leaked: {rendered}"
            );
            assert!(
                rendered.contains("evidence.doctor.runtime-check-unavailable"),
                "{case} in {format}: {rendered}"
            );
            assert_eq!(
                rendered
                    .matches("evidence.doctor.runtime-check-unavailable")
                    .count(),
                1,
                "{case} emitted more than one diagnostic in {format}: {rendered}"
            );

            if format == "json" {
                assert!(output.stderr.is_empty(), "JSON wrote stderr: {rendered}");
                let report: serde_json::Value =
                    serde_json::from_slice(&output.stdout).expect("operational JSON");
                assert_eq!(report["status"], "operational-failure");
                let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
                assert_eq!(diagnostics.len(), 1);
                let diagnostic = diagnostics[0].as_object().expect("diagnostic");
                assert_eq!(
                    diagnostic
                        .keys()
                        .map(String::as_str)
                        .collect::<BTreeSet<_>>(),
                    [
                        "artifact",
                        "code",
                        "message",
                        "path",
                        "severity",
                        "suggestedAction",
                    ]
                    .into_iter()
                    .collect()
                );
            } else {
                assert!(output.stdout.is_empty(), "human output wrote stdout");
            }
        }
    }
}

#[test]
fn delegated_runtime_version_handshake_bounds_are_operational_and_value_safe() {
    const CHILD_CANARY: &str = "delegated-version-handshake-canary";
    let cases = [
        ("timeout", "sleep 60", Some("20")),
        (
            "output-limit",
            "yes delegated-version-handshake-canary | head -c 100000",
            None,
        ),
    ];

    for (case, version_behavior, deadline) in cases {
        for format in ["human", "json"] {
            let workspace = tempfile::tempdir().expect("tempdir");
            let runtime = workspace.path().join("runtime.yaml");
            fs::write(&runtime, "version: 1\n").expect("runtime");
            let binary = workspace.path().join("evidence");
            fs::write(
                &binary,
                format!(
                    "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then {version_behavior}; exit 0; fi\nexit 0\n"
                ),
            )
            .expect("Evidence stub");
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))
                .expect("Evidence stub mode");
            // The version answer of this stub is the behavior under test, so
            // probe with another argument.
            executable::wait_until_executable_with(&binary, "probe");

            let mut command = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
            command
                .args(["--format", format, "doctor", "--runtime-config"])
                .arg(&runtime)
                .arg("--evidence-bin")
                .arg(&binary);
            if let Some(deadline) = deadline {
                command.env("EVIDENCECTL_TEST_DOCTOR_VERSION_DEADLINE_MS", deadline);
            }
            let output = command.output().expect("runtime doctor");
            assert_eq!(output.status.code(), Some(3), "{case} in {format}");
            let rendered = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                !rendered.contains(CHILD_CANARY),
                "{case} leaked: {rendered}"
            );
            assert_eq!(
                rendered
                    .matches("evidence.doctor.runtime-check-unavailable")
                    .count(),
                1,
                "{case} emitted the wrong diagnostics in {format}: {rendered}"
            );

            if format == "json" {
                assert!(output.stderr.is_empty(), "JSON wrote stderr: {rendered}");
                let report: serde_json::Value =
                    serde_json::from_slice(&output.stdout).expect("operational JSON");
                assert_eq!(report["status"], "operational-failure");
                let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
                assert_eq!(diagnostics.len(), 1);
                assert_eq!(
                    diagnostics[0]
                        .as_object()
                        .expect("diagnostic")
                        .keys()
                        .map(String::as_str)
                        .collect::<BTreeSet<_>>(),
                    [
                        "artifact",
                        "code",
                        "message",
                        "path",
                        "severity",
                        "suggestedAction",
                    ]
                    .into_iter()
                    .collect()
                );
            } else {
                assert!(output.stdout.is_empty(), "human output wrote stdout");
            }
        }
    }
}

#[test]
fn doctor_keeps_posture_conflict_and_reports_audit_findings() {
    let workspace = tempfile::tempdir().unwrap();
    let runtime = workspace.path().join("runtime.yaml");
    fs::write(&runtime, "version: 1\n").unwrap();
    let binary = workspace.path().join("evidence");
    fs::write(
        &binary,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then printf 'evidence {}\n'; exit 0; fi
case " $* " in *" --format json "*) ;; *) exit 2 ;; esac
printf '%s' '{{"diagnostics":[{{"severity":"error","code":"evidence.posture.assurance-profile-conflict","path":"/assuranceProfile","artifact":"EvidenceBundle","message":"posture conflict","suggestedAction":"use development package"}}'
case " $* " in *" --offline-dependencies-only --require-audit-under "*) printf '%s' ',{{"severity":"error","code":"evidence.deployment.audit-outside-root","path":"","artifact":"EvidenceRuntimeConfig","message":"audit root refused","suggestedAction":"correct the audit root"}}';; esac
printf '%s\n' ']}}'
exit 1
"#,
            registry_platform_buildinfo::DISPLAY_VERSION,
        ),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    executable::wait_until_executable(&binary);
    let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args([
            "--format",
            "json",
            "doctor",
            "--posture",
            "development",
            "--runtime-config",
        ])
        .arg(&runtime)
        .arg("--evidence-bin")
        .arg(&binary)
        .arg("--require-audit-under")
        .arg(workspace.path())
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let rendered = String::from_utf8_lossy(&output.stdout);
    assert!(
        rendered.contains("evidence.posture.assurance-profile-conflict"),
        "{rendered}"
    );
    assert!(
        rendered.contains("evidence.deployment.audit-outside-root"),
        "{rendered}"
    );
}

#[test]
fn delegated_runtime_configuration_refusal_remains_a_domain_failure() {
    for format in ["human", "json"] {
        let workspace = tempfile::tempdir().expect("tempdir");
        let runtime = workspace.path().join("runtime.yaml");
        fs::write(&runtime, "version: 1\n").expect("runtime");
        let binary = workspace.path().join("evidence");
        fs::write(
            &binary,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf 'evidence {}\\n'; exit 0; fi\nprintf 'evidence: runtime configuration is invalid\\n' >&2\nexit 1\n",
                registry_platform_buildinfo::DISPLAY_VERSION
            ),
        )
        .expect("Evidence stub");
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o700))
            .expect("Evidence stub mode");
        executable::wait_until_executable(&binary);

        let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
            .args(["--format", format, "doctor", "--runtime-config"])
            .arg(&runtime)
            .arg("--evidence-bin")
            .arg(&binary)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .expect("runtime doctor");
        assert_eq!(output.status.code(), Some(1), "{format}");
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            rendered.contains("evidence.runtime.report-unreadable"),
            "{format}: {rendered}"
        );
        if format == "json" {
            assert!(output.stderr.is_empty());
            let report: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("domain JSON");
            assert_eq!(report["status"], "domain-refusal");
            assert_eq!(
                report["diagnostics"][0]["code"],
                "evidence.runtime.report-unreadable"
            );
        } else {
            assert!(
                rendered.contains("runtime configuration is invalid"),
                "{rendered}"
            );
            assert!(output.stdout.is_empty());
        }
    }
}

#[test]
fn doctor_refuses_malformed_successful_dependency_output() {
    let workspace = tempfile::tempdir().unwrap();
    let runtime = workspace.path().join("runtime.yaml");
    fs::write(&runtime, "version: 1\n").unwrap();
    let binary = workspace.path().join("evidence");
    fs::write(
        &binary,
        format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then printf 'evidence {}\n'; exit 0; fi
case " $* " in
  *" --require-runtime-dependencies "*) printf '%s\n' '{{malformed';;
  *) printf '%s\n' '{{"diagnostics":[]}}';;
esac
exit 0
"#,
            registry_platform_buildinfo::DISPLAY_VERSION,
        ),
    )
    .unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    executable::wait_until_executable(&binary);

    let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["--format", "json", "doctor", "--runtime-config"])
        .arg(&runtime)
        .arg("--evidence-bin")
        .arg(&binary)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["status"], "operational-failure");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["code"] == "evidence.runtime.report-unreadable"),
        "{report}"
    );
}

/// An all-green report that never mentions the signer reads as a ready target
/// host. The signer this deployment declares belongs in the report.
#[test]
fn doctor_reports_the_local_signer_it_inspected() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    freeze(&project);

    let output = doctor(&project, &[]);

    assert!(output.status.success(), "{}", stdout_of(&output));
    let report = stdout_of(&output);
    assert!(
        report.contains("PASS: signer"),
        "the signer belongs among the checks: {report}"
    );
    assert!(
        report.contains("local-jwk"),
        "the report must name the signer kind it inspected: {report}"
    );
}

/// A Transit signer resolves against a provider on the target host, which this
/// walk contacts as it contacts nothing else. Saying so is what keeps the
/// all-green report from reading as a ready host.
#[test]
fn doctor_states_that_a_transit_signer_is_settled_on_the_target_host() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    use_transit_signer(&project);
    freeze(&project);

    let output = doctor(&project, &[]);

    assert!(output.status.success(), "{}", stdout_of(&output));
    let report = stdout_of(&output);
    assert!(
        report.contains("transit"),
        "the report must name the signer kind it inspected: {report}"
    );
    assert!(
        report.contains("/run/registry-evidence/transit-proxy.sock"),
        "the report must name the provider it did not reach: {report}"
    );
    assert!(
        report.contains("evidence check"),
        "the report must name what settles the signer on the target host: {report}"
    );
}

#[test]
fn doctor_reports_a_runtime_file_that_declares_no_signer() {
    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join("project");
    provision(&project);
    provision_bearer_token(&project);
    remove_signer(&project);
    freeze(&project);

    let output = doctor(&project, &[]);

    assert!(!output.status.success());
    let report = stdout_of(&output);
    assert!(
        report.contains("FAIL: signer"),
        "a runtime file without a signer cannot start: {report}"
    );
}

#[test]
fn doctor_requires_runtime_config_and_refuses_legacy_and_missing_inputs() {
    const USAGE_CANARY: &str = "deployment-usage-canary";

    let help_output = evidencectl(&["doctor", "--help"]);
    assert!(
        help_output.status.success(),
        "doctor --help failed (exit {:?})",
        help_output.status.code()
    );
    let help = stdout_of(&help_output)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        help.contains("--runtime-config <ABSOLUTE_FILE>")
            && !help.contains("--project")
            && !help.contains("--json"),
        "doctor --help must advertise --runtime-config without retired --project or --json"
    );

    let workspace = tempfile::tempdir().expect("tempdir");
    let project = workspace.path().join(USAGE_CANARY);
    provision(&project);
    provision_bearer_token(&project);
    let project_str = project.to_str().expect("project path");
    let runtime = project.join("runtime.yaml");
    let runtime_str = runtime.to_str().expect("runtime path");

    let cases: &[(&str, &[&str])] = &[
        ("doctor-missing-runtime-config", &["doctor"]),
        (
            "doctor-legacy-project-flag",
            &["doctor", "--project", project_str],
        ),
        (
            "doctor-runtime-config-with-project-flag",
            &[
                "doctor",
                "--runtime-config",
                runtime_str,
                "--project",
                project_str,
            ],
        ),
        ("doctor-positional-project", &["doctor", project_str]),
        ("artifact-inspect-missing-project", &["artifact", "inspect"]),
    ];

    freeze(&project);
    let results: Vec<_> = cases
        .iter()
        .map(|&(case, arguments)| {
            let human = evidencectl_in(Some(&project), arguments);
            let json = evidencectl_in(Some(&project), &[&["--format", "json"], arguments].concat());
            (case, human, json)
        })
        .collect();
    unfreeze(&project);

    for (case, human, json) in results {
        assert_eq!(human.status.code(), Some(2), "{case} (human): exit 2");
        assert!(
            human.stdout.is_empty(),
            "{case} (human): usage refusal wrote to stdout"
        );
        let stderr = stderr_of(&human);
        assert!(
            stderr.starts_with("error[evidencectl.usage]")
                && !stderr.contains(USAGE_CANARY)
                && !stderr.contains("PASS:")
                && !stderr.contains("FAIL:"),
            "{case} (human): unexpected or leaky usage refusal"
        );

        assert_eq!(json.status.code(), Some(2), "{case} (json): exit 2");
        assert!(
            json.stderr.is_empty(),
            "{case} (json): stderr must be empty"
        );
        let stdout = stdout_of(&json);
        assert!(
            !stdout.contains(USAGE_CANARY) && !stdout.contains("\"checks\""),
            "{case} (json): usage refusal leaked input or ran artifact inspection"
        );
        assert_eq!(
            stdout.lines().filter(|line| !line.is_empty()).count(),
            1,
            "{case} (json): expected one JSON document"
        );
        let report: serde_json::Value = serde_json::from_str(stdout.trim())
            .unwrap_or_else(|_| panic!("{case} (json): invalid JSON usage report"));
        assert_eq!(
            (
                report["ok"].as_bool(),
                report["command"].as_str(),
                report["status"].as_str(),
                report["diagnostics"][0]["code"].as_str(),
            ),
            (
                Some(false),
                Some("usage"),
                Some("usage-error"),
                Some("evidencectl.usage"),
            ),
            "{case} (json): unexpected usage envelope"
        );
    }
}

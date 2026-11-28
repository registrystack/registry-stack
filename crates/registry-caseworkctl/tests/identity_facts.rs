// SPDX-License-Identifier: Apache-2.0
//! CLI tests for `caseworkctl generate identity-facts --issuer`.

use std::fs;
use std::path::{Path, PathBuf};

use registry_thunderid_tooling::identity_facts::{self, Admission, IdentityFacts};
use serde_json::Value;

#[path = "support/cli.rs"]
#[allow(dead_code)]
mod cli;

fn canonical_example() -> PathBuf {
    fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/casework/examples/canonical-review"),
    )
    .expect("canonical-review example resolves")
}

fn fixture(name: &str) -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join(name)).expect("fixture resolves")
}

fn write_runtime(directory: &Path, yaml: &str) -> PathBuf {
    let path = directory.join("runtime.yaml");
    fs::write(&path, yaml).expect("write runtime fixture");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod 600 runtime");
    }
    path
}

fn two_issuer_runtime_yaml() -> String {
    let base = fs::read_to_string(fixture(
        "tests/fixtures/identity/runtime-task-authority.yaml",
    ))
    .expect("read task authority runtime fixture");
    let main_block = "      main:\n        issuer: https://identity.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients:\n          - casework-staff\n          - task-agent\n          - task-status\n        assertionIssuers:\n          task-agent:\n            - https://casework.example.test\n";
    assert!(base.contains(main_block));
    base.replace(
        main_block,
        "      staff-issuer:\n        issuer: https://staff.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients:\n          - casework-staff\n          - task-agent\n          - task-status\n        accessProfiles: [staff, supervisor, administrator]\n        assertionIssuers:\n          task-agent:\n            - https://casework.example.test\n      partner-issuer:\n        issuer: https://partners.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients:\n          - partner-batch\n        accessProfiles: [requester]\n",
    )
}

fn run_generate(
    project: &Path,
    runtime: &Path,
    output: &Path,
    issuer: Option<&str>,
) -> (i32, Value, String) {
    let mut args = vec![
        "--format".to_owned(),
        "json".to_owned(),
        "generate".to_owned(),
        "identity-facts".to_owned(),
        project.display().to_string(),
        "--runtime-config".to_owned(),
        runtime.display().to_string(),
        "--posture".to_owned(),
        "development".to_owned(),
        "--output".to_owned(),
        output.display().to_string(),
    ];
    if let Some(id) = issuer {
        args.push("--issuer".to_owned());
        args.push(id.to_owned());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = cli::caseworkctl_command(&arg_refs)
        .output()
        .expect("caseworkctl starts");
    let code = result.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    let report = serde_json::from_str(&stdout).unwrap_or_else(|error| {
        panic!("expected JSON report on stdout ({error}): stdout={stdout:?} stderr={stderr:?}")
    });
    (code, report, stderr)
}

fn read_facts(path: &Path) -> IdentityFacts {
    let bytes = fs::read(path).expect("read generated facts");
    identity_facts::read("identity-facts", &bytes).expect("generated facts parse")
}

#[test]
fn generate_identity_facts_requires_issuer_with_two_entries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = write_runtime(dir.path(), &two_issuer_runtime_yaml());
    let output = dir.path().join("facts.yaml");

    let (code, report, _) = run_generate(&canonical_example(), &runtime, &output, None);
    assert_eq!(code, 1, "report={report}");
    assert_eq!(report["ok"], false);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics array");
    assert!(
        diagnostics.iter().any(|diag| {
            diag["code"] == "identity.facts.issuer-required"
                && diag["message"]
                    .as_str()
                    .is_some_and(|message| message.contains("--issuer"))
        }),
        "expected identity.facts.issuer-required naming --issuer, got: {report}"
    );
    assert!(!output.exists(), "refused command must write nothing");
}

#[test]
fn generate_identity_facts_refuses_an_unknown_issuer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = write_runtime(dir.path(), &two_issuer_runtime_yaml());
    let output = dir.path().join("facts.yaml");

    let (code, report, _) =
        run_generate(&canonical_example(), &runtime, &output, Some("nonexistent"));
    assert_eq!(code, 1, "report={report}");
    assert_eq!(report["ok"], false);
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics array");
    assert!(
        diagnostics
            .iter()
            .any(|diag| diag["code"] == "identity.facts.unknown-issuer"),
        "expected identity.facts.unknown-issuer, got: {report}"
    );
    assert!(!output.exists(), "refused command must write nothing");
}

#[test]
fn two_entries_reaching_different_profiles_give_different_facts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let runtime = write_runtime(dir.path(), &two_issuer_runtime_yaml());
    let staff_output = dir.path().join("staff-facts.yaml");
    let partner_output = dir.path().join("partner-facts.yaml");

    let (staff_code, staff_report, _) = run_generate(
        &canonical_example(),
        &runtime,
        &staff_output,
        Some("staff-issuer"),
    );
    assert_eq!(staff_code, 0, "staff_report={staff_report}");
    assert_eq!(staff_report["ok"], true);

    let (partner_code, partner_report, _) = run_generate(
        &canonical_example(),
        &runtime,
        &partner_output,
        Some("partner-issuer"),
    );
    assert_eq!(partner_code, 0, "partner_report={partner_report}");
    assert_eq!(partner_report["ok"], true);

    let staff_facts = read_facts(&staff_output);
    let partner_facts = read_facts(&partner_output);

    assert_eq!(
        staff_facts.issuer,
        "https://staff.example.test/realms/registry"
    );
    assert_eq!(
        staff_facts.allowed_clients,
        Admission::Clients(vec![
            "casework-staff".into(),
            "task-agent".into(),
            "task-status".into(),
        ])
    );
    let staff_profile_ids: Vec<&str> = staff_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(
        staff_profile_ids,
        vec![
            "administrator",
            "staff",
            "supervisor",
            "task-status",
            "task-assert",
        ]
    );
    assert_eq!(staff_facts.assertion_issuers.len(), 1);

    assert_eq!(
        partner_facts.issuer,
        "https://partners.example.test/realms/registry"
    );
    assert_eq!(
        partner_facts.allowed_clients,
        Admission::Clients(vec!["partner-batch".into()])
    );
    let partner_profile_ids: Vec<&str> = partner_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(partner_profile_ids, vec!["requester"]);
    assert!(
        partner_facts.assertion_issuers.is_empty(),
        "partner issuer admits no task authority clients, so assertionIssuers must be empty"
    );
}

#[test]
fn generate_identity_facts_with_one_entry_keeps_issuer_optional_and_accepts_matching_id() {
    let dir = tempfile::tempdir().expect("tempdir");
    let source = fs::read_to_string(fixture(
        "../../products/casework/examples/canonical-review/runtime.example.yaml",
    ))
    .expect("read runtime example");
    let runtime = write_runtime(dir.path(), &source);
    let default_output = dir.path().join("default.yaml");
    let explicit_output = dir.path().join("explicit.yaml");
    let wrong_output = dir.path().join("wrong.yaml");

    let (code, report, _) = run_generate(&canonical_example(), &runtime, &default_output, None);
    assert_eq!(code, 0, "report={report}");

    let (code, report, _) = run_generate(
        &canonical_example(),
        &runtime,
        &explicit_output,
        Some("main"),
    );
    assert_eq!(code, 0, "report={report}");
    assert_eq!(
        fs::read_to_string(&default_output).unwrap(),
        fs::read_to_string(&explicit_output).unwrap()
    );

    let (code, report, _) =
        run_generate(&canonical_example(), &runtime, &wrong_output, Some("other"));
    assert_eq!(code, 1, "report={report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diag| diag["code"] == "identity.facts.unknown-issuer"),
        "report={report}"
    );
    assert!(!wrong_output.exists());
}

#[test]
fn generate_identity_facts_respects_entry_actor_kind_and_never_flattens_partial_client_actor_kinds()
{
    let dir = tempfile::tempdir().expect("tempdir");
    let base = fs::read_to_string(fixture(
        "../../products/casework/examples/canonical-review/runtime.example.yaml",
    ))
    .expect("read runtime example");
    let anchor = "        allowedClients: [casework-client]\n";
    assert!(base.contains(anchor));

    // Entry with fixed entry-level actorKind: service cannot reach human-only profiles.
    let service_only_yaml = base.replace(
        anchor,
        "        allowedClients: [batch-client]\n        actorKind: service\n",
    );
    let service_runtime = write_runtime(dir.path(), &service_only_yaml);
    let service_output = dir.path().join("service.yaml");
    let (code, report, _) = run_generate(
        &canonical_example(),
        &service_runtime,
        &service_output,
        None,
    );
    assert_eq!(code, 0, "report={report}");
    let service_facts = read_facts(&service_output);
    let service_ids: Vec<&str> = service_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(
        service_ids,
        vec!["requester"],
        "service-only entry cannot admit human-only profiles"
    );

    // Entry with partial/mixed clientActorKinds keeps human profiles reachable (never flattened to service).
    let mixed_yaml = base.replace(
        anchor,
        "        allowedClients: [batch-client, staff-app]\n        clientActorKinds:\n          batch-client: service\n",
    );
    let mixed_runtime = write_runtime(dir.path(), &mixed_yaml);
    let mixed_output = dir.path().join("mixed.yaml");
    let (code, report, _) = run_generate(&canonical_example(), &mixed_runtime, &mixed_output, None);
    assert_eq!(code, 0, "report={report}");
    let mixed_facts = read_facts(&mixed_output);
    let mixed_ids: Vec<&str> = mixed_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(
        mixed_ids,
        vec!["administrator", "requester", "staff", "supervisor"],
        "partial clientActorKinds must not be flattened to a single entry-wide actor kind"
    );
}

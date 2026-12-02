// SPDX-License-Identifier: Apache-2.0
//! CLI tests for `caseworkctl generate identity-facts --issuer`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use registry_thunderid_tooling::identity_facts::{self, Admission, IdentityFacts};
use registry_thunderid_tooling::identity_generate::{
    self, Inputs as GenerateInputs, Source as GenerateSource,
};
use registry_thunderid_tooling::ToolingError;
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
    let mixed_requesters: BTreeMap<&str, Option<&[String]>> = mixed_facts
        .access_profiles
        .iter()
        .map(|profile| (profile.id.as_str(), profile.requester_clients.as_deref()))
        .collect();
    assert_eq!(
        mixed_requesters["staff"],
        Some(&["staff-app".to_owned()][..]),
        "service-only batch-client must be omitted from human-only profile requesterClients"
    );
    assert_eq!(
        mixed_requesters["requester"], None,
        "requester profile remains reachable by all admitted clients"
    );
}

#[test]
fn generate_identity_facts_handles_client_actor_kinds_conservatively_and_never_advertises_empty_status_clients(
) {
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Listed entry where every listed client is non-human via clientActorKinds omits human-only profiles.
    let base_simple = fs::read_to_string(fixture(
        "../../products/casework/examples/canonical-review/runtime.example.yaml",
    ))
    .expect("read runtime example");
    let anchor = "        allowedClients: [casework-client]\n";
    assert!(base_simple.contains(anchor));
    let all_non_human_yaml = base_simple.replace(
        anchor,
        "        allowedClients: [batch-service, grant-agent]\n        clientActorKinds:\n          batch-service: service\n          grant-agent: agent\n",
    );
    let all_non_human_runtime = write_runtime(dir.path(), &all_non_human_yaml);
    let all_non_human_output = dir.path().join("all-non-human.yaml");
    let (code, report, _) = run_generate(
        &canonical_example(),
        &all_non_human_runtime,
        &all_non_human_output,
        None,
    );
    assert_eq!(code, 0, "report={report}");
    let all_non_human_facts = read_facts(&all_non_human_output);
    let ids: Vec<&str> = all_non_human_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["requester"],
        "entry whose listed clients are all non-human must omit human-only profiles"
    );

    // 2. Mixed clientActorKinds: human profiles stay reachable via casework-staff, while
    //    task-agent (declared service) cannot assert and task-status (declared human) cannot read status.
    let base_ta = fs::read_to_string(fixture(
        "tests/fixtures/identity/runtime-task-authority.yaml",
    ))
    .expect("read task authority runtime");
    let ta_anchor = "        assertionIssuers:\n";
    assert!(base_ta.contains(ta_anchor));
    let mismatched_kinds_yaml = base_ta.replace(
        ta_anchor,
        "        clientActorKinds:\n          task-agent: service\n          task-status: human\n        assertionIssuers:\n",
    );
    let mismatched_runtime = write_runtime(dir.path(), &mismatched_kinds_yaml);
    let mismatched_output = dir.path().join("mismatched-kinds.yaml");
    let (code, report, _) = run_generate(
        &canonical_example(),
        &mismatched_runtime,
        &mismatched_output,
        None,
    );
    assert_eq!(code, 0, "report={report}");
    let mismatched_facts = read_facts(&mismatched_output);
    let mismatched_ids: Vec<&str> = mismatched_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(
        mismatched_ids,
        vec!["administrator", "requester", "staff", "supervisor"],
        "incompatible clientActorKinds must filter task-status and task-assert while keeping human profiles reachable"
    );
    assert!(
        mismatched_facts.assertion_issuers.is_empty(),
        "no assertionIssuers when every exchange client is incompatible with agent kind"
    );

    // 3. Unrestricted entry alongside a listed entry (so RuntimeConfig accepts taskAuthority)
    //    with empty statusClients and no matching exchange clients must not advertise
    //    task-status, task-assert, or assertionIssuers.
    let unrestricted_empty_yaml = base_ta
        .replace(
            "      main:\n        issuer: https://identity.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients:\n          - casework-staff\n          - task-agent\n          - task-status\n        assertionIssuers:\n          task-agent:\n            - https://casework.example.test\n",
            "      listed:\n        issuer: https://listed.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients:\n          - casework-staff\n      open:\n        issuer: https://open.example.test/realms/registry\n        audience: urn:example:casework\n        allowedClients: unrestricted\n",
        )
        .replace(
            "  statusClients:\n    task-status: urn:example:casework",
            "  statusClients: {}",
        );
    let unrestricted_runtime = write_runtime(dir.path(), &unrestricted_empty_yaml);
    let unrestricted_output = dir.path().join("unrestricted-empty.yaml");
    let (code, report, _) = run_generate(
        &canonical_example(),
        &unrestricted_runtime,
        &unrestricted_output,
        Some("open"),
    );
    assert_eq!(code, 0, "report={report}");
    let unrestricted_facts = read_facts(&unrestricted_output);
    let unrestricted_ids: Vec<&str> = unrestricted_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(
        unrestricted_ids,
        vec!["administrator", "requester", "staff", "supervisor"],
        "unrestricted entry with empty statusClients must not advertise task-status or task-assert"
    );
    assert!(unrestricted_facts.assertion_issuers.is_empty());
}

#[test]
fn mixed_issuer_entry_narrows_human_profile_requester_clients_for_consumer() {
    let dir = tempfile::tempdir().expect("tempdir");
    let base = fs::read_to_string(fixture(
        "../../products/casework/examples/canonical-review/runtime.example.yaml",
    ))
    .expect("read runtime example");
    let anchor = "        allowedClients: [casework-client]\n";
    assert!(base.contains(anchor));

    // 1. Finite mixed entry: batch-client is service-only, staff-app is unrestricted (could be human).
    let mixed_yaml = base.replace(
        anchor,
        "        allowedClients: [batch-client, staff-app]\n        clientActorKinds:\n          batch-client: service\n",
    );
    let mixed_runtime = write_runtime(dir.path(), &mixed_yaml);
    let mixed_output = dir.path().join("mixed-consumer.yaml");
    let (code, report, _) = run_generate(&canonical_example(), &mixed_runtime, &mixed_output, None);
    assert_eq!(code, 0, "report={report}");
    let mixed_bytes = fs::read(&mixed_output).expect("read mixed facts");
    let mixed_facts = identity_facts::read("casework", &mixed_bytes).expect("parse mixed facts");

    for id in ["administrator", "staff", "supervisor"] {
        let profile = mixed_facts
            .access_profiles
            .iter()
            .find(|profile| profile.id == id)
            .unwrap_or_else(|| panic!("missing profile {id}"));
        assert_eq!(
            profile.requester_clients,
            Some(vec!["staff-app".to_owned()]),
            "human-only profile {id} must omit service-only batch-client and list only staff-app"
        );
    }
    let requester = mixed_facts
        .access_profiles
        .iter()
        .find(|profile| profile.id == "requester")
        .expect("requester profile");
    assert_eq!(
        requester.requester_clients, None,
        "ordinary requester profile remains reachable by both batch-client and staff-app"
    );

    // Consumer verification: granting staff via browser app `staff-app` and requester via
    // service client `batch-client` succeeds.
    let jwks_bytes = fs::read(fixture(
        "../registry-thunderid-tooling/fixtures/identity/keys/case-portal.jwks.json",
    ))
    .expect("read sample jwks");
    let mut public_jwks = BTreeMap::new();
    public_jwks.insert("keys/batch-client.jwks.json".to_owned(), jwks_bytes);

    let accepted_deployment = "\
apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit:
  handle: registry
  name: Registry
  description: Casework mixed entry test
clients:
  - id: batch-client
    publicJwksFile: keys/batch-client.jwks.json
    roles: [requester]
browserApps:
  - id: staff-app
    clientSecretRef: secret:env/STAFF_APP_CLIENT_SECRET
    origin: https://staff.casework.example
    redirectUris: [https://staff.casework.example/auth/callback]
    product: casework
    tokenAttributes: [registry_actor_kind, registry_principal]
    roles: [staff]
users:
  - id: officer-one
    username: officer-one
    email: officer.one@agency.example
    passwordRef: secret:env/OFFICER_ONE_PASSWORD
    claims:
      registry_principal: officer-one
    roles: [staff]
";
    let service = GenerateSource {
        label: "service.yaml",
        bytes: b"\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  requester:
    actorKind: service
    accessProfiles:
      casework: [requester]
  staff:
    actorKind: human
    claims: [registry_principal]
    accessProfiles:
      casework: [staff]
",
    };
    let facts_source = [GenerateSource {
        label: "casework.yaml",
        bytes: &mixed_bytes,
    }];
    identity_generate::generate(&GenerateInputs {
        deployment: GenerateSource {
            label: "deployment.yaml",
            bytes: accepted_deployment.as_bytes(),
        },
        service,
        facts: &facts_source,
        public_jwks: &public_jwks,
    })
    .expect("staff-app human grant and batch-client requester grant must be accepted");

    // Consumer verification: a browser app named `batch-client` (declared service in Casework)
    // must be refused for `staff` with `identity.deployment.client-not-admitted`.
    let refused_deployment = "\
apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit:
  handle: registry
  name: Registry
  description: Casework mixed entry refusal test
browserApps:
  - id: batch-client
    clientSecretRef: secret:env/BATCH_CLIENT_SECRET
    origin: https://batch.casework.example
    redirectUris: [https://batch.casework.example/auth/callback]
    product: casework
    tokenAttributes: [registry_actor_kind, registry_principal]
    roles: [staff]
users:
  - id: officer-one
    username: officer-one
    email: officer.one@agency.example
    passwordRef: secret:env/OFFICER_ONE_PASSWORD
    claims:
      registry_principal: officer-one
    roles: [staff]
";
    let error = identity_generate::generate(&GenerateInputs {
        deployment: GenerateSource {
            label: "deployment.yaml",
            bytes: refused_deployment.as_bytes(),
        },
        service,
        facts: &facts_source,
        public_jwks: &BTreeMap::new(),
    })
    .expect_err("service-only batch-client must be refused for staff by the facts consumer");
    let codes: Vec<String> = match error {
        ToolingError::IdentityRefused { code, .. } => vec![code.to_owned()],
        other => other
            .report()
            .expect("diagnostic report")
            .diagnostics()
            .iter()
            .map(|diagnostic| diagnostic.code.clone())
            .collect(),
    };
    assert!(
        codes
            .iter()
            .any(|code| code == "identity.deployment.client-not-admitted"),
        "expected identity.deployment.client-not-admitted, got {codes:?}"
    );

    // 2. Finite entry with service + agent + declared-human + undeclared clients keeps
    //    only the exact human-capable subset (sorted) on human-only profiles.
    let four_client_yaml = base.replace(
        anchor,
        "        allowedClients: [batch-client, grant-agent, staff-web, staff-mobile]\n        clientActorKinds:\n          batch-client: service\n          grant-agent: agent\n          staff-web: human\n",
    );
    let four_client_runtime = write_runtime(dir.path(), &four_client_yaml);
    let four_client_output = dir.path().join("four-client.yaml");
    let (code, report, _) = run_generate(
        &canonical_example(),
        &four_client_runtime,
        &four_client_output,
        None,
    );
    assert_eq!(code, 0, "report={report}");
    let four_client_facts = read_facts(&four_client_output);
    let staff = four_client_facts
        .access_profiles
        .iter()
        .find(|profile| profile.id == "staff")
        .expect("staff profile");
    assert_eq!(
        staff.requester_clients,
        Some(vec!["staff-mobile".to_owned(), "staff-web".to_owned()]),
        "exact human-capable clients (human + undeclared) must be emitted"
    );

    // 3. Unrestricted entry with clientActorKinds preserves unrestricted semantics (requesterClients: None).
    let unrestricted_mixed_yaml = base.replace(
        anchor,
        "        allowedClients: unrestricted\n        clientActorKinds:\n          batch-client: service\n",
    );
    let unrestricted_mixed_runtime = write_runtime(dir.path(), &unrestricted_mixed_yaml);
    let unrestricted_mixed_output = dir.path().join("unrestricted-mixed.yaml");
    let (code, report, _) = run_generate(
        &canonical_example(),
        &unrestricted_mixed_runtime,
        &unrestricted_mixed_output,
        None,
    );
    assert_eq!(code, 0, "report={report}");
    let unrestricted_mixed_facts = read_facts(&unrestricted_mixed_output);
    assert_eq!(
        unrestricted_mixed_facts.allowed_clients,
        Admission::Unrestricted
    );
    for id in ["administrator", "requester", "staff", "supervisor"] {
        let profile = unrestricted_mixed_facts
            .access_profiles
            .iter()
            .find(|profile| profile.id == id)
            .unwrap_or_else(|| panic!("missing profile {id}"));
        assert_eq!(
            profile.requester_clients, None,
            "unrestricted entry must keep requesterClients omitted on {id}"
        );
    }
}

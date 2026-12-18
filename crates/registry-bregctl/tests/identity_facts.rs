// SPDX-License-Identifier: Apache-2.0

//! `bregctl generate identity-facts` states the issuer, audience, admitted
//! clients, claims and access profiles of one registry deployment.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

const GOLDEN: &str = "\
apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: breg
issuer: https://issuer.example.invalid
audience: urn:example:generic-registry
allowedClients:
- generic-registry-client
claims:
  registry_actor_kind: string
  registry_principal: string
  registry_purpose: string
  registry_record_status: string
accessProfiles:
- id: evidence-source
  scopes:
  - registry:evidence:lookup
  purposes:
  - evidence-source-read
  requiredClaims:
  - registry_principal
- id: operator
  scopes:
  - registry:generic:operate
  purposes:
  - registry-operations
  requiredClaims:
  - registry_principal
- id: record-reader
  scopes:
  - registry:generic:read
  purposes:
  - registry-reporting
  requiredClaims:
  - registry_principal
  - registry_record_status
";

/// The facts file `path`, read back through the facts reader.
fn read_facts(path: &Path) -> registry_thunderid_tooling::identity_facts::IdentityFacts {
    let bytes = std::fs::read(path).unwrap();
    registry_thunderid_tooling::identity_facts::read("facts", &bytes).unwrap()
}

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/fixtures/generic-operator-workflows")
}

/// A canonical scratch directory holding the fixture's runtime file with the
/// package and secret roots pointed at directories that exist.
fn runtime(root: &Path) -> PathBuf {
    let root = std::fs::canonicalize(root).unwrap();
    for directory in ["package", "secrets"] {
        std::fs::create_dir(root.join(directory)).unwrap();
    }
    let text = std::fs::read_to_string(fixture().join("runtime.example.yaml")).unwrap();
    // The facts format needs an audience that is an absolute URI; the
    // fixture's bare name is a valid runtime audience but not a valid fact.
    let text = text
        .replace(
            "audience: generic-registry\n",
            "audience: urn:example:generic-registry\n",
        )
        .replace(
            "/replace/me/secrets",
            root.join("secrets").to_str().unwrap(),
        )
        .replace(
            "/replace/me/packages/build-1/package",
            root.join("package").to_str().unwrap(),
        );
    let path = root.join("runtime.yaml");
    std::fs::write(&path, text).unwrap();
    path
}

fn generate(runtime: &Path, output: &Path) -> (bool, String, String) {
    generate_for(&fixture(), runtime, output)
}

fn generate_for(project: &Path, runtime: &Path, output: &Path) -> (bool, String, String) {
    generate_with(project, runtime, output, &[])
}

/// Run the command with `extra` arguments after the required ones.
fn generate_with(
    project: &Path,
    runtime: &Path,
    output: &Path,
    extra: &[&str],
) -> (bool, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = registry_bregctl::run_from(
        [
            OsStr::new("bregctl"),
            OsStr::new("generate"),
            OsStr::new("identity-facts"),
            project.as_os_str(),
            OsStr::new("--runtime-config"),
            runtime.as_os_str(),
            OsStr::new("--output"),
            output.as_os_str(),
        ]
        .into_iter()
        .chain(extra.iter().map(OsStr::new)),
        &mut stdout,
        &mut stderr,
    );
    (
        status == std::process::ExitCode::SUCCESS,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

/// A valid project with one ordinary HTTP profile and one caller-independent
/// profile reserved for a proposing Record hook.
fn project_with_internal_hook(root: &Path) -> PathBuf {
    let project = root.join("hook-project");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(
        project.join("registry.yaml"),
        r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: identity-facts-hook
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://identity-facts.example.invalid
datasets:
  records: {}
recordTypes:
  record:
    primaryDataset: records
    route: records
    mutationMode: mutable
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
    hooks:
      - id: record-created
        phase: after
        trigger: created
        principal: hook-worker
        projection: [label]
        handler: {type: url, destinationId: record-events}
  followup:
    primaryDataset: records
    route: followups
    mutationMode: create-only
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
actions:
  open-followup:
    execution: {mode: immediate}
    inputs:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
    plan:
      type: fixed
      effects:
        - id: followup
          target: {recordType: followup}
          operation: create
          set: {label: {fromInput: label}}
accessProfiles:
  ordinary-reader:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry:generic:read]
    requiredPurposes: [registry-operations]
    permissions:
      records:
        - recordType: record
          operations: [get]
          readableFields: [label]
          rowBoundaries: unrestricted
  hook-worker:
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      actions:
        - action: open-followup
          operations: [invoke]
          targets:
            - {recordType: followup, rowBoundaries: unrestricted}
          results: [followup]
"#,
    )
    .unwrap();
    project
}

#[test]
fn omitted_issuer_profiles_generate_ordinary_facts_with_an_internal_hook() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let project = project_with_internal_hook(scratch.path());
    let output = scratch.path().join("facts.yaml");

    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = read_facts(&output);
    assert_eq!(
        facts
            .access_profiles
            .iter()
            .map(|profile| profile.id.as_str())
            .collect::<Vec<_>>(),
        vec!["ordinary-reader"]
    );
}

#[test]
fn an_explicit_internal_hook_profile_is_refused_for_identity_facts() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(
        &runtime,
        "        allowedClients: [generic-registry-client]\n",
        "        allowedClients: [generic-registry-client]\n        accessProfiles: [hook-worker]\n",
    );
    let project = project_with_internal_hook(scratch.path());
    let output = scratch.path().join("facts.yaml");

    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("identity-facts.unstatable"), "{report}");
    assert!(report.contains("internal access profile"), "{report}");
}

#[test]
fn the_maintained_fixture_states_golden_facts_without_paths_or_secrets() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    assert_eq!(std::fs::read_to_string(&output).unwrap(), GOLDEN);
    let root = runtime.parent().unwrap().to_str().unwrap();
    for forbidden in [root, "/replace/me", "secret:", "audit.jsonl"] {
        let facts = std::fs::read_to_string(&output).unwrap();
        assert!(!facts.contains(forbidden), "facts carry {forbidden}");
    }
    assert!(stdout.contains("facts.yaml"), "{stdout}");
    assert!(!stdout.contains("registry:generic:operate"), "{stdout}");
}

#[test]
fn a_call_context_verifier_whose_keys_are_not_mounted_is_stated_as_not_compared() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    // The secret root holds no call context key set, and the issuer's keys
    // are fetched at run time.
    edit_runtime(
        &runtime,
        "  authorityClaims:\n",
        "  callContext:\n    trustDomain: https://session.example.test\n    jwksSource:\n      type: static\n      documentRef: secret:file/call-context.jwks.json\n  authorityClaims:\n",
    );
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(&output).unwrap(),
        format!("{GOLDEN}callContext:\n  type: not-compared\n")
    );
}

#[test]
fn an_existing_output_is_refused_and_left_unchanged() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let output = runtime.parent().unwrap().join("facts.yaml");
    std::fs::write(&output, "keep").unwrap();
    let (ok, _, _) = generate(&runtime, &output);
    assert!(!ok);
    assert_eq!(std::fs::read_to_string(&output).unwrap(), "keep");
}

#[test]
fn native_inventory_report_matches_the_independently_compiled_external_views_project() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::process::Command;

    use registry_breg::compiler::{compile_project, CompileProfile};
    use registry_breg::contract::parse_project_yaml;
    use registry_thunderid_tooling::identity_facts::ClaimType;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};

    // The archived witness used a copy of this project. Check the maintained
    // source directly so the publisher and witness exercise the same input.
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/external-views")
        .canonicalize()
        .unwrap();
    let authored = parse_project_yaml(&std::fs::read(project.join("registry.yaml")).unwrap())
        .expect("the donor is readable");
    let compiled = compile_project(&authored, &[], CompileProfile::Authoring)
        .expect("the separate compiler produces the donor inventory");
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(
        &runtime,
        "allowedClients: [generic-registry-client]",
        "allowedClients: [officer, restricted, licensing-refresh, staff-app]",
    );
    let first = scratch.path().join("first-facts.yaml");
    let second = scratch.path().join("second-facts.yaml");
    let native = |output: &Path| {
        Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .args(["--format", "json", "generate", "identity-facts"])
            .arg(&project)
            .arg("--runtime-config")
            .arg(&runtime)
            .arg("--output")
            .arg(output)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .expect("native bregctl starts")
    };
    let report = |output: &Path| {
        let result = native(output);
        assert!(result.status.success(), "native writer refused the fixture");
        assert!(result.stderr.is_empty(), "unexpected native writer stderr");
        let mut report: Value = registry_platform_canonical_json::parse_json_strict(&result.stdout)
            .expect("the completed report is unique-member JSON");
        assert_eq!(report["kind"], "BRegCtlReport");
        assert_eq!(
            report["apiVersion"],
            registry_bregctl::CTL_REPORT_API_VERSION
        );
        assert_eq!(report["command"], "generate");
        assert_eq!(report["status"], "complete");
        assert_eq!(report["ok"], true);
        assert_eq!(report["revision"], compiled.revision());
        #[cfg(feature = "schema")]
        {
            let schemas = registry_bregctl::tool_schema::documents().unwrap();
            let schema = serde_json::from_str(&schemas["ctl-report.v1alpha1.schema.json"])
                .expect("generated report schema is JSON");
            let validator = jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&schema)
                .expect("generated report schema compiles");
            assert!(
                validator.is_valid(&report),
                "native report violates its schema"
            );
        }
        let bytes = std::fs::read(output).unwrap();
        let mut digest = String::new();
        for byte in Sha256::digest(&bytes) {
            write!(digest, "{byte:02x}").unwrap();
        }
        let artifact = &mut report["artifacts"][0];
        assert_eq!(
            *artifact,
            json!({
                "path": output,
                "byteLength": bytes.len(),
                "mediaType": "application/yaml",
                "sha256": digest,
            })
        );
        artifact["path"] = json!("identity-facts.yaml");
        (bytes, report)
    };
    let (facts_bytes, first_report) = report(&first);
    assert_eq!((facts_bytes.clone(), first_report.clone()), report(&second));
    let facts = read_facts(&first);
    assert_eq!(
        first_report["explanation"]["identityFacts"],
        json!({"accessProfiles": facts.access_profiles.len(), "claims": facts.claims.len()})
    );

    let mut expected = BTreeMap::new();
    for entity in compiled.entities().values() {
        for profile in entity.access_profiles.values() {
            let entry = expected.entry(profile.id.as_str()).or_insert_with(|| {
                (
                    profile.required_scopes.as_set(),
                    profile.required_purposes.as_set(),
                    profile.requester_clients.as_set(),
                    BTreeSet::new(),
                )
            });
            entry.3.insert(profile.principal_claim.as_str());
            entry.3.extend(
                profile
                    .row_boundaries
                    .iter()
                    .filter_map(|boundary| boundary.claim()),
            );
        }
    }
    assert_eq!(facts.access_profiles.len(), expected.len());
    for profile in &facts.access_profiles {
        let (scopes, purposes, clients, required_claims) = &expected[profile.id.as_str()];
        assert_eq!(
            profile.scopes.iter().cloned().collect::<BTreeSet<_>>(),
            **scopes
        );
        assert_eq!(
            profile.purposes.iter().cloned().collect::<BTreeSet<_>>(),
            **purposes
        );
        assert_eq!(
            profile
                .requester_clients
                .iter()
                .flatten()
                .cloned()
                .collect::<BTreeSet<_>>(),
            **clients,
        );
        assert_eq!(
            profile
                .required_claims
                .iter()
                .map(String::as_str)
                .collect::<BTreeSet<_>>(),
            *required_claims,
        );
    }
    let authority = registry_breg::authority::authority_inventory(&compiled).unwrap();
    for (name, claim) in authority.direct_claims {
        let kind = if claim.multi_value {
            ClaimType::StringArray
        } else {
            ClaimType::String
        };
        assert_eq!(facts.claims[&name], kind);
    }

    let schema = serde_json::from_str(include_str!(
        "../../../products/platform/schemas/identity-facts.schema.json"
    ))
    .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let facts_value = serde_json::to_value(facts).unwrap();
    assert!(validator.is_valid(&facts_value));
    let mut malformed = facts_value;
    malformed["unrecognized"] = json!("synthetic-refusal");
    assert!(!validator.is_valid(&malformed));
    assert!(registry_thunderid_tooling::identity_facts::read(
        "malformed",
        &serde_json::to_vec(&malformed).unwrap(),
    )
    .is_err());
    let refusal = native(&first);
    assert_eq!(refusal.status.code(), Some(1));
    let refusal = registry_platform_canonical_json::parse_json_strict(&refusal.stdout).unwrap();
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "identity-facts.output-exists"
    );
    assert_eq!(std::fs::read(first).unwrap(), facts_bytes);
}

#[test]
fn an_unrestricted_runtime_states_unrestricted_admission() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let text = std::fs::read_to_string(&runtime).unwrap();
    std::fs::write(
        &runtime,
        text.replace(
            "allowedClients: [generic-registry-client]",
            "allowedClients: unrestricted",
        ),
    )
    .unwrap();
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(std::fs::read_to_string(&output)
        .unwrap()
        .contains("allowedClients: unrestricted"));
}

#[test]
fn a_customized_scope_claim_is_declared_as_an_array_claim() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let text = std::fs::read_to_string(&runtime).unwrap();
    assert!(text.contains("scopeClaim: scope\n"));
    std::fs::write(
        &runtime,
        text.replace("scopeClaim: scope\n", "scopeClaim: registry_scopes\n"),
    )
    .unwrap();
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = std::fs::read_to_string(&output).unwrap();
    assert!(
        facts.contains("  registry_scopes: string-array\n"),
        "{facts}"
    );
}

#[test]
fn the_default_scope_claim_is_not_declared() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = read_facts(&output);
    assert!(!facts.claims.contains_key("scope"), "{:?}", facts.claims);
    assert!(facts
        .access_profiles
        .iter()
        .all(|profile| profile.selected_by.is_empty()));
}

#[test]
fn a_scope_claim_that_names_a_reserved_token_claim_is_refused_and_writes_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(&runtime, "scopeClaim: scope\n", "scopeClaim: client_id\n");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("scopeClaim"), "{report}");
    assert!(report.contains("reserved"), "{report}");
}

#[test]
fn assertion_issuers_are_refused_and_write_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(
        &runtime,
        "        allowedClients: [generic-registry-client]\n",
        "        allowedClients: [generic-registry-client]\n        assertionIssuers:\n          generic-registry-client: [https://assertions.example.test]\n",
    );
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(!ok);
    assert!(!output.exists());
    let text = format!("{stdout}{stderr}");
    assert!(text.contains("identity-facts.unstatable"), "{text}");
    assert!(text.contains("assertionIssuers"), "{text}");
    assert!(text.contains("the server runs"), "{text}");
}

/// A copy of the fixture project whose `evidence-source` profile requires
/// `kind` of whoever holds it. BReg requires the requester client beside it.
fn project_requiring(root: &Path, kind: &str) -> PathBuf {
    let project = root.join("project");
    copy_dir(&fixture(), &project);
    let path = project.join("registry.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let marker = "    requiredScopes: [registry:evidence:lookup]\n";
    assert!(text.contains(marker));
    let requester = "    requesterClients: [generic-registry-client]\n";
    std::fs::write(
        &path,
        text.replace(
            marker,
            &format!("{marker}{requester}    actorKind: {kind}\n"),
        ),
    )
    .unwrap();
    project
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// Edit the runtime file in place.
fn edit_runtime(runtime: &Path, from: &str, to: &str) {
    let text = std::fs::read_to_string(runtime).unwrap();
    assert!(text.contains(from), "runtime lacks {from}");
    std::fs::write(runtime, text.replacen(from, to, 1)).unwrap();
}

const EVIDENCE_SOURCE: &str =
    "- id: evidence-source\n  scopes:\n  - registry:evidence:lookup\n  purposes:\n  - evidence-source-read\n";
/// The claims the fixture's `evidence-source` profile requires on every token.
const EVIDENCE_SOURCE_REQUIRED: &str = "  requiredClaims:\n  - registry_principal\n";

#[test]
fn a_profile_that_requires_a_kind_states_it_as_a_requirement() {
    for kind in ["human", "service"] {
        let scratch = tempfile::tempdir().unwrap();
        let runtime = runtime(scratch.path());
        let project = project_requiring(runtime.parent().unwrap(), kind);
        let output = runtime.parent().unwrap().join("facts.yaml");
        let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
        assert!(ok, "{kind}: {stdout}\n{stderr}");
        let expected = GOLDEN.replace(
            &format!("{EVIDENCE_SOURCE}{EVIDENCE_SOURCE_REQUIRED}"),
            &format!(
                "{EVIDENCE_SOURCE}  requesterClients:\n  - generic-registry-client\n  actorKind: {kind}\n{EVIDENCE_SOURCE_REQUIRED}"
            ),
        );
        assert_eq!(
            std::fs::read_to_string(&output).unwrap(),
            expected,
            "{kind}"
        );
    }
}

#[test]
fn an_agent_profile_is_left_out_and_named() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    // A runtime BReg starts with: an agent profile's requester client must be
    // a trusted actor.
    edit_runtime(
        &runtime,
        "    purpose: registry_purpose\n",
        "    purpose: registry_purpose\n    trustedActors:\n      generic-registry-client: 00000000-0000-4000-8000-000000000001\n",
    );
    let project = project_requiring(runtime.parent().unwrap(), "agent");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(&output).unwrap(),
        GOLDEN
            .replace(
                "audience: urn:example:generic-registry\n",
                "audience: urn:example:generic-registry\ndelegatingClients:\n- generic-registry-client\n",
            )
            .replace(&format!("{EVIDENCE_SOURCE}{EVIDENCE_SOURCE_REQUIRED}"), "")
    );
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("evidence-source"), "{report}");
    assert!(report.contains("delegated or task-grant token"), "{report}");
}

#[test]
fn a_scopeless_agent_profile_does_not_block_the_facts() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(
        &runtime,
        "    purpose: registry_purpose\n",
        "    purpose: registry_purpose\n    trustedActors:\n      generic-registry-client: 00000000-0000-4000-8000-000000000001\n",
    );
    let project = project_requiring(runtime.parent().unwrap(), "agent");
    let registry = project.join("registry.yaml");
    let text = std::fs::read_to_string(&registry).unwrap();
    let scoped = "    requiredScopes: [registry:evidence:lookup]\n";
    assert!(text.contains(scoped));
    std::fs::write(
        &registry,
        text.replace(scoped, "    requiredScopes: unrestricted\n"),
    )
    .unwrap();
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = std::fs::read_to_string(&output).unwrap();
    assert!(!facts.contains("id: evidence-source"), "{facts}");
}

fn generate_json_report(project: &Path, runtime: &Path, output: &Path) -> serde_json::Value {
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .args(["--format", "json", "generate", "identity-facts"])
        .arg(project)
        .arg("--runtime-config")
        .arg(runtime)
        .arg("--output")
        .arg(output)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!stdout.contains("secret:") && !stderr.contains("secret:"));
    assert!(result.status.success(), "{stdout}\n{stderr}");
    assert!(result.stderr.is_empty());
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn delegate_invitation_names_both_scope_free_profiles_and_omits_them_from_facts() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(&runtime, "principal: registry_principal", "principal: sub");
    edit_runtime(
        &runtime,
        "        allowedClients: [generic-registry-client]",
        "        allowedClients:
          - delegate-invitation-exchange
          - registrar
          - delegate-invitation-functions-redeem-service
        clientActorKinds:
          delegate-invitation-exchange: human
          registrar: human
          delegate-invitation-functions-redeem-service: service",
    );
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/platform/examples/service-previews/delegate-invitation/project");
    let output = scratch.path().join("facts.yaml");
    let report = generate_json_report(&project, &runtime, &output);
    let steps = report["nextSteps"].as_array().unwrap();
    for id in ["resident", "delegate"] {
        let omission = format!("`{id}` requires no scope and is left out");
        assert!(
            steps
                .iter()
                .any(|step| step.as_str().unwrap().contains(&omission)),
            "missing omission for {id}"
        );
    }

    assert!(!std::fs::read_to_string(&output)
        .unwrap()
        .contains("secret:"));
    let facts = read_facts(&output);
    assert_eq!(
        facts
            .access_profiles
            .iter()
            .map(|profile| profile.id.as_str())
            .collect::<Vec<_>>(),
        ["delegation-redeemer", "registrar"]
    );
}

#[test]
fn a_scope_free_client_bound_profile_is_left_out_and_named() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(&runtime, "principal: registry_principal", "principal: sub");
    let project = scratch.path().join("project");
    copy_dir(&fixture(), &project);
    let path = project.join("registry.yaml");
    let registry = std::fs::read_to_string(&path)
        .unwrap()
        .replace("principalClaim: registry_principal", "principalClaim: sub");
    std::fs::write(&path, registry).unwrap();
    edit_runtime(
        &path,
        "    requiredScopes: [registry:generic:read]\n    requiredPurposes: [registry-reporting]\n",
        "    requiredScopes: unrestricted\n    requesterClients: [generic-registry-client]\n    actorKind: human\n",
    );
    edit_runtime(&path, "claim: registry_record_status", "claim: sub");

    for (name, expected) in [
        ("mixed", vec!["evidence-source", "operator"]),
        ("exchange-only", vec![]),
    ] {
        if expected.is_empty() {
            edit_runtime(
                &runtime,
                "        allowedClients: [generic-registry-client]\n",
                "        allowedClients: [generic-registry-client]\n        accessProfiles: [record-reader]\n",
            );
        }
        let output = scratch.path().join(format!("{name}.yaml"));
        let report = generate_json_report(&project, &runtime, &output);
        let steps = report["nextSteps"].as_array().unwrap();
        assert!(
            steps.iter().any(|step| {
                let step = step.as_str().unwrap();
                step.contains("`record-reader`") && step.contains("requires no scope")
            }),
            "{report}"
        );
        let facts = read_facts(&output);
        assert!(!facts.claims.contains_key("sub"));
        assert_eq!(
            facts
                .access_profiles
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>(),
            expected
        );

        use registry_thunderid_tooling::identity_generate::{generate, Inputs, Source};
        let facts_bytes = std::fs::read(&output).unwrap();
        let error = generate(&Inputs {
            deployment: Source {
                label: "identity-deployment.yaml",
                bytes: b"apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit: {handle: registry, name: Registry}
browserApps:
  - id: generic-registry-client
    clientSecretRef: secret:env/PORTAL_SECRET
    origin: https://pages.example.invalid
    redirectUris: [https://pages.example.invalid/callback]
    product: breg
    tokenAttributes: [registry_actor_kind]
    roles: [reader]
",
            },
            service: Source {
                label: "service.yaml",
                bytes: b"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  reader:
    actorKind: human
    accessProfiles:
      breg: [record-reader]
",
            },
            facts: &[Source {
                label: "facts.yaml",
                bytes: &facts_bytes,
            }],
            public_jwks: &Default::default(),
        })
        .unwrap_err();
        let [diagnostic] = error.report().unwrap().diagnostics() else {
            panic!("expected exactly one diagnostic: {error}");
        };
        assert_eq!(diagnostic.code, "identity.deployment.unknown-profile");
        assert_eq!(diagnostic.path, "/roles/reader/accessProfiles/breg");
    }
}

#[test]
fn a_scope_free_profile_still_requires_an_admitted_requester_client() {
    for (requesters, message) in [
        ("", "requires no scope"),
        (
            "    requesterClients: [generic-registry-client, other-client]\n",
            "requires no scope",
        ),
        ("    requesterClients: [other-client]\n", "does not admit"),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let runtime = runtime(scratch.path());
        if requesters.contains(", ") {
            edit_runtime(
                &runtime,
                "        allowedClients: [generic-registry-client]\n",
                "        allowedClients: [generic-registry-client, other-client]\n",
            );
        }
        let project = scratch.path().join("project");
        copy_dir(&fixture(), &project);
        edit_runtime(
            &project.join("registry.yaml"),
            "    requiredScopes: [registry:evidence:lookup]\n",
            &format!("    requiredScopes: unrestricted\n{requesters}"),
        );
        let output = scratch.path().join("facts.yaml");
        let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
        assert!(!ok && !output.exists(), "{stdout}\n{stderr}");
        let report = format!("{stdout}{stderr}");
        assert!(report.contains("identity-facts.unstatable"), "{report}");
        assert!(report.contains(message), "{report}");
    }
}

#[test]
fn a_profile_bound_by_different_claims_on_different_record_types_requires_each() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let project = runtime.parent().unwrap().join("project");
    copy_dir(&fixture(), &project);
    let path = project.join("registry.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let marker = "            - field: status\n              claim: registry_record_status\n              operator: equals\n";
    assert_eq!(text.matches(marker).count(), 1);
    let group = "        - recordType: record-group\n          operations: [get]\n          readableFields: [code]\n          rowBoundaries:\n            - field: code\n              claim: registry_group_code\n              operator: equals\n";
    std::fs::write(&path, text.replace(marker, &format!("{marker}{group}"))).unwrap();
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = std::fs::read_to_string(&output).unwrap();
    assert!(
        facts.ends_with(
            "  requiredClaims:\n  - registry_group_code\n  - registry_principal\n  - registry_record_status\n"
        ),
        "{facts}"
    );
}

/// The task-grant claim names are fixed, so a runtime file that still renames
/// one is refused by the reader before any fact is derived.
#[test]
fn a_contextual_claim_name_block_is_refused_and_writes_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(
        &runtime,
        "    purpose: registry_purpose\n",
        "    purpose: registry_purpose\n    contextual:\n      actorKind: registry_kind\n      purpose: registry_purpose\n      grantId: registry_grant_id\n      grantSourceIssuer: registry_grant_source_issuer\n      grantClient: registry_grant_client\n      grantResource: registry_grant_resource\n      grantExp: registry_grant_exp\n      grantBounds: registry_grant_bounds\n      approver: registry_approver\n",
    );
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("config.removed-key"), "{report}");
    assert!(report.contains("authorityClaims/contextual"), "{report}");
    assert!(!report.contains("registry_kind"), "{report}");
}

#[test]
fn a_renamed_purpose_claim_is_refused_and_writes_nothing() {
    // Hosted generation derives and checks a principal's purpose only under
    // registry_purpose, so a token would never carry another name.
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(
        &runtime,
        "    purpose: registry_purpose\n",
        "    purpose: purpose_of_use\n",
    );
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("authorityClaims.purpose"), "{report}");
    assert!(report.contains("support yet"), "{report}");
}

#[test]
fn mandate_checks_state_each_service_once_with_its_own_requirements() {
    use registry_thunderid_tooling::identity_facts::ActorKind;

    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(&runtime, "principal: registry_principal", "principal: sub");
    edit_runtime(&runtime, "    purpose: registry_purpose\n", "");
    edit_runtime(
        &runtime,
        "allowedClients: [generic-registry-client]",
        "allowedClients: [documents-mandate-check, reader]\n        accessProfiles: [document-store-mandates, reader]",
    );
    let project = scratch.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let source = include_str!("../../../products/breg/examples/guardian-for-child/registry.yaml")
        .replace(
            "accessProfiles:",
            r#"accessProfiles:
  document-store-mandates:
    actorKind: service
    principalClaim: sub
    requesterClients: [documents-mandate-check]
    requiredScopes: [registry:mandates:check]
    permissions:
      mandateChecks: [guardianship]
  reader:
    actorKind: service
    principalClaim: sub
    requesterClients: [reader]
    requiredScopes: [registry:person:read]
    permissions:
      mandateChecks: [guardianship]
      records:
        - recordType: person
          operations: [get]
          readableFields: [full-name]
          rowBoundaries:
            - {field: id, claim: person_id, operator: equals}"#,
        );
    std::fs::write(project.join("registry.yaml"), source).unwrap();
    let output = scratch.path().join("facts.yaml");
    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = read_facts(&output);
    let [service, reader] = facts.access_profiles.as_slice() else {
        panic!("expected exactly the two listed service profiles");
    };
    assert_eq!(service.id, "document-store-mandates");
    assert_eq!(service.actor_kind, Some(ActorKind::Service));
    assert_eq!(
        service.requester_clients.as_ref().unwrap(),
        &["documents-mandate-check"]
    );
    assert_eq!(service.scopes, ["registry:mandates:check"]);
    assert!(service.required_claims.is_empty());
    assert!(!facts.claims.contains_key("registry_principal"));
    assert!(!facts.claims.contains_key("sub"));
    assert_eq!(reader.id, "reader");
    assert_eq!(reader.requester_clients.as_ref().unwrap(), &["reader"]);
    assert_eq!(reader.scopes, ["registry:person:read"]);
    assert_eq!(reader.required_claims, ["person_id"]);
}

#[test]
fn a_profile_that_grants_only_an_action_is_stated_with_its_target_boundaries() {
    // `contact-registrar` grants one Action and no record type, so only the
    // Action surface states it; its targets are bound by `district`.
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/fixtures/household-contact-actions");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = std::fs::read_to_string(&output).unwrap();
    assert!(
        facts.contains(
            "- id: contact-registrar\n  scopes:\n  - registry:contact:register\n  purposes:\n  - contact-registration\n  requiredClaims:\n  - district\n  - registry_principal\n"
        ),
        "{facts}"
    );
}

#[test]
fn a_verified_claim_lookup_requires_its_claim() {
    // BReg refuses the lookup when the token lacks the mapped claim, so the
    // profile states it.
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let project = runtime.parent().unwrap().join("project");
    copy_dir(&fixture(), &project);
    let path = project.join("registry.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let marker = "            - selector: by-code\n              valueOrigin: request\n";
    assert_eq!(text.matches(marker).count(), 1);
    let verified = "            - selector: by-code\n              valueOrigin: verified-claim\n              claimMapping:\n                code: registry_record_code\n";
    std::fs::write(&path, text.replace(marker, verified)).unwrap();
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = std::fs::read_to_string(&output).unwrap();
    assert!(
        facts.contains(&format!(
            "{EVIDENCE_SOURCE}  requiredClaims:\n  - registry_principal\n  - registry_record_code\n"
        )),
        "{facts}"
    );
}

#[test]
fn a_row_boundary_on_a_boolean_or_integer_field_is_refused_and_writes_nothing() {
    // BReg reads such a claim as a JSON boolean or integer, and the hosted
    // generator issues a claim value only as a string or a list of strings.
    for (kind, field_type) in [("boolean", "boolean"), ("int64", "int64")] {
        let scratch = tempfile::tempdir().unwrap();
        let runtime = runtime(scratch.path());
        let project = runtime.parent().unwrap().join("project");
        copy_dir(&fixture(), &project);
        let path = project.join("registry.yaml");
        let text = std::fs::read_to_string(&path).unwrap();
        let field_marker = "      - id: status\n        type: vocabulary-code\n        vocabulary: record-status\n        classification: internal\n";
        let boundary_marker = "            - field: status\n              claim: registry_record_status\n              operator: equals\n";
        assert_eq!(text.matches(field_marker).count(), 1);
        assert_eq!(text.matches(boundary_marker).count(), 1);
        let text = text
            .replace(
                field_marker,
                &format!("{field_marker}      - id: tier\n        type: {field_type}\n        classification: internal\n"),
            )
            .replace(
                boundary_marker,
                &format!("{boundary_marker}            - field: tier\n              claim: registry_record_tier\n              operator: equals\n"),
            );
        std::fs::write(&path, text).unwrap();
        let output = runtime.parent().unwrap().join("facts.yaml");
        let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
        assert!(!ok, "{kind}: {stdout}");
        assert!(
            stderr.contains("registry_record_tier")
                && stderr.contains("`record`")
                && stderr.contains("`tier`")
                && stderr.contains(kind),
            "{kind}: {stderr}"
        );
        // The report wraps its lines, so compare the words.
        let words = stderr.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            words.contains("issues a claim value only as a string or a list of strings")
                && !words.contains("every claim value as a string"),
            "{kind}: {stderr}"
        );
        assert!(!output.exists(), "{kind}");
    }
}

/// The runtime with a second issuer entry, `partners`, beside `primary`.
fn two_issuer_runtime(root: &Path) -> PathBuf {
    let runtime = runtime(root);
    edit_runtime(
        &runtime,
        "  authorityClaims:\n",
        "      partners:\n        issuer: https://partners.example.invalid\n        audience: urn:example:partners\n        allowedAlgorithm: ES256\n        scopeSeparator: \" \"\n        allowedClients: [partner-client]\n        maximumTokenLifetimeSeconds: 300\n        leewayMilliseconds: 30000\n        jwksSource:\n          type: discovery\n  authorityClaims:\n",
    );
    runtime
}

#[test]
fn two_entries_without_an_issuer_are_refused_and_write_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    let report = format!("{stdout}{stderr}");
    assert!(
        report.contains("identity.facts.issuer-required"),
        "{report}"
    );
    assert!(report.contains("--issuer"), "{report}");
    assert!(!report.contains("issuer.example.invalid"), "{report}");
}

#[test]
fn an_issuer_that_names_no_entry_is_refused_and_writes_nothing() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) =
        generate_with(&fixture(), &runtime, &output, &["--issuer", "missing"]);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("identity.facts.unknown-issuer"), "{report}");
}

#[test]
fn a_named_issuer_states_the_facts_of_that_entry() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) =
        generate_with(&fixture(), &runtime, &output, &["--issuer", "partners"]);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = std::fs::read_to_string(&output).unwrap();
    assert!(
        facts.contains("issuer: https://partners.example.invalid\n"),
        "{facts}"
    );
    assert!(
        facts.contains("audience: urn:example:partners\n"),
        "{facts}"
    );
    assert!(facts.contains("- partner-client\n"), "{facts}");
    assert!(!facts.contains("generic-registry-client"), "{facts}");
}

#[test]
fn one_entry_needs_no_issuer_and_may_be_named() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let unnamed = runtime.parent().unwrap().join("unnamed.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &unnamed);
    assert!(ok, "{stdout}\n{stderr}");
    let named = runtime.parent().unwrap().join("named.yaml");
    let (ok, stdout, stderr) =
        generate_with(&fixture(), &runtime, &named, &["--issuer", "primary"]);
    assert!(ok, "{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read_to_string(&unnamed).unwrap(),
        std::fs::read_to_string(&named).unwrap()
    );
}

#[test]
fn an_entry_that_does_not_admit_a_profiles_client_leaves_the_profile_out_of_its_facts() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    let project = project_requiring(runtime.parent().unwrap(), "human");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) =
        generate_with(&project, &runtime, &output, &["--issuer", "partners"]);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = std::fs::read_to_string(&output).unwrap();
    assert!(!facts.contains("id: evidence-source"), "{facts}");
    assert!(facts.contains("id: operator"), "{facts}");
}

#[test]
fn a_named_requester_requires_an_issuer_that_reaches_its_profile() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    let project = project_requiring(runtime.parent().unwrap(), "human");
    edit_runtime(
        &runtime,
        "        allowedClients: [generic-registry-client]\n",
        "        allowedClients: [generic-registry-client]\n        accessProfiles: [record-reader, operator]\n",
    );
    edit_runtime(
        &runtime,
        "        allowedClients: [partner-client]\n",
        "        allowedClients: [partner-client]\n        accessProfiles: [evidence-source]\n",
    );

    let refused = scratch.path().join("refused.yaml");
    let (ok, stdout, stderr) =
        generate_with(&project, &runtime, &refused, &["--issuer", "partners"]);
    assert!(!ok && !refused.exists(), "{stdout}\n{stderr}");
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("identity-facts.unstatable"), "{report}");
    assert!(report.contains("evidence-source"), "{report}");
    assert!(report.contains("allowedClients"), "{report}");

    edit_runtime(
        &project.join("registry.yaml"),
        "    requesterClients: [generic-registry-client]\n",
        "    requesterClients: [partner-client]\n",
    );
    for (issuer, expected_profiles) in [
        ("primary", vec!["operator", "record-reader"]),
        ("partners", vec!["evidence-source"]),
    ] {
        let output = scratch.path().join(format!("{issuer}.yaml"));
        let (ok, stdout, stderr) =
            generate_with(&project, &runtime, &output, &["--issuer", issuer]);
        assert!(ok, "{stdout}\n{stderr}");
        let facts = read_facts(&output);
        assert_eq!(
            facts
                .access_profiles
                .iter()
                .map(|profile| profile.id.as_str())
                .collect::<Vec<_>>(),
            expected_profiles
        );
        if issuer == "partners" {
            assert_eq!(
                facts.access_profiles[0].requester_clients.as_deref(),
                Some(["partner-client".to_owned()].as_slice())
            );
        }
    }
}

#[test]
fn an_issuer_on_another_artifact_is_refused() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    let output = scratch.path().join("openapi");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = registry_bregctl::run_from(
        [
            OsStr::new("bregctl"),
            OsStr::new("generate"),
            OsStr::new("openapi"),
            fixture().as_os_str(),
            OsStr::new("--output"),
            output.as_os_str(),
            OsStr::new("--issuer"),
            OsStr::new("primary"),
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_ne!(status, std::process::ExitCode::SUCCESS);
    let report = format!(
        "{}{}",
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap()
    );
    assert!(
        report.contains("--issuer applies to generate identity-facts"),
        "{report}"
    );
    assert!(!output.exists());
    assert!(runtime.exists());
}

/// The runtime with its scope claim renamed to `name`.
fn runtime_with_scope_claim(root: &Path, name: &str) -> PathBuf {
    let runtime = runtime(root);
    edit_runtime(
        &runtime,
        "scopeClaim: scope\n",
        &format!("scopeClaim: {name}\n"),
    );
    runtime
}

#[test]
fn a_renamed_scope_claim_selects_each_profile_by_its_scopes() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime_with_scope_claim(scratch.path(), "registry_scopes");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");
    let facts = read_facts(&output);
    assert_eq!(facts.access_profiles.len(), 3);
    for profile in &facts.access_profiles {
        assert_eq!(
            profile.selected_by,
            std::collections::BTreeMap::from([(
                "registry_scopes".to_owned(),
                profile.scopes.clone()
            )]),
            "{}",
            profile.id
        );
    }
}

#[test]
fn a_scope_claim_the_facts_reader_reserves_is_refused_naming_the_setting() {
    for reserved in ["scp", "roles", "registry-scopes"] {
        let scratch = tempfile::tempdir().unwrap();
        let runtime = runtime_with_scope_claim(scratch.path(), reserved);
        let output = runtime.parent().unwrap().join("facts.yaml");
        let (ok, stdout, stderr) = generate(&runtime, &output);
        assert!(!ok, "{reserved}: {stdout}\n{stderr}");
        assert!(!output.exists());
        let report = format!("{stdout}{stderr}")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            report.contains("authentication.oidc.issuers.primary.scopeClaim"),
            "{reserved}: {report}"
        );
        assert!(
            report.contains("a name with characters other than letters, digits and `_`"),
            "{reserved}: {report}"
        );
    }
}

/// An identity deployment that grants `generic-registry-client` the profile
/// `record-reader` and states `scopes` under the renamed scope claim.
fn deployment_stating(scopes: &str) -> String {
    format!(
        "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit:
  handle: registry
  name: Registry
  description: Registry Stack deployment
clients:
  - id: generic-registry-client
    publicJwksFile: keys/client.jwks.json
    roles: [reader]
    claims:
      registry_principal: reader-one
      registry_record_status: open
      registry_scopes: {scopes}
"
    )
}

fn run_generator(
    facts: &Path,
    deployment: &str,
) -> Result<(), registry_thunderid_tooling::ToolingError> {
    let facts_text = std::fs::read_to_string(facts).unwrap();
    let key = std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../registry-thunderid-tooling/fixtures/identity/keys/case-portal.jwks.json"),
    )
    .unwrap();
    let jwks = std::collections::BTreeMap::from([("keys/client.jwks.json".to_owned(), key)]);
    let sources = [registry_thunderid_tooling::identity_generate::Source {
        label: "breg",
        bytes: facts_text.as_bytes(),
    }];
    registry_thunderid_tooling::identity_generate::generate(
        &registry_thunderid_tooling::identity_generate::Inputs {
            deployment: registry_thunderid_tooling::identity_generate::Source {
                label: "deployment.yaml",
                bytes: deployment.as_bytes(),
            },
            service: registry_thunderid_tooling::identity_generate::Source {
                label: "service.yaml",
                bytes: b"\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  reader:
    actorKind: service
    claims: [registry_principal, registry_record_status]
    accessProfiles:
      breg: [record-reader]
",
            },
            facts: &sources,
            public_jwks: &jwks,
        },
    )
    .map(|_| ())
}

#[test]
fn the_generator_refuses_a_renamed_scope_claim_that_exceeds_the_grants() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime_with_scope_claim(scratch.path(), "registry_scopes");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate(&runtime, &output);
    assert!(ok, "{stdout}\n{stderr}");

    run_generator(&output, &deployment_stating("[registry:generic:read]"))
        .expect("the granted scope is accepted");
    let refused = run_generator(&output, &deployment_stating("[registry:generic:operate]"))
        .expect_err("a scope the grants do not give is refused");
    let report = refused.report().expect("a report").diagnostics().to_vec();
    assert!(
        report
            .iter()
            .any(|diagnostic| diagnostic.code == "identity.deployment.scope-claim-exceeds-grants"),
        "{report:?}"
    );

    // An extra scope that selects no other profile is refused by that check alone.
    let extra = run_generator(
        &output,
        &deployment_stating("[registry:generic:read, registry:other:extra]"),
    )
    .expect_err("an extra scope is refused");
    let codes: Vec<String> = extra
        .report()
        .expect("a report")
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect();
    assert_eq!(codes, ["identity.deployment.scope-claim-exceeds-grants"]);
}

#[test]
fn a_single_entry_refuses_a_requester_client_it_does_not_list_without_naming_it() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(
        &runtime,
        "allowedClients: [generic-registry-client]",
        "allowedClients: [other-client]",
    );
    let project = project_requiring(runtime.parent().unwrap(), "human");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    assert!(
        format!("{stdout}{stderr}").contains("identity-facts.unstatable"),
        "{stdout}{stderr}"
    );
    let report = format!("{stdout}{stderr}")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        report.contains(
            "names a requester client that authentication.oidc.issuers.primary.allowedClients does not admit"
        ),
        "{report}"
    );
    assert!(!report.contains("generic-registry-client"), "{report}");
    assert!(!report.contains("other-client"), "{report}");
}

#[test]
fn a_requester_client_no_entry_lists_is_refused() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    edit_runtime(
        &runtime,
        "allowedClients: [generic-registry-client]",
        "allowedClients: [other-client]",
    );
    let project = project_requiring(runtime.parent().unwrap(), "human");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) =
        generate_with(&project, &runtime, &output, &["--issuer", "partners"]);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("identity-facts.unstatable"), "{report}");
    assert!(report.contains("authentication.oidc.issuers"), "{report}");
    assert!(!report.contains("generic-registry-client"), "{report}");
}

#[test]
fn an_unrestricted_entry_does_not_list_a_named_requester_client() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    edit_runtime(
        &runtime,
        "allowedClients: [generic-registry-client]",
        "allowedClients: unrestricted",
    );
    let project = project_requiring(runtime.parent().unwrap(), "human");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) =
        generate_with(&project, &runtime, &output, &["--issuer", "partners"]);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
    let report = format!("{stdout}{stderr}");
    assert!(report.contains("identity-facts.unstatable"), "{report}");
    assert!(report.contains("authentication.oidc.issuers"), "{report}");
}

#[test]
fn a_single_unrestricted_entry_does_not_list_a_named_requester_client() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = runtime(scratch.path());
    edit_runtime(
        &runtime,
        "allowedClients: [generic-registry-client]",
        "allowedClients: unrestricted",
    );
    let project = project_requiring(runtime.parent().unwrap(), "human");
    let output = runtime.parent().unwrap().join("facts.yaml");
    let (ok, stdout, stderr) = generate_for(&project, &runtime, &output);
    assert!(!ok, "{stdout}\n{stderr}");
    assert!(!output.exists());
}

#[test]
fn two_issuer_entries_reaching_different_profiles_state_different_facts() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    let text = std::fs::read_to_string(&runtime).unwrap();
    let updated = text
        .replace(
            "        allowedClients: [generic-registry-client]\n",
            "        allowedClients: [generic-registry-client]\n        accessProfiles: [operator]\n",
        )
        .replace(
            "        allowedClients: [partner-client]\n",
            "        allowedClients: [partner-client]\n        accessProfiles: [record-reader]\n",
        );
    assert!(updated.contains("accessProfiles: [operator]"));
    assert!(updated.contains("accessProfiles: [record-reader]"));
    std::fs::write(&runtime, updated).unwrap();

    let primary_out = runtime.parent().unwrap().join("primary-facts.yaml");
    let (ok, stdout, stderr) =
        generate_with(&fixture(), &runtime, &primary_out, &["--issuer", "primary"]);
    assert!(ok, "{stdout}\n{stderr}");
    let primary_facts = read_facts(&primary_out);
    let primary_ids: Vec<&str> = primary_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(primary_ids, ["operator"]);

    let partners_out = runtime.parent().unwrap().join("partners-facts.yaml");
    let (ok, stdout, stderr) = generate_with(
        &fixture(),
        &runtime,
        &partners_out,
        &["--issuer", "partners"],
    );
    assert!(ok, "{stdout}\n{stderr}");
    let partners_facts = read_facts(&partners_out);
    let partners_ids: Vec<&str> = partners_facts
        .access_profiles
        .iter()
        .map(|profile| profile.id.as_str())
        .collect();
    assert_eq!(partners_ids, ["record-reader"]);
}

#[test]
fn delegating_clients_reflect_admitted_trusted_actors() {
    let scratch = tempfile::tempdir().unwrap();
    let runtime = two_issuer_runtime(scratch.path());
    let plain_out = scratch.path().join("plain-facts.yaml");
    let (ok, stdout, stderr) =
        generate_with(&fixture(), &runtime, &plain_out, &["--issuer", "primary"]);
    assert!(ok, "{stdout}\n{stderr}");
    assert!(
        read_facts(&plain_out).delegating_clients.is_empty(),
        "BReg without trustedActors must not declare delegation"
    );

    edit_runtime(
        &runtime,
        "    purpose: registry_purpose\n",
        "    purpose: registry_purpose\n    trustedActors:\n      generic-registry-client: 00000000-0000-4000-8000-000000000001\n      partner-client: 00000000-0000-4000-8000-000000000002\n",
    );
    let check = std::process::Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .arg("check")
        .arg(fixture())
        .arg("--runtime-config")
        .arg(&runtime)
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");

    for (issuer, client) in [
        ("primary", "generic-registry-client"),
        ("partners", "partner-client"),
    ] {
        let output = scratch.path().join(format!("{issuer}-facts.yaml"));
        let (ok, stdout, stderr) =
            generate_with(&fixture(), &runtime, &output, &["--issuer", issuer]);
        assert!(ok, "{stdout}\n{stderr}");
        assert_eq!(read_facts(&output).delegating_clients, [client]);
    }
}

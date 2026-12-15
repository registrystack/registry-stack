#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn export(output: &Path, fields: &str) -> Output {
    export_with_flags(output, fields, &[])
}

fn export_with_flags(output: &Path, fields: &str, flags: &[&str]) -> Output {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/evidence/registry")
        .canonicalize()
        .unwrap();
    Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json", "generate", "evidence-source"])
        .arg(project)
        .args([
            "--access-profile",
            "evidence-source",
            "--record-type",
            "record",
            "--selector",
            "by-code",
            "--selector",
            "by-registration-number",
            "--fields",
            fields,
            "--source-id",
            "registry-status",
            "--connection",
            "registry",
            "--output",
        ])
        .arg(output)
        .args(flags)
        .output()
        .unwrap()
}

#[test]
fn explicit_pack_authentication_is_emitted() {
    let temp = tempfile::tempdir().unwrap();
    let destination = temp.path().canonicalize().unwrap().join("oauth-export");
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/evidence/registry")
        .canonicalize()
        .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json", "generate", "evidence-source"])
        .arg(project)
        .args([
            "--access-profile",
            "evidence-source",
            "--record-type",
            "record",
            "--selector",
            "by-code",
            "--fields",
            "status",
            "--source-id",
            "registry-status",
            "--connection",
            "registry",
            "--authentication",
            "oauth2-private-key-jwt",
            "--output",
        ])
        .arg(&destination)
        .output()
        .unwrap();

    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let pack: Value = serde_norway::from_slice(
        &fs::read(destination.join("adapter-packs/registry-status/pack.yaml")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        pack["endpoints"][0]["authentication"],
        serde_json::json!({"type":"oauth2-private-key-jwt"})
    );
}

#[test]
fn prepare_source_uses_the_lookup_flag() {
    let run = |flag: &str| {
        Command::new(env!("CARGO_BIN_EXE_bregctl"))
            .args(["prepare-source", flag, "by-code", "--help"])
            .output()
            .unwrap()
    };
    let current = run("--lookup");
    assert!(current.status.success(), "{:?}", current);
    let help = String::from_utf8(current.stdout).unwrap();
    assert!(help.contains("--lookup <LOOKUP>"), "{help}");
    assert!(!help.contains("--selector-profile"), "{help}");
    let old = run("--selector-profile");
    assert!(!old.status.success(), "{old:?}");
    assert!(String::from_utf8(old.stderr)
        .unwrap()
        .contains("unexpected argument --selector-profile"));
}

const SOURCE_RUN_ID: &str = "0123456789abcdef0123456789abcdef";
const SOURCE_SELECTION: &[&str] = &[
    "--record-type",
    "record",
    "--selector-field",
    "code",
    "--readable-fields",
    "label",
    "--all-records",
    "--client",
    "source-client",
    "--access-profile",
    "source-reader",
    "--lookup",
    "source-by-code",
];

fn source_apply_flags() -> Vec<&'static str> {
    let mut flags = SOURCE_SELECTION.to_vec();
    flags.push("--apply");
    flags
}

fn ready_source_run(state: &Path) {
    use registry_breg::package::{
        prepare_package, PackageBuildRequest, PackageMigrationPlanInput, PackageSourceFile,
        FIXTURE_JOURNEYS_PATH,
    };
    use registry_platform_config::sha256_uri;
    use std::os::unix::fs::DirBuilderExt as _;

    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/breg/evidence/registry");
    let project = state.join("registry");
    let run = state.join(SOURCE_RUN_ID);
    fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    fs::create_dir(&project).unwrap();
    for file in ["registry.yaml", "dev.yaml", "service.yaml"] {
        fs::copy(fixture.join(file), project.join(file)).unwrap();
    }
    let registry = fs::read(project.join("registry.yaml")).unwrap();
    let model: Value = serde_norway::from_slice(&registry).unwrap();
    let dev = fs::read(project.join("dev.yaml")).unwrap();
    let plan: Value = serde_norway::from_slice(&dev).unwrap();
    let package = run.join("package");
    prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: model["package"]["sourceRevision"].as_str().unwrap().into(),
        schema_fingerprint: sha256_uri(b"fixture"),
        project: PackageSourceFile {
            path: "source/registry.yaml".into(),
            bytes: registry,
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.into(),
            bytes: fs::read(fixture.join(FIXTURE_JOURNEYS_PATH)).unwrap(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .unwrap()
    .publish_to_directory(&package)
    .unwrap();

    let input = json!({
        "run_id": SOURCE_RUN_ID, "project": project, "ttl_seconds": 120,
        "authored_digests": {
            "dev": sha256_uri(&dev),
            "service": sha256_uri(&fs::read(project.join("service.yaml")).unwrap())
        },
        "plan": {
            "issuer": plan["issuer"], "people": {}, "journeyFile": plan["journeyFile"],
            "products": [{"product": "breg", "project": ".", "audience": plan["audiences"]["breg"]}]
        },
        "schema_people": [], "casework_principals": {}, "binaries": {}
    });
    let report = json!({
        "status": "ready", "expires_at": 9999999999_u64,
        "products": {"breg": model["project"]["canonicalBaseIri"]}
    });
    let runtime = json!({
        "package": {"root": package}, "identity": {"databaseId": "fixture"},
        "authentication": {"authorityClaims": {"principal": "registry_principal"}}
    });
    fs::write(run.join("input.json"), input.to_string()).unwrap();
    fs::write(run.join("report.json"), report.to_string()).unwrap();
    fs::write(run.join("breg-runtime.yaml"), runtime.to_string()).unwrap();
}

fn source_files(state: &Path) -> [Vec<u8>; 3] {
    let project = state.join("registry");
    ["registry.yaml", "service.yaml", "dev.yaml"].map(|file| fs::read(project.join(file)).unwrap())
}

fn prepare_source(state: &Path, flags: &[&str], exit: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .env("RSTACK_DEV_STATE_DIR", state)
        .args(["--format", "json", "prepare-source"])
        .arg(state.join("registry"))
        .args(["--run-id", SOURCE_RUN_ID])
        .args(flags)
        .output()
        .unwrap();
    assert!(output.stderr.is_empty());
    assert_eq!(output.status.code(), Some(exit));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let rendered = report.to_string();
    assert!(!rendered.contains("SYNTHETIC-ROW-"));
    if let Some(pair) = flags.windows(2).find(|pair| pair[0] == "--row-value-file") {
        assert!(!rendered.contains(pair[1]));
    }
    report
}

#[test]
fn prepare_source_reports_applied_only_when_it_edits_the_project() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap();
    ready_source_run(&state);
    let lock = state.join(SOURCE_RUN_ID).join("prepare-source.lock");
    let before = source_files(&state);
    let prepare = |flags: &[&str], outcome: &str| {
        let report = prepare_source(&state, flags, 0);
        assert_eq!(report["status"], "complete");
        assert_eq!(report["outcome"], outcome);
        if outcome != "prepared" {
            assert!(
                source_files(&state) == before,
                "{outcome} changed authored files"
            );
            assert!(
                !lock.try_exists().unwrap(),
                "{outcome} created a write lock"
            );
        }
        report
    };
    let inspect = prepare(&[], "inspect");
    assert_eq!(inspect["applied"], false);

    let preview = prepare(SOURCE_SELECTION, "preview");
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["requiresRestart"], false);

    let prepared = prepare(&source_apply_flags(), "prepared");
    assert_eq!(prepared["applied"], true);
    assert_eq!(prepared["requiresRestart"], true);
    let [registry, service, dev] =
        source_files(&state).map(|bytes| serde_norway::from_slice::<Value>(&bytes).unwrap());
    let grant = &registry["accessProfiles"]["source-reader"]["permissions"]["records"][0];
    assert_eq!(grant["operations"], json!(["lookup"]));
    assert_eq!(
        service["roles"]["source-reader"]["accessProfiles"]["breg"],
        json!(["source-reader"])
    );
    assert_eq!(
        dev["people"]["source-client"]["roles"],
        json!(["source-reader"])
    );
}

// Capture the real edits, then replay an interruption after only the registry
// was published. Older compatible journals predate the applied flag.
fn interrupted_source_run(state: &Path, flags: &[&str]) -> [Vec<u8>; 3] {
    use registry_platform_config::sha256_uri;
    use std::os::unix::fs::OpenOptionsExt as _;

    ready_source_run(state);
    let before = source_files(state);
    let mut report = prepare_source(state, flags, 0);
    let after = source_files(state);
    let members = report.as_object_mut().unwrap();
    for key in [
        "apiVersion",
        "kind",
        "version",
        "posture",
        "diagnostics",
        "outcome",
        "applied",
    ] {
        members.remove(key);
    }
    report["status"] = json!("prepared");
    let edit = |i: usize| {
        assert!(before[i] != after[i]);
        json!({"before_sha256": sha256_uri(&before[i]), "after": after[i]})
    };
    let journal =
        json!({"registry": edit(0), "service": edit(1), "plan": edit(2), "report": report});
    let run = state.join(SOURCE_RUN_ID);
    let file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(run.join("source-preparation.json"))
        .unwrap();
    serde_json::to_writer(file, &journal).unwrap();
    fs::write(state.join("registry/service.yaml"), &before[1]).unwrap();
    fs::write(state.join("registry/dev.yaml"), &before[2]).unwrap();
    // Start without a lock file so even creating one on a read is visible.
    fs::remove_file(run.join("prepare-source.lock")).unwrap();
    after
}

fn refused_preparation(state: &Path, flags: &[&str]) -> String {
    let run = state.join(SOURCE_RUN_ID);
    let journal = run.join("source-preparation.json");
    let pending = fs::read(&journal).unwrap();
    let before = source_files(state);
    let report = prepare_source(state, flags, 1);
    assert!(
        source_files(state) == before,
        "refusal changed authored files"
    );
    assert!(
        fs::read(journal).unwrap() == pending,
        "refusal changed the journal"
    );
    if !flags.contains(&"--apply") {
        assert!(
            !run.join("prepare-source.lock").try_exists().unwrap(),
            "created a write lock"
        );
    }
    report["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn assert_recovery_required(state: &Path, flags: &[&str], row_scope: &[&str]) {
    let message = refused_preparation(state, flags);
    assert!(!message.contains("--run-id"));
    assert!(!message.contains('<'));
    assert!(!message.contains("ROW_VALUE_FILE"));
    let message = message
        .to_ascii_lowercase()
        .replace("all records", "all-records");
    for expected in [
        "interrupted apply",
        "--apply",
        "source-by-code",
        "source-client",
        "source-reader",
    ] {
        assert!(message.contains(expected), "missing {expected}");
    }
    for &expected in row_scope {
        assert!(message.contains(expected), "missing row scope {expected}");
    }
}

fn set_source_flag<'a>(flags: &mut [&'a str], flag: &str, value: &'a str) {
    let index = flags.iter().position(|arg| *arg == flag).unwrap();
    flags[index + 1] = value;
}

#[test]
fn prepare_source_pending_inspection_requires_explicit_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap();
    interrupted_source_run(&state, &source_apply_flags());
    assert_recovery_required(&state, &[], &["all-records"]);
}

#[test]
fn prepare_source_pending_preview_requires_explicit_recovery() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap();
    interrupted_source_run(&state, &source_apply_flags());
    assert_recovery_required(&state, SOURCE_SELECTION, &["all-records"]);
}

#[test]
fn prepare_source_recovery_refuses_a_different_recorded_id() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap();
    interrupted_source_run(&state, &source_apply_flags());
    for (flag, different) in [
        ("--lookup", "different-id"),
        ("--client", "different-id"),
        ("--access-profile", "different-id"),
    ] {
        let mut flags = source_apply_flags();
        set_source_flag(&mut flags, flag, different);
        assert_recovery_required(&state, &flags, &["all-records"]);
    }
}

#[test]
fn prepare_source_recovery_checks_the_record_type_lookup_field_and_readable_fields() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap();
    let mut original = source_apply_flags();
    // Both unique identifiers are readable, so switching the lookup field
    // alone leaves the effective grant fields unchanged.
    set_source_flag(
        &mut original,
        "--readable-fields",
        "label,registration-number,code",
    );
    let after = interrupted_source_run(&state, &original);
    for (flag, different) in [
        ("--record-type", "archived-record"),
        ("--selector-field", "registration-number"),
        ("--readable-fields", "label,registration-number,status"),
        ("--readable-fields", "label,status"),
        ("--readable-fields", "label"),
    ] {
        let mut flags = original.clone();
        set_source_flag(&mut flags, flag, different);
        assert_recovery_required(&state, &flags, &["all-records"]);
    }

    // The grant also makes the selector readable for identity verification.
    // Field order and export preflight IDs do not change the recorded edits.
    let mut retry = original;
    set_source_flag(&mut retry, "--readable-fields", "registration-number,label");
    retry.extend([
        "--source-id",
        "other-source",
        "--connection",
        "other-connection",
    ]);
    assert_recovered(&state, &retry, after);
}

#[test]
fn prepare_source_recovery_matches_the_row_value_independently_of_its_path() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap();
    let original = tempfile::NamedTempFile::new_in(&state).unwrap();
    let copy = tempfile::NamedTempFile::new_in(&state).unwrap();
    for file in [&original, &copy] {
        serde_json::to_writer(file.as_file(), "SYNTHETIC-ROW-A").unwrap();
    }
    let mut flags = source_apply_flags();
    flags.retain(|arg| *arg != "--all-records");
    flags.extend([
        "--row-field",
        "registration-number",
        "--row-claim",
        "source_registration",
        "--row-value-file",
        original.path().to_str().unwrap(),
    ]);
    let after = interrupted_source_run(&state, &flags);
    let scope = &["registration-number", "source_registration"];
    fs::write(original.path(), br#""SYNTHETIC-ROW-B""#).unwrap();
    assert_recovery_required(&state, &flags, scope);
    assert_recovery_required(&state, &source_apply_flags(), scope);
    set_source_flag(
        &mut flags,
        "--row-value-file",
        copy.path().to_str().unwrap(),
    );
    for (flag, different) in [("--row-field", "label"), ("--row-claim", "other_claim")] {
        let mut changed = flags.clone();
        set_source_flag(&mut changed, flag, different);
        assert_recovery_required(&state, &changed, scope);
    }
    assert_recovered(&state, &flags, after);
}

#[test]
fn prepare_source_recovery_refuses_an_incomplete_selection() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap();
    interrupted_source_run(&state, &source_apply_flags());
    for missing in [
        &["--record-type", "record"][..],
        &["--selector-field", "code"],
        &["--readable-fields", "label"],
        &["--all-records"],
    ] {
        let mut flags = source_apply_flags();
        flags.retain(|arg| !missing.contains(arg));
        assert_recovery_required(&state, &flags, &["all-records"]);
    }
}

#[test]
fn prepare_source_matching_apply_finishes_an_older_journal() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().canonicalize().unwrap();
    let flags = source_apply_flags();
    let after = interrupted_source_run(&state, &flags);
    assert_recovered(&state, &flags, after);
}

fn assert_recovered(state: &Path, flags: &[&str], after: [Vec<u8>; 3]) {
    let report = prepare_source(state, flags, 0);
    assert!(
        source_files(state) == after,
        "recovery left incomplete edits"
    );
    assert!(!state
        .join(SOURCE_RUN_ID)
        .join("source-preparation.json")
        .try_exists()
        .unwrap());
    assert_eq!(report["outcome"], "prepared");
    assert_eq!(report["requiresRestart"], true);
    assert_eq!(report["applied"], true);
}

#[test]
fn prepare_source_recovery_checks_every_edit_before_writing() {
    for file in ["registry.yaml", "service.yaml", "dev.yaml"] {
        let temp = tempfile::tempdir().unwrap();
        let state = temp.path().canonicalize().unwrap();
        interrupted_source_run(&state, &source_apply_flags());
        fs::write(state.join("registry").join(file), b"# concurrent edit\n").unwrap();
        let message = refused_preparation(&state, &source_apply_flags());
        assert!(message.contains("cannot replace changed authoring file"));
    }
}

#[test]
fn native_export_is_create_only_and_reports_selected_contract() {
    let temp = tempfile::tempdir().unwrap();
    let destination = temp.path().canonicalize().unwrap().join("export");
    let result = export(&destination, "status");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["explanation"]["connection"], "registry");
    assert_eq!(
        report["explanation"]["lookups"].as_object().unwrap().len(),
        2
    );
    assert!(report["explanation"].get("selectorProfiles").is_none());
    let manifest = fs::read(destination.join("source-export.json")).unwrap();
    let source: Value = serde_norway::from_slice(
        &fs::read(destination.join("sources/registry-status.yaml")).unwrap(),
    )
    .unwrap();
    let pack: Value = serde_norway::from_slice(
        &fs::read(destination.join("adapter-packs/registry-status/pack.yaml")).unwrap(),
    )
    .unwrap();
    assert_eq!(source["pack"]["id"], "registry-status");
    assert_eq!(source["route"], "lookup");
    assert_eq!(source["inputs"].as_object().unwrap().len(), 2);
    assert_eq!(
        pack["endpoints"][0]["authentication"]["type"],
        "static-authorization"
    );
    assert!(!String::from_utf8_lossy(&manifest).contains("SYNTHETIC-PRIVATE-LABEL"));
    fs::write(destination.join("author-note"), "preserve this work").unwrap();
    assert!(!export(&destination, "status").status.success());
    assert_eq!(
        fs::read(destination.join("source-export.json")).unwrap(),
        manifest
    );
    assert_eq!(
        fs::read_to_string(destination.join("author-note")).unwrap(),
        "preserve this work"
    );
}

#[test]
fn native_export_refuses_unreadable_facts_without_publishing_partial_files() {
    let temp = tempfile::tempdir().unwrap();
    let destination = temp.path().canonicalize().unwrap().join("refused");
    let result = export(&destination, "label");
    assert!(!result.status.success());
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "breg.evidence-source.refused"
    );
    assert!(!destination.exists());
}

#[test]
fn an_explicit_lookup_project_exports_an_evidence_source_without_edits() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let project = root.join("registry");
    fs::create_dir(&project).unwrap();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/evidence/registry/registry.yaml"),
        project.join("registry.yaml"),
    )
    .unwrap();

    let destination = root.join("export");
    let result = Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json", "generate", "evidence-source"])
        .arg(&project)
        .args([
            "--access-profile",
            "evidence-source",
            "--record-type",
            "record",
            "--selector",
            "by-code",
            "--fields",
            "status",
            "--source-id",
            "registry-status",
            "--connection",
            "registry",
            "--output",
        ])
        .arg(&destination)
        .output()
        .unwrap();

    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        report["explanation"]["lookups"].as_object().unwrap().len(),
        1
    );
    assert!(destination.join("sources/registry-status.yaml").exists());
}

/// The `breg/evidence-source-export` format's example is the manifest this
/// export writes, committed as written. Rewrite it from the repository root:
///
/// ```text
/// bregctl generate evidence-source products/breg/evidence/registry \
///   --access-profile evidence-source --record-type record \
///   --selector by-code --selector by-registration-number --fields status \
///   --source-id registry-status --connection registry --output "$export"
/// cp "$export/source-export.json" products/breg/examples/formats/
/// ```
#[test]
fn committed_example_is_the_manifest_bregctl_writes() {
    let temp = tempfile::tempdir().unwrap();
    let destination = temp.path().canonicalize().unwrap().join("export");
    let result = export(&destination, "status");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let example = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/examples/formats/source-export.json");
    assert!(
        fs::read(destination.join("source-export.json")).unwrap() == fs::read(&example).unwrap(),
        "{example:?} is not the manifest `bregctl generate evidence-source` writes now; \
         rewrite it with the command in this test's comment"
    );
}

fn export_with(output: &Path, extra: &[&str]) -> Output {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/evidence/registry")
        .canonicalize()
        .unwrap();
    Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format", "json", "generate", "evidence-source"])
        .arg(project)
        .args([
            "--access-profile",
            "evidence-source",
            "--record-type",
            "record",
            "--selector",
            "by-code",
            "--fields",
            "status",
            "--source-id",
            "registry-status",
            "--connection",
            "registry",
        ])
        .args(extra)
        .arg("--output")
        .arg(output)
        .output()
        .unwrap()
}

#[test]
fn required_values_and_optional_facts_reach_the_generated_pack() {
    let temp = tempfile::tempdir().unwrap();
    let guarded = temp.path().canonicalize().unwrap().join("guarded");
    let result = export_with(
        &guarded,
        &[
            "--require-value",
            "status=active",
            "--require-value",
            "status=retired",
        ],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let script =
        fs::read_to_string(guarded.join("adapter-packs/registry-status/scripts/lookup.rhai"))
            .unwrap();
    assert!(script.contains(
        "if ![\"active\", \"retired\"].contains(record[\"status\"]) { return #{lookup: \"no-match\"}; }"
    ));

    let optional = temp.path().canonicalize().unwrap().join("optional");
    let result = export_with(&optional, &["--optional-fields", "status"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let facts: Value = serde_json::from_slice(
        &fs::read(optional.join("adapter-packs/registry-status/schemas/facts.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(facts["required"], serde_json::json!([]));
}

#[test]
fn invalid_fact_rule_flags_are_refused_without_publishing_files() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    for (name, extra, code) in [
        (
            "no-equals",
            vec!["--require-value", "status"],
            "evidence-source.arguments",
        ),
        (
            "wrong-value",
            vec!["--require-value", "status=not-a-status"],
            "breg.evidence-source.refused",
        ),
        (
            "both",
            vec![
                "--require-value",
                "status=active",
                "--optional-fields",
                "status",
            ],
            "breg.evidence-source.refused",
        ),
    ] {
        let destination = root.join(name);
        let result = export_with(&destination, &extra);
        assert!(!result.status.success(), "{name}");
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["diagnostics"][0]["code"], code, "{name}");
        assert!(!destination.exists(), "{name}");
    }
}

#[test]
fn evidence_source_flags_apply_only_to_evidence_source() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let project = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/evidence/registry")
        .canonicalize()
        .unwrap();
    // The argument check runs before either facts target reads this file.
    let runtime = root.join("runtime.yaml");
    for (artifact, code) in [
        ("odrl", "odrl.arguments"),
        ("identity-facts", "identity-facts.arguments"),
        ("external-source-facts", "external-source-facts.arguments"),
    ] {
        for flags in [
            &["--require-value", "status=active"][..],
            &["--optional-fields", "status"],
            &["--public-check"],
        ] {
            let output = root.join("output");
            let mut command = Command::new(env!("CARGO_BIN_EXE_bregctl"));
            command.env_remove("REGISTRY_STACK_POSTURE");
            command
                .args(["--format", "json", "generate", artifact])
                .arg(&project)
                .args(flags)
                .arg("--output")
                .arg(&output);
            if artifact != "odrl" {
                command.arg("--runtime-config").arg(&runtime);
            }
            let result = command.output().unwrap();
            assert!(!result.status.success(), "{artifact} {flags:?}");
            let report: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(
                report["diagnostics"][0]["code"], code,
                "{artifact} {flags:?}"
            );
            let message = report["diagnostics"][0]["message"].as_str().unwrap();
            assert!(message.contains("accepts --"), "{artifact} {flags:?}");
            assert!(!output.exists(), "{artifact} {flags:?}");
        }
    }
}

#[test]
fn public_check_export_is_explicit_type_only_and_another_pack_version() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let ordinary = root.join("ordinary");
    let public = root.join("public");
    let flags = ["--public-check"];
    for (directory, flags) in [(&ordinary, &[][..]), (&public, &flags[..])] {
        let result = export_with_flags(directory, "status", flags);
        assert!(
            result.status.success(),
            "{} {}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }

    let pack_path = "adapter-packs/registry-status/pack.yaml";
    let source_path = "sources/registry-status.yaml";
    let facts_path = "adapter-packs/registry-status/schemas/facts.json";
    let inputs_path = "adapter-packs/registry-status/schemas/inputs.json";
    let read = |directory: &Path, relative| fs::read(directory.join(relative)).unwrap();
    let document = |directory: &Path, relative| -> Value {
        serde_norway::from_slice(&read(directory, relative)).unwrap()
    };
    let public_pack = document(&public, pack_path);
    let ordinary_pack = document(&ordinary, pack_path);
    assert_eq!(
        document(&public, source_path)["pack"]["version"],
        public_pack["version"]
    );
    assert_ne!(public_pack["version"], ordinary_pack["version"]);
    assert_eq!(public_pack["endpoints"], ordinary_pack["endpoints"]);
    let operation = |pack: &Value| pack["sourceRoutes"][0]["steps"][4].clone();
    assert_eq!(operation(&public_pack), operation(&ordinary_pack));
    assert_eq!(read(&public, inputs_path), read(&ordinary, inputs_path));
    assert_eq!(
        document(&public, facts_path),
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"status":{"type":"string"}},
            "required": []
        })
    );
    assert_ne!(read(&public, facts_path), read(&ordinary, facts_path));

    let repeat = root.join("repeat");
    assert!(export_with_flags(&repeat, "status", &flags)
        .status
        .success());
    assert_eq!(
        read(&public, "source-export.json"),
        read(&repeat, "source-export.json")
    );

    for rule in [
        ["--require-value", "status=active"],
        ["--optional-fields", "status"],
    ] {
        let refused = root.join("refused");
        let result = export_with_flags(
            &refused,
            "status",
            &flags.into_iter().chain(rule).collect::<Vec<_>>(),
        );
        assert!(!result.status.success());
        assert!(!refused.exists());
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(
            report["diagnostics"][0]["code"],
            "breg.evidence-source.refused"
        );
        assert_eq!(report["diagnostics"][0]["path"], "public-check");
    }
}

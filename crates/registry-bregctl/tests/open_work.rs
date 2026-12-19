// SPDX-License-Identifier: Apache-2.0

//! A successor that changes what decides submitted Proposal work states, in
//! its reviewed migration, what happens to open Proposals. `bregctl test`
//! and `bregctl package` refuse a missing or unused statement before any
//! database or receipt is read, and `bregctl check --file` refuses a
//! malformed one.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use registry_breg::migration_plan::{
    rehearsed_plan_digest, ReviewedMigrationFile, ReviewedMigrationSource,
};
use registry_breg::package::{
    inspect_package_integrity, prepare_package, PackageBuildRequest, PackageMigrationPlanInput,
    PackageSourceFile,
};
use registry_breg::{compile_project, parse_project_yaml, CompileProfile};
use registry_platform_canonical_json::canonicalize_json;
use serde_json::{json, Value};

const SOURCE_REVISION: &str = "open-work-source";
const FINGERPRINT: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
const BASE: &str = "modules/directory/migrations/repin-review";
const ACTION: &str = "correct-name";
const PROJECT: &str = include_str!("../../../products/breg/examples/reviewed-change/registry.yaml");
const JOURNEYS: &str = r#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: contact-list
    steps:
      - id: list-contacts
        recordType: contact
        accessProfile: directory-editor
        claims: {registry_principal: editor, jurisdiction: north}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;
static TEMPORARY_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDirectory {
    path: PathBuf,
}

impl TestDirectory {
    fn create() -> Self {
        let path = std::env::current_dir()
            .expect("current directory is available")
            .join(format!(
                "bregctl-open-work-test-{}-{}",
                std::process::id(),
                TEMPORARY_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&path).expect("test directory is created");
        Self { path }
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        if self
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("bregctl-open-work-test-"))
            && self.path.exists()
        {
            fs::remove_dir_all(&self.path).expect("test directory is removed");
        }
    }
}

fn project(pin: char) -> String {
    let pinned = PROJECT.replace(
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        &format!("sha256:{}", pin.to_string().repeat(64)),
    );
    format!("{pinned}\npackage:\n  sourceRevision: {SOURCE_REVISION}\n")
}

fn write_project(parent: &Path, name: &str, pin: char) -> PathBuf {
    write_source(parent, name, &project(pin))
}

fn write_source(parent: &Path, name: &str, source: &str) -> PathBuf {
    let root = parent.join(name);
    fs::create_dir_all(root.join("tests")).expect("project directories create");
    fs::write(root.join("registry.yaml"), source).expect("project writes");
    fs::write(root.join("tests/journeys.yaml"), JOURNEYS).expect("journeys write");
    root
}

fn publish_baseline(parent: &Path) -> PathBuf {
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint:
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project('b').into_bytes(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: JOURNEYS.as_bytes().to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .expect("baseline package prepares");
    let package = parent.join("baseline");
    prepared
        .publish_to_directory(&package)
        .expect("baseline package publishes");
    package
}

/// A metadata-only reviewed migration that covers the review pin change,
/// with `open_work` as its statements, and a receipt bound to it.
fn write_review(parent: &Path, baseline: &Path, open_work: Option<Value>) -> PathBuf {
    let inspected = inspect_package_integrity(baseline).expect("baseline inspects");
    let mut descriptor = json!({
        "apiVersion": "id.registrystack.org/formats/breg/migration-descriptor/v1alpha1",
        "kind": "BRegMigrationDescriptor",
        "id": "repin-review",
        "changeClass": "access-or-disclosure-change",
        "covers": [{"code": "action-changed", "target": {"kind": "action", "memberId": ACTION}}],
        "recovery": "exact-target-resume",
        "lockTimeoutMilliseconds": 1000,
        "statementTimeoutMilliseconds": 60000,
        "steps": [],
        "preAssertions": [],
        "postAssertions": [],
        "rehearsalReceiptPath": format!("{BASE}/rehearsal.json"),
    });
    if let Some(open_work) = open_work {
        descriptor["openWork"] = open_work;
    }
    let receipt = json!({
        "apiVersion": "id.registrystack.org/formats/breg/migration-rehearsal-receipt/v1alpha1",
        "kind": "BRegMigrationRehearsalReceipt",
        "priorPackageDigest": inspected.package_digest(),
        "priorSchemaFingerprint": inspected.schema_fingerprint(),
        "planDigest": rehearsed_plan_digest(descriptor.clone()).expect("plan digests"),
        "sqlDigests": [],
        "assertionDigests": [],
        "fixtureInventory": [],
        "postgresMajor": 17,
        "rowAssertions": [],
        "finalSchemaFingerprint": FINGERPRINT,
    });
    let review = parent.join("review");
    let directory = review.join(BASE);
    fs::create_dir_all(&directory).expect("review directories create");
    fs::write(
        directory.join("descriptor.json"),
        canonicalize_json(&descriptor).expect("descriptor canonicalizes"),
    )
    .expect("descriptor writes");
    fs::write(
        directory.join("rehearsal.json"),
        canonicalize_json(&receipt).expect("receipt canonicalizes"),
    )
    .expect("receipt writes");
    review
}

fn run(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bregctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(arguments)
        .output()
        .expect("bregctl starts")
}

fn path(path: &Path) -> &str {
    path.to_str().expect("test path is UTF-8")
}

fn first_diagnostic(output: &Output) -> Value {
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("stdout is JSON: {output:?}"));
    report["diagnostics"][0].clone()
}

/// `bregctl test` and `bregctl package` over the candidate and review. The
/// runtime configuration and receipt do not exist, so a refusal that names
/// the review came before any database or receipt was read.
fn successor_runs(
    directory: &Path,
    candidate: &Path,
    baseline: &Path,
    review: &Path,
) -> [Output; 2] {
    let absent = directory.join("absent");
    let test = run(&[
        "--format",
        "json",
        "test",
        path(candidate),
        "--baseline-package",
        path(baseline),
        "--reviewed-migrations",
        path(review),
        "--runtime-config",
        path(&absent.join("runtime.yaml")),
        "--credentials",
        path(&absent.join("credentials.yaml")),
        "--output",
        path(&directory.join("receipt.json")),
    ]);
    let package = run(&[
        "--format",
        "json",
        "package",
        path(candidate),
        "--baseline-package",
        path(baseline),
        "--reviewed-migrations",
        path(review),
        "--schema-fingerprint",
        FINGERPRINT,
        "--test-receipt",
        path(&absent.join("test-receipt.json")),
        "--output",
        path(&directory.join("build")),
    ]);
    [test, package]
}

#[test]
fn a_review_pin_change_without_a_statement_is_refused_with_both_ways_forward() {
    let directory = TestDirectory::create();
    let baseline = publish_baseline(&directory.path);
    let candidate = write_project(&directory.path, "candidate", 'c');
    let review = write_review(&directory.path, &baseline, None);
    for output in successor_runs(&directory.path, &candidate, &baseline, &review) {
        assert!(!output.status.success(), "{output:?}");
        let diagnostic = first_diagnostic(&output);
        assert_eq!(
            diagnostic["code"], "breg.migration.open-work-statement-required",
            "{diagnostic}"
        );
        let message = diagnostic["message"].as_str().expect("message is text");
        assert!(message.contains("`correct-name`"), "{message}");
        assert!(message.contains("review requirement"), "{message}");
        assert!(message.contains("`openWork: continue`"), "{message}");
        assert!(message.contains("`openWork: resubmit`"), "{message}");
    }
    assert!(!directory.path.join("build").exists());
    assert!(!directory.path.join("receipt.json").exists());
}

/// The permission-only path: a metadata-only reviewed migration with no
/// steps carries the statement on its own.
#[test]
fn a_metadata_only_review_that_states_the_mode_passes_the_open_work_check() {
    for mode in ["continue", "resubmit"] {
        let directory = TestDirectory::create();
        let baseline = publish_baseline(&directory.path);
        let candidate = write_project(&directory.path, "candidate", 'c');
        let review = write_review(
            &directory.path,
            &baseline,
            Some(json!([{"action": ACTION, "mode": mode}])),
        );
        for output in successor_runs(&directory.path, &candidate, &baseline, &review) {
            assert!(!output.status.success(), "the absent inputs still refuse");
            let code = first_diagnostic(&output)["code"]
                .as_str()
                .expect("code is text")
                .to_owned();
            assert!(
                !code.starts_with("breg.migration.") && !code.starts_with("migration.review."),
                "{mode}: the review passed and a later input refused: {output:?}"
            );
        }
    }
}

/// Activation blocks every open submission across a switch between automatic
/// and manual application, so `continue` is refused before anything is built.
#[test]
fn a_switch_to_manual_application_refuses_continue_and_names_the_switch() {
    let directory = TestDirectory::create();
    let baseline = publish_baseline(&directory.path);
    let retention = "        retention:\n          mode: retain\n";
    let automatic = project('b');
    assert_eq!(automatic.matches(retention).count(), 1);
    let manual = automatic.replace(
        retention,
        &format!("        application:\n          mode: manual\n{retention}"),
    );
    let candidate = write_source(&directory.path, "candidate", &manual);
    let review = write_review(
        &directory.path,
        &baseline,
        Some(json!([{"action": ACTION, "mode": "continue"}])),
    );
    for output in successor_runs(&directory.path, &candidate, &baseline, &review) {
        assert!(!output.status.success(), "{output:?}");
        let diagnostic = first_diagnostic(&output);
        assert_eq!(
            diagnostic["code"], "breg.migration.open-work-continue-refused",
            "{diagnostic}"
        );
        let message = diagnostic["message"].as_str().expect("message is text");
        assert!(message.contains("`correct-name`"), "{message}");
        assert!(
            message.contains("switches between manual and automatic application"),
            "{message}"
        );
        assert!(message.contains("`openWork: resubmit`"), "{message}");
    }
}

#[test]
fn an_unchosen_placeholder_is_refused_as_a_missing_statement() {
    let directory = TestDirectory::create();
    let baseline = publish_baseline(&directory.path);
    let candidate = write_project(&directory.path, "candidate", 'c');
    let review = write_review(
        &directory.path,
        &baseline,
        Some(json!([{"action": ACTION, "mode": "choose-continue-or-resubmit"}])),
    );
    for output in successor_runs(&directory.path, &candidate, &baseline, &review) {
        assert_eq!(
            first_diagnostic(&output)["code"],
            "breg.migration.open-work-statement-required",
            "{output:?}"
        );
    }
}

#[test]
fn a_statement_for_an_action_with_no_such_change_is_refused_as_unused() {
    let directory = TestDirectory::create();
    let baseline = publish_baseline(&directory.path);
    let candidate = write_project(&directory.path, "candidate", 'c');
    let review = write_review(
        &directory.path,
        &baseline,
        Some(json!([
            {"action": ACTION, "mode": "continue"},
            {"action": "no-such-action", "mode": "resubmit"}
        ])),
    );
    for output in successor_runs(&directory.path, &candidate, &baseline, &review) {
        let diagnostic = first_diagnostic(&output);
        assert_eq!(
            diagnostic["code"], "breg.migration.open-work-statement-unused",
            "{diagnostic}"
        );
        assert!(
            diagnostic["message"]
                .as_str()
                .is_some_and(|message| message.contains("`no-such-action`")),
            "{diagnostic}"
        );
    }
}

#[test]
fn check_file_refuses_malformed_open_work_statements() {
    let directory = TestDirectory::create();
    let baseline = publish_baseline(&directory.path);
    for (statements, code, pointer) in [
        (
            json!([
                {"action": ACTION, "mode": "continue"},
                {"action": ACTION, "mode": "resubmit"}
            ]),
            "breg.migration.open-work-duplicate-action",
            "/openWork/1/action",
        ),
        (
            json!([{"action": ACTION, "mode": "continue",
                "revisions": [format!("sha256:{}", "a".repeat(64))]}]),
            "breg.migration.open-work-revisions-without-resubmit",
            "/openWork/0/revisions",
        ),
        (
            json!([{"action": ACTION, "mode": "choose-continue-or-resubmit"}]),
            "breg.migration.open-work-mode-unchosen",
            "/openWork/0/mode",
        ),
    ] {
        let review = write_review(&directory.path, &baseline, Some(statements));
        let output = run(&[
            "--format",
            "json",
            "check",
            "--file",
            path(&review.join(BASE).join("descriptor.json")),
        ]);
        assert!(!output.status.success(), "{code}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(code), "{code}: {stdout}");
        assert!(stdout.contains(pointer), "{pointer}: {stdout}");
        fs::remove_dir_all(&review).expect("review is removed");
    }
}

/// The rehearsal `planDigest` leaves `openWork` out, but the package seals
/// the descriptor bytes, so the package digest changes with the stated
/// value: a sealed package cannot be relabelled from `continue` to
/// `resubmit`.
#[test]
fn the_package_digest_seals_the_open_work_value() {
    let directory = TestDirectory::create();
    let baseline = publish_baseline(&directory.path);
    let inspected = inspect_package_integrity(&baseline).expect("baseline inspects");
    let prior = compile_project(
        &parse_project_yaml(project('b').as_bytes()).expect("baseline project parses"),
        &[],
        CompileProfile::Production,
    )
    .expect("baseline project compiles");
    let mut plan_digests = Vec::new();
    let mut package_digests = Vec::new();
    for mode in ["continue", "resubmit"] {
        let review = write_review(
            &directory.path.join(mode),
            &baseline,
            Some(json!([{"action": ACTION, "mode": mode}])),
        );
        let read = |name: &str| ReviewedMigrationFile {
            path: format!("{BASE}/{name}"),
            bytes: fs::read(review.join(BASE).join(name)).expect("review file reads"),
        };
        let receipt: Value =
            serde_json::from_slice(&read("rehearsal.json").bytes).expect("receipt is JSON");
        plan_digests.push(receipt["planDigest"].clone());
        let prepared = prepare_package(PackageBuildRequest {
            from_package_digest: Some(inspected.package_digest().to_owned()),
            compiler_source_revision: SOURCE_REVISION.to_owned(),
            schema_fingerprint: FINGERPRINT.to_owned(),
            project: PackageSourceFile {
                path: "source/registry.yaml".to_owned(),
                bytes: project('c').into_bytes(),
            },
            modules: Vec::new(),
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".to_owned(),
                bytes: JOURNEYS.as_bytes().to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::ReviewedSuccessor {
                prior_registry: Box::new(prior.clone()),
                prior_schema_fingerprint: inspected.schema_fingerprint().to_owned(),
                migrations: vec![ReviewedMigrationSource {
                    module_id: "directory".to_owned(),
                    descriptor: read("descriptor.json"),
                    files: vec![read("rehearsal.json")],
                }],
            },
        })
        .unwrap_or_else(|error| panic!("{mode}: the reviewed successor prepares: {error}"));
        package_digests.push(prepared.package_digest().expect("package digests"));
    }
    assert_eq!(
        plan_digests[0], plan_digests[1],
        "the rehearsal binds the plan without its statement"
    );
    assert_ne!(
        package_digests[0], package_digests[1],
        "the package digest seals the stated value"
    );
}

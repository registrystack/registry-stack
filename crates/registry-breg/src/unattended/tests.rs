// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::package::{
    load_package, load_predecessor_package, prepare_package, CompilerIdentity, PackageBuildRequest,
    PackageEnvelope, PackageLoadContext, PackageManifest, PackageMigrationPlanInput,
    PackageSourceFile, FIXTURE_JOURNEYS_PATH,
};
use crate::release_steps::{RELEASE_STEPS, STAND_IN_STEP};
use std::path::Path;

const MINIMAL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/breg/examples/minimal/registry.yaml"
));
const FINGERPRINT: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_FINGERPRINT: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const LAST_CONTACT_FIELD: &str =
    "        maximumLength: 40\n        classification: internal\n\nactions:";

/// The example with two optional fields no grant writes, the second under
/// `rule`.
fn with_extension(source: &str, rule: &str) -> String {
    with_field(
        source,
        &format!(
            "      - id: phone\n        type: string\n        maximumLength: 40\n        classification: internal\n      - id: extension\n        type: string\n        maximumLength: 8\n        classification: internal\n{rule}"
        ),
    )
}

#[test]
fn a_conditional_field_rule_change_needs_a_person() {
    let minimal = without_proposal_action(MINIMAL);
    for rule in ["requiredWhen", "allowedWhen"] {
        let without = with_extension(&minimal, "");
        let when_set = with_extension(
            &minimal,
            &format!("        {rule}: {{field: phone, isNull: false}}\n"),
        );
        let when_empty = with_extension(
            &minimal,
            &format!("        {rule}: {{field: phone, isNull: true}}\n"),
        );
        for (name, active, candidate, code) in [
            ("added", &without, &when_set, LOCK_OR_REWRITE_RISK),
            ("changed", &when_set, &when_empty, LOCK_OR_REWRITE_RISK),
            ("removed", &when_set, &without, UNCLASSIFIED_CHANGE),
        ] {
            let parent = tempfile::tempdir().unwrap();
            let reasons = successor_reasons_from(parent.path(), active, candidate);
            assert_eq!(codes(&reasons), [code], "{rule} {name}: {reasons:?}");
            assert_eq!(
                reasons[0].path, "migration.changeCounts.compatibleAdditive",
                "the listed change accounts for the rule: {reasons:?}"
            );
        }
    }
}

fn context() -> PackageLoadContext {
    PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    }
}

fn request(
    source: &str,
    fingerprint: &str,
    from_package_digest: Option<String>,
    migration_plan: PackageMigrationPlanInput,
) -> PackageBuildRequest {
    PackageBuildRequest {
        from_package_digest,
        compiler_source_revision: "local-directory-0.1.0".to_owned(),
        schema_fingerprint: fingerprint.to_owned(),
        project: PackageSourceFile {
            path: "source/project.yaml".to_owned(),
            bytes: source.as_bytes().to_vec(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"journeys: []".to_vec(),
        },
        migration_plan,
    }
}

/// The active package and the candidate a plan compares, published under
/// `parent`. `successor` edits the minimal example; `release` reseals the
/// active package as another compiler release would have.
fn active_and_candidate(
    parent: &Path,
    successor: &str,
    fingerprint: &str,
    active_release: Option<&str>,
) -> (VerifiedPredecessorPackage, VerifiedPackage) {
    active_and_candidate_from(parent, MINIMAL, successor, fingerprint, active_release)
}

/// As [`active_and_candidate`], with `active_source` as the active package.
fn active_and_candidate_from(
    parent: &Path,
    active_source: &str,
    successor: &str,
    fingerprint: &str,
    active_release: Option<&str>,
) -> (VerifiedPredecessorPackage, VerifiedPackage) {
    active_and_candidate_after(parent, active_source, successor, fingerprint, |root| {
        if let Some(release) = active_release {
            seal_as(root, release);
        }
    })
}

/// As [`active_and_candidate_from`], with `prepare_active` run on the
/// published active package before it is read.
fn active_and_candidate_after(
    parent: &Path,
    active_source: &str,
    successor: &str,
    fingerprint: &str,
    prepare_active: impl FnOnce(&Path),
) -> (VerifiedPredecessorPackage, VerifiedPackage) {
    let active_root = parent.join("active");
    prepare_package(request(
        active_source,
        FINGERPRINT,
        None,
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .unwrap()
    .publish_to_directory(&active_root)
    .unwrap();
    prepare_active(&active_root);
    let active = load_predecessor_package(&active_root, &context()).unwrap();
    let candidate_root = parent.join("candidate");
    prepare_package(request(
        successor,
        fingerprint,
        Some(active.package_digest().to_owned()),
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(active.migration_baseline().clone()),
        },
    ))
    .unwrap()
    .publish_to_directory(&candidate_root)
    .unwrap();
    let candidate = load_package(&candidate_root, &context()).unwrap();
    (active, candidate)
}

/// Records another compiler release in a published package, as that release
/// would have sealed the same bytes, and closes the package again. This reads
/// as an active package, whose documents nobody derives again.
fn seal_as(root: &Path, release: &str) {
    reseal(root, |envelope| {
        crate::sealed_release::record_release(&mut envelope["manifest"], release);
    });
}

/// Edits the one packaged JSON document of `role`, as a release whose
/// compiler writes it differently would have sealed it, and closes the
/// package again. Returns the packaged path of the document.
fn edit_document(root: &Path, role: &str, edit: impl FnOnce(&mut Value)) -> String {
    edit_file(root, role, |bytes| {
        let mut document = serde_json::from_slice(&bytes).unwrap();
        edit(&mut document);
        registry_platform_canonical_json::canonicalize_json(&document).unwrap()
    })
}

/// As [`edit_document`], for a packaged file of any format.
fn edit_file(root: &Path, role: &str, edit: impl FnOnce(Vec<u8>) -> Vec<u8>) -> String {
    let mut path = String::new();
    reseal(root, |envelope| {
        let entry = envelope["manifest"]["files"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["role"] == role)
            .unwrap();
        path = entry["path"].as_str().unwrap().to_owned();
        let bytes = edit(std::fs::read(root.join(&path)).unwrap());
        entry["size"] = serde_json::json!(bytes.len());
        entry["sha256"] = serde_json::json!(sha256(&bytes));
        std::fs::write(root.join(&path), bytes).unwrap();
    });
    path
}

fn previous_minor() -> String {
    format!(
        "{}.{}.0",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR").parse::<u64>().unwrap() - 1
    )
}

fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    format!(
        "sha256:{}",
        crate::immediate_actions::hex_lower(&sha2::Sha256::digest(bytes))
    )
}

fn reseal(root: &Path, edit: impl FnOnce(&mut Value)) {
    let manifest_path = root.join("package.json");
    let mut envelope: Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    edit(&mut envelope);
    std::fs::write(
        &manifest_path,
        registry_platform_canonical_json::canonicalize_json(&envelope).unwrap(),
    )
    .unwrap();
    std::fs::remove_file(root.join("SHA256SUMS")).unwrap();
    registry_platform_config::package::write_sum_file(
        root,
        None,
        &crate::package::shared_package_limits(),
        "test package",
    )
    .unwrap();
}

fn plan(activation: PlannedActivation) -> ActivationPlan {
    ActivationPlan {
        activation,
        active_activation_id: None,
        role_mode: "split",
        postgres_major: 17,
        resumes_activation_id: None,
        required_backups: Vec::new(),
        timer_previews: Vec::new(),
        statistical_release_impacts: Vec::new(),
        notice: Default::default(),
        field_rule_impacts: Vec::new(),
        constraint_impacts: Vec::new(),
        open_proposals: Vec::new(),
        prepared_indexes: Vec::new(),
        hierarchy_fills: Vec::new(),
        open_import_runs: OpenImportRunImpact::default(),
        open_hook_answers: Vec::new(),
        active_catalog_finding: None,
        repaired_row_policies: Vec::new(),
        only_row_policies: false,
        trial: SuccessorTrial::NotTried,
        trial_time: None,
        checks: &[],
    }
}

/// `plan` after its trial installation passed.
fn tried(plan: ActivationPlan) -> ActivationPlan {
    ActivationPlan {
        trial: SuccessorTrial::Passed,
        ..plan
    }
}

/// A successor for a register that serves with one database role. No release
/// step holds for it, whichever release sealed the active package.
fn plan_without_a_step() -> ActivationPlan {
    let role_mode = "single";
    assert!(RELEASE_STEPS
        .iter()
        .chain([&STAND_IN_STEP])
        .all(|step| step.role_mode != role_mode));
    ActivationPlan {
        role_mode,
        ..plan(PlannedActivation::Successor)
    }
}

fn codes(reasons: &[UnattendedReason]) -> Vec<&'static str> {
    reasons.iter().map(|reason| reason.code).collect()
}

const PROPOSAL_ACTION_START: &str = "  register-contact:\n";
const PROPOSAL_ACTION_END: &str = "\naccessProfiles:\n";
const PROPOSAL_START_GRANT: &str = "        - action: register-contact\n          operations: [start]\n          targets:\n            - recordType: contact\n              rowBoundaries:\n                - field: jurisdiction\n                  claim: jurisdiction\n                  operator: equals\n";
const PROPOSAL_GRANTS: &str = "      proposals:\n";

/// The minimal example without its Proposal Action, so no Proposal is frozen
/// under a revision that hashes the contact fields.
fn without_proposal_action(source: &str) -> String {
    let start = source.find(PROPOSAL_ACTION_START).unwrap();
    let end = source.find(PROPOSAL_ACTION_END).unwrap();
    let mut source = format!("{}{}", &source[..start], &source[end + 1..]);
    assert_eq!(source.matches(PROPOSAL_START_GRANT).count(), 1);
    source = source.replace(PROPOSAL_START_GRANT, "");
    let grants = source.find(PROPOSAL_GRANTS).unwrap();
    source.truncate(grants);
    source
}

/// The minimal example with its generated operations alone.
fn without_actions(source: &str) -> String {
    let start = source.find("\nactions:\n").unwrap();
    let end = source.find(PROPOSAL_ACTION_END).unwrap();
    let mut source = format!("{}{}", &source[..start], &source[end..]);
    let grants = source.find("      actions:\n").unwrap();
    source.truncate(grants);
    source
}

fn with_optional_field(source: &str) -> String {
    assert_eq!(source.matches(LAST_CONTACT_FIELD).count(), 1);
    source.replace(
        LAST_CONTACT_FIELD,
        "        maximumLength: 40\n        classification: internal\n      - id: phone\n        type: string\n        maximumLength: 40\n        classification: internal\n\nactions:",
    )
}

#[test]
fn an_optional_field_no_proposal_action_writes_applies_unattended() {
    let parent = tempfile::tempdir().unwrap();
    let base = without_proposal_action(MINIMAL);
    let reasons = successor_reasons_from(parent.path(), &base, &with_optional_field(&base));
    assert_eq!(reasons, Vec::new());
}

#[test]
fn a_successor_that_blocks_open_proposals_needs_a_person() {
    // `register-contact` creates a contact, so an added field changes the
    // shape its submitted Proposals froze. Only the live count decides.
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = active_and_candidate(
        parent.path(),
        &with_optional_field(MINIMAL),
        OTHER_FINGERPRINT,
        None,
    );
    assert_eq!(
        candidate.manifest().migration_plan.changes[0].code,
        CompiledRegistryChangeCode::FieldAddedOptional
    );
    let reasons = |continues, blocked, may_be_blocked| {
        let mut plan = plan(PlannedActivation::Successor);
        plan.open_proposals = vec![OpenProposalImpact {
            action_id: "register-contact".to_owned(),
            closed_to_new_work: false,
            continues,
            blocked,
            oldest_blocked_at: None,
            blocked_by_detail: [("shape-changed".to_owned(), blocked)].into(),
            review_requests_unsettled: 0,
            may_be_blocked,
            may_be_blocked_by_record_type: Default::default(),
            additional_forms_changed: 0,
            dropped_recovery_targets: Vec::new(),
        }];
        unattended_reasons(&plan, &candidate, Some(&active))
    };
    assert_eq!(reasons(0, 0, 0), Vec::new(), "nothing is open");
    assert_eq!(
        reasons(3, 0, 0),
        Vec::new(),
        "every open submission continues"
    );
    let blocked = reasons(3, 2, 0);
    assert_eq!(codes(&blocked), [FROZEN_PROPOSALS_AFFECTED], "{blocked:?}");
    assert_eq!(blocked[0].path, "openProposals");
    assert!(
        blocked[0]
            .message
            .contains("2 open submitted Proposal(s) of the Action `register-contact`"),
        "{blocked:?}"
    );
    let rewritten = reasons(3, 0, 2);
    assert_eq!(
        codes(&rewritten),
        [FROZEN_PROPOSALS_AFFECTED],
        "{rewritten:?}"
    );
    assert!(
        rewritten[0]
            .message
            .contains("block up to 2 open submitted Proposal(s)"),
        "{rewritten:?}"
    );
}

#[test]
fn a_successor_that_blocks_open_import_runs_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = active_and_candidate(
        parent.path(),
        &with_optional_field(MINIMAL),
        OTHER_FINGERPRINT,
        None,
    );
    let reasons = |continues, blocked| {
        let mut plan = plan(PlannedActivation::Successor);
        plan.open_import_runs = OpenImportRunImpact {
            continues,
            blocked,
            oldest_blocked_at: None,
        };
        unattended_reasons(&plan, &candidate, Some(&active))
    };
    assert_eq!(reasons(3, 0), Vec::new(), "every open run continues");
    let blocked = reasons(3, 2);
    assert_eq!(codes(&blocked), [OPEN_IMPORT_RUNS_AFFECTED], "{blocked:?}");
    assert_eq!(blocked[0].path, "openImportRuns");
    assert!(
        blocked[0].message.contains("2 open import run(s)"),
        "{blocked:?}"
    );
}

/// Every activation refuses the answers, also one that installs only row
/// policies. The reason names the way out while the registry serves and after
/// it stopped. A dead letter alone needs nobody.
#[test]
fn an_activation_that_refuses_the_answer_to_an_event_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = active_and_candidate(
        parent.path(),
        &with_optional_field(MINIMAL),
        OTHER_FINGERPRINT,
        None,
    );
    let hook = |hook: &str, unfinished, dead_lettered| OpenHookAnswers {
        compiled_delivery_id: format!("events.contact.{hook}.webhook"),
        unfinished,
        dead_lettered,
    };
    let successor = plan(PlannedActivation::Successor);
    let repair = ActivationPlan {
        only_row_policies: true,
        ..plan(PlannedActivation::RoleChange)
    };
    for plan in [successor, repair] {
        let reasons = |open_hook_answers| {
            let plan = ActivationPlan {
                open_hook_answers,
                ..plan.clone()
            };
            unattended_reasons(&plan, &candidate, Some(&active))
        };
        assert_eq!(reasons(vec![hook("checked", 0, 4)]), []);
        let waiting = reasons(vec![hook("checked", 2, 0), hook("left", 0, 0)]);
        assert_eq!(codes(&waiting), [OPEN_HOOK_ANSWERS_REFUSED]);
        assert_eq!(waiting[0].path, "openHookAnswers");
        let message = &waiting[0].message;
        for part in [
            "2 event(s)",
            "events.contact.checked.webhook.",
            "wait until `bregctl hook list` shows no pending or leased event",
            "start the release that served before again",
        ] {
            assert!(message.contains(part), "{part}: {message}");
        }
        assert!(!message.contains("left"), "{message}");
        assert!(!message.contains("dead letter"), "{message}");
        let message = &reasons(vec![hook("checked", 2, 1), hook("left", 1, 3)])[0].message;
        for part in ["3 event(s)", "left", "4 dead letter(s)", "replay the ones"] {
            assert!(message.contains(part), "{part}: {message}");
        }
    }
}

/// The minimal example with `field` appended to the contact record type.
fn with_field(source: &str, field: &str) -> String {
    assert_eq!(source.matches(LAST_CONTACT_FIELD).count(), 1);
    source.replace(
        LAST_CONTACT_FIELD,
        &format!("        maximumLength: 40\n        classification: internal\n{field}\nactions:"),
    )
}

/// Optional fields whose column, index or key scans or locks the table.
const TABLE_LOCKING_FIELDS: [&str; 3] = [
    // A text column arrives with a length CHECK that PostgreSQL validates
    // against every row under an exclusive lock.
    "      - id: note\n        type: text\n        maximumLength: 400\n        classification: internal\n",
    // A string with a minimum length arrives with a CHECK on it.
    "      - id: callsign\n        type: string\n        minimumLength: 2\n        maximumLength: 12\n        classification: internal\n",
    // A unique lookup builds a unique index without CONCURRENTLY.
    "      - id: national-id\n        type: string\n        maximumLength: 40\n        classification: restricted\n        encrypted: true\n        lookup: {unique: true}\n",
];

#[test]
fn an_optional_field_that_scans_or_indexes_the_table_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    for (index, field) in TABLE_LOCKING_FIELDS.into_iter().enumerate() {
        let root = parent.path().join(index.to_string());
        std::fs::create_dir(&root).unwrap();
        let (active, candidate) =
            active_and_candidate(&root, &with_field(MINIMAL, field), OTHER_FINGERPRINT, None);
        assert!(
            candidate
                .manifest()
                .migration_plan
                .changes
                .iter()
                .any(|change| change.code == CompiledRegistryChangeCode::FieldAddedOptional),
            "{field}"
        );
        let reasons = unattended_reasons(
            &plan(PlannedActivation::Successor),
            &candidate,
            Some(&active),
        );
        assert!(
            codes(&reasons).contains(&LOCK_OR_REWRITE_RISK),
            "{field}: {reasons:?}"
        );
    }
}

#[test]
fn an_added_index_locks_a_table_and_needs_a_person() {
    let with_index = |fields: &str| {
        let parent = tempfile::tempdir().unwrap();
        let successor = MINIMAL.replace(
            LAST_CONTACT_FIELD,
            &format!("        maximumLength: 40\n        classification: internal\n    indexes:\n      - id: by-field\n        fields: [{fields}]\n\nactions:"),
        );
        let (active, candidate) =
            active_and_candidate(parent.path(), &successor, OTHER_FINGERPRINT, None);
        unattended_reasons(
            &plan(PlannedActivation::Successor),
            &candidate,
            Some(&active),
        )
    };
    let reasons = with_index("name");
    assert_eq!(codes(&reasons), [LOCK_OR_REWRITE_RISK]);
    assert_eq!(reasons[0].path, "migration.changeCounts.compatibleAdditive");
    assert!(reasons[0].message.contains("`index-added`"), "{reasons:?}");

    // An index on exactly the row-boundary field takes over the
    // compiler-owned row-boundary index, whose removal is not decided as
    // safe either: dropping an index locks the table against reads too.
    let reasons = with_index("jurisdiction");
    assert_eq!(
        codes(&reasons),
        [LOCK_OR_REWRITE_RISK, UNCLASSIFIED_CHANGE],
        "{reasons:?}"
    );
    assert!(
        reasons[1].message.contains("`index-removed`"),
        "{reasons:?}"
    );
}

#[test]
fn a_new_record_type_counts_as_an_access_change() {
    let parent = tempfile::tempdir().unwrap();
    let successor = MINIMAL.replace(
        "\nactions:",
        "\n  office:\n    route: offices\n    primaryDataset: directory\n    mutationMode: mutable\n    label: Office\n    description: An office.\n    fields:\n      - id: code\n        type: string\n        required: true\n        maximumLength: 20\n        classification: internal\n\nactions:",
    );
    let (active, candidate) =
        active_and_candidate(parent.path(), &successor, OTHER_FINGERPRINT, None);
    assert!(candidate
        .manifest()
        .migration_plan
        .changes
        .iter()
        .any(
            |change| change.code == CompiledRegistryChangeCode::EntityAdded
                && change.class == CompiledRegistryChangeClass::CompatibleAdditive
        ));
    let reasons = unattended_reasons(
        &plan(PlannedActivation::Successor),
        &candidate,
        Some(&active),
    );
    assert!(codes(&reasons).contains(&RECORD_TYPE_ADDED), "{reasons:?}");
}

#[test]
fn an_access_change_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let successor = MINIMAL.replacen(
        "operations: [create, get, list, patch]",
        "operations: [get, list, patch]",
        1,
    );
    assert_ne!(successor, MINIMAL);
    let (active, candidate) = active_and_candidate(parent.path(), &successor, FINGERPRINT, None);
    let reasons = unattended_reasons(
        &plan(PlannedActivation::Successor),
        &candidate,
        Some(&active),
    );
    let mut found = codes(&reasons);
    found.dedup();
    assert_eq!(found, [ACCESS_OR_DISCLOSURE_CHANGE], "{reasons:?}");
    assert!(reasons
        .iter()
        .all(|reason| reason.path == "migration.changeCounts.accessOrDisclosureChange"));
}

/// A rebuild with no change, zero changes and zero generated statements,
/// applies unattended when the fingerprints agree and its trial passed. It
/// needs a person when they do not agree: the difference can only be the
/// engine's own schema, and without a step no trial explains it.
#[test]
fn a_rebuild_with_no_change_applies_unattended_unless_the_fingerprints_differ() {
    let current = env!("CARGO_PKG_VERSION");
    let previous_minor = previous_minor();
    for (release, fingerprint, expected) in [
        (None, FINGERPRINT, Vec::new()),
        (Some(previous_minor.as_str()), FINGERPRINT, Vec::new()),
        (None, OTHER_FINGERPRINT, vec![ENGINE_SCHEMA_CHANGE]),
        (
            Some(previous_minor.as_str()),
            OTHER_FINGERPRINT,
            vec![ENGINE_SCHEMA_CHANGE, RELEASE_NOT_PROVEN],
        ),
    ] {
        let parent = tempfile::tempdir().unwrap();
        let (active, candidate) =
            active_and_candidate(parent.path(), MINIMAL, fingerprint, release);
        let plan_content = &candidate.manifest().migration_plan;
        assert!(plan_content.changes.is_empty() && plan_content.statements.is_empty());
        assert_eq!(
            candidate.manifest().compiler.release.as_deref(),
            Some(current)
        );
        let reasons = unattended_reasons(&tried(plan_without_a_step()), &candidate, Some(&active));
        assert_eq!(codes(&reasons), expected, "{release:?} {fingerprint}");
        if let Some(reason) = reasons.first() {
            assert_eq!(reason.path, "schemaFingerprint");
        }
    }
}

/// Across compiler releases a different fingerprint cannot be told apart
/// from an engine schema change, even beside a change that also explains it.
#[test]
fn a_change_across_compiler_releases_with_another_fingerprint_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let previous_minor = previous_minor();
    let minimal = without_proposal_action(MINIMAL);
    let (active, candidate) = active_and_candidate_from(
        parent.path(),
        &minimal,
        &with_optional_field(&minimal),
        OTHER_FINGERPRINT,
        Some(&previous_minor),
    );
    let reasons = unattended_reasons(&plan_without_a_step(), &candidate, Some(&active));
    assert_eq!(
        codes(&reasons)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        [
            ENGINE_SCHEMA_CHANGE,
            PACKAGE_FILE_CHANGED,
            RELEASE_NOT_PROVEN
        ]
        .into()
    );
}

/// A rebuild of an unchanged source by another release needs a person as soon
/// as one packaged document differs, and the reason names that document. The
/// same difference within one release keeps its answer.
#[test]
fn a_document_that_differs_across_releases_needs_a_person() {
    for role in [
        "generated_openapi",
        "entity_json_schema",
        "action_json_schema",
        "caller_safe_metadata",
    ] {
        for (release, needs_a_person) in [(Some(previous_minor()), true), (None, false)] {
            let parent = tempfile::tempdir().unwrap();
            let mut path = String::new();
            let (active, candidate) =
                active_and_candidate_after(parent.path(), MINIMAL, MINIMAL, FINGERPRINT, |root| {
                    path = edit_document(root, role, |document| {
                        document["x-earlier-member"] = serde_json::json!(true);
                    });
                    if let Some(release) = &release {
                        seal_as(root, release);
                    }
                });
            let reasons =
                unattended_reasons(&tried(plan_without_a_step()), &candidate, Some(&active));
            if !needs_a_person {
                assert_eq!(reasons, Vec::new(), "{role}");
                continue;
            }
            assert_eq!(
                codes(&reasons),
                [PACKAGE_FILE_CHANGED, RELEASE_NOT_PROVEN],
                "{role}: {reasons:?}"
            );
            assert_eq!(reasons[0].path, "packageDigest");
            assert!(
                reasons[0].message.contains(&format!("changes `{path}`")),
                "{role}: {reasons:?}"
            );
        }
    }
}

/// Every differing file is named, whether the candidate changes, adds or
/// removes it, except the files of one activation.
#[test]
fn every_file_that_differs_across_releases_is_named() {
    let file = |path: &str, role, content: &str| PackageFile {
        path: path.to_owned(),
        role,
        size: 0,
        sha256: sha256(content.as_bytes()),
    };
    let active = [
        file("database/ddl.sql", PackageFileRole::GeneratedDdl, "a"),
        file(
            "database/migration-plan.json",
            PackageFileRole::MigrationPlan,
            "a",
        ),
        file(
            "inventories/routes.json",
            PackageFileRole::RouteInventory,
            "a",
        ),
        file(
            "migrations/one/step.sql",
            PackageFileRole::ReviewedMigrationStepSql,
            "a",
        ),
        file(
            "schemas/old.schema.json",
            PackageFileRole::EntityJsonSchema,
            "a",
        ),
    ];
    let candidate = [
        file("database/ddl.sql", PackageFileRole::GeneratedDdl, "b"),
        file(
            "database/migration-plan.json",
            PackageFileRole::MigrationPlan,
            "b",
        ),
        file(
            "inventories/routes.json",
            PackageFileRole::RouteInventory,
            "a",
        ),
        file(
            "schemas/contact.schema.json",
            PackageFileRole::EntityJsonSchema,
            "a",
        ),
    ];
    let reasons = package_file_reasons(&active, &candidate);
    let messages: Vec<&str> = reasons
        .iter()
        .map(|reason| reason.message.as_str())
        .collect();
    assert_eq!(messages.len(), 3, "{messages:?}");
    for (message, named) in messages.iter().zip([
        "changes `database/ddl.sql`",
        "adds `schemas/contact.schema.json`",
        "removes `schemas/old.schema.json`",
    ]) {
        assert!(message.contains(named), "{message}");
    }
    assert!(reasons
        .iter()
        .all(|reason| reason.code == PACKAGE_FILE_CHANGED));
}

/// The package of [`MINIMAL`] as the stand-in release sealed it, and the one
/// this release builds from the same source, with another schema fingerprint.
/// `prepare_active` runs on the first before it is read.
fn stand_in_package_and_its_rebuild(
    parent: &Path,
    prepare_active: impl FnOnce(&Path),
) -> (VerifiedPredecessorPackage, VerifiedPackage) {
    let source = uncovered_source();
    active_and_candidate_after(parent, &source, &source, OTHER_FINGERPRINT, |root| {
        seal_as(root, STAND_IN_STEP.from);
        prepare_active(root);
    })
}

/// The files that the reasons name, in the order of the reasons.
fn changed_files(reasons: &[UnattendedReason]) -> Vec<&str> {
    reasons
        .iter()
        .filter(|reason| reason.code == PACKAGE_FILE_CHANGED)
        .map(|reason| {
            let (_, named) = reason.message.split_once(" the candidate ").unwrap();
            named.split('`').nth(1).unwrap()
        })
        .collect()
}

/// A step names what this release adds to the engine. A project with a feature
/// that no request covers still needs a person, and so does its schema.
#[test]
fn a_step_leaves_a_feature_without_a_request_to_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = stand_in_package_and_its_rebuild(parent.path(), |_| {});
    let reasons = unattended_reasons(
        &plan(PlannedActivation::Successor),
        &candidate,
        Some(&active),
    );
    assert_eq!(
        codes(&reasons),
        [ENGINE_SCHEMA_CHANGE, FEATURE_NOT_PROVEN],
        "{reasons:?}"
    );
    let features = &reasons[1];
    assert_eq!(features.path, "activePackageDigest");
    for stated in [
        UNCOVERED_FEATURE,
        "People chose the requests",
        "each feature alone",
        "an accepted signed review completion",
        "a mandate check that says yes",
    ] {
        assert!(features.message.contains(stated), "{stated}: {features:?}");
    }
}

/// Without a rehearsed run every difference is named, and the features are not
/// looked at.
#[test]
fn a_rebuild_without_a_rehearsed_run_names_every_difference() {
    let rehearsed = STAND_IN_STEP.from;
    let on_18 = format!("v{rehearsed} on PostgreSQL 18");
    for (release, postgres_major, role_mode, named) in [
        ("0.62.0", 17, "split", "v0.62.0 on PostgreSQL 17"),
        (rehearsed, 18, "split", on_18.as_str()),
        (rehearsed, 17, "single", "with the role mode `single`"),
    ] {
        let parent = tempfile::tempdir().unwrap();
        let mut path = String::new();
        let (active, candidate) = stand_in_package_and_its_rebuild(parent.path(), |root| {
            path = edit_document(root, "generated_openapi", |document| {
                document["x-earlier-member"] = json!(true);
            });
            seal_as(root, release);
        });
        let plan = ActivationPlan {
            postgres_major,
            role_mode,
            ..plan(PlannedActivation::Successor)
        };
        let reasons = unattended_reasons(&plan, &candidate, Some(&active));
        assert_eq!(
            codes(&reasons),
            [
                ENGINE_SCHEMA_CHANGE,
                PACKAGE_FILE_CHANGED,
                RELEASE_NOT_PROVEN
            ],
            "{named}: {reasons:?}"
        );
        assert_eq!(changed_files(&reasons), [path.as_str()], "{named}");
        assert!(reasons[2].message.contains(named), "{named}: {reasons:?}");
    }
}

/// A step explains no packaged file. One that differs needs a person, and is
/// named.
#[test]
fn a_step_leaves_a_difference_in_every_file() {
    type Edit = fn(&Path) -> String;
    let edits: [(&str, Edit); 4] = [
        ("one more member in the OpenAPI document", |root| {
            edit_document(root, "generated_openapi", |document| {
                document["x-earlier-member"] = json!(true);
            })
        }),
        ("another rule in the generated SQL", |root| {
            edit_file(root, "generated_ddl", |bytes| {
                let sql = String::from_utf8(bytes).unwrap();
                let changed = sql.replacen("record_revision > 0", "record_revision >= 0", 1);
                assert_ne!(changed, sql);
                changed.into_bytes()
            })
        }),
        ("another route", |root| {
            edit_document(root, "route_inventory", |document| {
                document["routes"][0]["path"] = json!("/v1/records/licences");
            })
        }),
        ("another caller-safe text", |root| {
            edit_document(root, "caller_safe_metadata", |document| {
                document["x-earlier-member"] = json!(true);
            })
        }),
    ];
    for (case, edit) in edits {
        let parent = tempfile::tempdir().unwrap();
        let mut path = String::new();
        let (active, candidate) =
            stand_in_package_and_its_rebuild(parent.path(), |root| path = edit(root));
        let reasons = unattended_reasons(
            &plan(PlannedActivation::Successor),
            &candidate,
            Some(&active),
        );
        assert_eq!(
            changed_files(&reasons),
            [path.as_str()],
            "{case}: {reasons:?}"
        );
    }
}

/// The effective model does not hold which services may check mandates, so a
/// change of it has to be seen in the access inventory.
#[test]
fn a_changed_right_to_check_mandates_across_releases_needs_a_person() {
    let source = uncovered_source();
    let parent = tempfile::tempdir().unwrap();
    let mut path = String::new();
    let (active, candidate) =
        active_and_candidate_after(parent.path(), &source, &source, FINGERPRINT, |root| {
            path = edit_document(root, "access_inventory", |document| {
                let scopes = &mut document["mandateChecks"][0]["profile"]["requiredScopes"];
                assert_eq!(*scopes, serde_json::json!(["registry:mandates:check"]));
                *scopes = serde_json::json!(["registry:mandates:ask"]);
            });
            seal_as(root, STAND_IN_STEP.from);
        });
    let reasons = unattended_reasons(
        &plan(PlannedActivation::Successor),
        &candidate,
        Some(&active),
    );
    assert_eq!(
        codes(&reasons),
        [
            ACCESS_OR_DISCLOSURE_CHANGE,
            FEATURE_NOT_PROVEN,
            PACKAGE_FILE_CHANGED
        ],
        "{reasons:?}"
    );
    assert_eq!(changed_files(&reasons), [path.as_str()]);
    assert!(
        reasons[1].message.contains(UNCOVERED_FEATURE),
        "{reasons:?}"
    );
}

/// The comparison of two packages reads their files and their schema
/// fingerprint. Here is why it needs no other member of the manifest. A member
/// that a release adds stops this test from compiling until somebody decides
/// about it.
#[test]
fn every_manifest_member_outside_the_files_has_a_reason_to_be_left_out() {
    let parent = tempfile::tempdir().unwrap();
    let (_, candidate) = stand_in_package_and_its_rebuild(parent.path(), |_| {});
    let active: PackageEnvelope =
        serde_json::from_slice(&std::fs::read(parent.path().join("active/package.json")).unwrap())
            .unwrap();
    let [active, candidate] = [&active.manifest, candidate.manifest()].map(|manifest| {
        let PackageManifest {
            // The registry id of the project file, checked when a package loads.
            // Apply refuses a successor of another registry.
            package_id,
            compiler:
                CompilerIdentity {
                    // Both load only with one fixed value.
                    id,
                    profile,
                    // Stands in the project file too, checked when a package loads.
                    source_revision,
                    // Selects the release step.
                    release: _,
                },
            // Loads only with the set that this release has.
            engine_features,
            // Compared, with a reason of its own.
            schema_fingerprint: _,
            // Paths and roles of source files, which `files` holds too.
            sources,
            files: _,
            // Differs in every successor, and each condition reads what it holds.
            migration_plan: _,
        } = manifest;
        (
            package_id,
            id,
            profile,
            source_revision,
            engine_features,
            sources,
        )
    });
    assert_eq!(active, candidate);
}

/// The whole closed list: only the files of one activation may differ.
#[test]
fn only_the_files_of_one_activation_may_differ_across_releases() {
    use PackageFileRole as Role;
    for (role, may_differ) in [
        (Role::SourceProject, false),
        (Role::SourceProjectPlannerScript, false),
        (Role::SourceProjectEvidenceContract, false),
        (Role::SourceModule, false),
        (Role::SourceModuleAsset, false),
        (Role::SourceModulePlannerScript, false),
        (Role::FixtureJourneys, false),
        (Role::GovernedModel, false),
        (Role::PhysicalNameInventory, false),
        (Role::RouteInventory, false),
        (Role::AccessInventory, false),
        (Role::QueryInventory, false),
        (Role::EventInventory, false),
        (Role::ActionInventory, false),
        (Role::CallerSafeMetadata, false),
        (Role::GeneratedDdl, false),
        (Role::MigrationPlan, true),
        (Role::GeneratedOpenapi, false),
        (Role::EntityJsonSchema, false),
        (Role::ActionJsonSchema, false),
        (Role::ReviewContextSchemaIndex, false),
        (Role::ReviewContextJsonSchema, false),
        (Role::LossyManifestProjection, false),
        (Role::DcatCatalogProjection, false),
        (Role::ReviewedMigrationDescriptor, true),
        (Role::ReviewedMigrationStepSql, true),
        (Role::ReviewedMigrationAssertionSql, true),
        (Role::MigrationRehearsalReceipt, true),
        (Role::MigrationRehearsalFixture, true),
    ] {
        assert_eq!(may_differ_across_releases(role), may_differ, "{role:?}");
    }
}

/// This release applies a package another release built only with a person,
/// also when that release built the active package too.
#[test]
fn a_candidate_another_release_built_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (active, _) =
        active_and_candidate(parent.path(), MINIMAL, FINGERPRINT, Some(&previous_minor()));
    let candidate_root = parent.path().join("candidate");
    reseal(&candidate_root, |envelope| {
        crate::sealed_release::record_release(&mut envelope["manifest"], &previous_minor());
    });
    let candidate = load_package(&candidate_root, &context()).unwrap();
    assert_eq!(
        active.compiler_release(),
        candidate.manifest().compiler.release.as_deref()
    );
    let reasons = unattended_reasons(
        &plan(PlannedActivation::Successor),
        &candidate,
        Some(&active),
    );
    assert_eq!(codes(&reasons), [BUILT_BY_ANOTHER_RELEASE], "{reasons:?}");
    assert_eq!(reasons[0].path, "packageDigest");
    assert!(
        reasons[0].message.contains("build it with this release"),
        "{reasons:?}"
    );
}

/// An added optional field that nothing reads, with an open Proposal the
/// plan carries on. Two releases that differ need a person whatever the open
/// Proposals are; within one release the answer stays "yes".
#[test]
fn an_unread_optional_field_across_releases_needs_a_person_whatever_is_open() {
    for (release, expected) in [(Some(previous_minor()), false), (None, true)] {
        let parent = tempfile::tempdir().unwrap();
        let (active, candidate) = active_and_candidate_from(
            parent.path(),
            MINIMAL,
            &with_optional_field(MINIMAL),
            FINGERPRINT,
            release.as_deref(),
        );
        for open in [0, 3] {
            let mut plan = plan_without_a_step();
            plan.open_proposals = vec![continuing_proposals(open)];
            let reasons = unattended_reasons(&plan, &candidate, Some(&active));
            assert_eq!(
                reasons.is_empty(),
                expected,
                "{release:?} {open}: {reasons:?}"
            );
            assert!(
                reasons
                    .iter()
                    .all(|reason| [PACKAGE_FILE_CHANGED, RELEASE_NOT_PROVEN].contains(&reason.code)),
                "{reasons:?}"
            );
        }
    }
}

fn continuing_proposals(continues: u64) -> OpenProposalImpact {
    OpenProposalImpact {
        action_id: "register-contact".to_owned(),
        closed_to_new_work: false,
        continues,
        blocked: 0,
        oldest_blocked_at: None,
        blocked_by_detail: Default::default(),
        review_requests_unsettled: 0,
        may_be_blocked: 0,
        may_be_blocked_by_record_type: Default::default(),
        additional_forms_changed: 0,
        dropped_recovery_targets: Vec::new(),
    }
}

/// The revision of a system apply grant that moves while its Action's own
/// revision stays has its own reason, within one release too, and never says
/// that open Proposals continue.
#[test]
fn a_system_grant_that_moves_alone_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) =
        active_and_candidate_after(parent.path(), MINIMAL, MINIMAL, FINGERPRINT, |root| {
            // Both sealed copies of the compiled Actions carry the grant.
            for (role, actions) in [
                ("governed_model", "/actionInventory/actions"),
                ("action_inventory", "/actions"),
            ] {
                edit_document(root, role, |document| {
                    let action = document
                        .pointer_mut(actions)
                        .and_then(Value::as_array_mut)
                        .unwrap()
                        .iter_mut()
                        .find(|action| action["id"] == "register-contact")
                        .unwrap();
                    *action
                        .pointer_mut("/execution/proposal/systemApplyGrant/revision")
                        .unwrap() = serde_json::json!(OTHER_FINGERPRINT);
                });
            }
        });
    let mut plan = plan(PlannedActivation::Successor);
    plan.open_proposals = vec![continuing_proposals(2)];
    let reasons = unattended_reasons(&plan, &candidate, Some(&active));
    // The row policies of the grant name its revision too, and no listed
    // change explains the statement that replaces them.
    assert_eq!(
        codes(&reasons),
        [SYSTEM_GRANT_CHANGED, UNCLASSIFIED_CHANGE],
        "{reasons:?}"
    );
    assert_eq!(reasons[0].path, "openProposals");
    let message = &reasons[0].message;
    assert!(message.contains("`register-contact`"), "{message}");
    assert!(
        message.contains("the Proposals submitted under its current revision"),
        "{message}"
    );
    assert!(
        message.contains(
            "`bregctl proposal-retention list` with the bregctl of the release that serves now"
        ),
        "{message}"
    );
    assert!(!message.contains("continue"), "{message}");
}

#[test]
fn activations_other_than_a_plain_successor_name_their_reason() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = active_and_candidate(parent.path(), MINIMAL, FINGERPRINT, None);
    assert_eq!(
        codes(&unattended_reasons(
            &plan(PlannedActivation::Initial),
            &candidate,
            None
        )),
        [INITIAL_ACTIVATION]
    );
    assert_eq!(
        codes(&unattended_reasons(
            &plan(PlannedActivation::RoleChange),
            &candidate,
            Some(&active)
        )),
        [ROLE_MODE_CHANGE]
    );
    let mut repair = plan(PlannedActivation::RoleChange);
    repair.repaired_row_policies = vec!["registry_data.contact.contact_read".to_owned()];
    // Policies beside a lost grant or other roles are not all that differs.
    assert_eq!(
        codes(&unattended_reasons(&repair, &candidate, Some(&active))),
        [ROLE_MODE_CHANGE]
    );
    repair.only_row_policies = true;
    assert_eq!(
        unattended_reasons(&repair, &candidate, Some(&active)),
        Vec::new()
    );
    repair.open_import_runs.blocked = 1;
    assert_eq!(
        codes(&unattended_reasons(&repair, &candidate, Some(&active))),
        [OPEN_IMPORT_RUNS_AFFECTED]
    );
    assert_eq!(
        unattended_reasons(
            &plan(PlannedActivation::AlreadyActive),
            &candidate,
            Some(&active)
        ),
        Vec::new()
    );
    let mut drifted = plan(PlannedActivation::AlreadyActive);
    drifted.active_catalog_finding = Some("catalog-index-mismatch".to_owned());
    let reasons = unattended_reasons(&drifted, &candidate, Some(&active));
    assert_eq!(codes(&reasons), [PACKAGE_NOT_SERVABLE]);
    assert_eq!(reasons[0].path, "activePackageDigest");
    assert!(reasons[0].message.contains("catalog-index-mismatch"));
    drifted.activation = PlannedActivation::RoleChange;
    assert_eq!(
        codes(&unattended_reasons(&drifted, &candidate, Some(&active))),
        [PACKAGE_NOT_SERVABLE, ROLE_MODE_CHANGE]
    );

    let mut resumed = plan(PlannedActivation::Successor);
    resumed.resumes_activation_id = Some("00000000-0000-4000-8000-000000000000".to_owned());
    resumed.required_backups = vec!["backup".to_owned()];
    assert_eq!(
        codes(&unattended_reasons(&resumed, &candidate, Some(&active))),
        [INTERRUPTED_ACTIVATION, REVIEWED_MIGRATION]
    );
    let mut redefined = plan(PlannedActivation::Successor);
    redefined.statistical_release_impacts = vec![crate::migration::StatisticalReleaseImpact {
        dataset_id: "contacts-by-month".to_owned(),
        old_definition_digest: format!("sha256:{}", "a".repeat(64)),
        candidate_definition_digest: format!("sha256:{}", "b".repeat(64)),
    }];
    let reasons = unattended_reasons(&redefined, &candidate, Some(&active));
    assert_eq!(codes(&reasons), [STATISTICAL_RELEASE_HIDDEN]);
    // The earlier releases are served until a person withdraws them.
    assert!(reasons[0].message.contains("stay readable"));
    assert!(reasons[0].message.contains("withdraw"));
    // Without the active package nothing is compared, so nothing is "yes".
    assert_eq!(
        codes(&unattended_reasons(
            &plan(PlannedActivation::Successor),
            &candidate,
            None
        )),
        [UNCLASSIFIED_CHANGE]
    );
}

/// The shared lock-or-rewrite decision is the one `diff` reports, so the
/// two answers cannot disagree.
#[test]
fn lock_or_rewrite_risk_agrees_with_the_diff_classification() {
    let parent = tempfile::tempdir().unwrap();
    for successor in [
        MINIMAL.replace(
            LAST_CONTACT_FIELD,
            "        maximumLength: 40\n        classification: internal\n    indexes:\n      - id: by-jurisdiction\n        fields: [jurisdiction]\n\nactions:",
        ),
        with_optional_field(MINIMAL),
        with_extension(MINIMAL, "        allowedWhen: {field: phone, isNull: false}\n"),
    ] {
        let root = parent.path().join(format!("{}", successor.len()));
        std::fs::create_dir(&root).unwrap();
        let (active, candidate) = active_and_candidate(&root, &successor, FINGERPRINT, None);
        let baseline_root = root.join("active");
        let baseline = load_package(&baseline_root, &context()).unwrap();
        let diff = crate::tooling::classify_registry_diff(
            baseline.registry(),
            candidate.registry(),
            active.package_digest(),
        );
        let reasons = unattended_reasons(
            &plan(PlannedActivation::Successor),
            &candidate,
            Some(&active),
        );
        let diff_locks = diff.changes.iter().any(|change| {
            change.classification == crate::tooling::DiffClassification::LockOrRewriteRisk
        });
        assert_eq!(
            codes(&reasons).contains(&LOCK_OR_REWRITE_RISK),
            diff_locks,
            "{diff:?} {reasons:?}"
        );
    }
}

const CONTACT_LABEL: &str = "    label: Contact\n    description: A named institutional contact.\n";

/// The minimal example with `addition` inserted in the contact record type.
fn with_contact(source: &str, addition: &str) -> String {
    assert_eq!(source.matches(CONTACT_LABEL).count(), 1);
    source.replace(CONTACT_LABEL, &format!("{CONTACT_LABEL}{addition}"))
}

const FIELDS_CONDITION: &str = "    disclosureConditions:\n      hide-phone:\n        when: {field: jurisdiction, equals: sealed}\n        withhold: fields\n        fields: [phone]\n        exemptProfiles: [directory-editor]\n";
const RECORD_CONDITION: &str = "    disclosureConditions:\n      hide-sealed:\n        when: {field: jurisdiction, equals: sealed}\n        withhold: record\n        exemptProfiles: [directory-editor]\n";
const MUTATION_POLICY: &str = "    mutationPolicy:\n      create: proposal-required\n";

fn successor_reasons_from(
    parent: &Path,
    active_source: &str,
    candidate_source: &str,
) -> Vec<UnattendedReason> {
    let active_root = parent.join("active");
    prepare_package(request(
        active_source,
        FINGERPRINT,
        None,
        PackageMigrationPlanInput::InitialCompiledDdl,
    ))
    .unwrap()
    .publish_to_directory(&active_root)
    .unwrap();
    let active = load_predecessor_package(&active_root, &context()).unwrap();
    let candidate_root = parent.join("candidate");
    prepare_package(request(
        candidate_source,
        FINGERPRINT,
        Some(active.package_digest().to_owned()),
        PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(active.migration_baseline().clone()),
        },
    ))
    .unwrap()
    .publish_to_directory(&candidate_root)
    .unwrap();
    let candidate = load_package(&candidate_root, &context()).unwrap();
    unattended_reasons(
        &plan(PlannedActivation::Successor),
        &candidate,
        Some(&active),
    )
}

#[test]
fn removing_a_field_disclosure_condition_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let reasons = successor_reasons_from(
        parent.path(),
        &with_contact(&with_optional_field(MINIMAL), FIELDS_CONDITION),
        &with_optional_field(MINIMAL),
    );
    assert!(
        codes(&reasons).contains(&ACCESS_OR_DISCLOSURE_CHANGE),
        "{reasons:?}"
    );
}

#[test]
fn removing_a_record_condition_beside_an_optional_field_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let reasons = successor_reasons_from(
        parent.path(),
        &with_contact(MINIMAL, RECORD_CONDITION),
        &with_optional_field(MINIMAL),
    );
    assert!(
        codes(&reasons).contains(&ACCESS_OR_DISCLOSURE_CHANGE),
        "{reasons:?}"
    );
}

#[test]
fn removing_a_mutation_policy_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let reasons = successor_reasons_from(
        parent.path(),
        &with_contact(MINIMAL, MUTATION_POLICY),
        MINIMAL,
    );
    assert!(
        codes(&reasons).contains(&ACCESS_OR_DISCLOSURE_CHANGE),
        "{reasons:?}"
    );
}

#[test]
fn a_model_change_no_listed_change_names_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let relabelled = MINIMAL.replace("    label: Contact\n", "    label: Institutional contact\n");
    assert_ne!(relabelled, MINIMAL);
    let reasons = successor_reasons_from(parent.path(), MINIMAL, &relabelled);
    assert!(
        codes(&reasons).contains(&UNCLASSIFIED_CHANGE),
        "{reasons:?}"
    );
}

fn derived_relation_change(code: CompiledRegistryChangeCode) -> CompiledRegistryChange {
    CompiledRegistryChange {
        class: CompiledRegistryChangeClass::CompatibleAdditive,
        code,
        target: crate::package::CompiledRegistryChangeTarget {
            kind: crate::package::CompiledRegistryChangeTargetKind::DerivedRelation,
            record_type_id: Some("contact".to_owned()),
            member_id: Some("summary".to_owned()),
        },
    }
}

#[test]
fn an_added_derived_relation_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (_, candidate) = active_and_candidate(parent.path(), MINIMAL, FINGERPRINT, None);
    let change = derived_relation_change(CompiledRegistryChangeCode::DerivedRelationAdded);
    let reason =
        change_reason(&candidate, &change).expect("an added derived SQL body applied unattended");
    assert_eq!(reason.code, DERIVED_SQL_CHANGED);
}

#[test]
fn an_additive_code_with_no_decision_is_unclassified() {
    let parent = tempfile::tempdir().unwrap();
    let (_, candidate) = active_and_candidate(parent.path(), MINIMAL, FINGERPRINT, None);
    for code in [
        CompiledRegistryChangeCode::FieldPatternAdded,
        CompiledRegistryChangeCode::RecordAttachmentSlotAdded,
    ] {
        let reason = change_reason(&candidate, &derived_relation_change(code)).unwrap();
        assert_eq!(reason.code, UNCLASSIFIED_CHANGE, "{code:?}");
    }
}

#[test]
fn a_changed_derived_relation_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (_, candidate) = active_and_candidate(parent.path(), MINIMAL, FINGERPRINT, None);
    let change = derived_relation_change(CompiledRegistryChangeCode::DerivedRelationChanged);
    let reason =
        change_reason(&candidate, &change).expect("a changed derived SQL body applied unattended");
    assert_eq!(reason.code, DERIVED_SQL_CHANGED);
}

const HISTORY_CONDITION: &str = "    disclosureConditions:\n      hide-history:\n        when: {field: jurisdiction, equals: sealed}\n        withhold: history\n        exemptProfiles: [directory-editor]\n";

#[test]
fn removing_a_history_disclosure_condition_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let reasons = successor_reasons_from(
        parent.path(),
        &with_contact(MINIMAL, HISTORY_CONDITION),
        MINIMAL,
    );
    assert!(
        codes(&reasons).contains(&ACCESS_OR_DISCLOSURE_CHANGE),
        "{reasons:?}"
    );
}

const PROJECT_LANGUAGE: &str = "  defaultLanguage: en\n";

fn with_project(source: &str, addition: &str) -> String {
    assert_eq!(source.matches(PROJECT_LANGUAGE).count(), 1);
    source.replace(PROJECT_LANGUAGE, &format!("{PROJECT_LANGUAGE}{addition}"))
}

#[test]
fn a_changed_timezone_beside_an_optional_field_needs_a_person() {
    let minimal = without_proposal_action(MINIMAL);
    let parent = tempfile::tempdir().unwrap();
    let reasons = successor_reasons_from(
        parent.path(),
        &with_project(minimal.as_str(), "  timezone: UTC\n"),
        &with_optional_field(&with_project(
            minimal.as_str(),
            "  timezone: Asia/Colombo\n",
        )),
    );
    assert_eq!(codes(&reasons), [TIMEZONE_CHANGED], "{reasons:?}");
}

const REVIEW_AUTHORITY: &str = "reviewAuthorities:\n  casework:\n    protocol: id.registrystack.org/protocols/review/v1\n    label: Casework review authority\n    description: Logical authenticated review authority.\n";
const SECOND_REVIEW_AUTHORITY: &str = "  second-casework:\n    protocol: id.registrystack.org/protocols/review/v1\n    label: Second casework review authority\n    description: Another logical authenticated review authority.\n";
const RECORD_TYPES: &str = "\nrecordTypes:\n";

fn with_registry(source: &str, addition: &str) -> String {
    assert_eq!(source.matches(RECORD_TYPES).count(), 1);
    source.replace(RECORD_TYPES, &format!("\n{addition}{RECORD_TYPES}"))
}

#[test]
fn a_changed_review_authority_beside_an_optional_field_needs_a_person() {
    let minimal = without_proposal_action(MINIMAL);
    let parent = tempfile::tempdir().unwrap();
    let reasons = successor_reasons_from(
        parent.path(),
        &with_registry(minimal.as_str(), REVIEW_AUTHORITY),
        &with_optional_field(&with_registry(
            minimal.as_str(),
            &format!("{REVIEW_AUTHORITY}{SECOND_REVIEW_AUTHORITY}"),
        )),
    );
    assert_eq!(
        codes(&reasons),
        [ACCESS_OR_DISCLOSURE_CHANGE],
        "{reasons:?}"
    );
}

#[test]
fn a_label_edit_beside_an_optional_field_needs_a_person() {
    let minimal = without_proposal_action(MINIMAL);
    let parent = tempfile::tempdir().unwrap();
    let reasons = successor_reasons_from(
        parent.path(),
        minimal.as_str(),
        &with_optional_field(
            &minimal
                .as_str()
                .replace("    label: Contact\n", "    label: Institutional contact\n"),
        ),
    );
    assert_eq!(codes(&reasons), [UNCLASSIFIED_CHANGE], "{reasons:?}");
}

const FIRST_CONTACT_FIELD: &str = "    fields:\n      - id: name\n";

#[test]
fn an_optional_field_before_existing_fields_needs_a_person() {
    let minimal = without_proposal_action(MINIMAL);
    // The stored fields no longer extend the source view's columns, so the
    // views are dropped and recreated.
    let parent = tempfile::tempdir().unwrap();
    assert_eq!(minimal.as_str().matches(FIRST_CONTACT_FIELD).count(), 1);
    let reasons = successor_reasons_from(
        parent.path(),
        minimal.as_str(),
        &minimal.as_str().replace(
            FIRST_CONTACT_FIELD,
            "    fields:\n      - id: phone\n        type: string\n        maximumLength: 40\n        classification: internal\n      - id: name\n",
        ),
    );
    let mut distinct = codes(&reasons);
    distinct.dedup();
    assert_eq!(distinct, [UNRECOGNISED_STATEMENT], "{reasons:?}");
}

#[test]
fn an_optional_field_with_a_pattern_needs_a_person() {
    let minimal = without_proposal_action(MINIMAL);
    let parent = tempfile::tempdir().unwrap();
    let reasons = successor_reasons_from(
        parent.path(),
        minimal.as_str(),
        &with_field(
            minimal.as_str(),
            "      - id: code\n        type: string\n        maximumLength: 12\n        pattern: \"^[A-Z]+$\"\n        classification: internal\n",
        ),
    );
    assert_eq!(codes(&reasons), [LOCK_OR_REWRITE_RISK], "{reasons:?}");
}

#[test]
fn only_a_plain_added_column_is_recognised() {
    let column = |sql: &str| DdlStatement {
        id: "entity.contact.field.phone.column".to_owned(),
        kind: DdlStatementKind::Column,
        sql: sql.to_owned(),
    };
    for sql in [
        r#"ALTER TABLE registry_data."t" ADD COLUMN "c" varchar(40) COLLATE pg_catalog.pg_c_utf8"#,
        r#"ALTER TABLE registry_data."t" ADD COLUMN "c" numeric(12,2)"#,
        r#"ALTER TABLE registry_data."t" ADD COLUMN "c" bytea"#,
    ] {
        assert!(recognised_unattended_statement(&column(sql)), "{sql}");
    }
    for sql in [
        r#"ALTER TABLE registry_data."t" ADD COLUMN "c" text COLLATE pg_catalog.pg_c_utf8 CHECK (char_length("c") <= 400)"#,
        r#"ALTER TABLE registry_data."t" ADD COLUMN "c" varchar(40) NOT NULL"#,
        r#"ALTER TABLE registry_data."t" ADD COLUMN "c" geometry(Point,4326) GENERATED ALWAYS AS (x) STORED"#,
        r#"ALTER TABLE registry_data."t" ADD COLUMN "c" uuid REFERENCES registry_data."u" ("id")"#,
        r#"ALTER TABLE registry_data."t" ADD COLUMN "c" varchar(4a)"#,
        r#"ALTER TABLE registry_data."t" ALTER COLUMN "c" SET NOT NULL"#,
        r#"ALTER TABLE other."t" ADD COLUMN "c" text"#,
    ] {
        assert!(!recognised_unattended_statement(&column(sql)), "{sql}");
    }
    let statement = |kind, sql: &str| DdlStatement {
        id: "statement".to_owned(),
        kind,
        sql: sql.to_owned(),
    };
    assert!(!recognised_unattended_statement(&statement(
        DdlStatementKind::View,
        r#"DROP VIEW registry_source."contact" RESTRICT"#
    )));
    assert!(!recognised_unattended_statement(&statement(
        DdlStatementKind::Index,
        r#"CREATE INDEX "i" ON registry_data."t" ("c")"#
    )));
}

#[test]
fn a_replaced_view_and_a_dropped_policy_are_recognised() {
    let statement = |kind, sql: &str| DdlStatement {
        id: "statement".to_owned(),
        kind,
        sql: sql.to_owned(),
    };
    for (kind, sql) in [
        (
            DdlStatementKind::View,
            r#"CREATE OR REPLACE VIEW registry_source."contact" AS SELECT 1"#,
        ),
        (
            DdlStatementKind::View,
            r#"CREATE OR REPLACE VIEW registry_derived."summary" AS SELECT 1"#,
        ),
        (
            DdlStatementKind::Policy,
            r#"DROP POLICY IF EXISTS "registry_proposal_0a" ON registry_data."t""#,
        ),
        (
            DdlStatementKind::Policy,
            r#"DROP POLICY IF EXISTS "registry_action_rls_0a_select" ON registry_data."t""#,
        ),
    ] {
        assert!(
            recognised_unattended_statement(&statement(kind, sql)),
            "{sql}"
        );
    }
    for (kind, sql) in [
        (
            DdlStatementKind::View,
            r#"CREATE OR REPLACE VIEW public."contact" AS SELECT 1"#,
        ),
        (
            DdlStatementKind::Policy,
            r#"DROP POLICY IF EXISTS "registry_proposal_0a" ON registry_data."t" CASCADE"#,
        ),
        (
            DdlStatementKind::Policy,
            r#"DROP POLICY IF EXISTS "registry_disclosure_0a" ON registry_data."t""#,
        ),
        (
            DdlStatementKind::Policy,
            r#"CREATE POLICY "p" ON registry_data."t" USING (true)"#,
        ),
    ] {
        assert!(
            !recognised_unattended_statement(&statement(kind, sql)),
            "{sql}"
        );
    }
}

/// A Record type with a GeoJSON point and a bbox query grant, so the
/// compiler generates a spatial bbox policy, and a create-only profile,
/// so it generates a create-returning policy.
fn compile_spatial_registry() -> crate::CompiledRegistry {
    let project = crate::contract::parse_project_json(
        br#"{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"spatial-unattended","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://spatial-unattended.example.test"},
          "datasets":{"test-dataset": {}}, "recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable","classification":"internal",
            "fields":[
              {"id":"code","type":"string","maximumLength":32,"required":true,"classification":"internal"},
              {"id":"location","type":"crs84-point","precision":6,"required":true,"classification":"internal"}
            ],
            "geojson":{"geometryField":"location"}
          }},
          "accessProfiles":{"map-reader": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{
              "recordType":"site","operations":["get","list"],"readableFields":["code","location"],
              "spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":0.25,"maximumLatitudeSpanDegrees":1.5}},
              "rowBoundaries": "unrestricted"
            }]}
          },
          "site-loader": {"principalClaim":"principal","requiredScopes":["sites:load"],"permissions":{"records":[{
              "recordType":"site","operations":["create"],"writableFields":["code","location"],
              "rowBoundaries": "unrestricted"
            }]}
          }}
        }"#,
    )
    .expect("spatial source parses");
    crate::compiler::compile_project(&project, &[], crate::compiler::CompileProfile::Authoring)
        .expect("spatial project compiles")
}

/// Every access policy the compiler generates, in the minimal example, the
/// facility example and a spatial project, is refused when a successor
/// drops it. Names come from the compiled catalogs, so a renamed generator
/// is still covered, and the shape check below names the rename.
#[test]
fn a_dropped_access_policy_is_not_recognised() {
    let parent = tempfile::tempdir().unwrap();
    let (_, minimal) = active_and_candidate(parent.path(), MINIMAL, FINGERPRINT, None);
    let facility = crate::action_evidence_fixture::registry(false);
    let spatial = compile_spatial_registry();
    let action_or_proposal = [
        "registry_action_rls_",
        "registry_action_link_rls_",
        "registry_proposal_",
    ];
    let mut access = Vec::new();
    for ddl in [minimal.registry().ddl(), facility.ddl(), spatial.ddl()] {
        for table in &ddl.tables {
            for policy in &table.policies {
                let drop = DdlStatement {
                    id: format!("entity.{}.policy.{}.drop", table.entity_id, policy.name),
                    kind: DdlStatementKind::Policy,
                    sql: format!(
                        "DROP POLICY IF EXISTS \"{}\" ON registry_data.\"{}\"",
                        policy.name, table.physical_name
                    ),
                };
                let reinstalled = action_or_proposal
                    .iter()
                    .any(|prefix| policy.name.starts_with(prefix));
                assert_eq!(
                    recognised_unattended_statement(&drop),
                    reinstalled,
                    "{}",
                    drop.sql
                );
                if !reinstalled {
                    access.push(policy.name.clone());
                }
            }
        }
    }
    for shape in [
        "registry_rls_select_",
        "registry_rls_insert_",
        "registry_rls_update_",
        "registry_create_returning_rls_",
        "registry_path_rls_select_",
        "registry_spatial_bbox_rls_",
    ] {
        assert!(
            access.iter().any(|name| name.starts_with(shape)),
            "no generated access policy is named `{shape}*`: {access:?}"
        );
    }
}

const SECRET_NOTE: &str =
    "      - id: secret-note\n        apiName: secretNote\n        type: text\n        maximumLength: 40\n        classification: restricted\n        encrypted: true\n";

fn with_secret_note(source: &str, note: &str) -> String {
    with_field(source, note.trim_end_matches('\n'))
}

/// `with_secret_note`, then the optional `phone` field after it.
fn with_secret_note_and_phone(source: &str, note: &str) -> String {
    let with_note = with_secret_note(source, note);
    assert_eq!(with_note.matches("encrypted: true\nactions:").count(), 1);
    with_note.replace(
        "encrypted: true\nactions:",
        "encrypted: true\n      - id: phone\n        type: string\n        maximumLength: 40\n        classification: internal\n\nactions:",
    )
}

#[test]
fn a_widened_encrypted_field_beside_an_optional_field_applies_unattended() {
    let parent = tempfile::tempdir().unwrap();
    let base = with_secret_note(&without_proposal_action(MINIMAL), SECRET_NOTE);
    let widened = SECRET_NOTE.replace("maximumLength: 40", "maximumLength: 80");
    let candidate = with_secret_note_and_phone(&without_proposal_action(MINIMAL), &widened);
    let reasons = successor_reasons_from(parent.path(), &base, &candidate);
    assert_eq!(reasons, Vec::new());
}

#[test]
fn a_renamed_api_name_on_a_widened_encrypted_field_needs_a_person() {
    // Restoring the widened field restores only its type, so another edit
    // to the same field stays visible.
    let parent = tempfile::tempdir().unwrap();
    let base = with_secret_note(&without_proposal_action(MINIMAL), SECRET_NOTE);
    let renamed = SECRET_NOTE
        .replace("maximumLength: 40", "maximumLength: 80")
        .replace("apiName: secretNote", "apiName: renamedSecretNote");
    let candidate = with_secret_note_and_phone(&without_proposal_action(MINIMAL), &renamed);
    let reasons = successor_reasons_from(parent.path(), &base, &candidate);
    assert_eq!(
        codes(&reasons),
        [ACCESS_OR_DISCLOSURE_CHANGE],
        "{reasons:?}"
    );
}

#[test]
fn a_relabelled_widened_encrypted_field_needs_a_person() {
    // A field's label lists no change, so only the model comparison sees
    // it. Restoring the widened field restores only its type, which leaves
    // the label in the comparison.
    let parent = tempfile::tempdir().unwrap();
    let base = with_secret_note(&without_proposal_action(MINIMAL), SECRET_NOTE);
    let relabelled = SECRET_NOTE
        .replace("maximumLength: 40", "maximumLength: 80")
        .replace(
            "apiName: secretNote\n",
            "apiName: secretNote\n        label: Sealed note\n",
        );
    assert_ne!(relabelled, SECRET_NOTE);
    let candidate = with_secret_note_and_phone(&without_proposal_action(MINIMAL), &relabelled);
    let reasons = successor_reasons_from(parent.path(), &base, &candidate);
    assert_eq!(codes(&reasons), [UNCLASSIFIED_CHANGE], "{reasons:?}");
    assert!(
        reasons
            .iter()
            .all(|reason| reason.path == "migration.changeCounts"),
        "{reasons:?}"
    );
}

#[test]
fn an_added_field_is_removed_from_the_comparison_only_when_plain() {
    use crate::package::{
        CompiledRegistryChange, CompiledRegistryChangeClass, CompiledRegistryChangeTarget,
        CompiledRegistryChangeTargetKind,
    };
    let change = CompiledRegistryChange {
        class: CompiledRegistryChangeClass::CompatibleAdditive,
        code: CompiledRegistryChangeCode::FieldAddedOptional,
        target: CompiledRegistryChangeTarget {
            kind: CompiledRegistryChangeTargetKind::Field,
            record_type_id: Some("contact".to_owned()),
            member_id: Some("phone".to_owned()),
        },
    };
    let active = serde_json::json!({"recordTypes": {"contact": {"fields": {}}}});
    let with = |extra: serde_json::Value| {
        let mut field = serde_json::json!({"id": "phone", "fieldType": {"type": "boolean"}});
        for (key, value) in extra.as_object().unwrap() {
            field[key] = value.clone();
        }
        serde_json::json!({"recordTypes": {"contact": {"fields": {"phone": field}}}})
    };
    let reasons = |candidate: &serde_json::Value| {
        let mut reasons = Vec::new();
        unexplained_model_reasons(
            &active,
            candidate,
            std::slice::from_ref(&change),
            &mut reasons,
        );
        codes(&reasons)
    };
    assert_eq!(reasons(&with(serde_json::json!({}))), Vec::<&str>::new());
    assert_eq!(
        reasons(&with(serde_json::json!({"encryption": {}}))),
        Vec::<&str>::new()
    );
    for extra in [
        serde_json::json!({"generate": {}}),
        serde_json::json!({"validTimeRole": "from"}),
        serde_json::json!({"relationship": {}}),
        serde_json::json!({"pattern": "^a$"}),
        serde_json::json!({"encryption": {"blindIndex": {}}}),
    ] {
        assert_eq!(
            reasons(&with(extra.clone())),
            [UNCLASSIFIED_CHANGE],
            "{extra}"
        );
    }
}

/// A project whose features all have a request in the upgrade rehearsal.
const COVERED: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/breg/acceptance/release-rebuild-mandates/registry.yaml"
));

/// [`COVERED`] with the revision that [`request`] states.
fn covered_source() -> String {
    let revision = "release-rebuild-mandates-0.1.0";
    assert_eq!(COVERED.matches(revision).count(), 1);
    COVERED.replace(revision, "local-directory-0.1.0")
}

/// [`covered_source`] with a service that may check mandates, for which the
/// upgrade rehearsal has no request.
fn uncovered_source() -> String {
    let source = covered_source();
    let profiles = "\naccessProfiles:\n";
    assert_eq!(source.matches(profiles).count(), 1);
    source.replace(
        profiles,
        "\naccessProfiles:\n  mandate-checker:\n    label: Mandate checker\n    \
         description: A service that asks whether a person holds a mandate.\n    \
         actorKind: service\n    requesterClients: [mandate-desk]\n    \
         principalClaim: sub\n    requiredScopes: [\"registry:mandates:check\"]\n    \
         permissions:\n      mandateChecks: [mandate]\n",
    )
}

/// The name of the feature that [`uncovered_source`] adds.
const UNCOVERED_FEATURE: &str = "right to check mandates";

/// The package of [`COVERED`] as `release` sealed it, and the successor that
/// this release builds from `edit` of the same source.
fn covered_package_and_its_successor(
    parent: &Path,
    release: &str,
    fingerprint: &str,
    edit: impl FnOnce(&str) -> String,
) -> (VerifiedPredecessorPackage, VerifiedPackage) {
    let source = covered_source();
    active_and_candidate_after(parent, &source, &edit(&source), fingerprint, |root| {
        seal_as(root, release);
    })
}

fn covered_package_and_its_rebuild(parent: &Path) -> (VerifiedPredecessorPackage, VerifiedPackage) {
    covered_package_and_its_successor(parent, STAND_IN_STEP.from, OTHER_FINGERPRINT, str::to_owned)
}

fn needs_a_trial(
    plan: &ActivationPlan,
    candidate: &VerifiedPackage,
    active: &VerifiedPredecessorPackage,
) -> bool {
    NeededTrial::of(plan, candidate, active).is_some()
}

/// Only a trial that passed explains the engine's own change. No other outcome
/// is an answer, and a plan without a trial is not one either.
#[test]
fn only_a_passed_trial_lets_a_rebuild_apply_unattended() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = covered_package_and_its_rebuild(parent.path());
    let successor = || plan(PlannedActivation::Successor);
    let needed = NeededTrial::of(&successor(), &candidate, &active).expect("a trial decides");
    let tables = &needed.engine_tables;
    assert_eq!(tables.len(), 1);
    assert_eq!(
        tables[0].name,
        "registry_internal.registry_action_continuations"
    );
    let answer = |trial| {
        let plan = ActivationPlan {
            trial,
            ..successor()
        };
        unattended_reasons(&plan, &candidate, Some(&active))
    };

    assert_eq!(answer(SuccessorTrial::Passed), Vec::new());
    assert_eq!(
        codes(&answer(SuccessorTrial::NotTried)),
        [ENGINE_SCHEMA_CHANGE, TRIAL_NOT_FINISHED]
    );
    for reason in [
        TrialNotRun::LockWait,
        TrialNotRun::Deadline,
        TrialNotRun::SessionLost,
        TrialNotRun::RowsNotCounted,
    ] {
        let reasons = answer(TrialInstallation::NotRun(reason).into());
        assert_eq!(
            codes(&reasons),
            [ENGINE_SCHEMA_CHANGE, TRIAL_NOT_FINISHED],
            "{reason:?}"
        );
        let message = &reasons[1].message;
        assert!(
            message.contains("says nothing about the change"),
            "{message}"
        );
        assert!(
            message
                .to_lowercase()
                .contains("run the same command again"),
            "{message}"
        );
        assert_eq!(
            message.contains("a running backup") && message.contains("when that session has ended"),
            reason == TrialNotRun::LockWait,
            "{message}"
        );
        // Another try finds the same setting.
        assert_eq!(
            message.contains("If it says this again, a person looks"),
            reason != TrialNotRun::RowsNotCounted,
            "{message}"
        );
        assert_eq!(
            message.contains("`track_counts`"),
            reason == TrialNotRun::RowsNotCounted,
            "{message}"
        );
    }
    let changed = |part: &str, object: &str| {
        TrialFailure::Changed(CatalogDifference {
            part: part.to_owned(),
            object: object.to_owned(),
        })
    };
    let reasons = answer(TrialInstallation::Failed(vec![changed("grant", "schema public")]).into());
    assert_eq!(
        codes(&reasons),
        [ENGINE_GRANTS_CHANGED, ENGINE_SCHEMA_CHANGE]
    );
    // An empty list of findings is no pass.
    assert_eq!(
        codes(&answer(SuccessorTrial::Failed(Vec::new()))),
        [ENGINE_SCHEMA_CHANGE]
    );
}

/// Each finding of a trial names its object under the code for grants or for
/// the schema, and says what a person does next.
#[test]
fn every_finding_of_a_trial_has_its_reason() {
    let changed = |part: &str| {
        TrialFailure::Changed(CatalogDifference {
            part: part.to_owned(),
            object: "table t".to_owned(),
        })
    };
    let table = || "registry_internal.t".to_owned();
    let refusal = || {
        TrialFailure::Refused(crate::postgres::PostgresKernelError::CatalogInvariant(
            "the catalog is another one",
        ))
    };
    for (failure, code, named) in [
        (
            changed("grant"),
            ENGINE_GRANTS_CHANGED,
            "grant of `table t`",
        ),
        (
            changed("default privileges"),
            ENGINE_GRANTS_CHANGED,
            "default privileges of `table t`",
        ),
        (
            changed("membership"),
            ENGINE_GRANTS_CHANGED,
            "membership of `table t`",
        ),
        (
            changed("policy"),
            ENGINE_SCHEMA_CHANGE,
            "policy of `table t`",
        ),
        (changed("owner"), ENGINE_SCHEMA_CHANGE, "owner of `table t`"),
        (
            TrialFailure::TablesExist {
                tables: vec![table()],
            },
            ENGINE_SCHEMA_CHANGE,
            "registry_internal.t",
        ),
        (
            TrialFailure::TableDefinition {
                table: table(),
                measured: Some(FINGERPRINT.to_owned()),
            },
            ENGINE_SCHEMA_CHANGE,
            "adds the engine table `registry_internal.t` with other",
        ),
        (
            TrialFailure::TableDefinition {
                table: table(),
                measured: None,
            },
            ENGINE_SCHEMA_CHANGE,
            "does not add the engine table `registry_internal.t`",
        ),
        (
            TrialFailure::RowsWritten { table: table() },
            ENGINE_SCHEMA_CHANGE,
            "other rows to `registry_internal.t`",
        ),
        (
            TrialFailure::TableInUse { table: table() },
            ENGINE_SCHEMA_CHANGE,
            "depends on the engine table `registry_internal.t`",
        ),
        (
            refusal(),
            ENGINE_SCHEMA_CHANGE,
            "the catalog is another one",
        ),
    ] {
        let refused = matches!(
            failure,
            TrialFailure::Refused(_) | TrialFailure::TablesExist { .. }
        );
        let trial = SuccessorTrial::from(TrialInstallation::Failed(vec![failure]));
        let SuccessorTrial::Failed(reasons) = trial else {
            panic!("a finding is a failure: {trial:?}");
        };
        assert_eq!(codes(&reasons), [code], "{named}");
        assert_eq!(reasons[0].path, "trialInstallation");
        let message = &reasons[0].message;
        assert!(message.contains(named), "{named}: {message}");
        // An apply stops where the trial was refused, so nobody is sent there.
        assert_eq!(
            message.contains("Do not apply this package"),
            refused,
            "{message}"
        );
        assert_eq!(
            message.contains("`bregctl apply` without `--unattended`"),
            !refused,
            "{message}"
        );
    }
    // One refusal holds for every finding beside it.
    let trial = SuccessorTrial::from(TrialInstallation::Failed(vec![changed("grant"), refusal()]));
    let SuccessorTrial::Failed(reasons) = trial else {
        panic!("a finding is a failure: {trial:?}");
    };
    assert!(
        reasons
            .iter()
            .all(|reason| reason.message.contains("Do not apply this package")),
        "{reasons:?}"
    );
}

/// A trial holds the locks of the registry, so it runs only where its answer
/// decides. A trial that passed changes no other reason.
#[test]
fn a_trial_is_needed_only_when_nothing_else_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = covered_package_and_its_rebuild(parent.path());
    let successor = || plan(PlannedActivation::Successor);
    assert!(needs_a_trial(&successor(), &candidate, &active));
    for (case, plan) in [
        ("a first activation", plan(PlannedActivation::Initial)),
        ("other roles", plan(PlannedActivation::RoleChange)),
        ("nothing pending", plan(PlannedActivation::AlreadyActive)),
        (
            "a resumed activation",
            ActivationPlan {
                resumes_activation_id: Some("00000000-0000-4000-8000-000000000000".to_owned()),
                ..successor()
            },
        ),
        (
            "a changed database",
            ActivationPlan {
                active_catalog_finding: Some("the runtime role lost a grant".to_owned()),
                ..successor()
            },
        ),
        (
            "a blocked import run",
            ActivationPlan {
                open_import_runs: OpenImportRunImpact {
                    blocked: 1,
                    ..OpenImportRunImpact::default()
                },
                ..successor()
            },
        ),
        (
            "a server that no step names",
            ActivationPlan {
                postgres_major: 18,
                ..successor()
            },
        ),
        ("roles that no step names", plan_without_a_step()),
    ] {
        assert!(!needs_a_trial(&plan, &candidate, &active), "{case}");
        let reasons = unattended_reasons(&plan, &candidate, Some(&active));
        assert_eq!(
            unattended_reasons(&tried(plan.clone()), &candidate, Some(&active)),
            reasons,
            "{case}"
        );
        if plan.activation != PlannedActivation::AlreadyActive {
            assert!(!reasons.is_empty(), "{case}");
        }
        assert!(
            reasons
                .iter()
                .all(|reason| reason.code != TRIAL_NOT_FINISHED),
            "{case}: {reasons:?}"
        );
    }

    // The same for the packages: a feature without a request, a listed change,
    // and a candidate of another release.
    let uncovered = tempfile::tempdir().unwrap();
    let (active, candidate) = stand_in_package_and_its_rebuild(uncovered.path(), |_| {});
    assert!(!needs_a_trial(&successor(), &candidate, &active));
    assert_eq!(
        codes(&unattended_reasons(
            &tried(successor()),
            &candidate,
            Some(&active)
        )),
        [ENGINE_SCHEMA_CHANGE, FEATURE_NOT_PROVEN]
    );
    for release in [STAND_IN_STEP.from, env!("CARGO_PKG_VERSION")] {
        let changed = tempfile::tempdir().unwrap();
        let fingerprint = OTHER_FINGERPRINT;
        let (active, candidate) = covered_package_and_its_successor(
            changed.path(),
            release,
            fingerprint,
            |source| {
                let last =
                    "        maximumLength: 160\n        classification: internal\n\n  mandate:";
                assert_eq!(source.matches(last).count(), 1);
                source.replace(
                    last,
                    "        maximumLength: 160\n        classification: internal\n      - id: phone\n        type: string\n        maximumLength: 40\n        classification: internal\n\n  mandate:",
                )
            },
        );
        assert!(!candidate.manifest().migration_plan.changes.is_empty());
        assert!(!needs_a_trial(&successor(), &candidate, &active));
        // Within one release this change applies with no person present, and
        // its answer asks for no trial.
        let reasons = unattended_reasons(&successor(), &candidate, Some(&active));
        assert_eq!(
            reasons.is_empty(),
            release == env!("CARGO_PKG_VERSION"),
            "{reasons:?}"
        );
    }

    // A listed change that runs no statement is decided by its class too. Each
    // successor drops the earlier policies of an Action, so there is none here.
    let widened = tempfile::tempdir().unwrap();
    let source = |note: &str| without_actions(&with_secret_note(MINIMAL, note));
    let (active, candidate) = active_and_candidate_from(
        widened.path(),
        &source(SECRET_NOTE),
        &source(&SECRET_NOTE.replace("maximumLength: 40", "maximumLength: 80")),
        FINGERPRINT,
        None,
    );
    let content = &candidate.manifest().migration_plan;
    assert_eq!(
        (content.changes.len(), content.statements.len()),
        (1, 0),
        "{:?}",
        content.statements
    );
    assert!(!needs_a_trial(&successor(), &candidate, &active));
    assert_eq!(
        unattended_reasons(&successor(), &candidate, Some(&active)),
        []
    );
}

/// Two packages of one release, and two of different ones, can hold the same
/// files. Neither proves what the database makes of the successor, and no
/// server or role mode takes the trial away.
#[test]
fn a_successor_that_changes_no_file_needs_a_trial_without_a_step() {
    let release = previous_minor();
    for release in [None, Some(release.as_str())] {
        let parent = tempfile::tempdir().unwrap();
        let (active, candidate) =
            active_and_candidate(parent.path(), MINIMAL, FINGERPRINT, release);
        for (postgres_major, role_mode) in
            [(17, "split"), (17, "single"), (18, "split"), (18, "single")]
        {
            let plan = ActivationPlan {
                postgres_major,
                role_mode,
                ..plan(PlannedActivation::Successor)
            };
            let needed = NeededTrial::of(&plan, &candidate, &active).expect("a trial decides");
            assert!(needed.engine_tables.is_empty(), "{release:?}");
            assert_eq!(
                codes(&unattended_reasons(&plan, &candidate, Some(&active))),
                [TRIAL_NOT_FINISHED]
            );
            assert_eq!(
                unattended_reasons(&tried(plan), &candidate, Some(&active)),
                Vec::new()
            );
        }
    }
}

/// The register revision covers files that no package holds. Across releases
/// it has to be the recorded one.
#[test]
fn another_recorded_register_revision_across_releases_needs_a_person() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = covered_package_and_its_rebuild(parent.path());
    let needed = NeededTrial::of(&plan(PlannedActivation::Successor), &candidate, &active).unwrap();
    assert!(!needed.engine_tables.is_empty());
    assert_eq!(
        needed.revision_reason(&candidate, candidate.registry().revision()),
        None
    );
    let reason = needed
        .revision_reason(&candidate, OTHER_FINGERPRINT)
        .expect("a person compares the files");
    assert_eq!(
        (reason.code, reason.path),
        (PACKAGE_FILE_CHANGED, "registryRevision")
    );
    for named in [
        "`generated/action-contracts.json`",
        "`bregctl generate actions`",
    ] {
        assert!(reason.message.contains(named), "{named}: {reason:?}");
    }

    let unchanged = tempfile::tempdir().unwrap();
    let release = previous_minor();
    for (release, other_is_a_change) in [(Some(release.as_str()), true), (None, false)] {
        let parent = unchanged.path().join(release.unwrap_or("this-release"));
        std::fs::create_dir(&parent).unwrap();
        let (active, candidate) = active_and_candidate(&parent, MINIMAL, FINGERPRINT, release);
        let needed = NeededTrial::of(&plan_without_a_step(), &candidate, &active).unwrap();
        let revision = candidate.registry().revision();
        assert_eq!(needed.revision_reason(&candidate, revision), None);
        assert_eq!(
            needed
                .revision_reason(&candidate, OTHER_FINGERPRINT)
                .is_some(),
            other_is_a_change,
            "{release:?}"
        );
    }
}

#[test]
fn an_outdated_text_sorting_order_names_each_one_and_the_way_out() {
    assert_eq!(text_sorting_reason(&[]), None);
    let outdated = ["collation public.names", "database default"].map(str::to_owned);
    let reason = text_sorting_reason(&outdated).unwrap();
    assert_eq!(reason.code, TEXT_SORTING_CHANGED);
    for named in [
        "collation public.names, database default",
        "`REINDEX`",
        "`ALTER DATABASE ... REFRESH COLLATION VERSION`",
        "`ALTER COLLATION ... REFRESH VERSION`",
        "run `bregctl plan` again",
    ] {
        assert!(reason.message.contains(named), "{named}: {reason:?}");
    }
}

/// A person who reads that a rebuild changes the engine's tables is not sent
/// to build the same rebuild again.
#[test]
fn the_engine_change_of_a_rebuild_does_not_ask_for_another_rebuild() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = covered_package_and_its_rebuild(parent.path());
    let reasons = unattended_reasons(
        &plan(PlannedActivation::Successor),
        &candidate,
        Some(&active),
    );
    let message = &reasons[0].message;
    assert_eq!(reasons[0].code, ENGINE_SCHEMA_CHANGE);
    assert!(!message.contains("rebuild with no change"), "{message}");
    assert!(message.contains("no trial installation"), "{message}");
}

/// The members a plan report shows for a successor.
fn checks(
    plan: &ActivationPlan,
    candidate: &VerifiedPackage,
    active: &VerifiedPredecessorPackage,
) -> Value {
    let reasons = unattended_reasons(plan, candidate, Some(active));
    serde_json::to_value(SuccessorChecks::of(plan, candidate, Some(active), &reasons)).unwrap()
}

/// The difference that the stand-in step names.
fn named_differences() -> Value {
    json!([{
        "id": "table-action-continuations",
        "reason": "stores the list of earlier register revisions; the runtime role may read it",
    }])
}

/// A person reads from the report what was compared and tried. A trial that
/// did not end with an answer never reads as one that passed.
#[test]
fn a_report_of_a_rebuild_names_each_difference_and_how_its_trial_ended() {
    let parent = tempfile::tempdir().unwrap();
    let (active, candidate) = covered_package_and_its_rebuild(parent.path());
    let time = Some(std::time::Duration::from_micros(1_234_567));
    let changed = TrialFailure::Changed(CatalogDifference {
        part: "grant".to_owned(),
        object: "schema public".to_owned(),
    });
    let sorting = text_sorting_reason(&["database default".to_owned()]).unwrap();
    for (trial, trial_time, expected) in [
        (
            SuccessorTrial::Passed,
            time,
            json!({"outcome": "passed", "milliseconds": 1234}),
        ),
        (
            TrialInstallation::Failed(vec![changed]).into(),
            time,
            json!({"outcome": "failed", "milliseconds": 1234}),
        ),
        (
            TrialInstallation::NotRun(TrialNotRun::LockWait).into(),
            time,
            json!({"outcome": "not-finished", "milliseconds": 1234}),
        ),
        (
            SuccessorTrial::Failed(vec![sorting]),
            None,
            json!({"outcome": "not-run", "why": "a check before it already needs a person"}),
        ),
    ] {
        let plan = ActivationPlan {
            trial,
            trial_time,
            ..plan(PlannedActivation::Successor)
        };
        assert_eq!(
            checks(&plan, &candidate, &active),
            json!({
                "releaseRebuild": {
                    "activeRelease": STAND_IN_STEP.from,
                    "release": env!("CARGO_PKG_VERSION"),
                    "sameSchema": false,
                    "releaseStep": "rehearsed",
                    "postgresMajor": plan.postgres_major,
                    "roleMode": plan.role_mode,
                    "featuresWithoutRequest": [],
                },
                "releaseDifferences": named_differences(),
                "trialInstallation": expected,
            })
        );
    }
}

/// Two packages with the same files and the same schema need no person, also
/// when no rehearsal ran between their releases and a feature has no request.
/// The report names both, because they are about the programs.
#[test]
fn a_report_of_an_equal_rebuild_names_what_no_rehearsal_covered() {
    let parent = tempfile::tempdir().unwrap();
    let release = previous_minor();
    let source = uncovered_source();
    let (active, candidate) =
        active_and_candidate_from(parent.path(), &source, &source, FINGERPRINT, Some(&release));
    for (postgres_major, role_mode) in [(17, "split"), (18, "split"), (17, "single")] {
        let plan = ActivationPlan {
            postgres_major,
            role_mode,
            ..tried(plan(PlannedActivation::Successor))
        };
        assert_eq!(unattended_reasons(&plan, &candidate, Some(&active)), []);
        assert_eq!(
            checks(&plan, &candidate, &active),
            json!({
                "releaseRebuild": {
                    "activeRelease": release,
                    "release": env!("CARGO_PKG_VERSION"),
                    "sameSchema": true,
                    "releaseStep": "not-rehearsed",
                    "postgresMajor": postgres_major,
                    "roleMode": role_mode,
                    "featuresWithoutRequest": [UNCOVERED_FEATURE],
                },
                "trialInstallation": {"outcome": "passed"},
            })
        );
    }
}

/// A report says less where less was compared, and why there was no trial.
#[test]
fn a_report_claims_no_check_that_did_not_run() {
    let other_reasons = json!({"outcome": "not-run", "why": "other reasons already need a person"});
    let parent = tempfile::tempdir().unwrap();
    let successor = || plan(PlannedActivation::Successor);

    // A feature without a request is a reason here, because the release itself
    // changes something.
    let uncovered = tempfile::tempdir_in(parent.path()).unwrap();
    let (active, candidate) = stand_in_package_and_its_rebuild(uncovered.path(), |_| {});
    assert_eq!(
        checks(&successor(), &candidate, &active),
        json!({
            "releaseRebuild": {
                "activeRelease": STAND_IN_STEP.from,
                "release": env!("CARGO_PKG_VERSION"),
                "sameSchema": false,
                "releaseStep": "rehearsed",
                "postgresMajor": 17,
                "roleMode": "split",
                "featuresWithoutRequest": [UNCOVERED_FEATURE],
            },
            "releaseDifferences": named_differences(),
            "trialInstallation": other_reasons,
        })
    );
    // Another file is no rebuild of the same package.
    let changed = tempfile::tempdir_in(parent.path()).unwrap();
    let (active, candidate) = stand_in_package_and_its_rebuild(changed.path(), |root| {
        edit_document(root, "generated_openapi", |document| {
            document["x-earlier-member"] = json!(true);
        });
    });
    assert_eq!(
        checks(&successor(), &candidate, &active),
        json!({
            "releaseDifferences": named_differences(),
            "trialInstallation": other_reasons,
        })
    );

    // One release built both packages.
    let minimal = without_proposal_action(MINIMAL);
    let own = tempfile::tempdir_in(parent.path()).unwrap();
    let (active, candidate) = active_and_candidate_from(
        own.path(),
        &minimal,
        &with_optional_field(&minimal),
        FINGERPRINT,
        None,
    );
    assert_eq!(
        checks(&successor(), &candidate, &active),
        json!({"trialInstallation": {
            "outcome": "not-run",
            "why": "one release built both packages, and the plan lists every change",
        }})
    );
    for other in [
        PlannedActivation::Initial,
        PlannedActivation::RoleChange,
        PlannedActivation::AlreadyActive,
    ] {
        assert_eq!(checks(&plan(other), &candidate, &active), json!({}));
    }
}

/// The audit request of an activation with no person present holds names of
/// this release and results, and nothing of the project. It names no check that
/// the activation did not need.
#[test]
fn the_audit_request_names_the_program_and_the_checks_and_nothing_else() {
    let parent = tempfile::tempdir().unwrap();
    let successor = || plan(PlannedActivation::Successor);
    let record = |plan: &ActivationPlan, candidate: &VerifiedPackage, active, trial| {
        unattended_record(plan, candidate, active, FINGERPRINT, trial)
    };
    let rebuilt = tempfile::tempdir_in(parent.path()).unwrap();
    let (active, candidate) = covered_package_and_its_rebuild(rebuilt.path());
    for (trial, recorded) in [
        (RecordedTrial::Passed, "passed"),
        (RecordedTrial::NotRun, "not-run"),
    ] {
        assert_eq!(
            record(&tried(successor()), &candidate, Some(&active), trial),
            json!({
                "activeRelease": STAND_IN_STEP.from,
                "release": env!("CARGO_PKG_VERSION"),
                "programDigest": FINGERPRINT,
                "packageFiles": "equal",
                "differences": ["table-action-continuations"],
                "trialInstallation": recorded,
                "releaseStep": "rehearsed",
                "featuresWithoutRequest": 0,
            })
        );
    }

    let equal = tempfile::tempdir_in(parent.path()).unwrap();
    let release = previous_minor();
    let source = uncovered_source();
    let (active, candidate) =
        active_and_candidate_from(equal.path(), &source, &source, FINGERPRINT, Some(&release));
    assert_eq!(
        record(
            &tried(plan_without_a_step()),
            &candidate,
            Some(&active),
            RecordedTrial::Passed
        ),
        json!({
            "activeRelease": release,
            "release": env!("CARGO_PKG_VERSION"),
            "programDigest": FINGERPRINT,
            "packageFiles": "equal",
            "trialInstallation": "passed",
            "releaseStep": "not-rehearsed",
            "featuresWithoutRequest": 1,
        })
    );

    // Neither a listed change within one release nor the active package again
    // compares releases or tries anything.
    let minimal = without_proposal_action(MINIMAL);
    let own = tempfile::tempdir_in(parent.path()).unwrap();
    let (active, candidate) = active_and_candidate_from(
        own.path(),
        &minimal,
        &with_optional_field(&minimal),
        FINGERPRINT,
        None,
    );
    for (plan, active, files) in [
        (successor(), Some(&active), "changed"),
        (plan(PlannedActivation::RoleChange), None, "equal"),
    ] {
        assert_eq!(
            record(&plan, &candidate, active, RecordedTrial::NotNeeded),
            json!({
                "activeRelease": env!("CARGO_PKG_VERSION"),
                "release": env!("CARGO_PKG_VERSION"),
                "programDigest": FINGERPRINT,
                "packageFiles": files,
                "trialInstallation": "not-needed",
            })
        );
    }
}

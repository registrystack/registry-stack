// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::package::{
    load_package, load_predecessor_package, prepare_package, PackageBuildRequest,
    PackageLoadContext, PackageMigrationPlanInput, PackageSourceFile, FIXTURE_JOURNEYS_PATH,
};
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
    if let Some(release) = active_release {
        seal_as(&active_root, release);
    }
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
/// would have sealed the same bytes, and closes the package again.
fn seal_as(root: &Path, release: &str) {
    let manifest_path = root.join("package.json");
    let mut envelope: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    envelope["manifest"]["compiler"]["release"] = serde_json::json!(release);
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
        role_mode: "split",
        resumes_activation_id: None,
        required_backups: Vec::new(),
        timer_previews: Vec::new(),
        statistical_release_impacts: Vec::new(),
        field_rule_impacts: Vec::new(),
        open_proposals: Vec::new(),
        prepared_indexes: Vec::new(),
        hierarchy_fills: Vec::new(),
        open_import_runs: OpenImportRunImpact::default(),
        active_catalog_finding: None,
        checks: &[],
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
/// applies unattended when the fingerprints agree, and needs a person when
/// they do not: the difference can only be the engine's own schema.
#[test]
fn a_rebuild_with_no_change_applies_unattended_unless_the_fingerprints_differ() {
    let current = env!("CARGO_PKG_VERSION");
    let previous_minor = format!(
        "{}.{}.0",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR").parse::<u64>().unwrap() - 1
    );
    for (release, fingerprint, expected) in [
        (None, FINGERPRINT, Vec::new()),
        (Some(previous_minor.as_str()), FINGERPRINT, Vec::new()),
        (None, OTHER_FINGERPRINT, vec![ENGINE_SCHEMA_CHANGE]),
        (
            Some(previous_minor.as_str()),
            OTHER_FINGERPRINT,
            vec![ENGINE_SCHEMA_CHANGE],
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
        let reasons = unattended_reasons(
            &plan(PlannedActivation::Successor),
            &candidate,
            Some(&active),
        );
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
    let previous_minor = format!(
        "{}.{}.0",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR").parse::<u64>().unwrap() - 1
    );
    let minimal = without_proposal_action(MINIMAL);
    let (active, candidate) = active_and_candidate_from(
        parent.path(),
        &minimal,
        &with_optional_field(&minimal),
        OTHER_FINGERPRINT,
        Some(&previous_minor),
    );
    let reasons = unattended_reasons(
        &plan(PlannedActivation::Successor),
        &candidate,
        Some(&active),
    );
    assert_eq!(codes(&reasons), [ENGINE_SCHEMA_CHANGE]);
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
    assert_eq!(
        unattended_reasons(
            &plan(PlannedActivation::AlreadyActive),
            &candidate,
            Some(&active)
        ),
        Vec::new()
    );
    let mut drifted = plan(PlannedActivation::AlreadyActive);
    drifted.active_catalog_finding = Some("catalog-index-mismatch");
    let reasons = unattended_reasons(&drifted, &candidate, Some(&active));
    assert_eq!(codes(&reasons), [PACKAGE_NOT_SERVABLE]);
    assert_eq!(reasons[0].path, "activePackageDigest");
    assert!(reasons[0].message.contains("bregctl doctor"));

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

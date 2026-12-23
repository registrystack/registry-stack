// SPDX-License-Identifier: Apache-2.0

use super::*;
#[cfg(feature = "tooling")]
use crate::tooling::{classify_registry_diff, DiffClassification};
use crate::{compile_project, parse_project_json, CompileProfile};
use serde_json::{json, Value};

const PRIOR_PACKAGE: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn timer_policy_add_change_and_removal_are_explicit_reviewed_changes() {
    let without_timer = compile(&source(None, true));
    let primary = compile(&source(Some("activates-at"), true));
    let alternate = compile(&source(Some("alternate-activates-at"), true));

    let added = compiled_registry_change_set(&without_timer, &primary, PRIOR_PACKAGE);
    assert_timer_change(&added, CompiledRegistryChangeCode::TimerAdded);
    #[cfg(feature = "tooling")]
    {
        let classified = classify_registry_diff(&without_timer, &primary, PRIOR_PACKAGE);
        assert!(classified.changes.iter().any(|change| {
            change.change.code == CompiledRegistryChangeCode::TimerAdded
                && change.classification == DiffClassification::AccessChange
        }));
    }
    assert!(added
        .changes
        .iter()
        .any(|change| change.code == CompiledRegistryChangeCode::ActionAdded));

    let changed = compiled_registry_change_set(&primary, &alternate, PRIOR_PACKAGE);
    assert_timer_change(&changed, CompiledRegistryChangeCode::TimerChanged);
    assert_eq!(changed.changes.len(), 1, "{:#?}", changed.changes);

    let removed = compiled_registry_change_set(&primary, &without_timer, PRIOR_PACKAGE);
    assert_timer_change(&removed, CompiledRegistryChangeCode::TimerRemoved);
    assert!(removed
        .changes
        .iter()
        .any(|change| change.code == CompiledRegistryChangeCode::ActionRemoved));
}

#[test]
fn timer_change_closes_over_action_semantics_and_stable_recompile_is_empty() {
    let before = compile(&source(Some("activates-at"), true));
    let stable = compile(&source(Some("activates-at"), true));
    let unchanged = compiled_registry_change_set(&before, &stable, PRIOR_PACKAGE);
    assert!(unchanged.changes.is_empty(), "{:#?}", unchanged.changes);

    let action_changed = compile(&source(Some("activates-at"), false));
    let changes = compiled_registry_change_set(&before, &action_changed, PRIOR_PACKAGE);
    assert_timer_change(&changes, CompiledRegistryChangeCode::TimerChanged);
    assert!(changes
        .changes
        .iter()
        .any(|change| change.code == CompiledRegistryChangeCode::ActionChanged));
    assert_eq!(
        changes
            .changes
            .iter()
            .filter(|change| change.target.kind == CompiledRegistryChangeTargetKind::Timer)
            .count(),
        1,
        "{:#?}",
        changes.changes
    );
}

#[test]
fn serialized_timer_change_uses_the_closed_timer_vocabulary() {
    let before = compile(&source(None, true));
    let after = compile(&source(Some("activates-at"), true));
    let changes = compiled_registry_change_set(&before, &after, PRIOR_PACKAGE);
    let timer = changes
        .changes
        .iter()
        .find(|change| change.code == CompiledRegistryChangeCode::TimerAdded)
        .expect("timer addition is explicit");
    assert_eq!(
        serde_json::to_value(timer).expect("timer change serializes"),
        json!({
            "class":"access-or-disclosure-change",
            "code":"timer-added",
            "target":{"kind":"timer","recordTypeId":"contact","memberId":"activate"}
        })
    );
}

/// The revision v0.60.0 seals for the `activate` timer of the maintained
/// `future-activation` project without its two conditions, whose stored form
/// v0.61.0 changed.
const V060_REVISION_WITHOUT_CONDITIONS: &str =
    "sha256:3f56b3df5948b4b21e8cb1c0979446653b033672e3682867446691c1a0f9753d";

/// The revision of the same timer as the project states it.
const REVISION_WITH_CONDITIONS: &str =
    "sha256:4505aabda8f0a86a3fc364050ce1cc3aa0ef3b82c8a7f5c4ec34972d38a8a9e0";

fn future_activation(conditions: bool) -> CompiledRegistry {
    let mut project = crate::parse_project_yaml(include_bytes!(
        "../../../../../products/breg/examples/future-activation/registry.yaml"
    ))
    .expect("the maintained project parses");
    if !conditions {
        let service = project
            .entities
            .iter_mut()
            .find(|entity| entity.id == "service")
            .expect("the project declares services");
        assert!(service.timers[0].when.take().is_some());
        assert!(service.hooks[0].when.take().is_some());
    }
    compile_project(&project, &[], CompileProfile::Authoring).expect("the project compiles")
}

/// A revision that moves makes an unchanged timer a reviewed change of every
/// register that has one, so a release may move these values only when it
/// changes what a timer does.
#[test]
fn a_longer_retry_schedule_keeps_the_revision_of_a_timer() {
    for (conditions, revision) in [
        (false, V060_REVISION_WITHOUT_CONDITIONS),
        (true, REVISION_WITH_CONDITIONS),
    ] {
        let registry = future_activation(conditions);
        let timer = &registry.entities()["service"].timers["activate"];
        assert_eq!(
            timer.definition_revision, revision,
            "conditions {conditions}"
        );
        assert_eq!(timer.event_deliveries.len(), 1, "a hook hears the timer");
    }
}

/// How often a captured delivery is sent changes nothing about the timer that
/// causes it, so a register sealed with another schedule upgrades without a
/// review.
#[test]
fn another_delivery_schedule_does_not_change_the_timer_that_causes_the_event() {
    let candidate = future_activation(false);
    let mut model = serde_json::to_value(&candidate).expect("the compiled model serializes");
    let delivery = &mut model["eventDeliveryInventory"]["deliveries"][0];
    assert_ne!(delivery["maximumAttempts"], json!(5));
    delivery["maximumAttempts"] = json!(5);
    delivery["maximumBackoffMs"] = json!(8_000);
    delivery["retryDelaysMs"] = json!([1_000, 2_000, 4_000, 8_000]);
    model["entities"]["service"]["timers"]["activate"]["definitionRevision"] =
        json!(V060_REVISION_WITHOUT_CONDITIONS);
    let previous: CompiledRegistry =
        serde_json::from_value(model).expect("the earlier model is read");
    let changes = compiled_registry_change_set(&previous, &candidate, PRIOR_PACKAGE);
    assert!(changes.changes.is_empty(), "{:#?}", changes.changes);
}

/// The maintained `future-activation` project without a condition, whose timer
/// gives its Action an input with a pattern.
#[cfg(feature = "tooling")]
fn patterned_project() -> String {
    edited(
        include_str!("../../../../../products/breg/examples/future-activation/registry.yaml"),
        &[
            (
                "        when:
          allOf:
            - field: status
              equals: scheduled
            - field: paused
              equals: false
",
                "",
            ),
            ("        when:\n          changed: [status]\n", ""),
            (
                "            fromTimer: occurrence-id\n",
                "            fromTimer: occurrence-id
          area:
            fromField: jurisdiction
",
            ),
            (
                "    plan:\n      type: fixed\n",
                "      - id: area
        type: string
        required: true
        minimumLength: 1
        maximumLength: 40
        pattern: \"^[a-z0-9-]+$\"
        classification: internal
    plan:
      type: fixed
",
            ),
        ],
    )
}

#[cfg(feature = "tooling")]
fn edited(project: &str, edits: &[(&str, &str)]) -> String {
    edits
        .iter()
        .fold(project.to_owned(), |project, (written, edit)| {
            assert_eq!(project.matches(written).count(), 1, "{written}");
            project.replace(written, edit)
        })
}

/// The revision v0.60.0 seals for the `activate` timer of the patterned
/// project, read from the package its released `bregctl` seals.
#[cfg(feature = "tooling")]
const UNSEALED_PATTERN_TIMER: &str =
    "sha256:db7dbc9474c5354d29e7db79447ed823898b676644fd0349b3d2f630d0719885";

/// The patterned project, sealed by `release` with the revisions v0.60.0 seals
/// for it.
#[cfg(feature = "tooling")]
fn seal_unsealed_pattern(parent: &std::path::Path, release: &str) -> std::path::PathBuf {
    // Read from the package the released v0.60.0 `bregctl` seals. Its Action
    // revision, which the other two cover, leaves out the pattern.
    const ACTION: &str = "sha256:f5fa2ca1e0537b9c9c5f4f93c8e54b1fc9cba59d3e9172755089992b04ea91b8";
    const GRANT: &str = "sha256:3c16a0bfeefaa60f82c9e843eec5b6739ba13026d38ab20ab2723b2d68567f8c";

    super::predecessor_source_tests::project_sealed_by(
        parent,
        release,
        patterned_project().as_bytes(),
        |prepared| {
            let timer = prepared.registry.entities()["service"].timers["activate"].clone();
            let revisions = [
                (timer.action_revision, ACTION),
                (timer.system_grant.revision, GRANT),
                (timer.definition_revision, UNSEALED_PATTERN_TIMER),
            ];
            for entry in &mut prepared.manifest.files {
                let mut text = String::from_utf8(prepared.files[&entry.path].clone())
                    .expect("a packaged file is text");
                for (current, sealed) in &revisions {
                    assert_ne!(current, sealed, "this release covers the pattern");
                    text = text.replace(current.as_str(), sealed);
                }
                *entry = file_entry(&entry.path, entry.role, text.as_bytes()).unwrap();
                prepared.files.insert(entry.path.clone(), text.into_bytes());
            }
        },
    )
}

/// The codes of a plan from that package to `candidate`.
#[cfg(feature = "tooling")]
fn changes_from_unsealed_pattern(release: &str, candidate: &str) -> Vec<String> {
    let parent = tempfile::tempdir().expect("temporary directory creates");
    let root = seal_unsealed_pattern(parent.path(), release);
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let predecessor = load_predecessor_package(&root, &context).expect("the predecessor loads");
    let timer = &predecessor.migration_baseline().entities["service"].timers["activate"];
    assert_eq!(timer.definition_revision, UNSEALED_PATTERN_TIMER);

    let candidate = crate::parse_project_yaml(candidate.as_bytes()).expect("the project parses");
    let candidate =
        compile_project(&candidate, &[], CompileProfile::Production).expect("the project compiles");
    let mut codes = compiled_registry_change_set_from_baseline(
        predecessor.migration_baseline(),
        &candidate,
        predecessor.package_digest(),
    )
    .changes
    .iter()
    .map(|change| {
        let code = serde_json::to_value(change.code).expect("a change code serializes");
        code.as_str().expect("a change code is text").to_owned()
    })
    .collect::<Vec<_>>();
    codes.sort();
    codes
}

/// v0.61.0 counts the pattern of an Action input in the revision of the Action.
/// An upgrade looks past that difference and still reports a changed pattern,
/// input, timer mapping or hook declaration. The content of a hook's local script
/// is in the revision of the timer alone, so a change of it is not reported here.
#[cfg(feature = "tooling")]
#[test]
fn an_upgrade_from_v060_reports_a_timer_with_a_patterned_input_only_when_it_changed() {
    let parent = tempfile::tempdir().expect("temporary directory creates");
    let sealed = seal_unsealed_pattern(parent.path(), "0.60.0");
    if super::predecessor_source_tests::refuses_v060_seal(&sealed) {
        return;
    }
    let project = patterned_project();
    let none: [&str; 0] = [];
    assert_eq!(changes_from_unsealed_pattern("0.60.0", &project), none);

    for (written, edit, expected) in [
        (
            "^[a-z0-9-]+$",
            "^[a-z]+$",
            &["action-changed", "timer-changed"][..],
        ),
        (
            "        required: true\n        minimumLength: 1\n        maximumLength: 40\n        pattern",
            "        required: false\n        minimumLength: 1\n        maximumLength: 40\n        pattern",
            &["action-changed", "timer-changed"][..],
        ),
        (
            "            fromField: activates-at",
            "            fromField: activation-not-after",
            &["timer-changed"][..],
        ),
        (
            "        projection: [status, activates-at]",
            "        projection: [status]",
            &["event-changed"][..],
        ),
    ] {
        let candidate = edited(&project, &[(written, edit)]);
        assert_eq!(
            changes_from_unsealed_pattern("0.60.0", &candidate),
            expected,
            "{edit}"
        );
    }
}

/// A release that counts the pattern seals revisions that are compared as they
/// are.
#[cfg(feature = "tooling")]
#[test]
fn a_plan_from_this_release_compares_the_sealed_revisions_of_a_timer() {
    assert_eq!(
        changes_from_unsealed_pattern(env!("CARGO_PKG_VERSION"), &patterned_project()),
        ["timer-changed"]
    );
}

fn assert_timer_change(changes: &CompiledRegistryChangeSet, code: CompiledRegistryChangeCode) {
    let timer = changes
        .changes
        .iter()
        .find(|change| change.code == code)
        .unwrap_or_else(|| panic!("{code:?} is explicit: {:#?}", changes.changes));
    assert_eq!(
        timer.class,
        CompiledRegistryChangeClass::AccessOrDisclosureChange
    );
    assert_eq!(timer.target.kind, CompiledRegistryChangeTargetKind::Timer);
    assert_eq!(timer.target.record_type_id.as_deref(), Some("contact"));
    assert_eq!(timer.target.member_id.as_deref(), Some("activate"));
    assert!(
        change_set_to_applicable_migration_plan(changes).is_err(),
        "autonomous timer policy changes require reviewed activation"
    );
}

fn compile(source: &Value) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).unwrap()
}

fn source(timer_at: Option<&str>, effect_value: bool) -> Value {
    let mut source = json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1",
        "kind":"BRegProject",
        "project":{
            "id":"timer-package", "version":"1", "defaultLanguage":"en",
            "canonicalBaseIri":"https://timer-package.example.test"
        },
        "datasets":{"test-dataset": {}},
        "recordTypes":{"contact": { "primaryDataset":"test-dataset", "route":"contacts",
            "mutationMode":"mutable",
            "fields":[
                {"id":"active","type":"boolean","classification":"internal"},
                {"id":"processed","type":"boolean","classification":"internal"},
                {"id":"activates-at","type":"timestamp","classification":"internal"},
                {"id":"alternate-activates-at","type":"timestamp","classification":"internal"},
                {"id":"activation-window-end","type":"timestamp","classification":"internal"},
                {"id":"activation-revision","type":"uuid","classification":"internal"}
            ]
        }}
    });
    let Some(timer_at) = timer_at else {
        return source;
    };
    source["recordTypes"]["contact"]["timers"] = json!([{
        "id":"activate", "at":timer_at,
        "notAfter":"activation-window-end", "rearmOn":"activation-revision",
        "when":{"field":"active","equals":false},
        "invoke":"activate-contact",
        "input":{"contact":{"fromRecordId":true}}
    }]);
    source["timerGrants"] = json!([{"recordType":"contact","timer":"activate"}]);
    source["actions"] = json!({"activate-contact": {"execution":{"mode":"immediate"},
        "inputs":[{
            "id":"contact", "type":"reference", "target":"contact",
            "required":true, "classification":"internal"
        }],
        "plan":{"type":"fixed","effects":[{
            "id":"mark-processed", "target":{"fromInput":"contact"},
            "operation":"patch", "set":{"processed":{"value":effect_value}}
        }]}
    }});
    source
}

#[cfg(feature = "runtime")]
#[test]
fn timer_activation_preview_is_structural_value_free_and_change_specific() {
    use crate::timer_activation_preview::{
        timer_activation_preview_definitions, TimerActivationChange, TimerBackfill,
        TimerHistoricalRecords, TimerMigrationField, TimerRemovalFence, TimerSuccessorEvaluation,
    };

    let without_timer = compile(&source(None, true));
    let primary = compile(&source_with_effect_input("activates-at"));
    let alternate = compile(&source_with_effect_input("alternate-activates-at"));
    let migrated_fields = BTreeSet::from([
        ("contact".to_owned(), "activation-revision".to_owned()),
        ("contact".to_owned(), "active".to_owned()),
        ("other".to_owned(), "activation-revision".to_owned()),
    ]);
    let cases = [
        (
            &without_timer,
            &primary,
            TimerActivationChange::Added,
            TimerSuccessorEvaluation::HistoricalRecordsUnarmed,
            TimerRemovalFence::NotApplicable,
        ),
        (
            &primary,
            &alternate,
            TimerActivationChange::Changed,
            TimerSuccessorEvaluation::UnknownUntilRefresh,
            TimerRemovalFence::NotApplicable,
        ),
        (
            &primary,
            &without_timer,
            TimerActivationChange::Removed,
            TimerSuccessorEvaluation::RemovedNoExecutionFenced,
            TimerRemovalFence::Retained,
        ),
        (
            &primary,
            &primary,
            TimerActivationChange::EffectInputMigration,
            TimerSuccessorEvaluation::UnknownUntilRefresh,
            TimerRemovalFence::NotApplicable,
        ),
    ];
    for (before, after, expected_change, expected_evaluation, expected_fence) in cases {
        let changes = compiled_registry_change_set(before, after, PRIOR_PACKAGE);
        let definitions = timer_activation_preview_definitions(
            &CompiledRegistryMigrationBaseline::from_compiled(PRIOR_PACKAGE, before),
            after,
            &changes.changes,
            &migrated_fields,
        )
        .expect("verified timer changes produce a preview");
        assert_eq!(definitions.len(), 1, "{definitions:#?}");
        let preview = &definitions[0];
        assert_eq!(preview.record_type, "contact");
        assert_eq!(preview.timer, "activate");
        assert_eq!(preview.change, expected_change);
        assert_eq!(preview.successor_evaluation, expected_evaluation);
        assert_eq!(preview.historical_records, TimerHistoricalRecords::Unarmed);
        assert_eq!(preview.backfill, TimerBackfill::Unavailable);
        assert_eq!(preview.removal_fence, expected_fence);
        assert_eq!(
            preview.effect_shaping_migration_fields,
            [TimerMigrationField {
                record_type: "contact".to_owned(),
                field: "activation-revision".to_owned(),
            }]
        );
        assert_eq!(
            preview
                .predecessor_revisions
                .as_ref()
                .map(|revisions| revisions.definition.as_str()),
            before.entities()["contact"]
                .timers
                .get("activate")
                .map(|timer| timer.definition_revision.as_str())
        );
        assert_eq!(
            preview
                .successor_revisions
                .as_ref()
                .map(|revisions| revisions.definition.as_str()),
            after.entities()["contact"]
                .timers
                .get("activate")
                .map(|timer| timer.definition_revision.as_str())
        );
        let rendered = serde_json::to_string(preview).expect("preview serializes");
        assert!(!rendered.contains("UPDATE "));
        assert!(!rendered.contains("preview-secret-value"));
    }

    let unchanged = compiled_registry_change_set(&primary, &primary, PRIOR_PACKAGE);
    assert!(timer_activation_preview_definitions(
        &CompiledRegistryMigrationBaseline::from_compiled(PRIOR_PACKAGE, &primary),
        &primary,
        &unchanged.changes,
        &BTreeSet::new(),
    )
    .expect("stable recompilation previews")
    .is_empty());
}

#[cfg(feature = "runtime")]
#[test]
fn effect_input_migration_closure_is_record_type_qualified_and_get_only() {
    use crate::timer_activation_preview::{
        timer_activation_preview_definitions, TimerActivationChange, TimerMigrationField,
    };

    let registry = compile(&source_with_secondary_get());
    let changes = compiled_registry_change_set(&registry, &registry, PRIOR_PACKAGE);
    let definitions = timer_activation_preview_definitions(
        &CompiledRegistryMigrationBaseline::from_compiled(PRIOR_PACKAGE, &registry),
        &registry,
        &changes.changes,
        &BTreeSet::from([
            ("approval".to_owned(), "status".to_owned()),
            ("contact".to_owned(), "active".to_owned()),
        ]),
    )
    .expect("qualified current reads preview");
    assert_eq!(definitions.len(), 1, "{definitions:#?}");
    assert_eq!(
        definitions[0].change,
        TimerActivationChange::EffectInputMigration
    );
    assert_eq!(
        definitions[0].predecessor_revisions,
        definitions[0].successor_revisions
    );
    assert_eq!(
        definitions[0].effect_shaping_migration_fields,
        [TimerMigrationField {
            record_type: "approval".to_owned(),
            field: "status".to_owned(),
        }]
    );
}

#[cfg(feature = "runtime")]
fn source_with_effect_input(timer_at: &str) -> Value {
    let mut source = source(Some(timer_at), true);
    source["recordTypes"]["contact"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"copied-activation-revision", "type":"uuid", "classification":"internal"
        }));
    source["recordTypes"]["contact"]["timers"][0]["input"]["activation-revision"] =
        json!({"fromField":"activation-revision"});
    source["actions"]["activate-contact"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"activation-revision", "type":"uuid", "required":true,
            "classification":"internal"
        }));
    source["actions"]["activate-contact"]["plan"]["effects"][0]["set"]
        ["copied-activation-revision"] = json!({"fromInput":"activation-revision"});
    source
}

#[cfg(feature = "runtime")]
fn source_with_secondary_get() -> Value {
    let mut source = source(Some("activates-at"), true);
    source["recordTypes"].as_object_mut().unwrap().insert(
        "approval".to_owned(),
        json!({"primaryDataset":"test-dataset", "route":"approvals",
            "mutationMode":"mutable", "fields":[{
                "id":"status", "type":"string", "maximumLength":32,
                "classification":"internal"
            }]
        }),
    );
    source["recordTypes"]["contact"]["timers"][0]["input"]["approval"] =
        json!({"value":"11111111-1111-4111-8111-111111111111"});
    source["actions"]["activate-contact"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"approval", "type":"reference", "target":"approval", "required":true,
            "classification":"internal"
        }));
    source["actions"]["activate-contact"]["commitGuards"] = json!({"targets":[{
        "input":"approval", "when":{"field":"status","equals":"approved"}
    }]});
    source
}

// SPDX-License-Identifier: Apache-2.0

//! The condition forms v0.60.0 sealed, read from a package its released
//! `bregctl` built.

#![cfg(feature = "tooling")]

use super::predecessor_source_tests::refuses_v060_seal;
use super::*;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

const PRODUCTION: PackageLoadContext = PackageLoadContext {
    posture: registry_platform_config::Posture::Production,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v0.60.0-predicate-predecessor")
        .join(name)
}

/// The same registry in the forms this release writes.
fn successor() -> CompiledRegistry {
    let root = fixture("successor");
    let project =
        crate::contract::parse_project_yaml(&fs::read(root.join("registry.yaml")).unwrap())
            .expect("the successor project parses");
    let module = crate::contract::parse_module_yaml(
        &fs::read(root.join("modules/inspections/module.yaml")).unwrap(),
    )
    .expect("the successor module parses");
    let assets = [ModuleAssetSource {
        module: None,
        path: "evidence/contracts.json".to_owned(),
        bytes: fs::read(root.join("evidence/contracts.json")).unwrap(),
    }];
    crate::compiler::compile_project_with_assets(
        &project,
        &[module],
        &assets,
        CompileProfile::Production,
    )
    .expect("the successor compiles")
}

#[test]
fn a_v060_seal_reads_every_retired_condition_as_the_successor_compiles_it() {
    if refuses_v060_seal(&fixture("package")) {
        return;
    }
    let predecessor = load_predecessor_package(&fixture("package"), &PRODUCTION)
        .expect("the v0.60.0 package loads as a predecessor");
    let archived = predecessor.migration_baseline();
    let current = successor();

    let permit = &archived.entities["permit"];
    let expected = &current.entities()["permit"];
    assert_eq!(permit.constraints, expected.constraints);
    assert_eq!(permit.disclosure_conditions, expected.disclosure_conditions);
    assert_eq!(
        archived.entities["inspection"].constraints,
        current.entities()["inspection"].constraints
    );
    assert_eq!(
        archived.statistical_datasets["active-permits"].population,
        current.statistical_datasets()["active-permits"].population
    );
    let mut guards = 0;
    for action in &archived.actions.actions {
        let expected = current
            .actions()
            .actions
            .iter()
            .find(|candidate| candidate.id == action.id)
            .unwrap();
        assert_eq!(action.requires, expected.requires, "{}", action.id);
        assert_eq!(
            action.commit_evidence, expected.commit_evidence,
            "{}",
            action.id
        );
        for (archived, expected) in serde_json::to_value(action)
            .unwrap()
            .as_object()
            .unwrap()
            .iter()
            .zip(serde_json::to_value(expected).unwrap().as_object().unwrap())
        {
            if archived.0 != "definitionRevision" {
                assert_eq!(archived, expected, "{}", action.id);
            }
        }
        guards += action.requires.len();
    }
    assert_eq!(guards, 12);
}

/// The upgraded database keeps the constraints and indexes v0.60.0 created, and
/// the schema fingerprint covers their names and text.
#[test]
fn the_successor_declares_each_v060_constraint_and_index_word_for_word() {
    let sealed = fs::read_to_string(fixture("package/database/ddl.sql")).unwrap();
    let current = successor();
    let kept = sealed
        .lines()
        .filter(|line| {
            line.starts_with("CREATE INDEX")
                || line.starts_with("CREATE UNIQUE INDEX")
                || (line.starts_with("ALTER TABLE registry_data.")
                    && line.contains(" ADD CONSTRAINT "))
        })
        .map(|line| line.trim_end_matches(';'))
        .collect::<Vec<_>>();
    assert!(kept.iter().filter(|line| line.contains(" WHERE ")).count() >= 4);
    for statement in kept {
        assert!(
            current
                .ddl()
                .statements
                .iter()
                .any(|declared| declared.sql.trim_end_matches(';') == statement),
            "the successor no longer declares: {statement}"
        );
    }
}

/// Spelling a condition in the current grammar is not a change of the registry,
/// whatever the order in which the author lists the tests of a former map.
#[test]
fn the_rewritten_project_changes_no_constraint_guard_hook_or_timer() {
    if refuses_v060_seal(&fixture("package")) {
        return;
    }
    let predecessor = load_predecessor_package(&fixture("package"), &PRODUCTION)
        .expect("the v0.60.0 package loads as a predecessor");
    let changes = compiled_registry_change_set_from_baseline(
        predecessor.migration_baseline(),
        &successor(),
        predecessor.package_digest(),
    );
    let reported = changes
        .changes
        .iter()
        .map(|change| format!("{:?} {:?}", change.code, change.target))
        .collect::<Vec<_>>();
    // A definition digest covers the population, and a population is written
    // as a predicate from v0.61.0, so every dataset's digest changes once.
    assert!(
        changes.changes.iter().all(|change| matches!(
            change.code,
            CompiledRegistryChangeCode::IndexAdded
                | CompiledRegistryChangeCode::StatisticalDatasetChanged
        )),
        "{reported:#?}"
    );
}

#[test]
fn a_v060_successor_seal_reads_the_older_compiled_model_it_embeds() {
    let root = fixture("package");
    let manifest: Value =
        serde_json::from_slice(&fs::read(root.join("package.json")).unwrap()).unwrap();
    let embedded = manifest
        .pointer("/manifest/migrationPlan/priorBaseline/entities/permit/timers/activate/when")
        .expect("the fixture is a successor whose prior model holds a timer condition");
    assert_eq!(
        embedded,
        &json!({"equals": {"sealed": false, "status": "draft"}})
    );
    if refuses_v060_seal(&root) {
        return;
    }
    load_predecessor_package(&root, &PRODUCTION).expect("the embedded model is read");
}

#[test]
fn a_v060_seal_with_retired_conditions_rehearses_and_is_never_served() {
    assert!(load_package(&fixture("package"), &PRODUCTION).is_err());
    if refuses_v060_seal(&fixture("package")) {
        return;
    }
    load_predecessor_rehearsal_baseline(&fixture("package"), &PRODUCTION)
        .expect("the archived sources rehearse");
}

fn text_population_package() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v0.60.0-text-population-predecessor/package")
}

/// v0.60.x accepted the string functions of `$filter` in a population, which
/// an authored project of this release cannot write.
#[test]
fn a_v060_seal_whose_populations_search_text_plans_an_upgrade() {
    let root = text_population_package();
    if refuses_v060_seal(&root) {
        return;
    }
    let predecessor = load_predecessor_package(&root, &PRODUCTION)
        .expect("the v0.60.0 package loads as a predecessor");
    let archived = predecessor.migration_baseline();
    let population =
        |id: &str| serde_json::to_value(&archived.statistical_datasets[id].population).unwrap();
    assert_eq!(
        population("northern-grants"),
        json!({"allOf": [
            {"field": "area-code", "startswith": "N-"},
            {"field": "budget", "lessThan": "99999999999999999999"},
        ]})
    );
    assert_eq!(
        population("renewed-grants"),
        json!({"anyOf": [
            {"not": {"field": "remarks", "contains": "refused"}},
            {"field": "remarks", "contains": "renewed"},
        ]})
    );
    // The manifest of the successor embeds this model and is read again when
    // the successor is served.
    let embedded = serde_json::to_value(archived).unwrap();
    assert_eq!(
        &serde_json::from_value::<CompiledRegistryMigrationBaseline>(embedded).unwrap(),
        archived
    );
    let (_, rehearsed) = load_predecessor_rehearsal_baseline(&root, &PRODUCTION)
        .expect("the archived sources rehearse");
    assert_eq!(
        rehearsed.statistical_datasets(),
        &archived.statistical_datasets
    );
}

#[test]
fn an_authored_population_cannot_search_text() {
    let source =
        fs::read_to_string(text_population_package().join("source/registry.yaml")).unwrap();
    let authored = source
        .replace(
            "population: startswith(areaCode, 'N-') and budget lt 99999999999999999999",
            "population: {field: area-code, startswith: N-}",
        )
        .replace(
            "population: not (contains(remarks, 'refused')) or contains(remarks, 'renewed')",
            "population: {field: remarks, contains: renewed}",
        );
    assert_ne!(source, authored);
    let failure = crate::contract::parse_project_yaml(authored.as_bytes())
        .expect_err("an authored population cannot search text");
    let refused = failure
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        refused,
        [
            (
                "config.invalid-value",
                "project.statisticalDatasets.northern-grants.population"
            ),
            (
                "config.invalid-value",
                "project.statisticalDatasets.renewed-grants.population"
            ),
        ]
    );
}

#[test]
fn a_project_that_writes_the_retired_conditions_is_still_refused() {
    let source = fs::read(fixture("package/source/registry.yaml")).unwrap();
    let failure = crate::contract::parse_project_yaml(&source)
        .expect_err("an authored project writes the current forms");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "config.invalid-type"));
}

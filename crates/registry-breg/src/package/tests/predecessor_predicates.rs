// SPDX-License-Identifier: Apache-2.0

//! The condition forms v0.60.0 sealed, read from a package its released
//! `bregctl` built.

#![cfg(feature = "tooling")]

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
    let predecessor = load_predecessor_package(&fixture("package"), &PRODUCTION)
        .expect("the v0.60.0 package loads as a predecessor");
    let archived = predecessor.migration_baseline();
    let current = successor();

    let permit = &archived.entities["permit"];
    let expected = &current.entities()["permit"];
    assert_eq!(permit.constraints, expected.constraints);
    assert_eq!(permit.disclosure_conditions, expected.disclosure_conditions);
    assert_eq!(permit.hooks, expected.hooks);
    assert_eq!(
        permit.timers["activate"].when,
        expected.timers["activate"].when
    );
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
        for guard in &action.requires {
            assert!(
                expected.requires.contains(guard),
                "{}: {guard:?} is not among {:?}",
                action.id,
                expected.requires
            );
        }
        assert_eq!(action.requires.len(), expected.requires.len());
        assert_eq!(action.commit_evidence, expected.commit_evidence);
        guards += action.requires.len();
    }
    assert_eq!(guards, 12);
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
    load_predecessor_package(&root, &PRODUCTION).expect("the embedded model is read");
}

#[test]
fn a_v060_seal_with_retired_conditions_rehearses_and_is_never_served() {
    load_predecessor_rehearsal_baseline(&fixture("package"), &PRODUCTION)
        .expect("the archived sources rehearse");
    assert!(load_package(&fixture("package"), &PRODUCTION).is_err());
}

#[test]
fn a_project_that_writes_the_retired_conditions_is_still_refused() {
    let source = fs::read(fixture("package/source/registry.yaml")).unwrap();
    let failure = crate::contract::parse_project_yaml(&source)
        .expect_err("an authored project writes the current forms");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "config.removed-key"));
}

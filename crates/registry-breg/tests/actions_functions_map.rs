// SPDX-License-Identifier: Apache-2.0

//! `actions` and `actionPlans` are mappings keyed by id (CFG-ID-5), in a project
//! and in a module. The key is the id, an inner id and the old list shape are
//! refused with the mapping named, a repeated key is refused at the repeating
//! key, and entries are held in id order whatever order the file writes them in.

use registry_breg::compiler::module_digest;
use registry_breg::contract::{parse_module_yaml, parse_project_yaml};
use registry_platform_canonical_json::canonicalize_json;
use sha2::{Digest, Sha256};

const PROJECT_HEAD: &str = "apiVersion: id.registrystack.org/formats/breg/project/v1alpha1
kind: BRegProject
project:
  id: action-example
  version: '1'
  defaultLanguage: en
  canonicalBaseIri: https://action-example.example.test
datasets:
  test-dataset: {}
";

const MODULE_HEAD: &str = "apiVersion: id.registrystack.org/formats/breg/module/v1alpha1
kind: BRegModule
id: extension
version: 0.1.0
";

fn action_plan(key: &str) -> String {
    format!(
        "  {key}:\n    runtime: rhai\n    source: plans/{key}.rhai\n    entrypoint: plan\n    abi: registry.action-plan/v1\n"
    )
}

fn action(key: &str) -> String {
    format!(
        "  {key}:\n    execution: {{mode: immediate}}\n    inputs: []\n    plan:\n      type: scripted\n      actionPlan: go\n      inputs: []\n      writes: []\n"
    )
}

fn project(rest: &str) -> String {
    format!("{PROJECT_HEAD}{rest}")
}

fn module(rest: &str) -> String {
    format!("{MODULE_HEAD}{rest}")
}

fn refusals(failure: &registry_breg::CompileFailure) -> Vec<(&str, &str)> {
    failure
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect()
}

#[test]
fn scripted_action_plan_round_trips_with_the_published_keys() {
    let written = project(&format!(
        "actionPlans:\n{}actions:\n{}",
        action_plan("go"),
        action("go"),
    ));
    let parsed = parse_project_yaml(written.as_bytes()).expect("the scripted Action Plan reads");
    let serialized = serde_json::to_value(parsed).expect("the project serializes");
    assert!(serialized.get("functions").is_none());
    assert!(serialized["actionPlans"]["go"].is_object());
    let plan = &serialized["actions"]["go"]["plan"];
    assert_eq!(plan["type"], "scripted");
    assert_eq!(plan["actionPlan"], "go");
    assert!(plan.get("function").is_none());
}

#[test]
fn retired_action_plan_spellings_name_their_replacements() {
    let written = project(&format!("functions:\n{}", action_plan("go")));
    let error = parse_project_yaml(written.as_bytes()).expect_err("functions is retired");
    assert_eq!(
        refusals(&error),
        [("config.removed-key", "project.functions")]
    );
    assert!(error.diagnostics()[0].message.contains("actionPlans"));

    let written = module(&format!(
        "actions:\n{}",
        action("go").replace("actionPlan: go", "function: go")
    ));
    let error = parse_module_yaml(written.as_bytes()).expect_err("plan.function is retired");
    assert_eq!(
        refusals(&error),
        [("config.removed-key", "module.actions.go.plan.function")]
    );
    assert!(error.diagnostics()[0].message.contains("actionPlan"));

    let written = module(&format!(
        "actions:\n{}",
        action("go").replace("type: scripted", "type: function")
    ));
    let error = parse_module_yaml(written.as_bytes()).expect_err("type: function is retired");
    assert_eq!(
        refusals(&error),
        [("config.removed-key", "module.actions.go.plan.type")]
    );
    assert!(error.diagnostics()[0].message.contains("scripted"));
}

#[test]
fn a_scripted_action_keeps_the_historical_module_digest() {
    let written = module(&format!(
        "actionPlans:\n{}actions:\n{}",
        action_plan("go"),
        action("go"),
    ));
    let module = parse_module_yaml(written.as_bytes()).expect("the module reads");
    let mut historical = serde_json::to_value(&module).expect("the module serializes");
    let root = historical.as_object_mut().expect("module members");
    let plan_assets = root.remove("actionPlans").expect("current authored key");
    root.insert("functions".into(), plan_assets);
    let plan = root.get_mut("actions").unwrap()["go"]["plan"]
        .as_object_mut()
        .unwrap();
    plan.insert("type".into(), "function".into());
    let action_plan = plan
        .remove("actionPlan")
        .expect("current Action Plan reference");
    plan.insert("function".into(), action_plan);
    let bytes = canonicalize_json(&historical).expect("historical module canonicalizes");
    let expected = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(module_digest(&module), format!("sha256:{expected}"));
}

#[test]
fn mappings_of_actions_and_action_plans_read_each_key_as_the_id_in_id_order() {
    let written = project(&format!(
        "actionPlans:\n{}{}actions:\n{}{}",
        action_plan("zeta"),
        action_plan("alpha"),
        action("zeta"),
        action("alpha"),
    ));
    let project = parse_project_yaml(written.as_bytes()).expect("the mappings read");
    let functions = project
        .functions
        .iter()
        .map(|f| f.id.as_str())
        .collect::<Vec<_>>();
    let actions = project
        .actions
        .iter()
        .map(|a| a.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(functions, ["alpha", "zeta"]);
    assert_eq!(actions, ["alpha", "zeta"]);

    let written = module(&format!(
        "actionPlans:\n{}{}actions:\n{}{}",
        action_plan("zeta"),
        action_plan("alpha"),
        action("zeta"),
        action("alpha"),
    ));
    let module = parse_module_yaml(written.as_bytes()).expect("the mappings read");
    let functions = module
        .functions
        .iter()
        .map(|f| f.id.as_str())
        .collect::<Vec<_>>();
    let actions = module
        .actions
        .iter()
        .map(|a| a.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(functions, ["alpha", "zeta"]);
    assert_eq!(actions, ["alpha", "zeta"]);
}

#[test]
fn a_repeated_action_or_action_plan_key_is_refused_at_the_repeating_key() {
    let written = project(&format!("actions:\n{}{}", action("go"), action("go")));
    let failure = parse_project_yaml(written.as_bytes()).expect_err("a repeated key is refused");
    assert_eq!(
        refusals(&failure),
        vec![("yaml.duplicate-key", "project.actions.go")],
        "{failure:?}"
    );
    let written = project(&format!(
        "actionPlans:\n{}{}",
        action_plan("go"),
        action_plan("go")
    ));
    let failure = parse_project_yaml(written.as_bytes()).expect_err("a repeated key is refused");
    assert_eq!(
        refusals(&failure),
        vec![("yaml.duplicate-key", "project.actionPlans.go")],
        "{failure:?}"
    );
    let written = module(&format!("actions:\n{}{}", action("go"), action("go")));
    let failure = parse_module_yaml(written.as_bytes()).expect_err("a repeated key is refused");
    assert_eq!(
        refusals(&failure),
        vec![("yaml.duplicate-key", "module.actions.go")],
        "{failure:?}"
    );
    let written = module(&format!(
        "actionPlans:\n{}{}",
        action_plan("go"),
        action_plan("go")
    ));
    let failure = parse_module_yaml(written.as_bytes()).expect_err("a repeated key is refused");
    assert_eq!(
        refusals(&failure),
        vec![("yaml.duplicate-key", "module.actionPlans.go")],
        "{failure:?}"
    );
}

#[test]
fn the_list_shapes_are_refused_with_the_mapping_named() {
    for (collection, body, example) in [
        (
            "actions",
            "actions:\n  - id: go\n    execution: {mode: immediate}\n",
            "actions: {ACTION_ID: {",
        ),
        (
            "actionPlans",
            "actionPlans:\n  - id: go\n    runtime: rhai\n",
            "actionPlans: {PLAN_ID: {",
        ),
    ] {
        for (scope, failure) in [
            (
                "project",
                parse_project_yaml(project(body).as_bytes()).expect_err("the list is refused"),
            ),
            (
                "module",
                parse_module_yaml(module(body).as_bytes()).expect_err("the list is refused"),
            ),
        ] {
            assert_eq!(
                refusals(&failure),
                vec![(
                    "config.removed-key",
                    format!("{scope}.{collection}[0].id").as_str()
                )],
                "{failure:?}"
            );
            assert!(
                failure.diagnostics()[0].message.contains(example),
                "the refusal names the mapping shape: {failure:?}"
            );
        }
    }
}

#[test]
fn an_inner_id_in_an_action_or_action_plan_is_refused() {
    for (collection, entry) in [
        ("actions", action("go")),
        ("actionPlans", action_plan("go")),
    ] {
        let entry = entry.replacen(":\n", ":\n    id: go\n", 1);
        let written = project(&format!("{collection}:\n{entry}"));
        let failure = parse_project_yaml(written.as_bytes()).expect_err("an inner id is refused");
        assert_eq!(
            refusals(&failure),
            vec![(
                "config.removed-key",
                format!("project.{collection}.go.id").as_str()
            )],
            "{failure:?}"
        );
        let written = module(&format!("{collection}:\n{entry}"));
        let failure = parse_module_yaml(written.as_bytes()).expect_err("an inner id is refused");
        assert_eq!(
            refusals(&failure),
            vec![(
                "config.removed-key",
                format!("module.{collection}.go.id").as_str()
            )],
            "{failure:?}"
        );
    }
}

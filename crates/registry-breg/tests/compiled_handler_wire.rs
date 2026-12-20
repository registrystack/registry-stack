// SPDX-License-Identifier: Apache-2.0

//! Current named plan wire integrity and backend separation.

use registry_breg::model::{CompiledAction, CompiledActionInventory, CompiledPlanFunctionKind};
use registry_platform_canonical_json::canonicalize_json;
use serde_json::Value;

fn current_actions_inventory() -> CompiledActionInventory {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/person-registration-rhai");
    let project = registry_breg::contract::parse_project_yaml(
        &std::fs::read(root.join("registry.yaml")).unwrap(),
    )
    .unwrap();
    let assets = [
        "scripts/register-person.rhai",
        "scripts/register-person-with-registration.rhai",
    ]
    .map(|path| registry_breg::contract::ModuleAssetSource {
        module: None,
        path: path.into(),
        bytes: std::fs::read(root.join(path)).unwrap(),
    });
    registry_breg::compiler::compile_project_with_assets(
        &project,
        &[],
        &assets,
        registry_breg::compiler::CompileProfile::Authoring,
    )
    .unwrap()
    .actions()
    .clone()
}

fn register_person(inventory: &CompiledActionInventory) -> CompiledAction {
    inventory
        .actions
        .iter()
        .find(|action| action.id == "register-person")
        .expect("the frozen inventory carries register-person")
        .clone()
}

#[test]
fn current_plan_inventory_round_trips_canonically() {
    let inventory = current_actions_inventory();
    let action = register_person(&inventory);
    let handler = action
        .handler
        .as_ref()
        .expect("the frozen action declares a handler");
    assert_eq!(handler.kind, CompiledPlanFunctionKind::Rhai);
    assert_eq!(handler.abi, registry_breg::contract::ACTION_PLAN_ABI_V1);
    assert_eq!(handler.rhai_version.as_deref(), Some("1.27.0"));

    let rendered = canonicalize_json(&serde_json::to_value(&inventory).unwrap()).unwrap();
    let decoded: CompiledActionInventory = serde_json::from_slice(&rendered).unwrap();
    assert_eq!(
        canonicalize_json(&serde_json::to_value(decoded).unwrap()).unwrap(),
        rendered
    );
    let document: Value = serde_json::from_slice(&rendered).unwrap();
    let wire = &document["actions"][0]["handler"];
    for private in ["scriptBytes", "moduleBytes", "scriptPath", "modulePath"] {
        assert!(
            wire.get(private).is_none(),
            "private source member {private}"
        );
    }
}

#[test]
fn compiled_plan_refuses_unknown_members() {
    let mut governed = serde_json::to_value(current_actions_inventory()).unwrap();
    let handler = governed["actions"][0]["handler"]
        .as_object_mut()
        .expect("the first action carries a handler");
    handler.insert("wasmModule".to_owned(), Value::String("x.wasm".to_owned()));
    let tampered = serde_json::to_vec(&governed).unwrap();
    assert!(
        serde_json::from_slice::<CompiledActionInventory>(&tampered).is_err(),
        "an unknown compiled handler field must stay refused, not silently ignored"
    );
}

#[test]
fn retired_module_kind_cannot_relabel_a_compiled_rhai_plan() {
    let mut inventory = serde_json::to_value(current_actions_inventory()).unwrap();
    inventory["actions"][0]["handler"]["kind"] = Value::String("wasm".into());
    assert!(serde_json::from_value::<CompiledActionInventory>(inventory).is_err());
}

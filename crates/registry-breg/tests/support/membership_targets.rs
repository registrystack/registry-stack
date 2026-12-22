// SPDX-License-Identifier: Apache-2.0

#[path = "action_requirements.rs"]
mod action_requirements;

use super::breg_fixture_crate::model::{
    CompiledActionExecution, CompiledActionInventory, CompiledMembershipBoundary,
};
use super::breg_fixture_crate::{
    compile_project, parse_project_json, CompileProfile, CompiledRegistry,
};
use serde_json::{json, Value};

fn fixture() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../../products/breg/fixtures/organization-membership-access/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn compile(source: &Value) -> CompiledRegistry {
    compile_project(
        &parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap()
}

pub fn immediate(with_steward: bool) -> (CompiledRegistry, CompiledActionInventory) {
    let mut source = action_requirements::project();
    let fixture = fixture();
    source["recordTypes"]["membership"] = fixture["recordTypes"]["membership"].clone();
    if with_steward {
        let mut steward = fixture["accessProfiles"]["steward"].clone();
        // The steward writes memberships and reads every parent one may name
        // (the membership key targets `parent` below).
        steward["permissions"]["records"] = json!([
            steward["permissions"]["records"][1],
            {"recordType":"parent","operations":["get"],"readableFields":[],
             "rowBoundaries":"unrestricted"}
        ]);
        steward["requiredScopes"]
            .as_array_mut()
            .unwrap()
            .push(json!("registry:parent:process"));
        source["accessProfiles"]["steward"] = steward;
    }
    source["recordTypes"]["membership"]["fields"][0]["target"] = json!("parent");
    source["recordTypes"]["membership"]["membership"]["profiles"] = json!(["registrar"]);
    source["recordTypes"]["membership"]
        .as_object_mut()
        .unwrap()
        .remove("accessRequirements");
    source["recordTypes"]["membership"]
        .as_object_mut()
        .unwrap()
        .remove("indexes");
    source["recordTypes"]["parent"]["fields"].as_array_mut().unwrap().push(
        json!({"id":"directory","type":"reference","target":"parent","classification":"internal"}),
    );
    let registry = compile(&source);
    let mut actions = registry.actions().clone();
    for target in &mut actions.actions[0].permissions[0].targets {
        let field = match target.entity_id.as_str() {
            "child" => "parent",
            "parent" => "directory",
            other => panic!("unexpected target {other}"),
        };
        target
            .membership_boundaries
            .push(boundary(&registry, field));
    }
    (registry, actions)
}

#[allow(dead_code)]
pub fn proposal(mut source: Value, automatic: bool) -> (CompiledRegistry, CompiledActionInventory) {
    let fixture = fixture();
    for id in ["membership", "organization"] {
        source["recordTypes"][id] = fixture["recordTypes"][id].clone();
        source["recordTypes"][id]["primaryDataset"] = json!("directory");
    }
    source["recordTypes"]["membership"]["accessRequirements"]["requiredScopes"] =
        json!(["proposal:manage"]);
    source["recordTypes"]["membership"]["membership"]["profiles"] = json!(["clerk"]);
    source["recordTypes"]["target"]["fields"].as_array_mut().unwrap().push(
        json!({"id":"organization","type":"reference","target":"organization","classification":"internal"}),
    );
    if automatic {
        source["actions"]["correct-name"]["execution"]["proposal"]["application"] =
            json!({"mode":"automatic"});
        source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] =
            json!(["get", "edit", "submit", "cancel"]);
    }
    let registry = compile(&source);
    let mut actions = registry.actions().clone();
    let action = &mut actions.actions[0];
    for target in &mut action.permissions[0].targets {
        target
            .membership_boundaries
            .push(boundary(&registry, "organization"));
    }
    let CompiledActionExecution::Proposal { proposal } = &mut action.execution else {
        panic!("expected a compiled Proposal");
    };
    proposal.permissions[0].targets[0]
        .membership_boundaries
        .push(boundary(&registry, "organization"));
    (registry, actions)
}

fn boundary(registry: &CompiledRegistry, field: &str) -> CompiledMembershipBoundary {
    let source = &registry.entities()["membership"];
    let column = |field: &str| source.fields[field].physical_name.clone();
    CompiledMembershipBoundary {
        field: field.into(),
        membership_entity: source.id.clone(),
        membership_table: source.physical_table.clone(),
        membership_key_column: column("organization"),
        principal_column: column("principal"),
        active_column: column("active"),
        valid_from_column: None,
        valid_until_column: None,
        within_hierarchy: None,
        hierarchy_parent: None,
        closure_table: None,
        fields: Vec::new(),
    }
}

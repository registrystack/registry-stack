// SPDX-License-Identifier: Apache-2.0

use registry_breg::{
    compile_project, compile_project_with_assets,
    contract::{ModuleAssetSource, Operation},
    parse_project_json, CompileProfile,
};
use serde_json::{json, Value};

fn source() -> Value {
    json!({"datasets":{"test-dataset": {}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"access-explanation","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://access.example.test"},
        "recordTypes":{"entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"mutable","classification":"internal",
          "fields":[{"id":"district","type":"string","maximumLength":32,"classification":"internal"}]}},
        "accessProfiles":{"clerk": {"principalClaim":"registry_principal","requiredScopes":["entry:edit"],
          "permissions":{"records":[{"recordType":"entry","operations":["get","patch"],"readableFields":["district"],"writableFields":["district"],
            "rowBoundaries":[{"field":"district","claim":"districts","operator":"in"}]}]}}}
    })
}

fn compile(source: &Value) -> registry_breg::CompiledRegistry {
    compile_project(
        &parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn repeated_action_target_source() -> Value {
    let mut candidate = source();
    candidate["actions"] = json!({"create-paired-entries": {"execution":{"mode":"immediate"},
        "inputs":[
            {"id":"first-district", "type":"string", "maximumLength":32, "required":true, "classification":"internal"},
            {"id":"second-district", "type":"string", "maximumLength":32, "required":true, "classification":"internal"}
        ],
        "plan":{"type":"fixed","effects":[
            {"id":"first", "target":{"recordType":"entry"}, "operation":"create", "set":{"district":{"fromInput":"first-district"}}},
            {"id":"second", "target":{"recordType":"entry"}, "operation":"create", "set":{"district":{"fromInput":"second-district"}}}
        ]}
    }});
    candidate["accessProfiles"] = json!({"clerk": {
        "default":true, "principalClaim":"registry_principal",
        "requiredScopes":["entry:edit"],
        "permissions":{"actions":[{
            "action":"create-paired-entries", "operations":["invoke"],
            "targets":[{"recordType":"entry", "rowBoundaries":[{"field":"district", "claim":"districts", "operator":"in"}]}],
            "results":["first", "second"]
        }]}
    }});
    candidate
}

fn mixed_action_target_source() -> Value {
    let mut candidate = source();
    candidate["recordTypes"]["entry"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"related", "type":"reference", "target":"entry",
            "classification":"internal"
        }));
    candidate["actions"] = json!({"create-and-patch-entry": {"execution":{"mode":"immediate"},
        "inputs":[
            {"id":"existing", "type":"reference", "target":"entry", "required":true, "classification":"internal"},
            {"id":"linked", "type":"reference", "target":"entry", "required":true, "classification":"internal"},
            {"id":"create-district", "type":"string", "maximumLength":32, "required":true, "classification":"internal"},
            {"id":"patch-district", "type":"string", "maximumLength":32, "required":true, "classification":"internal"}
        ],
        "plan":{"type":"fixed","effects":[
            {"id":"created", "target":{"recordType":"entry"}, "operation":"create", "set":{
                "district":{"fromInput":"create-district"}, "related":{"fromInput":"linked"}
            }},
            {"id":"updated", "target":{"fromInput":"existing"}, "operation":"patch", "set":{
                "district":{"fromInput":"patch-district"}
            }}
        ]}
    }});
    candidate["accessProfiles"] = json!({"clerk": {
        "default":true, "principalClaim":"registry_principal",
        "requiredScopes":["entry:edit"],
        "permissions":{"actions":[{
            "action":"create-and-patch-entry", "operations":["invoke"],
            "targets":[{"recordType":"entry", "rowBoundaries":[{"field":"district", "claim":"districts", "operator":"in"}]}],
            "results":["created", "updated"]
        }]}
    }});
    candidate
}

fn function_action_target_source() -> Value {
    let mut candidate = source();
    candidate["actionPlans"] = json!({"create-entry-plan": {"runtime":"rhai", "source":"plans/create-entry.rhai",
        "entrypoint":"plan", "abi":"registry.action-plan/v1"
    }});
    candidate["actions"] = json!({"create-entry": {"execution":{"mode":"immediate"},
        "inputs":[{"id":"district", "type":"string", "maximumLength":32, "required":true, "classification":"internal"}],
        "plan":{"type":"scripted", "actionPlan":"create-entry-plan", "inputs":["district"], "writes":[{
            "id":"entry", "target":{"recordType":"entry"}, "operation":"create", "fields":["district"]
        }]}
    }});
    candidate["accessProfiles"] = json!({"clerk": {
        "default":true, "principalClaim":"registry_principal",
        "requiredScopes":["entry:edit"],
        "permissions":{"actions":[{
            "action":"create-entry", "operations":["invoke"],
            "targets":[{"recordType":"entry", "rowBoundaries":[{"field":"district", "claim":"districts", "operator":"in"}]}],
            "results":["entry"]
        }]}
    }});
    candidate
}

fn compile_function_action(source: &Value) -> registry_breg::CompiledRegistry {
    compile_project_with_assets(
        &parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap(),
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "plans/create-entry.rhai".to_owned(),
            bytes: br#"fn plan(ctx) { #{effects:[#{id:"entry",set:#{district:ctx.inputs.district}}]} }"#
                .to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn membership_source() -> Value {
    let mut source = source();
    source["recordTypes"]["entry"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"organization", "type":"reference", "target":"organization",
            "classification":"internal"
        }));
    source["recordTypes"].as_object_mut().unwrap().extend([
        ("organization".to_owned(), json!({"primaryDataset":"test-dataset", "route":"organizations", "mutationMode":"mutable",
            "fields":[{"id":"label", "type":"string", "maximumLength":32, "classification":"internal"}]})),
        ("membership".to_owned(), json!({"primaryDataset":"test-dataset", "route":"memberships", "mutationMode":"mutable",
            "fields":[
                {"id":"organization", "type":"reference", "target":"organization", "classification":"internal"},
                {"id":"principal", "type":"string", "maximumLength":64, "classification":"internal"},
                {"id":"active", "type":"boolean", "classification":"internal"}
            ]}))
    ]);
    source["accessProfiles"]["clerk"]["principalClaim"] = json!("sub");
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["records"][0];
    grant["operations"] = json!(["get", "list"]);
    grant["writableFields"] = json!([]);
    grant["rowBoundaries"] = json!([{"field":"organization","membership":"membership"}]);
    source["recordTypes"]["membership"]["membership"] = json!({"key":"organization","principal":"principal","active":"active","profiles":["clerk"]});
    source
}

fn timer_source() -> Value {
    let mut candidate = source();
    let record = &mut candidate["recordTypes"]["entry"];
    record["fields"].as_array_mut().unwrap().extend([
        json!({"id":"active", "type":"boolean", "classification":"internal"}),
        json!({"id":"activates-at", "type":"timestamp", "classification":"internal"}),
        json!({"id":"note", "type":"string", "maximumLength":64, "classification":"internal"}),
    ]);
    record["timers"] = json!([{
        "id":"activate",
        "at":"activates-at",
        "when":{"type":"fields", "equals":{"active":false}},
        "invoke":"activate-entry",
        "input":{
            "entry":{"fromRecordId":true},
            "note":{"fromField":"note"}
        }
    }]);
    candidate["timerGrants"] = json!([{"recordType":"entry", "timer":"activate"}]);
    candidate["actions"] = json!({"activate-entry": {"execution":{"mode":"immediate"},
        "inputs":[
            {"id":"entry", "type":"reference", "target":"entry", "required":true, "classification":"internal"},
            {"id":"note", "type":"string", "maximumLength":64, "required":true, "classification":"internal"}
        ],
        "plan":{"type":"fixed", "effects":[{
            "id":"activated", "target":{"fromInput":"entry"}, "operation":"patch",
            "set":{"active":{"value":true}}
        }]}
    }, "schedule-entry": {"execution":{"mode":"immediate"},
        "inputs":[
            {"id":"entry", "type":"reference", "target":"entry", "required":true, "classification":"internal"},
            {"id":"at", "type":"timestamp", "required":true, "classification":"internal"},
            {"id":"note", "type":"string", "maximumLength":64, "required":true, "classification":"internal"}
        ],
        "plan":{"type":"fixed", "effects":[{
            "id":"scheduled", "target":{"fromInput":"entry"}, "operation":"patch",
            "set":{"activates-at":{"fromInput":"at"}, "note":{"fromInput":"note"}}
        }]}
    }});
    let record_permission = &mut candidate["accessProfiles"]["clerk"]["permissions"]["records"][0];
    record_permission["writableFields"] = json!(["district", "active", "activates-at", "note"]);
    candidate["accessProfiles"]["clerk"]["permissions"]["actions"] = json!([{
        "action":"schedule-entry", "operations":["invoke"],
        "targets":[{"recordType":"entry", "rowBoundaries":[{
            "field":"district", "claim":"districts", "operator":"in"
        }]}],
        "results":["scheduled"]
    }]);
    candidate
}

#[test]
fn access_explanation_connects_row_reach_to_typed_claim_requirements() {
    let registry = compile(&source());
    let explanation =
        serde_json::to_value(registry_breg::access::explain_access(&registry)).unwrap();
    assert_eq!(explanation["rowReach"][0]["rows"], "claim_bound");
    assert_eq!(
        explanation["recordTypes"][0]["profiles"][0]["allowCount"],
        false
    );
    assert_eq!(
        explanation["recordTypes"][0]["profiles"][0]["rowBoundaries"],
        source()["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"]
    );
    // A project without consent configuration states no consent block.
    assert_eq!(explanation["consent"], serde_json::Value::Null);
    assert!(explanation.as_object().unwrap().contains_key("consent"));
    // A project without statistical datasets states an empty audience list.
    assert_eq!(explanation["statisticalDatasets"], json!([]));
    assert_eq!(explanation["rowReach"][0]["profile"], "clerk");
    assert_eq!(explanation["rowReach"][0]["ownerOnly"], false);
    assert_eq!(
        explanation["claimContract"]["directClaims"]["districts"]["multiValue"],
        true
    );
    assert_eq!(
        explanation["claimContract"]["directClaims"]["districts"]["fieldType"]["type"],
        "string"
    );
    assert_eq!(
        explanation["claimContract"]["directClaims"]["districts"]["uses"][0]["recordType"],
        "entry"
    );
    assert!(explanation["claimContractError"].is_null());
    assert!(explanation["evaluation"]
        .as_str()
        .unwrap()
        .contains("not evaluated"));

    let mut broad = source();
    broad["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"] =
        json!("unrestricted");
    let registry = compile(&broad);
    assert!(registry
        .findings()
        .iter()
        .any(|finding| finding.code == "breg.access.profile-unrestricted-rows"));
    let explanation =
        serde_json::to_value(registry_breg::access::explain_access(&registry)).unwrap();
    assert_eq!(explanation["rowReach"][0]["rows"], "all");
    assert_eq!(
        explanation["recordTypes"][0]["profiles"][0]["rowBoundaries"],
        "unrestricted"
    );
    assert_eq!(
        explanation["recordTypes"][0]["profiles"][0]["operations"],
        json!(["get", "patch"])
    );
}

#[test]
fn access_explanation_names_timer_policy_writers_and_exact_future_authority() {
    let registry = compile(&timer_source());
    let explanation = registry_breg::access::explain_access(&registry);
    assert_eq!(explanation.timers.len(), 1);
    let timer = &explanation.timers[0];
    assert_eq!(timer.entity, "entry");
    assert_eq!(timer.timer, "activate");
    assert_eq!(timer.source_module, None);
    assert_eq!(timer.invoke, "activate-entry");
    assert_eq!(timer.control_fields, ["activates-at".to_owned()].into());
    assert_eq!(timer.predicate_fields, ["active".to_owned()].into());
    assert_eq!(timer.effect_input_fields, ["note".to_owned()].into());

    let direct_control = timer
        .control_writers
        .iter()
        .find(|writer| writer.surface == "record-permission" && writer.id == "clerk")
        .expect("direct Record permission can change the timer control");
    assert_eq!(direct_control.operations, [Operation::Patch].into());
    assert_eq!(direct_control.fields, ["activates-at".to_owned()].into());
    assert_eq!(direct_control.access_profiles, ["clerk".to_owned()]);
    assert!(timer.control_writers.iter().any(|writer| {
        writer.surface == "action"
            && writer.id == "schedule-entry"
            && writer.fields.contains("activates-at")
            && writer.access_profiles == ["clerk".to_owned()]
    }));
    assert!(timer.predicate_writers.iter().any(|writer| {
        writer.surface == "action"
            && writer.id == "activate-entry"
            && writer.fields.contains("active")
            && writer.access_profiles.is_empty()
    }));
    assert!(timer.effect_input_writers.iter().any(|writer| {
        writer.surface == "action"
            && writer.id == "schedule-entry"
            && writer.fields.contains("note")
    }));

    assert_eq!(timer.future_effect.authority, "product-owned");
    assert_eq!(timer.future_effect.record_grant_relationship, "none");
    assert_eq!(
        timer.future_effect.system_grant,
        registry.entities()["entry"].timers["activate"].system_grant
    );
    let anchor_read = timer
        .future_effect
        .system_grant
        .targets
        .iter()
        .find(|target| target.entity_id == "entry" && target.operation == Operation::Get)
        .expect("future effect exposes the exact anchor read ceiling");
    assert_eq!(
        anchor_read.read_fields,
        [
            "active".to_owned(),
            "activates-at".to_owned(),
            "note".to_owned()
        ]
        .into()
    );
}

#[test]
fn inspection_reports_count_defaults_without_changing_compiled_profile_serialization() {
    for allow_count in [false, true] {
        let mut source = source();
        let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["records"][0];
        grant["operations"] = json!(["get", "list"]);
        grant["writableFields"] = json!([]);
        grant["rowBoundaries"] = json!("unrestricted");
        grant["allowCount"] = json!(allow_count);
        let registry = compile(&source);
        let compiled = &registry.entities()["entry"].access_profiles["clerk"];
        let before = serde_json::to_value(compiled).unwrap();
        let inspection =
            serde_json::to_value(registry_breg::access::explain_access(&registry)).unwrap();
        let profile = &inspection["recordTypes"][0]["profiles"][0];
        assert_eq!(profile["allowCount"], allow_count);
        assert_eq!(profile["rowBoundaries"], "unrestricted");
        assert_eq!(before["rowBoundaries"], json!([]));
        assert_eq!(
            before.get("allowCount").cloned(),
            allow_count.then_some(json!(true))
        );
        assert_eq!(serde_json::to_value(compiled).unwrap(), before);
        let warning = registry
            .findings()
            .iter()
            .find(|finding| finding.code == "breg.access.profile-unrestricted-collection")
            .unwrap();
        assert!(warning
            .message
            .contains("restrict the profile to intended callers"));
        assert!(warning
            .message
            .contains("publishers require unrestricted reads"));
        assert!(!warning
            .message
            .contains("Add a claim-bound row restriction"));
    }
}

#[test]
fn discriminated_action_targets_keep_one_entity_authority_lock() {
    let registry = compile(&repeated_action_target_source());
    let grant = &registry.actions().actions[0].permissions[0];
    assert_eq!(
        grant.targets.len(),
        2,
        "both effect sources stay discriminated"
    );

    let explanation = registry_breg::access::explain_access(&registry);
    let action_reach = explanation
        .row_reach
        .iter()
        .filter(|reach| reach.surface == "action_target")
        .collect::<Vec<_>>();
    assert_eq!(
        action_reach.len(),
        1,
        "row reach describes the entity lock once"
    );
    assert_eq!(action_reach[0].entity, "entry");
    let authority = action_reach[0]
        .action_target_authority
        .as_ref()
        .expect("Action row reach identifies its authority");
    assert_eq!(authority.enforcement, "runtime_enforced");
    assert_eq!(authority.record_grant_relationship, "additional");
    assert!(!authority.has_direct_record_grant);
    assert_eq!(authority.uses.len(), 2);
    assert!(authority
        .uses
        .iter()
        .all(|use_| use_.role == "write" && use_.operation == Operation::Create));

    let claim_uses = &explanation
        .claim_contract
        .expect("the authority inventory compiles")
        .direct_claims["districts"]
        .uses;
    let action_uses = claim_uses
        .iter()
        .filter(|use_| use_.surface.starts_with("actions/"))
        .collect::<Vec<_>>();
    assert_eq!(
        action_uses.len(),
        1,
        "authority inventory describes the entity lock once"
    );
}

#[test]
fn action_target_authority_distinguishes_writes_from_existing_targets() {
    let candidate = mixed_action_target_source();
    let explanation = registry_breg::access::explain_access(&compile(&candidate));
    let action_reach = explanation
        .row_reach
        .iter()
        .filter(|reach| reach.surface == "action_target")
        .collect::<Vec<_>>();
    assert_eq!(action_reach.len(), 1, "one entity has one authority lock");
    let authority = action_reach[0]
        .action_target_authority
        .as_ref()
        .expect("Action row reach identifies its authority");
    assert_eq!(authority.enforcement, "runtime_enforced");
    assert_eq!(authority.record_grant_relationship, "additional");
    assert!(!authority.has_direct_record_grant);
    assert!(authority
        .uses
        .iter()
        .any(|use_| use_.role == "write" && use_.operation == Operation::Create));
    assert!(authority
        .uses
        .iter()
        .any(|use_| use_.role == "write" && use_.operation == Operation::Patch));
    assert!(authority
        .uses
        .iter()
        .any(|use_| use_.role == "existing_target" && use_.operation == Operation::Get));
}

#[test]
fn action_target_authority_reports_read_only_record_grant_existence() {
    let mut candidate = mixed_action_target_source();
    let mut read_only_grant =
        source()["accessProfiles"]["clerk"]["permissions"]["records"][0].clone();
    read_only_grant["operations"] = json!(["get", "list"]);
    read_only_grant["writableFields"] = json!([]);
    read_only_grant["rowBoundaries"] = json!("unrestricted");
    candidate["accessProfiles"]["clerk"]["permissions"]["records"] = json!([read_only_grant]);

    let explanation = registry_breg::access::explain_access(&compile(&candidate));
    let authority = explanation
        .row_reach
        .iter()
        .find(|reach| reach.surface == "action_target")
        .and_then(|reach| reach.action_target_authority.as_ref())
        .expect("Action row reach identifies its authority");
    assert!(
        authority.has_direct_record_grant,
        "the flag reports grant existence even when the direct grant is read-only"
    );
}

#[test]
fn function_action_target_authority_uses_the_compiled_write_ceiling() {
    let registry = compile_function_action(&function_action_target_source());
    let explanation = registry_breg::access::explain_access(&registry);
    let authority = explanation
        .row_reach
        .iter()
        .find(|reach| reach.surface == "action_target")
        .and_then(|reach| reach.action_target_authority.as_ref())
        .expect("Function Action row reach identifies its authority");
    assert_eq!(authority.uses.len(), 1);
    assert_eq!(authority.uses[0].role, "write");
    assert_eq!(authority.uses[0].operation, Operation::Create);
    assert!(matches!(
        authority.uses[0].source,
        registry_breg::model::CompiledActionTargetUseSource::Effect { ref effect }
            if effect == "entry"
    ));
}

#[test]
fn membership_row_reach_is_explicit_and_uses_the_selected_principal() {
    for (boundaries, rows, direct_claims) in [
        (json!([]), "membership_bound", 0),
        (
            json!([{"field":"district", "claim":"districts", "operator":"in"}]),
            "claim_and_membership_bound",
            1,
        ),
    ] {
        let mut source = membership_source();
        let authored =
            &mut source["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"];
        if let Some(claims) = boundaries.as_array() {
            authored.as_array_mut().unwrap().extend_from_slice(claims);
        }
        let registry = compile(&source);
        let explanation = registry_breg::access::explain_access(&registry);
        let inspected = serde_json::to_value(&explanation).unwrap();
        let grant = &inspected["recordTypes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["recordType"] == "entry")
            .unwrap()["profiles"][0];
        assert_eq!(grant["rowBoundaries"], boundaries);
        assert_eq!(grant["membershipBoundaries"].as_array().unwrap().len(), 1);
        let reach = explanation
            .row_reach
            .iter()
            .find(|reach| reach.entity == "entry" && reach.profile == "clerk")
            .unwrap();
        assert_eq!(reach.rows, rows);
        assert_eq!(reach.membership_boundaries.len(), 1);
        assert_eq!(
            serde_json::to_value(&reach.membership_boundaries[0]).unwrap()["principalField"],
            "principal"
        );
        assert!(!registry.findings().iter().any(|finding| matches!(
            finding.code.as_str(),
            "breg.access.profile-unrestricted-rows" | "breg.access.profile-unrestricted-collection"
        )));
        let claims = explanation.claim_contract.unwrap();
        assert_eq!(claims.principal_claims, ["sub".to_owned()].into());
        assert_eq!(claims.direct_claims.len(), direct_claims);
    }
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
#[test]
fn membership_changes_report_authority_narrowing_and_widening() {
    use registry_breg::tooling::{classify_registry_diff, AccessChangeDirection};

    let mut source = membership_source();
    let mut additional = source["recordTypes"]["membership"].clone();
    additional["route"] = json!("additional-memberships");
    additional["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"approved", "type":"boolean", "classification":"internal"}));
    additional["membership"]["active"] = json!("approved");
    source["recordTypes"]["additional-membership"] = additional;
    let mut boundaries = source["accessProfiles"]["clerk"]["permissions"]["records"][0]
        ["rowBoundaries"]
        .as_array()
        .unwrap()
        .clone();
    boundaries.push(json!({"field":"organization","membership":"additional-membership"}));
    let registries = (0..=2)
        .map(|count| {
            source["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"] =
                if count == 0 {
                    json!("unrestricted")
                } else {
                    json!(&boundaries[..count])
                };
            compile(&source)
        })
        .collect::<Vec<_>>();
    for (before, after, expected) in [
        (0, 1, AccessChangeDirection::Narrowing),
        (1, 2, AccessChangeDirection::Narrowing),
        (2, 1, AccessChangeDirection::Widening),
        (1, 0, AccessChangeDirection::Widening),
    ] {
        let diff = classify_registry_diff(&registries[before], &registries[after], "baseline");
        let detail = diff
            .changes
            .iter()
            .flat_map(|change| &change.access_details)
            .find(|detail| detail.field == "membershipBoundaries")
            .expect("changed membership authority is reported");
        assert_eq!(detail.direction, expected, "{before} -> {after}");
    }
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
#[test]
fn synthetic_own_record_preview_reuses_principal_and_refuses_identity_override() {
    let mut source = source();
    source["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"] =
        json!([{"field":"district","claim":"registry_principal","operator":"equals"}]);
    let registry = compile(&source);
    let mut scenario = json!({
        "recordType":"entry", "accessProfile":"clerk", "operation":"get",
        "claims":{"principalClaim":"registry_principal", "principal":"synthetic-clerk", "scopes":["entry:edit"]}
    });
    let mut removed = scenario.clone();
    removed.as_object_mut().unwrap().remove("recordType");
    removed["entity"] = json!("entry");
    assert!(
        serde_json::from_value::<registry_breg::access_preview::AccessScenario>(removed).is_err()
    );
    let preview = registry_breg::access_preview::preview_access(
        &registry,
        serde_json::from_value(scenario.clone()).unwrap(),
    )
    .unwrap();
    assert!(preview.admitted);
    assert_eq!(preview.record_access, "not-evaluated");
    scenario["claims"]["directClaims"] = json!({"registry_principal":"different-clerk"});
    assert!(registry_breg::access_preview::preview_access(
        &registry,
        serde_json::from_value(scenario).unwrap()
    )
    .is_err());
}

#[allow(dead_code)]
#[path = "support/proposal_hooks_model.rs"]
mod proposal_hooks_model;

fn compiled_with_target_membership(
    mut registry: Value,
    targets: &str,
) -> registry_breg::CompiledRegistry {
    let member_registry = compile(&membership_source());
    let boundary = &member_registry.entities()["entry"].membership_boundaries["clerk"][0];
    registry["entities"]["membership"] = json!(member_registry.entities()["membership"]);
    for target in registry
        .pointer_mut(targets)
        .unwrap()
        .as_array_mut()
        .unwrap()
    {
        target["membershipBoundaries"] = json!([boundary]);
    }
    serde_json::from_value(registry).unwrap()
}

const ACTION_TARGETS: &str = "/actionInventory/actions/0/permissions/0/targets";
const PROPOSAL_TARGETS: &str =
    "/actionInventory/actions/0/execution/proposal/permissions/0/targets";

#[test]
fn explain_access_lists_membership_entries_on_action_targets() {
    let baseline = compile(&repeated_action_target_source());
    let candidate = compiled_with_target_membership(json!(baseline), ACTION_TARGETS);
    let explanation = registry_breg::access::explain_access(&candidate);
    let target = explanation
        .row_reach
        .iter()
        .find(|reach| reach.surface == "action_target")
        .unwrap();
    assert_eq!(target.rows, "claim_and_membership_bound");
    assert_eq!(target.membership_boundaries.len(), 1);
    assert_eq!(
        json!(target.membership_boundaries[0]),
        json!({
            "field":"organization", "membershipRecordType":"membership",
            "membershipKeyField":"organization","principalField":"principal","activeField":"active"
        })
    );
}

#[test]
fn explain_access_lists_membership_entries_on_proposal_targets() {
    let baseline = compile(&proposal_hooks_model::source(json!([])));
    let candidate = compiled_with_target_membership(json!(baseline), PROPOSAL_TARGETS);
    let explanation = registry_breg::access::explain_access(&candidate);
    let target = explanation
        .row_reach
        .iter()
        .find(|reach| reach.surface == "proposal_target")
        .unwrap();
    assert_eq!(target.rows, "membership_bound");
    assert_eq!(target.membership_boundaries.len(), 1);
    assert_eq!(
        json!(target.membership_boundaries[0]),
        json!({
            "field":"organization", "membershipRecordType":"membership",
            "membershipKeyField":"organization","principalField":"principal","activeField":"active"
        })
    );
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
#[test]
fn adding_a_membership_entry_to_an_action_target_reads_as_narrowing() {
    use registry_breg::tooling::{classify_registry_diff, AccessChangeDirection};
    let baseline = compile(&repeated_action_target_source());
    let candidate = compiled_with_target_membership(json!(baseline), ACTION_TARGETS);
    for (before, after, expected) in [
        (&baseline, &candidate, AccessChangeDirection::Narrowing),
        (&candidate, &baseline, AccessChangeDirection::Widening),
    ] {
        let diff = classify_registry_diff(before, after, "baseline");
        let details = diff
            .changes
            .iter()
            .flat_map(|change| &change.access_details);
        assert_eq!(
            details
                .filter(|detail| detail.field == "membershipBoundaries")
                .map(|detail| detail.direction)
                .collect::<Vec<_>>(),
            [expected],
        );
    }
}

#[cfg(feature = "tooling")]
#[test]
fn explain_access_reports_acting_for_usability_for_single_and_multi_key_grants() {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/fixtures/organization-membership-access/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["recordTypes"]["region"] = json!({
        "primaryDataset": "test-dataset",
        "route": "regions",
        "mutationMode": "mutable",
        "fields": [
            {"id": "name", "type": "string", "maximumLength": 80, "classification": "internal"}
        ]
    });
    source["recordTypes"]["region-membership"] = json!({
        "primaryDataset": "test-dataset",
        "route": "region-memberships",
        "mutationMode": "mutable",
        "fields": [
            {"id": "region", "type": "reference", "target": "region", "classification": "internal", "required": true},
            {"id": "principal", "type": "string", "maximumLength": 120, "classification": "internal", "required": true},
            {"id": "active", "type": "boolean", "classification": "internal", "required": true}
        ],
        "membership": {
            "key": "region",
            "principal": "principal",
            "active": "active",
            "profiles": ["dual-key"]
        }
    });
    source["recordTypes"]["cross-site"] = json!({
        "primaryDataset": "test-dataset",
        "route": "cross-sites",
        "mutationMode": "mutable",
        "fields": [
            {"id": "organization", "type": "reference", "target": "organization", "classification": "internal", "required": true},
            {"id": "region", "type": "reference", "target": "region", "classification": "internal", "required": true},
            {"id": "label", "type": "string", "maximumLength": 80, "classification": "internal"}
        ]
    });
    source["recordTypes"]["membership"]["membership"]["profiles"] = json!(["member", "dual-key"]);
    source["accessProfiles"]["dual-key"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["dual:read", "membership:use"],
        "permissions": {
            "records": [{
                "recordType": "cross-site",
                "operations": ["get", "list"],
                "rowBoundaries": [
                    {"field": "organization", "membership": "membership"},
                    {"field": "region", "membership": "region-membership"}
                ],
                "readableFields": ["organization", "region", "label"]
            }]
        }
    });

    let explained = checked_access_explanation(&source);
    let row_reach = explained["rowReach"].as_array().unwrap();
    let member = row_reach
        .iter()
        .find(|reach| reach["profile"] == "member" && reach["recordType"] == "facility")
        .unwrap();
    assert_eq!(
        member["actingFor"],
        json!({"keyRecordTypes": ["organization"], "usable": true})
    );

    let dual = row_reach
        .iter()
        .find(|reach| reach["profile"] == "dual-key" && reach["recordType"] == "cross-site")
        .unwrap();
    assert_eq!(
        dual["actingFor"],
        json!({"keyRecordTypes": ["organization", "region"], "usable": false})
    );

    let steward = row_reach
        .iter()
        .find(|reach| reach["profile"] == "steward" && reach["recordType"] == "facility")
        .unwrap();
    assert!(steward.get("actingFor").is_none());
}

fn checked_access_explanation(source: &Value) -> Value {
    let compiled = compile(source);
    let mut explained =
        serde_json::to_value(registry_breg::access::explain_access(&compiled)).unwrap();
    explained["apiVersion"] = json!("id.registrystack.org/formats/breg/access-explanation/v2");
    explained["kind"] = json!("BRegAccessExplanation");
    let schema: Value = serde_json::from_str(include_str!(
        "../../../products/breg/contracts/explain/AccessExplanation.schema.json"
    ))
    .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    assert!(
        validator.is_valid(&explained),
        "explain access output must match AccessExplanation.schema.json: {:?}",
        validator
            .validate(&explained)
            .err()
            .map(|errs| errs.map(|e| e.to_string()).collect::<Vec<_>>())
    );
    explained
}

fn split_target_source() -> Value {
    let mut source = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/fixtures/organization-membership-access/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    source["recordTypes"]["region"] = json!({
        "primaryDataset": "test-dataset",
        "route": "regions",
        "mutationMode": "mutable",
        "fields": [
            {"id": "name", "type": "string", "maximumLength": 80, "classification": "internal"}
        ]
    });
    source["recordTypes"]["region-membership"] = json!({
        "primaryDataset": "test-dataset",
        "route": "region-memberships",
        "mutationMode": "mutable",
        "fields": [
            {"id": "region", "type": "reference", "target": "region", "classification": "internal", "required": true},
            {"id": "principal", "type": "string", "maximumLength": 120, "classification": "internal", "required": true},
            {"id": "active", "type": "boolean", "classification": "internal", "required": true}
        ],
        "membership": {
            "key": "region",
            "principal": "principal",
            "active": "active",
            "profiles": ["split-actor"]
        }
    });
    source["recordTypes"]["regional-note"] = json!({
        "primaryDataset": "test-dataset",
        "route": "regional-notes",
        "mutationMode": "mutable",
        "fields": [
            {"id": "region", "type": "reference", "target": "region", "classification": "internal", "required": true},
            {"id": "summary", "type": "string", "maximumLength": 80, "classification": "internal", "required": true}
        ]
    });
    source["recordTypes"]["membership"]["membership"]["profiles"] =
        json!(["member", "split-actor"]);
    source["actions"] = json!({
        "split-immediate": {
            "execution": {"mode": "immediate"},
            "inputs": [
                {"id": "organization", "type": "reference", "target": "organization", "required": true, "classification": "internal"},
                {"id": "region", "type": "reference", "target": "region", "required": true, "classification": "internal"},
                {"id": "summary", "type": "string", "maximumLength": 80, "required": true, "classification": "internal"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [
                    {
                        "id": "created-facility",
                        "target": {"recordType": "facility"},
                        "operation": "create",
                        "set": {
                            "organization": {"fromInput": "organization"},
                            "label": {"fromInput": "summary"}
                        }
                    },
                    {
                        "id": "created-note",
                        "target": {"recordType": "regional-note"},
                        "operation": "create",
                        "set": {
                            "region": {"fromInput": "region"},
                            "summary": {"fromInput": "summary"}
                        }
                    }
                ]
            }
        },
        "split-proposal": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "manual"},
                    "retention": {"mode": "operator-erase"}
                }
            },
            "inputs": [
                {"id": "organization", "type": "reference", "target": "organization", "required": true, "classification": "internal"},
                {"id": "region", "type": "reference", "target": "region", "required": true, "classification": "internal"},
                {"id": "summary", "type": "string", "maximumLength": 80, "required": true, "classification": "internal"}
            ],
            "plan": {
                "type": "fixed",
                "effects": [
                    {
                        "id": "created-facility",
                        "target": {"recordType": "facility"},
                        "operation": "create",
                        "set": {
                            "organization": {"fromInput": "organization"},
                            "label": {"fromInput": "summary"}
                        }
                    },
                    {
                        "id": "created-note",
                        "target": {"recordType": "regional-note"},
                        "operation": "create",
                        "set": {
                            "region": {"fromInput": "region"},
                            "summary": {"fromInput": "summary"}
                        }
                    }
                ]
            }
        }
    });
    source["accessProfiles"]["split-actor"] = json!({
        "principalClaim": "sub",
        "actorKind": "human",
        "requiredScopes": ["split:act", "membership:use"],
        "permissions": {
            "actions": [
                {
                    "action": "split-immediate",
                    "operations": ["invoke"],
                    "targets": [
                        {
                            "recordType": "organization",
                            "rowBoundaries": [{"field": "id", "membership": "membership"}]
                        },
                        {
                            "recordType": "region",
                            "rowBoundaries": [{"field": "id", "membership": "region-membership"}]
                        },
                        {
                            "recordType": "facility",
                            "rowBoundaries": [{"field": "organization", "membership": "membership"}]
                        },
                        {
                            "recordType": "regional-note",
                            "rowBoundaries": [{"field": "region", "membership": "region-membership"}]
                        }
                    ],
                    "results": ["created-facility", "created-note"]
                },
                {
                    "action": "split-proposal",
                    "operations": ["start"],
                    "targets": [
                        {
                            "recordType": "organization",
                            "rowBoundaries": [{"field": "id", "membership": "membership"}]
                        },
                        {
                            "recordType": "region",
                            "rowBoundaries": [{"field": "id", "membership": "region-membership"}]
                        },
                        {
                            "recordType": "facility",
                            "rowBoundaries": [{"field": "organization", "membership": "membership"}]
                        },
                        {
                            "recordType": "regional-note",
                            "rowBoundaries": [{"field": "region", "membership": "region-membership"}]
                        }
                    ]
                }
            ],
            "proposals": [
                {
                    "action": "split-proposal",
                    "party": "owner",
                    "operations": ["get", "list", "submit", "apply"],
                    "targets": [
                        {
                            "recordType": "organization",
                            "rowBoundaries": [{"field": "id", "membership": "membership"}]
                        },
                        {
                            "recordType": "region",
                            "rowBoundaries": [{"field": "id", "membership": "region-membership"}]
                        },
                        {
                            "recordType": "facility",
                            "rowBoundaries": [{"field": "organization", "membership": "membership"}]
                        },
                        {
                            "recordType": "regional-note",
                            "rowBoundaries": [{"field": "region", "membership": "region-membership"}]
                        }
                    ]
                }
            ]
        }
    });

    source
}

#[test]
fn explain_access_computes_acting_for_across_all_action_and_proposal_targets() {
    let explained = checked_access_explanation(&split_target_source());
    let row_reach = explained["rowReach"].as_array().unwrap();
    for (surface, action_id) in [
        ("action_target", "split-immediate"),
        ("action_target", "split-proposal"),
        ("proposal_target", "split-proposal"),
    ] {
        for target_type in ["facility", "regional-note"] {
            let entry = row_reach
                .iter()
                .find(|reach| {
                    reach["surface"] == surface
                        && reach["profile"] == "split-actor"
                        && reach["recordType"] == target_type
                        && reach["sourcePath"]
                            .as_str()
                            .is_some_and(|s| s.contains(&format!("actions[id={action_id}]")))
                })
                .unwrap_or_else(|| {
                    panic!("missing rowReach entry for {surface} {action_id} {target_type}")
                });
            assert_eq!(
                entry["actingFor"],
                json!({"keyRecordTypes": ["organization", "region"], "usable": false}),
                "grant spanning organization and region targets must report usable: false on {surface} {action_id} {target_type}"
            );
        }
    }
}

#[test]
fn explain_access_names_targets_without_membership_on_mixed_acting_for_grants() {
    let mut source = split_target_source();
    let permissions = &mut source["accessProfiles"]["split-actor"]["permissions"];
    let targets = json!([
        {"recordType": "regional-note", "rowBoundaries": "unrestricted"},
        {"recordType": "region", "rowBoundaries": [{"field": "name", "claim": "sub", "operator": "equals"}]},
        {"recordType": "facility", "rowBoundaries": [{"field": "label", "value": "north", "operator": "equals"}]},
        {"recordType": "organization", "rowBoundaries": [{"field": "id", "membership": "membership"}]}
    ]);
    for kind in ["actions", "proposals"] {
        for grant in permissions[kind].as_array_mut().unwrap() {
            grant["targets"] = targets.clone();
        }
    }

    let explained = checked_access_explanation(&source);
    let rows = explained["rowReach"].as_array().unwrap();
    for (surface, grants) in [("action_target", 2), ("proposal_target", 1)] {
        let entries: Vec<_> = rows
            .iter()
            .filter(|row| row["surface"] == surface && row["profile"] == "split-actor")
            .collect();
        assert_eq!(entries.len(), grants * targets.as_array().unwrap().len());
        for entry in entries {
            assert_eq!(
                entry["actingFor"],
                json!({
                    "keyRecordTypes": ["organization"],
                    "usable": false,
                    "unboundedTargets": ["facility", "region", "regional-note"]
                }),
                "{entry}"
            );
        }
    }
}

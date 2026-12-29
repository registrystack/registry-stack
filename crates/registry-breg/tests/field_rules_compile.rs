// SPDX-License-Identifier: Apache-2.0

//! Compile-time validation, rule derivation, canonical revisioning, and served
//! JSON Schema tests for conditional field rules (`requiredWhen` /
//! `allowedWhen`, issue #3523).

use std::collections::{BTreeMap, BTreeSet};

use registry_breg::compiler::{compile_project, compile_project_with_assets, CompileProfile};
use registry_breg::contract::{parse_project_json, ModuleAssetSource};
use registry_breg::diagnostics::CompileFailure;
use registry_breg::CompiledRegistry;
use serde_json::{json, Value};

fn compile_value(value: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let bytes = serde_json::to_vec(value).expect("fixture JSON serializes");
    let project = parse_project_json(&bytes).expect("fixture project parses");
    compile_project(&project, &[], CompileProfile::Authoring)
}

fn compile_value_with_assets(
    value: &Value,
    assets: &[ModuleAssetSource],
) -> Result<CompiledRegistry, CompileFailure> {
    let bytes = serde_json::to_vec(value).expect("fixture JSON serializes");
    let project = parse_project_json(&bytes).expect("fixture project parses");
    compile_project_with_assets(&project, &[], assets, CompileProfile::Authoring)
}

fn error_codes(failure: &CompileFailure) -> BTreeSet<&str> {
    failure
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect()
}

fn base_person_project() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "field-rules-compile",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://field-rules.example.test",
            "timezone": "UTC"
        },
        "datasets": {
            "people": {}
        },
        "vocabularies": {
            "marital-statuses": {
                "values": ["single", "married", "widowed"]
            }
        },
        "recordTypes": {
            "person": {
                "primaryDataset": "people",
                "route": "people",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {
                        "id": "jurisdiction",
                        "type": "string",
                        "maximumLength": 32,
                        "required": true,
                        "classification": "internal"
                    },
                    {
                        "id": "marital-status",
                        "type": "vocabulary-code",
                        "vocabulary": "marital-statuses",
                        "classification": "internal"
                    },
                    {
                        "id": "spouse-name",
                        "type": "string",
                        "maximumLength": 80,
                        "classification": "internal",
                        "requiredWhen": { "field": "marital-status", "equals": "married" },
                        "allowedWhen": { "field": "marital-status", "equals": "married" }
                    }
                ]
            }
        },
        "accessProfiles": {
            "registrar": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:write"],
                "permissions": {
                    "records": [{
                        "recordType": "person",
                        "operations": ["create", "get", "patch", "list"],
                        "readableFields": ["jurisdiction", "marital-status", "spouse-name"],
                        "writableFields": ["jurisdiction", "marital-status", "spouse-name"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }]
                }
            }
        }
    })
}

fn find_field_mut<'a>(project: &'a mut Value, field_id: &str) -> &'a mut Value {
    project["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .expect("fields is an array")
        .iter_mut()
        .find(|field| field["id"] == field_id)
        .unwrap_or_else(|| panic!("field `{field_id}` present"))
}

/// The change set names each rule edit on its own field, and the plan applies
/// it by dropping and adding that rule's constraint.
#[cfg(feature = "runtime")]
#[test]
fn change_set_names_each_added_changed_and_removed_rule() {
    use registry_breg::package::{
        change_set_to_applicable_migration_plan, compiled_registry_change_set,
        CompiledRegistryChangeClass, CompiledRegistryChangeCode as Code,
        CompiledRegistryChangeTargetKind,
    };
    let prior = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    for (keyword, kind, [added, changed, removed]) in [
        (
            "requiredWhen",
            "required-when",
            [
                Code::FieldRequiredWhenAdded,
                Code::FieldRequiredWhenChanged,
                Code::FieldRequiredWhenRemoved,
            ],
        ),
        (
            "allowedWhen",
            "allowed-when",
            [
                Code::FieldAllowedWhenAdded,
                Code::FieldAllowedWhenChanged,
                Code::FieldAllowedWhenRemoved,
            ],
        ),
    ] {
        let compile = |value: Option<&str>| {
            let mut project = base_person_project();
            let spouse = find_field_mut(&mut project, "spouse-name")
                .as_object_mut()
                .expect("field is an object");
            spouse.remove(keyword);
            if let Some(value) = value {
                spouse.insert(
                    keyword.to_owned(),
                    json!({ "field": "marital-status", "equals": value }),
                );
            }
            compile_value(&project).expect("fixture compiles")
        };
        let without = compile(None);
        let married = compile(Some("married"));
        let widowed = compile(Some("widowed"));
        let add = format!("entity.person.field.spouse-name.rule.{kind}");
        let drop = format!("{add}.drop");
        for (previous, candidate, code, expected) in [
            (&without, &married, added, vec![add.clone()]),
            (&married, &widowed, changed, vec![drop.clone(), add.clone()]),
            (&married, &without, removed, vec![drop.clone()]),
        ] {
            let change_set = compiled_registry_change_set(previous, candidate, prior);
            let [change] = change_set.changes.as_slice() else {
                panic!("expected only {code:?}, got {:?}", change_set.changes);
            };
            assert_eq!(change.code, code);
            assert_eq!(
                change.class,
                CompiledRegistryChangeClass::CompatibleAdditive
            );
            assert_eq!(change.target.kind, CompiledRegistryChangeTargetKind::Field);
            assert_eq!(change.target.record_type_id.as_deref(), Some("person"));
            assert_eq!(change.target.member_id.as_deref(), Some("spouse-name"));
            let plan = change_set_to_applicable_migration_plan(&change_set)
                .expect("a rule change needs no reviewed migration");
            let rule_statements: Vec<&str> = plan
                .statements
                .iter()
                .map(|statement| statement.id.as_str())
                .filter(|id| id.contains(".rule."))
                .collect();
            assert_eq!(rule_statements, expected, "{code:?}");
        }
    }
}

fn json_artifact(registry: &CompiledRegistry, path: &str) -> Value {
    let artifact = registry
        .artifacts()
        .get(path)
        .unwrap_or_else(|| panic!("artifact `{path}` exists"));
    serde_json::from_slice(&artifact.bytes).expect("artifact is valid JSON")
}

#[test]
fn required_conflict_on_record_field_and_action_input() {
    for rule_key in ["requiredWhen", "allowedWhen"] {
        let mut project = base_person_project();
        let spouse = find_field_mut(&mut project, "spouse-name");
        spouse.as_object_mut().unwrap().remove("requiredWhen");
        spouse.as_object_mut().unwrap().remove("allowedWhen");
        spouse["required"] = json!(true);
        spouse[rule_key] = json!({ "field": "marital-status", "equals": "married" });

        let failure = compile_value(&project)
            .expect_err("required: true with conditional rule on Record field must fail");
        assert!(
            error_codes(&failure).contains("breg.field-rule.required-conflict"),
            "expected breg.field-rule.required-conflict for record {rule_key}, got {:?}",
            failure.diagnostics()
        );
    }

    for rule_key in ["requiredWhen", "allowedWhen"] {
        let mut project = base_person_project();
        project["actions"] = json!({
            "update-marital": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "person", "type": "reference", "target": "person", "required": true, "classification": "internal" },
                    {
                        "id": "status",
                        "type": "vocabulary-code",
                        "vocabulary": "marital-statuses",
                        "classification": "internal"
                    },
                    {
                        "id": "spouse",
                        "type": "string",
                        "maximumLength": 80,
                        "required": true,
                        "classification": "internal",
                        rule_key: { "field": "status", "equals": "married" }
                    }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "patch-person",
                        "operation": "patch",
                        "target": { "fromInput": "person" },
                        "set": {
                            "marital-status": { "fromInput": "status" },
                            "spouse-name": { "fromInput": "spouse" }
                        }
                    }]
                }
            }
        });
        project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
            "action": "update-marital",
            "operations": ["invoke"],
            "targets": [{
                "recordType": "person",
                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
            }]
        }]);

        let failure = compile_value(&project)
            .expect_err("required: true with conditional rule on Action input must fail");
        assert!(
            error_codes(&failure).contains("breg.field-rule.required-conflict"),
            "expected breg.field-rule.required-conflict for action input {rule_key}, got {:?}",
            failure.diagnostics()
        );
    }
}

#[test]
fn self_reference_and_two_field_cycle_are_refused() {
    let mut self_ref = base_person_project();
    let spouse = find_field_mut(&mut self_ref, "spouse-name");
    spouse.as_object_mut().unwrap().remove("allowedWhen");
    spouse["requiredWhen"] = json!({ "field": "spouse-name", "isNull": false });
    let failure = compile_value(&self_ref).expect_err("self-reference must fail");
    assert!(
        error_codes(&failure).contains("breg.field-rule.self-reference"),
        "expected breg.field-rule.self-reference, got {:?}",
        failure.diagnostics()
    );

    let mut cycle = base_person_project();
    cycle["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "note-a",
            "type": "string",
            "maximumLength": 64,
            "classification": "internal",
            "requiredWhen": { "field": "note-b", "isNull": false }
        }));
    cycle["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "note-b",
            "type": "string",
            "maximumLength": 64,
            "classification": "internal",
            "allowedWhen": { "field": "note-a", "isNull": false }
        }));
    cycle["accessProfiles"]["registrar"]["permissions"]["records"][0]["readableFields"] = json!([
        "jurisdiction",
        "marital-status",
        "spouse-name",
        "note-a",
        "note-b"
    ]);
    cycle["accessProfiles"]["registrar"]["permissions"]["records"][0]["writableFields"] = json!([
        "jurisdiction",
        "marital-status",
        "spouse-name",
        "note-a",
        "note-b"
    ]);
    let failure = compile_value(&cycle).expect_err("two-field cycle must fail");
    assert!(
        error_codes(&failure).contains("breg.field-rule.cycle"),
        "expected breg.field-rule.cycle, got {:?}",
        failure.diagnostics()
    );
}

#[test]
fn today_and_input_operands_are_refused_on_record_field_rules() {
    let mut with_today = base_person_project();
    with_today["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "event-date",
            "type": "date",
            "classification": "internal"
        }));
    let spouse = find_field_mut(&mut with_today, "spouse-name");
    spouse.as_object_mut().unwrap().remove("allowedWhen");
    spouse["requiredWhen"] = json!({ "field": "event-date", "atMost": { "today": {} } });
    let failure = compile_value(&with_today).expect_err("{today} on Record field rule must fail");
    assert!(
        error_codes(&failure).contains("predicate.operand-not-allowed"),
        "expected predicate.operand-not-allowed for today, got {:?}",
        failure.diagnostics()
    );

    let mut with_input = base_person_project();
    let spouse = find_field_mut(&mut with_input, "spouse-name");
    spouse.as_object_mut().unwrap().remove("allowedWhen");
    spouse["requiredWhen"] = json!({ "field": "marital-status", "equals": { "input": "status" } });
    let failure = compile_value(&with_input).expect_err("{input} on Record field rule must fail");
    assert!(
        error_codes(&failure).contains("predicate.operand-not-allowed"),
        "expected predicate.operand-not-allowed for input, got {:?}",
        failure.diagnostics()
    );
}

#[test]
fn encrypted_controlling_field_is_refused_and_encrypted_governed_field_is_accepted() {
    let mut encrypted_controlling = base_person_project();
    encrypted_controlling["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "secret-flag",
            "type": "string",
            "maximumLength": 32,
            "classification": "restricted",
            "encrypted": true
        }));
    let spouse = find_field_mut(&mut encrypted_controlling, "spouse-name");
    spouse.as_object_mut().unwrap().remove("allowedWhen");
    spouse["requiredWhen"] = json!({ "field": "secret-flag", "equals": "yes" });
    let failure =
        compile_value(&encrypted_controlling).expect_err("encrypted controlling field must fail");
    assert!(
        error_codes(&failure).contains("breg.predicate.field-encrypted"),
        "expected breg.predicate.field-encrypted, got {:?}",
        failure.diagnostics()
    );

    let mut encrypted_governed = base_person_project();
    let spouse = find_field_mut(&mut encrypted_governed, "spouse-name");
    spouse["classification"] = json!("restricted");
    spouse["encrypted"] = json!(true);
    let compiled = compile_value(&encrypted_governed)
        .expect("encrypted governed field with plaintext controlling field must compile");
    let field = &compiled.entities()["person"].fields["spouse-name"];
    assert!(field.encryption.is_some());
    assert!(field.required_when.is_some());
    assert!(field.allowed_when.is_some());
}

#[test]
fn derived_controlling_field_is_refused() {
    let mut project = base_person_project();
    project["recordTypes"]["person"]["derived"] = json!([{
        "id": "summary",
        "sql": "sql/summary.sql",
        "key": "id",
        "fields": [{
            "id": "is-married",
            "type": "boolean",
            "classification": "internal"
        }]
    }]);
    let spouse = find_field_mut(&mut project, "spouse-name");
    spouse.as_object_mut().unwrap().remove("allowedWhen");
    spouse["requiredWhen"] = json!({ "field": "is-married", "equals": true });

    let assets = [ModuleAssetSource {
        module: None,
        path: "sql/summary.sql".to_owned(),
        bytes:
            br#"SELECT id, (marital_status = 'married') AS is_married FROM registry_data.person"#
                .to_vec(),
    }];
    let failure =
        compile_value_with_assets(&project, &assets).expect_err("derived controlling field fails");
    assert!(
        error_codes(&failure).contains("breg.predicate.field-not-stored"),
        "expected breg.predicate.field-not-stored, got {:?}",
        failure.diagnostics()
    );
}

#[test]
fn fixed_and_scripted_plans_must_write_governed_field_when_writing_controlling_field() {
    let make_fixed = |clear_spouse: bool| {
        let mut project = base_person_project();
        let mut effect = json!({
            "id": "patch-person",
            "operation": "patch",
            "target": { "fromInput": "person" },
            "set": {
                "marital-status": { "fromInput": "status" }
            }
        });
        if clear_spouse {
            effect["clear"] = json!(["spouse-name"]);
        }
        project["actions"] = json!({
            "set-status": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "person", "type": "reference", "target": "person", "required": true, "classification": "internal" },
                    {
                        "id": "status",
                        "type": "vocabulary-code",
                        "vocabulary": "marital-statuses",
                        "required": true,
                        "classification": "internal"
                    }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [effect]
                }
            }
        });
        project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
            "action": "set-status",
            "operations": ["invoke"],
            "targets": [{
                "recordType": "person",
                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
            }]
        }]);
        project
    };

    let failure = compile_value(&make_fixed(false))
        .expect_err("fixed plan writing controlling field without governed field must fail");
    assert!(
        error_codes(&failure).contains("breg.field-rule.governed-field-unwritten"),
        "expected breg.field-rule.governed-field-unwritten, got {:?}",
        failure.diagnostics()
    );
    compile_value(&make_fixed(true))
        .expect("fixed plan clearing governed field alongside controlling field must compile");

    let make_scripted = |fields: Value| {
        let mut project = base_person_project();
        project["actionPlans"] = json!({
            "status-plan": {
                "runtime": "rhai",
                "source": "scripts/status.rhai",
                "entrypoint": "handle",
                "abi": "registry.action-plan/v1"
            }
        });
        project["actions"] = json!({
            "set-status": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "person", "type": "reference", "target": "person", "required": true, "classification": "internal" },
                    { "id": "status", "type": "vocabulary-code", "vocabulary": "marital-statuses", "required": true, "classification": "internal" }
                ],
                "plan": {
                    "type": "scripted",
                    "actionPlan": "status-plan",
                    "inputs": ["person", "status"],
                    "writes": [{
                        "id": "patch-person",
                        "target": { "fromInput": "person" },
                        "operation": "patch",
                        "fields": fields
                    }]
                }
            }
        });
        project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
            "action": "set-status",
            "operations": ["invoke"],
            "targets": [{
                "recordType": "person",
                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
            }]
        }]);
        project
    };

    let script = [ModuleAssetSource {
        module: None,
        path: "scripts/status.rhai".to_owned(),
        bytes: br#"fn handle(ctx) { #{effects:[#{id:"patch-person",set:#{"marital-status":ctx.inputs["status"]}}]} }"#.to_vec(),
    }];
    let failure = compile_value_with_assets(&make_scripted(json!(["marital-status"])), &script)
        .expect_err("scripted plan missing governed field in writes must fail");
    assert!(
        error_codes(&failure).contains("breg.field-rule.governed-field-unwritten"),
        "expected breg.field-rule.governed-field-unwritten for scripted plan, got {:?}",
        failure.diagnostics()
    );
    compile_value_with_assets(
        &make_scripted(json!(["marital-status", "spouse-name"])),
        &script,
    )
    .expect("scripted plan including governed field in writes must compile");
}

#[test]
fn direct_record_profile_must_make_governed_field_writable() {
    let mut project = base_person_project();
    project["accessProfiles"]["registrar"]["permissions"]["records"][0]["writableFields"] =
        json!(["jurisdiction", "marital-status"]);

    let failure = compile_value(&project)
        .expect_err("direct writer missing governed field in writableFields must fail");
    assert!(
        error_codes(&failure).contains("breg.field-rule.governed-field-not-writable"),
        "expected breg.field-rule.governed-field-not-writable, got {:?}",
        failure.diagnostics()
    );
}

#[test]
fn direct_record_writer_must_read_rule_fields_while_write_only_intake_action_and_proposal_compile()
{
    let mut missing_governed = base_person_project();
    missing_governed["accessProfiles"]["registrar"]["permissions"]["records"][0]
        ["readableFields"] = json!(["jurisdiction", "marital-status"]);
    let failure = compile_value(&missing_governed)
        .expect_err("direct writer unable to read governed field must fail");
    assert!(
        error_codes(&failure).contains("breg.field-rule.writer-cannot-read"),
        "expected breg.field-rule.writer-cannot-read for governed field, got {:?}",
        failure.diagnostics()
    );

    let mut missing_controlling = base_person_project();
    missing_controlling["accessProfiles"]["registrar"]["permissions"]["records"][0]
        ["readableFields"] = json!(["jurisdiction", "spouse-name"]);
    let failure = compile_value(&missing_controlling)
        .expect_err("direct writer unable to read controlling field must fail");
    assert!(
        error_codes(&failure).contains("breg.field-rule.writer-cannot-read"),
        "expected breg.field-rule.writer-cannot-read for controlling field, got {:?}",
        failure.diagnostics()
    );

    let mut intake = base_person_project();
    intake["actions"] = json!({
        "intake-person": {
            "execution": { "mode": "immediate" },
            "inputs": [
                { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                { "id": "status", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
                { "id": "spouse", "type": "string", "maximumLength": 80, "classification": "internal" }
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "create-person",
                    "operation": "create",
                    "target": { "recordType": "person" },
                    "set": {
                        "jurisdiction": { "fromInput": "jurisdiction" },
                        "marital-status": { "fromInput": "status" },
                        "spouse-name": { "fromInput": "spouse" }
                    }
                }]
            }
        },
        "propose-person": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": { "type": "none" },
                    "application": { "mode": "manual" },
                    "retention": { "mode": "operator-erase" }
                }
            },
            "inputs": [
                { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                { "id": "status", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
                { "id": "spouse", "type": "string", "maximumLength": 80, "classification": "internal" }
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "create-person",
                    "operation": "create",
                    "target": { "recordType": "person" },
                    "set": {
                        "jurisdiction": { "fromInput": "jurisdiction" },
                        "marital-status": { "fromInput": "status" },
                        "spouse-name": { "fromInput": "spouse" }
                    }
                }]
            }
        }
    });
    intake["accessProfiles"]["intake-action"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["actions:invoke"],
        "permissions": {
            "actions": [{
                "action": "intake-person",
                "operations": ["invoke"],
                "targets": [{
                    "recordType": "person",
                    "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                }]
            }]
        }
    });
    intake["accessProfiles"]["intake-proposal"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["proposals:write"],
        "permissions": {
            "actions": [{
                "action": "propose-person",
                "operations": ["start"],
                "targets": [{
                    "recordType": "person",
                    "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                }]
            }],
            "proposals": [{
                "action": "propose-person",
                "operations": ["get", "edit", "submit", "cancel"],
                "party": "owner",
                "readableInputs": ["jurisdiction", "status", "spouse"],
                "writableInputs": ["jurisdiction", "status", "spouse"],
                "targets": [{
                    "recordType": "person",
                    "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                }]
            }]
        }
    });

    compile_value(&intake).expect("write-only intake Action and Proposal profiles must compile");
}

#[test]
fn disclosure_condition_withholding_rule_field_from_direct_writer_is_refused() {
    for withheld in ["marital-status", "spouse-name"] {
        let mut project = base_person_project();
        project["recordTypes"]["person"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "protected",
                "type": "boolean",
                "classification": "internal"
            }));
        project["recordTypes"]["person"]["disclosureConditions"] = json!({
            "hide-rule-field": {
                "when": { "field": "protected", "equals": true },
                "withhold": "fields",
                "fields": [withheld]
            }
        });
        project["accessProfiles"]["registrar"]["permissions"]["records"][0]["readableFields"] =
            json!(["jurisdiction", "marital-status", "spouse-name", "protected"]);

        let failure = compile_value(&project)
            .expect_err("withholding a field participating in a rule must fail");
        let matching: Vec<_> = failure
            .diagnostics()
            .iter()
            .filter(|d| d.code == "breg.disclosure.withheld-field-exposed")
            .collect();
        assert!(
            !matching.is_empty(),
            "expected breg.disclosure.withheld-field-exposed for `{withheld}`, got {:?}",
            failure.diagnostics()
        );
        assert!(
            matching.iter().any(|d| d.message.contains("a field rule")),
            "expected diagnostic message mentioning \"a field rule\" for `{withheld}`, got {matching:?}"
        );
    }
}

#[test]
fn fixed_plan_one_to_one_mapping_derives_action_input_rules() {
    let mut project = base_person_project();
    project["actions"] = json!({
        "register-person": {
            "execution": { "mode": "immediate" },
            "inputs": [
                { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                { "id": "status", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
                { "id": "spouse", "type": "string", "maximumLength": 80, "classification": "internal" }
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "create-person",
                    "operation": "create",
                    "target": { "recordType": "person" },
                    "set": {
                        "jurisdiction": { "fromInput": "jurisdiction" },
                        "marital-status": { "fromInput": "status" },
                        "spouse-name": { "fromInput": "spouse" }
                    }
                }]
            }
        }
    });
    project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
        "action": "register-person",
        "operations": ["invoke"],
        "targets": [{
            "recordType": "person",
            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
        }]
    }]);

    let compiled = compile_value(&project).expect("fixed plan compiles");
    let action = compiled
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-person")
        .expect("register-person action exists");
    let spouse_input = action
        .inputs
        .iter()
        .find(|input| input.id == "spouse")
        .expect("spouse input exists");

    let derived_req = spouse_input
        .derived_required_when
        .as_ref()
        .expect("derived_required_when populated");
    let derived_allow = spouse_input
        .derived_allowed_when
        .as_ref()
        .expect("derived_allowed_when populated");
    assert_eq!(
        derived_req.subjects(),
        BTreeSet::from(["status".to_owned()])
    );
    assert_eq!(
        derived_allow.subjects(),
        BTreeSet::from(["status".to_owned()])
    );
}

#[test]
fn record_definition_revision_handles_int64_outside_js_safe_range() {
    use registry_platform_predicate::{
        FieldOperator, FieldTest, Operand, PredicateExpr, ScalarValue, SubjectKind,
    };

    let mut value = base_person_project();
    value["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({
                "id": "big-counter",
                "type": "int64",
                "classification": "internal"
            }),
            json!({
                "id": "high-note",
                "type": "string",
                "maximumLength": 64,
                "classification": "internal"
            }),
            json!({
                "id": "low-note",
                "type": "string",
                "maximumLength": 64,
                "classification": "internal"
            }),
        ]);
    value["accessProfiles"]["registrar"]["permissions"]["records"][0]["readableFields"] = json!([
        "jurisdiction",
        "marital-status",
        "spouse-name",
        "big-counter",
        "high-note",
        "low-note"
    ]);
    value["accessProfiles"]["registrar"]["permissions"]["records"][0]["writableFields"] = json!([
        "jurisdiction",
        "marital-status",
        "spouse-name",
        "big-counter",
        "high-note",
        "low-note"
    ]);

    let bytes = serde_json::to_vec(&value).expect("fixture JSON serializes");
    let mut project = parse_project_json(&bytes).expect("fixture project parses");
    let person = project
        .entities
        .iter_mut()
        .find(|entity| entity.id == "person")
        .expect("person entity exists");
    for field in &mut person.fields {
        if field.id == "high-note" {
            field.required_when = Some(PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "big-counter".to_owned(),
                operator: FieldOperator::AtLeast(Operand::Literal(ScalarValue::Integer(i64::MAX))),
            }));
        } else if field.id == "low-note" {
            field.allowed_when = Some(PredicateExpr::Test(FieldTest {
                subject_kind: SubjectKind::Field,
                subject: "big-counter".to_owned(),
                operator: FieldOperator::AtMost(Operand::Literal(ScalarValue::Integer(i64::MIN))),
            }));
        }
    }

    // `record_definition_revision` encodes out-of-range i64 values without panicking;
    // RFC 8785 artifact canonicalization then refuses `i64::MAX`/`i64::MIN` explicitly.
    let err = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("RFC 8785 artifact canonicalization rejects integers outside binary64 range");
    assert!(
        err.diagnostics()
            .iter()
            .any(|d| d.code == "breg.artifact.canonicalization-failed"),
        "unexpected diagnostics: {:?}",
        err.diagnostics()
    );
}

#[test]
fn served_json_schema_emits_portable_rules_filters_profiles_and_marks_server_checked() {
    let mut project = base_person_project();
    project["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({
                "id": "event-date",
                "type": "date",
                "classification": "internal"
            }),
            json!({
                "id": "recorded-at",
                "type": "timestamp",
                "classification": "internal"
            }),
            json!({
                "id": "amount",
                "type": "decimal",
                "precision": 12,
                "scale": 2,
                "classification": "internal"
            }),
            json!({
                "id": "big-counter",
                "type": "int64",
                "classification": "internal"
            }),
            json!({
                "id": "portable-code",
                "type": "string",
                "maximumLength": 32,
                "pattern": "^[A-Z]{2}[0-9]+$",
                "classification": "internal"
            }),
            json!({
                "id": "non-portable-code",
                "type": "string",
                "maximumLength": 32,
                "pattern": "^[[:digit:]]+$",
                "classification": "internal"
            }),
            json!({
                "id": "date-note",
                "type": "string",
                "maximumLength": 64,
                "classification": "internal",
                "requiredWhen": { "field": "event-date", "atLeast": "2026-01-01" }
            }),
            json!({
                "id": "timestamp-note",
                "type": "string",
                "maximumLength": 64,
                "classification": "internal",
                "requiredWhen": { "field": "recorded-at", "atLeast": "2026-01-01T00:00:00Z" }
            }),
            json!({
                "id": "decimal-note",
                "type": "string",
                "maximumLength": 64,
                "classification": "internal",
                "requiredWhen": { "field": "amount", "atLeast": "10.00" }
            }),
            json!({
                "id": "big-note",
                "type": "string",
                "maximumLength": 64,
                "classification": "internal"
            }),
        ]);
    let all_fields = json!([
        "jurisdiction",
        "marital-status",
        "spouse-name",
        "event-date",
        "recorded-at",
        "amount",
        "big-counter",
        "portable-code",
        "non-portable-code",
        "date-note",
        "timestamp-note",
        "decimal-note",
        "big-note"
    ]);
    project["accessProfiles"]["registrar"]["permissions"]["records"][0]["readableFields"] =
        all_fields.clone();
    project["accessProfiles"]["registrar"]["permissions"]["records"][0]["writableFields"] =
        all_fields;
    project["accessProfiles"]["limited-reader"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["records:read"],
        "permissions": {
            "records": [{
                "recordType": "person",
                "operations": ["get", "list"],
                "readableFields": ["jurisdiction", "spouse-name"],
                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
            }]
        }
    });
    project["actions"] = json!({
        "today-check": {
            "execution": { "mode": "immediate" },
            "inputs": [
                { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                { "id": "effective-date", "type": "date", "classification": "internal" },
                {
                    "id": "retro-reason",
                    "type": "string",
                    "maximumLength": 64,
                    "classification": "internal",
                    "requiredWhen": { "field": "effective-date", "lessThan": { "today": {} } }
                }
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "create-person",
                    "operation": "create",
                    "target": { "recordType": "person" },
                    "set": {
                        "jurisdiction": { "fromInput": "jurisdiction" }
                    }
                }]
            }
        }
    });
    project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
        "action": "today-check",
        "operations": ["invoke"],
        "targets": [{
            "recordType": "person",
            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
        }]
    }]);

    let bytes = serde_json::to_vec(&project).expect("schema test JSON serializes");
    let mut parsed = parse_project_json(&bytes).expect("schema test project parses");
    {
        use registry_platform_predicate::{
            FieldOperator, FieldTest, Operand, PredicateExpr, ScalarValue, SubjectKind,
        };
        let person = parsed
            .entities
            .iter_mut()
            .find(|entity| entity.id == "person")
            .expect("person entity exists");
        let big_note = person
            .fields
            .iter_mut()
            .find(|field| field.id == "big-note")
            .expect("big-note field exists");
        big_note.required_when = Some(PredicateExpr::Test(FieldTest {
            subject_kind: SubjectKind::Field,
            subject: "big-counter".to_owned(),
            operator: FieldOperator::AtLeast(Operand::Literal(ScalarValue::Integer(
                9_007_199_254_740_992_i64,
            ))),
        }));
    }
    let compiled = compile_project(&parsed, &[], CompileProfile::Authoring)
        .expect("schema test project compiles");
    let entity_schema = json_artifact(&compiled, "generated/schemas/person.schema.json");

    // Portable regex pattern emitted as `pattern`; non-portable pattern omitted and server-checked.
    let portable_prop = &entity_schema["properties"]["portableCode"];
    let portable_has_pattern = portable_prop["pattern"] == "^[A-Z]{2}[0-9]+$"
        || portable_prop["anyOf"][0]["pattern"] == "^[A-Z]{2}[0-9]+$";
    assert!(
        portable_has_pattern,
        "expected portable pattern keyword on portableCode: {portable_prop}"
    );
    let non_portable_prop = &entity_schema["properties"]["nonPortableCode"];
    assert!(
        non_portable_prop.get("pattern").is_none()
            && non_portable_prop["anyOf"][0].get("pattern").is_none(),
        "non-portable pattern must not be emitted as pattern keyword: {non_portable_prop}"
    );

    // Portable requiredWhen / allowedWhen emitted under allOf with if/then using required + const.
    let all_of = entity_schema["allOf"]
        .as_array()
        .expect("portable rules emitted under allOf");
    let has_portable_req = all_of.iter().any(|entry| {
        entry["if"]["required"] == json!(["maritalStatus"])
            && entry["if"]["properties"]["maritalStatus"]["const"] == "married"
            && entry["then"]["required"] == json!(["spouseName"])
    });
    let has_portable_allow = all_of.iter().any(|entry| {
        entry["if"]["not"]["required"] == json!(["maritalStatus"])
            && entry["if"]["not"]["properties"]["maritalStatus"]["const"] == "married"
            && entry["then"]["anyOf"].is_array()
    });
    assert!(
        has_portable_req,
        "expected portable requiredWhen if/then in allOf: {all_of:?}"
    );
    assert!(
        has_portable_allow,
        "expected portable allowedWhen if/then in allOf: {all_of:?}"
    );

    // Non-portable checks appear in x-registry-serverChecked and never in allOf.
    let server_checked: BTreeSet<&str> = entity_schema["x-registry-serverChecked"]
        .as_array()
        .expect("x-registry-serverChecked present")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in [
        "non-portable-code.pattern",
        "date-note.required-when",
        "timestamp-note.required-when",
        "decimal-note.required-when",
        "big-note.required-when",
    ] {
        assert!(
            server_checked.contains(expected),
            "expected `{expected}` in entity x-registry-serverChecked: {server_checked:?}"
        );
    }
    assert!(
        !server_checked.contains("portable-code.pattern"),
        "portable pattern must not be listed as serverChecked: {server_checked:?}"
    );
    let rendered_all_of = serde_json::to_string(all_of).unwrap();
    for forbidden in ["dateNote", "timestampNote", "decimalNote", "bigNote"] {
        assert!(
            !rendered_all_of.contains(forbidden),
            "non-portable rule for `{forbidden}` must not appear in allOf: {rendered_all_of}"
        );
    }

    // Action input schema puts {today} rule in x-registry-serverChecked, not allOf.
    let action_schema = json_artifact(
        &compiled,
        "generated/action-schemas/today-check.invoke.input.schema.json",
    );
    let input_schema = &action_schema["properties"]["input"];
    let action_server_checked: BTreeSet<&str> = input_schema["x-registry-serverChecked"]
        .as_array()
        .expect("action input x-registry-serverChecked present")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        action_server_checked.contains("retro-reason.required-when"),
        "expected {{today}} rule in action input x-registry-serverChecked: {action_server_checked:?}"
    );
    assert!(
        input_schema.get("allOf").is_none(),
        "{{today}} rule must not emit if/then: {input_schema}"
    );

    // OpenAPI Patch body lists field rules and non-portable pattern in x-registry-serverChecked.
    let openapi = json_artifact(&compiled, "generated/openapi.json");
    let patch_schema = &openapi["paths"]["/v1/records/people/{record_id}"]["patch"]["requestBody"]
        ["content"]["application/json-patch+json"]["schema"];
    let patch_server_checked: BTreeSet<&str> = patch_schema["x-registry-serverChecked"]
        .as_array()
        .expect("patch x-registry-serverChecked present")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in [
        "spouse-name.required-when",
        "spouse-name.allowed-when",
        "non-portable-code.pattern",
    ] {
        assert!(
            patch_server_checked.contains(expected),
            "expected `{expected}` in patch x-registry-serverChecked: {patch_server_checked:?}"
        );
    }
    assert!(
        patch_schema.get("allOf").is_none(),
        "patch body schema must not emit if/then: {patch_schema}"
    );
}

#[test]
fn patch_effect_does_not_derive_input_rules() {
    let mut project = base_person_project();
    project["actions"] = json!({
        "update-person": {
            "execution": { "mode": "immediate" },
            "inputs": [
                { "id": "person", "type": "reference", "target": "person", "required": true, "classification": "internal" },
                { "id": "status", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
                { "id": "spouse", "type": "string", "maximumLength": 80, "classification": "internal" }
            ],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "patch-person",
                    "operation": "patch",
                    "target": { "fromInput": "person" },
                    "set": {
                        "marital-status": { "fromInput": "status" },
                        "spouse-name": { "fromInput": "spouse" }
                    }
                }]
            }
        }
    });
    project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
        "action": "update-person",
        "operations": ["invoke"],
        "targets": [{
            "recordType": "person",
            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
        }]
    }]);

    let compiled = compile_value(&project).expect("patch fixed plan compiles");
    let action = compiled
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "update-person")
        .expect("update-person action exists");
    let spouse_input = action
        .inputs
        .iter()
        .find(|input| input.id == "spouse")
        .expect("spouse input exists");

    assert!(
        spouse_input.derived_required_when.is_none(),
        "patch effect must not derive requiredWhen on inputs: {:?}",
        spouse_input.derived_required_when
    );
    assert!(
        spouse_input.derived_allowed_when.is_none(),
        "patch effect must not derive allowedWhen on inputs: {:?}",
        spouse_input.derived_allowed_when
    );
}

#[test]
fn multi_effect_create_combines_derived_required_when_with_any_of_and_allowed_when_with_all_of() {
    let mut project = base_person_project();
    project["actions"] = json!({
        "register-pair": {
            "execution": { "mode": "immediate" },
            "inputs": [
                { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                { "id": "status-a", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
                { "id": "status-b", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
                { "id": "spouse", "type": "string", "maximumLength": 80, "classification": "internal" }
            ],
            "plan": {
                "type": "fixed",
                "effects": [
                    {
                        "id": "create-person-a",
                        "operation": "create",
                        "target": { "recordType": "person" },
                        "set": {
                            "jurisdiction": { "fromInput": "jurisdiction" },
                            "marital-status": { "fromInput": "status-a" },
                            "spouse-name": { "fromInput": "spouse" }
                        }
                    },
                    {
                        "id": "create-person-b",
                        "operation": "create",
                        "target": { "recordType": "person" },
                        "set": {
                            "jurisdiction": { "fromInput": "jurisdiction" },
                            "marital-status": { "fromInput": "status-b" },
                            "spouse-name": { "fromInput": "spouse" }
                        }
                    }
                ]
            }
        }
    });
    project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
        "action": "register-pair",
        "operations": ["invoke"],
        "targets": [{
            "recordType": "person",
            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
        }]
    }]);

    let compiled = compile_value(&project).expect("multi-create fixed plan compiles");
    let action = compiled
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-pair")
        .expect("register-pair action exists");
    let spouse_input = action
        .inputs
        .iter()
        .find(|input| input.id == "spouse")
        .expect("spouse input exists");

    let derived_req = spouse_input
        .derived_required_when
        .as_ref()
        .expect("derived_required_when populated");
    match derived_req {
        registry_platform_predicate::PredicateExpr::AnyOf(clauses) => {
            assert_eq!(clauses.len(), 2, "expected 2 anyOf clauses: {clauses:?}");
        }
        other => panic!("expected AnyOf for multi-effect derived_required_when, got {other:?}"),
    }
    assert_eq!(
        derived_req.subjects(),
        BTreeSet::from(["status-a".to_owned(), "status-b".to_owned()])
    );

    let derived_allow = spouse_input
        .derived_allowed_when
        .as_ref()
        .expect("derived_allowed_when populated");
    match derived_allow {
        registry_platform_predicate::PredicateExpr::AllOf(clauses) => {
            assert_eq!(clauses.len(), 2, "expected 2 allOf clauses: {clauses:?}");
        }
        other => panic!("expected AllOf for multi-effect derived_allowed_when, got {other:?}"),
    }
    assert_eq!(
        derived_allow.subjects(),
        BTreeSet::from(["status-a".to_owned(), "status-b".to_owned()])
    );
}

const REGISTER_INPUTS: &str = r#"[
    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
    { "id": "person", "type": "reference", "target": "person", "required": true, "classification": "internal" },
    { "id": "status", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
    { "id": "spouse", "type": "string", "maximumLength": 80, "classification": "internal" },
    { "id": "known-spouse", "type": "string", "maximumLength": 80, "required": true, "classification": "internal" }
]"#;

/// Compile fixed immediate Actions, each with one effect on `person`.
fn compile_effects(effects: &[(&str, Value)]) -> CompiledRegistry {
    let mut project = base_person_project();
    for (id, effect) in effects {
        project["actions"][id] = json!({
            "execution": { "mode": "immediate" },
            "inputs": serde_json::from_str::<Value>(REGISTER_INPUTS).unwrap().as_array().unwrap().iter()
                .filter(|input| {
                    let named = format!("\"fromInput\":\"{}\"", input["id"].as_str().unwrap());
                    effect.to_string().contains(&named)
                })
                .collect::<Vec<_>>(),
            "plan": { "type": "fixed", "effects": [effect] }
        });
    }
    project["accessProfiles"]["registrar"]["permissions"]["actions"] = effects
        .iter()
        .map(|(id, _)| {
            json!({
                "action": id,
                "operations": ["invoke"],
                "targets": [{
                    "recordType": "person",
                    "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                }]
            })
        })
        .collect();
    compile_value(&project).expect("the Actions compile")
}

fn create(set: Value) -> Value {
    let mut set = set;
    set["jurisdiction"] = json!({ "fromInput": "jurisdiction" });
    json!({ "id": "change", "operation": "create", "target": { "recordType": "person" }, "set": set })
}

fn patch(set: Value, clear: Value) -> Value {
    json!({ "id": "change", "operation": "patch", "target": { "fromInput": "person" }, "set": set, "clear": clear })
}

/// `(rule, reason, input)` for each Record rule the report of `action` says no question carries.
fn uncarried(registry: &CompiledRegistry, action: &str) -> Vec<(String, String, Value)> {
    let model = registry_breg::artifacts::inspect_registry(registry);
    let action = model["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["id"] == action)
        .expect("the Action is reported")
        .clone();
    action["uncarriedRules"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|rule| {
            assert_eq!(rule["recordType"], "person");
            assert_eq!(rule["field"], "spouse-name");
            assert_eq!(rule["effect"], "change");
            assert_eq!(rule["reads"], json!(["marital-status"]));
            assert_eq!(
                rule["when"],
                json!({ "field": "marital-status", "equals": "married" })
            );
            (
                rule["id"].as_str().unwrap().to_owned(),
                rule["reason"].as_str().unwrap().to_owned(),
                rule["input"].clone(),
            )
        })
        .collect()
}

#[test]
fn the_report_lists_each_record_rule_no_question_carries() {
    let status = json!({ "fromInput": "status" });
    let spouse = json!({ "fromInput": "spouse" });
    let rule = |kind: &str, reason: &str, input: Value| {
        (format!("spouse-name.{kind}"), reason.to_owned(), input)
    };
    let both = |reason: &str, input: Value| {
        vec![
            rule("required-when", reason, input.clone()),
            rule("allowed-when", reason, input),
        ]
    };
    for (name, effect, expected) in [
        (
            "a create that fills each field from its own input",
            create(json!({ "marital-status": status, "spouse-name": spouse })),
            vec![],
        ),
        (
            "a create that touches neither field",
            create(json!({})),
            vec![],
        ),
        (
            "a correction",
            patch(
                json!({ "marital-status": status, "spouse-name": spouse }),
                json!([]),
            ),
            both("stored-value-kept", json!("spouse")),
        ),
        (
            "a correction of the governed field alone",
            patch(json!({ "spouse-name": spouse }), json!([])),
            both("controlling-field-not-an-input", json!("spouse")),
        ),
        (
            "a create with a fixed value that always needs the field",
            create(json!({ "marital-status": { "value": "married" }, "spouse-name": spouse })),
            vec![rule(
                "required-when",
                "controlling-field-not-an-input",
                json!("spouse"),
            )],
        ),
        (
            "a create with a fixed value that never allows the field",
            create(json!({ "marital-status": { "value": "single" }, "spouse-name": spouse })),
            vec![rule(
                "allowed-when",
                "controlling-field-not-an-input",
                json!("spouse"),
            )],
        ),
        (
            "a create with a fixed governed value",
            create(json!({ "marital-status": status, "spouse-name": { "value": "unknown" } })),
            vec![rule(
                "allowed-when",
                "governed-field-not-an-input",
                Value::Null,
            )],
        ),
        (
            "a required input that always fills the field",
            create(json!({
                "marital-status": { "value": "married" },
                "spouse-name": { "fromInput": "known-spouse" }
            })),
            vec![],
        ),
        (
            "a correction that empties the field",
            patch(json!({ "marital-status": status }), json!(["spouse-name"])),
            vec![rule(
                "required-when",
                "governed-field-not-an-input",
                Value::Null,
            )],
        ),
    ] {
        let registry = compile_effects(&[("change-person", effect)]);
        assert_eq!(uncarried(&registry, "change-person"), expected, "{name}");
    }
}

#[test]
fn the_report_says_when_one_input_fills_both_fields_of_a_rule() {
    let mut project = base_person_project();
    project["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "id": "alias", "type": "string", "maximumLength": 80, "classification": "internal" }));
    project["actions"]["register"] = json!({
        "execution": { "mode": "immediate" },
        "inputs": serde_json::from_str::<Value>(REGISTER_INPUTS).unwrap().as_array().unwrap().iter()
            .filter(|input| ["jurisdiction", "status", "spouse"].contains(&input["id"].as_str().unwrap()))
            .collect::<Vec<_>>(),
        "plan": { "type": "fixed", "effects": [create(json!({
            "marital-status": { "fromInput": "status" },
            "spouse-name": { "fromInput": "spouse" },
            "alias": { "fromInput": "spouse" }
        }))] }
    });
    project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
        "action": "register",
        "operations": ["invoke"],
        "targets": [{
            "recordType": "person",
            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
        }]
    }]);
    let registry = compile_value(&project).expect("the Action compiles");
    let reasons = uncarried(&registry, "register")
        .into_iter()
        .map(|(id, reason, _)| (id, reason))
        .collect::<Vec<_>>();
    assert_eq!(
        reasons,
        [
            ("spouse-name.required-when", "input-fills-several-fields"),
            ("spouse-name.allowed-when", "input-fills-several-fields"),
        ]
        .map(|(id, reason)| (id.to_owned(), reason.to_owned()))
    );
}

#[test]
fn check_warns_about_a_correction_that_cannot_empty_a_field() {
    let correction = || {
        patch(
            json!({ "marital-status": { "fromInput": "status" }, "spouse-name": { "fromInput": "spouse" } }),
            json!([]),
        )
    };
    let end_marriage = || {
        patch(
            json!({ "marital-status": { "value": "single" } }),
            json!(["spouse-name"]),
        )
    };
    let warned = |effects: &[(&str, Value)]| {
        compile_effects(effects)
            .findings()
            .iter()
            .filter(|finding| finding.code == "breg.field-rule.governed-field-not-clearable")
            .map(|finding| (finding.path.clone(), finding.message.clone()))
            .collect::<Vec<_>>()
    };

    let findings = warned(&[("correct", correction())]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].0, "actions[id=correct].plan.effects[id=change]");
    assert!(
        findings[0].1.contains("`marital-status`") && findings[0].1.contains("`spouse-name`"),
        "{findings:?}"
    );

    assert!(warned(&[("correct", correction()), ("end-marriage", end_marriage())]).is_empty());
    assert!(warned(&[(
        "marry",
        patch(
            json!({ "marital-status": { "value": "married" }, "spouse-name": { "fromInput": "spouse" } }),
            json!([]),
        ),
    )])
    .is_empty());
    assert!(warned(&[(
        "register",
        create(json!({ "marital-status": { "fromInput": "status" }, "spouse-name": { "fromInput": "spouse" } })),
    )])
    .is_empty());
    // Changing the governed field alone never ends its condition.
    assert!(warned(&[(
        "rename-spouse",
        patch(
            json!({ "spouse-name": { "fromInput": "spouse" } }),
            json!([])
        ),
    )])
    .is_empty());
}

#[test]
fn the_report_names_a_record_rule_that_reads_a_generated_field() {
    let mut project = base_person_project();
    let fields = project["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap();
    fields.push(json!({
        "id": "register-number", "type": "string", "minimumLength": 10, "maximumLength": 24,
        "classification": "internal",
        "generate": { "type": "sequence", "prefix": "REG-", "minimumDigits": 6, "scope": ["jurisdiction"] }
    }));
    fields.push(json!({
        "id": "note", "type": "string", "maximumLength": 80, "classification": "internal",
        "allowedWhen": { "field": "register-number", "equals": "REG-000001" }
    }));
    let registry = compile_value(&project).expect("the condition compiles");
    let model = registry_breg::artifacts::inspect_registry(&registry);
    let person = model["recordTypes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|record_type| record_type["id"] == "person")
        .unwrap();
    let checked = &person["inputSchema"]["x-registry-serverChecked"];
    assert!(
        checked
            .as_array()
            .is_some_and(|ids| ids.contains(&json!("note.allowed-when"))),
        "{checked}"
    );
}

/// A create leaves a field empty when nothing sets it, and the commit judges
/// the rules over that empty field too.
#[test]
fn the_report_names_a_rule_that_an_empty_field_triggers() {
    let mut project = base_person_project();
    let fields = project["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .unwrap();
    let spouse = fields
        .iter_mut()
        .find(|field| field["id"] == "spouse-name")
        .unwrap();
    spouse["requiredWhen"] = json!({ "field": "marital-status", "isNull": true });
    spouse["allowedWhen"] = json!({ "field": "marital-status", "isNull": true });
    project["actions"]["register"] = json!({
        "execution": { "mode": "immediate" },
        "inputs": serde_json::from_str::<Value>(REGISTER_INPUTS).unwrap().as_array().unwrap().iter()
            .filter(|input| input["id"] == "jurisdiction")
            .collect::<Vec<_>>(),
        "plan": { "type": "fixed", "effects": [create(json!({}))] }
    });
    project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
        "action": "register",
        "operations": ["invoke"],
        "targets": [{
            "recordType": "person",
            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
        }]
    }]);
    let registry = compile_value(&project).expect("the create compiles");
    let model = registry_breg::artifacts::inspect_registry(&registry);
    let rules = model["actions"][0]["uncarriedRules"]
        .as_array()
        .expect("the report lists the rule");
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(rules[0]["id"], "spouse-name.required-when");
    assert_eq!(rules[0]["reason"], "controlling-field-not-an-input");
}

/// The register enforces an `int-range` when it stores the value. The author
/// needs the range to build a form. A caller may not read the field, so no
/// served document states it.
#[test]
fn only_the_authors_report_states_the_stored_range_of_an_input() {
    let project = |set: Value| {
        let mut project = base_person_project();
        let person = &mut project["recordTypes"]["person"];
        for id in ["age", "siblings"] {
            person["fields"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "id": id, "type": "int64", "classification": "internal" }));
        }
        person["constraints"] = json!([
            { "id": "age-range", "type": "int-range", "field": "age", "minimum": 0, "maximum": 7131 },
            { "id": "siblings-range", "type": "int-range", "field": "siblings", "minimum": 3 }
        ]);
        let mut inputs: Value = serde_json::from_str(REGISTER_INPUTS).unwrap();
        inputs
            .as_array_mut()
            .unwrap()
            .retain(|input| input["id"] == "jurisdiction");
        let mapped = set.to_string();
        for id in ["years", "count"].iter().filter(|id| mapped.contains(*id)) {
            inputs
                .as_array_mut()
                .unwrap()
                .push(json!({ "id": id, "type": "int64", "classification": "internal" }));
        }
        project["actions"]["register"] = json!({
            "execution": { "mode": "immediate" },
            "inputs": inputs,
            "plan": { "type": "fixed", "effects": [create(set)] }
        });
        project["accessProfiles"]["registrar"]["permissions"]["actions"] = json!([{
            "action": "register",
            "operations": ["invoke"],
            "targets": [{
                "recordType": "person",
                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
            }]
        }]);
        compile_value(&project).expect("the Action compiles")
    };
    let ranges = |registry: &CompiledRegistry| {
        let model = registry_breg::artifacts::inspect_registry(registry);
        model["actions"][0]["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|input| {
                (
                    input["id"].as_str().unwrap().to_owned(),
                    input["storedRange"].clone(),
                )
            })
            .collect::<BTreeMap<_, _>>()
    };
    let separate = project(json!({
        "age": { "fromInput": "years" }, "siblings": { "fromInput": "count" }
    }));
    let found = ranges(&separate);
    assert_eq!(found["years"], json!({ "minimum": 0, "maximum": 7131 }));
    assert_eq!(found["count"], json!({ "minimum": 3 }));
    assert_eq!(found["jurisdiction"], Value::Null);
    let shared = ranges(&project(json!({
        "age": { "fromInput": "years" }, "siblings": { "fromInput": "years" }
    })));
    assert_eq!(shared["years"], json!({ "minimum": 3, "maximum": 7131 }));

    // No document that a caller can receive repeats it.
    for served in [
        json_artifact(&separate, "generated/openapi.json"),
        json_artifact(&separate, "generated/action-contracts.json"),
        json_artifact(
            &separate,
            "generated/action-schemas/register.invoke.input.schema.json",
        ),
    ] {
        let served = served.to_string();
        assert!(served.contains("years"));
        assert!(!served.contains("storedRange") && !served.contains("7131"));
    }
}

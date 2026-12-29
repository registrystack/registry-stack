// SPDX-License-Identifier: Apache-2.0

use registry_breg::{
    action_handler::{
        compile_source, evaluate_action, evaluate_action_at_date, evaluate_action_detailed,
        ActionHandlerError, ActionHandlerOutcome,
    },
    compiler::{compile_project_with_assets, CompileProfile},
    contract::{parse_project_json, ActionPlanSource, ModuleAssetSource},
    model::{CompiledAction, CompiledPlanMutation, CompiledPlanValue},
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use time::macros::date;

fn project() -> Value {
    json!({"datasets":{"test-dataset": {}},"actionPlans":{"register-person-plan": {"runtime":"rhai","source":"handlers/register.rhai","entrypoint":"handle","abi":"registry.action-plan/v1"}},
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"action-handler-test","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://example.test"},
        "recordTypes":{"person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable","fields":[
            {"id":"name","type":"string","maximumLength":160,"required":true,"classification":"restricted"},
            {"id":"friend","type":"reference","target":"person","classification":"restricted"}
        ]}},
        "actions":{"register-person": {"execution":{"mode":"immediate"},"inputs":[
            {"id":"given-name","apiName":"givenName","type":"string","maximumLength":80,"required":true,"classification":"restricted"},
            {"id":"family-name","type":"string","maximumLength":80,"classification":"restricted"},
            {"id":"person","type":"reference","target":"person","required":true,"classification":"restricted"}
        ],"plan":{"type":"scripted","actionPlan":"register-person-plan","inputs":["given-name", "family-name", "person"],"writes":[
            {"id":"person","target":{"recordType":"person"},"operation":"create","fields":["name","friend"]},
            {"id":"friend","target":{"recordType":"person"},"operation":"create","fields":["name","friend"]},
            {"id":"existing","target":{"fromInput":"person"},"operation":"patch","fields":["name","friend"]}
        ],"refusals":[{"code":"blank-name","label":"A name is required."}]}}},
        "accessProfiles":{"registrar": {"default":true,"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"actions":[{"action":"register-person","operations":["invoke"],"targets":[{"recordType":"person","rowBoundaries":"unrestricted"}],"results":["person","friend","existing"]}]}}}
    })
}
fn compile(source: Value, script: &str) -> Result<CompiledAction, registry_breg::CompileFailure> {
    let source = parse_project_json(&serde_json::to_vec(&source).unwrap())?;
    compile_project_with_assets(
        &source,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "handlers/register.rhai".into(),
            bytes: script.as_bytes().to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .map(|registry| registry.actions().actions[0].clone())
}
fn inputs() -> Value {
    json!({"given-name":" Mina ","person":"550e8400-e29b-41d4-a716-446655440000"})
}
fn evaluate(script: &str) -> Result<ActionHandlerOutcome, ActionHandlerError> {
    let action = compile(project(), script).unwrap();
    evaluate_action(
        &action,
        inputs().as_object().unwrap(),
        Instant::now() + Duration::from_secs(5),
    )
}
fn result(expression: &str) -> String {
    format!("fn handle(ctx) {{ {expression} }}")
}

// Runtime decoder tests deliberately return a helper's computed outcome. The
// direct-literal authoring lint has independent tests below.
fn runtime_result(expression: &str) -> String {
    format!("fn outcome(ctx) {{ {expression} }} fn handle(ctx) {{ outcome(ctx) }}")
}

fn generated_only_project() -> Value {
    let mut source = project();
    source["recordTypes"]["person"]["fields"] = json!([{
        "id": "number",
        "type": "string",
        "minimumLength": 1,
        "maximumLength": 32,
        "required": true,
        "classification": "internal",
        "generate": {"type": "sequence", "minimumDigits": 1}
    }]);
    source["actions"]["register-person"]["plan"]["writes"] = json!([{
        "id": "person",
        "target": {"recordType": "person"},
        "operation": "create",
        "fields": []
    }]);
    source["accessProfiles"]["registrar"]["permissions"]["actions"][0]["results"] =
        json!(["person"]);
    source
}

#[test]
fn handler_generated_only_create_accepts_an_empty_mutation_list() {
    let script = result(r#"#{effects:[#{id:"person"}]}"#);
    let mut ordinary_empty_slot = project();
    ordinary_empty_slot["actions"]["register-person"]["plan"]["writes"][0]["fields"] = json!([]);
    let failure = compile(ordinary_empty_slot, &script)
        .expect_err("a create without generated fields still needs a field ceiling");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.handler-fields-empty"));

    let action = compile(generated_only_project(), &script)
        .expect("a generated-only create write slot compiles");
    let ActionHandlerOutcome::Effects(effects) = evaluate_action(
        &action,
        inputs().as_object().unwrap(),
        Instant::now() + Duration::from_secs(5),
    )
    .expect("the server-generated create needs no handler mutations") else {
        panic!("effects expected")
    };
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].id, "person");
    assert!(effects[0].mutations.is_empty());

    let ordinary = compile(project(), &script).expect("ordinary write ceiling compiles");
    let diagnostic = evaluate_action_detailed(
        &ordinary,
        inputs().as_object().unwrap(),
        Instant::now() + Duration::from_secs(5),
    )
    .expect_err("an ordinary create slot still requires a mutation");
    assert_eq!(diagnostic.kind, ActionHandlerError::Result);
    assert_eq!(
        diagnostic.message,
        "Return at least one set or clear mutation for the slot."
    );
}

#[test]
fn handler_computes_from_authored_input_ids_and_omits_slots() {
    let outcome = evaluate(r#"fn handle(ctx) { let name = ctx.inputs["given-name"]; name.trim(); #{effects:[#{id:"person",set:#{name:name,friend:#{fromInput:"person"}}}]} }"#).unwrap();
    let ActionHandlerOutcome::Effects(effects) = outcome else {
        panic!("effects expected")
    };
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].id, "person");
    assert!(effects[0].mutations.contains(&CompiledPlanMutation::Set {
        field: "name".into(),
        value: CompiledPlanValue::Literal {
            value: json!("Mina")
        }
    }));
    assert!(effects[0].mutations.contains(&CompiledPlanMutation::Set {
        field: "friend".into(),
        value: CompiledPlanValue::FromInput {
            input: "person".into()
        }
    }));
    let action = compile(
        project(),
        &result("#{effects:[#{id:\"person\",set:#{name:\"Mina\"}}]}"),
    )
    .unwrap();
    assert_eq!(action.effects.len(), 3);
    assert!(action
        .target_uses
        .iter()
        .any(|target| target.condition_required));
}

#[test]
fn date_helpers_use_one_trusted_date_and_return_date_strings() {
    let mut date_project = project();
    date_project["project"]["timezone"] = json!("UTC");
    let action = compile(
        date_project,
        r#"fn handle(ctx) {
            let current_date = Fn("today");
            #{effects:[#{id:"person",set:#{name:today() + ":" + current_date.call() + ":" + add_days(today(), 2) + ":" + add_months("2024-01-31", 1)}}]}
        }"#,
    )
    .expect("the date helper plan compiles");
    let ActionHandlerOutcome::Effects(effects) = evaluate_action_at_date(
        &action,
        inputs().as_object().unwrap(),
        date!(2026 - 10 - 14),
        Instant::now() + Duration::from_secs(5),
    )
    .expect("date helpers evaluate") else {
        panic!("effects expected")
    };
    assert!(effects[0].mutations.contains(&CompiledPlanMutation::Set {
        field: "name".into(),
        value: CompiledPlanValue::Literal {
            value: json!("2026-10-14:2026-10-14:2026-10-16:2024-02-29")
        }
    }));
}

#[test]
fn date_helpers_refuse_invalid_dates_results_and_unbounded_offsets() {
    for expression in [
        r#"add_days("2026-02-29", 1)"#,
        r#"add_days("9999-12-31", 1)"#,
        r#"add_days("2026-01-01", 365001)"#,
        r#"add_months("2026-01-01", 12001)"#,
        r#"add_months("0001-01-01", -1)"#,
    ] {
        let mut date_project = project();
        date_project["project"]["timezone"] = json!("UTC");
        let action = compile(
            date_project,
            &result(&format!(
                "#{{effects:[#{{id:\"person\",set:#{{name:{expression}}}}}]}}"
            )),
        )
        .expect("the helper call compiles");
        assert_eq!(
            evaluate_action_at_date(
                &action,
                inputs().as_object().unwrap(),
                date!(2026 - 10 - 14),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err(),
            ActionHandlerError::Execution,
            "{expression}"
        );
    }
}

#[test]
fn handler_business_refusal_is_exclusive_bounded_and_governed() {
    let outcome = evaluate(&result(
        r#"#{refusal:#{code:"blank-name",field:"given-name"}}"#,
    ))
    .unwrap();
    let ActionHandlerOutcome::Refusal(refusal) = outcome else {
        panic!("refusal expected")
    };
    assert_eq!(refusal.label, "A name is required.");
    assert_eq!(refusal.field.as_deref(), Some("given-name"));
    assert!(matches!(
        evaluate(&result(r#"#{refusal:#{code:"blank-name"}}"#)),
        Ok(ActionHandlerOutcome::Refusal(_))
    ));
    for expression in [
        r#"#{effects:[],refusal:#{code:"blank-name"}}"#,
        r#"#{refusal:#{code:"unknown"}}"#,
        r#"#{refusal:#{code:"blank-name",field:"givenName"}}"#,
        r#"#{refusal:#{code:"blank-name",message:"private-canary"}}"#,
        r#"#{refusal:#{code:"blank-name",data:#{value:"private-canary"}}}"#,
    ] {
        assert_eq!(
            evaluate(&runtime_result(expression)).unwrap_err(),
            ActionHandlerError::Result,
            "{expression}"
        );
    }
    let error = evaluate("fn handle(ctx) { throw ctx.inputs; }").unwrap_err();
    assert_eq!(error, ActionHandlerError::Execution);
    assert!(!error.problem_detail().contains("Mina"));
}

#[test]
fn handler_rejects_slot_and_value_contract_violations() {
    for expression in [
        r#"#{effects:[]}"#,
        r#"#{effects:[#{id:"person",set:#{name:"Mina"}},#{id:"person",set:#{name:"Mina"}}]}"#,
        r#"#{effects:[#{id:"person",target:#{entity:"person"},set:#{name:"Mina"}}]}"#,
        r#"#{effects:[#{id:"person",operation:"create",set:#{name:"Mina"}}]}"#,
        r#"#{effects:[#{id:"person",set:#{unknown:"Mina"}}]}"#,
        r#"#{effects:[#{id:"person",set:#{friend:#{fromInput:"person"}}}]}"#,
        r#"#{effects:[#{id:"person",set:#{name:()}}]}"#,
        r#"#{effects:[#{id:"person",set:#{name:5}}]}"#,
        r#"#{effects:[#{id:"person",set:#{name:"Mina"},clear:["friend"]}]}"#,
        r#"#{effects:[#{id:"existing",clear:["name"]}]}"#,
        r#"#{effects:[#{id:"existing",clear:["friend","friend"]}]}"#,
        r#"#{effects:[#{id:"existing"}]}"#,
        r#"#{effects:[#{id:"person",set:#{name:"Mina",friend:#{fromEffect:"friend"}}},#{id:"friend",set:#{name:"Sam",friend:#{fromEffect:"person"}}}]}"#,
    ] {
        assert!(
            evaluate(&runtime_result(expression)).is_err(),
            "{expression}"
        );
    }
}

#[test]
fn handler_preserves_ordered_symbolic_creates_and_permits_optional_patch_clears() {
    let ActionHandlerOutcome::Effects(effects) = evaluate(&result(r#"#{effects:[#{id:"friend",set:#{name:"Sam"}},#{id:"person",set:#{name:"Mina",friend:#{fromEffect:"friend"}}},#{id:"existing",clear:["friend"]}]}"#)).unwrap() else { panic!("effects expected") };
    let position = |id| effects.iter().position(|effect| effect.id == id).unwrap();
    assert!(position("friend") < position("person"));
    assert_eq!(
        effects[position("existing")].mutations,
        vec![CompiledPlanMutation::Clear {
            field: "friend".into()
        }]
    );
}

#[test]
fn local_handler_diagnostics_name_compiled_fields_and_preserve_runtime_errors() {
    for (expression, kind, slot, field, message) in [
        (
            r#"#{effects:[#{id:"person",set:#{friend:#{fromInput:"person"}}}]}"#,
            ActionHandlerError::Ceiling,
            "person",
            "name",
            "Set this required field when creating a record.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{name:#{private_value_canary:ctx.inputs["given-name"]}}}]}"#,
            ActionHandlerError::Result,
            "person",
            "name",
            "Use a value matching the declared field type and bounds.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{name:()}}]}"#,
            ActionHandlerError::Result,
            "person",
            "name",
            "Set a non-null value; use clear only for optional patch fields.",
        ),
        (
            r#"#{effects:[#{id:"existing",clear:["name"]}]}"#,
            ActionHandlerError::Ceiling,
            "existing",
            "name",
            "Set a value for this required field; it cannot be cleared.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{name:"Mina"},clear:["friend"]}]}"#,
            ActionHandlerError::Ceiling,
            "person",
            "friend",
            "Create effects cannot clear fields; omit optional fields or set a value.",
        ),
        (
            r#"#{effects:[#{id:"existing",set:#{friend:#{fromInput:"person"}},clear:["friend"]}]}"#,
            ActionHandlerError::Ceiling,
            "existing",
            "friend",
            "Write each field once, using either set or clear.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{name:"Mina",friend:"550e8400-e29b-41d4-a716-446655440000"}}]}"#,
            ActionHandlerError::Result,
            "person",
            "friend",
            "Use a declared fromInput or an emitted compatible fromEffect reference.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{name:"Mina",friend:#{fromInput:"given-name"}}}]}"#,
            ActionHandlerError::Ceiling,
            "person",
            "friend",
            "Use a declared fromInput or an emitted compatible fromEffect reference.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{name:"Mina",friend:#{fromEffect:"friend"}}}]}"#,
            ActionHandlerError::Result,
            "person",
            "friend",
            "Emit the create slot named by fromEffect in the same outcome.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{name:"Mina",friend:#{fromEffect:"existing"}}},#{id:"existing",clear:["friend"]}]}"#,
            ActionHandlerError::Ceiling,
            "person",
            "friend",
            "Use fromEffect only with an emitted create slot for the field's reference target.",
        ),
    ] {
        let script = result(expression);
        let action = compile(project(), &script).unwrap();
        let mut input = inputs();
        input["given-name"] = json!("private-input-canary");
        let diagnostic = evaluate_action_detailed(
            &action,
            input.as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(diagnostic.kind, kind);
        assert_eq!(diagnostic.slot.as_deref(), Some(slot));
        assert_eq!(diagnostic.field.as_deref(), Some(field));
        assert_eq!(diagnostic.message, message);
        assert_eq!(
            evaluate_action(
                &action,
                input.as_object().unwrap(),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err(),
            kind
        );
        let rendered = format!("{diagnostic:?}");
        for canary in [
            "private-input-canary",
            "private_value_canary",
            "550e8400-e29b-41d4-a716-446655440000",
            "fn handle",
        ] {
            assert!(
                !rendered.contains(canary),
                "local diagnostic disclosed a value or source"
            );
        }
    }
}

#[test]
fn local_handler_diagnostics_hide_unknown_output_names_and_preserve_success() {
    for (expression, slot) in [
        (
            r#"#{effects:[#{id:"private-slot-canary",set:#{name:"private-value-canary"}}]}"#,
            None,
        ),
        (
            r#"#{effects:[#{id:"person",set:#{private_field_canary:"private-value-canary"}}]}"#,
            Some("person"),
        ),
        (
            r#"#{effects:[#{id:"existing",clear:["private-field-canary"]}]}"#,
            Some("existing"),
        ),
        (
            r#"#{effects:[#{id:"person",private_key_canary:ctx.inputs}]}"#,
            Some("person"),
        ),
    ] {
        let action = compile(project(), &runtime_result(expression)).unwrap();
        let diagnostic = evaluate_action_detailed(
            &action,
            inputs().as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(diagnostic.slot.as_deref(), slot);
        assert_eq!(diagnostic.field, None);
        let rendered = format!("{diagnostic:?}");
        for canary in [
            "private-slot-canary",
            "private_field_canary",
            "private-field-canary",
            "private_key_canary",
            "private-value-canary",
            "Mina",
        ] {
            assert!(
                !rendered.contains(canary),
                "local diagnostic disclosed unknown output"
            );
        }
    }
    for expression in [
        r#"let name = ctx.inputs["given-name"]; name.trim(); #{effects:[#{id:"person",set:#{name:name}}]}"#,
        r#"#{refusal:#{code:"blank-name",field:"given-name"}}"#,
    ] {
        let action = compile(project(), &runtime_result(expression)).unwrap();
        let detailed = evaluate_action_detailed(
            &action,
            inputs().as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(
            detailed,
            evaluate_action(
                &action,
                inputs().as_object().unwrap(),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap()
        );
    }
}

#[test]
fn handler_input_diagnostics_distinguish_admission_from_execution() {
    let action = compile(project(), "fn handle(ctx) { throw ctx.inputs; }").unwrap();
    for (input, field, message) in [
        (
            json!({"inputs": inputs()}),
            None,
            "Use only declared input IDs in the input object; do not wrap it in an HTTP request body.",
        ),
        (
            json!({"private_key_canary": "private-value-canary"}),
            None,
            "Use only declared input IDs in the input object; do not wrap it in an HTTP request body.",
        ),
        (
            json!({"given-name": null}),
            Some("given-name"),
            "Supply a non-null value for this required input.",
        ),
        (
            json!({}),
            Some("given-name"),
            "Supply a non-null value for this required input.",
        ),
        (
            json!({"given-name": {"private_value_canary": true}}),
            Some("given-name"),
            "Use an input value matching the declared type and bounds.",
        ),
    ] {
        let diagnostic = evaluate_action_detailed(
            &action,
            input.as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(diagnostic.kind, ActionHandlerError::Input);
        assert_eq!(diagnostic.kind.code(), "action.input.invalid");
        assert_eq!(diagnostic.slot, None);
        assert_eq!(diagnostic.field.as_deref(), field);
        assert_eq!(diagnostic.message, message);
        assert!(!format!("{diagnostic:?}").contains("canary"));
    }
    assert_eq!(
        evaluate_action(
            &action,
            inputs().as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err(),
        ActionHandlerError::Execution
    );
}

#[test]
fn handler_decoder_diagnostics_identify_repairable_causes_without_values() {
    for (expression, kind, slot, message) in [
        (
            r#"#{refusal:#{code:7}}"#,
            ActionHandlerError::Result,
            None,
            "Use a string code from the handler's declared refusal catalogue.",
        ),
        (
            r#"#{refusal:#{code:"blank-name",field:7}}"#,
            ActionHandlerError::Result,
            None,
            "Use a declared input ID as the refusal field, or omit field.",
        ),
        (
            r#"#{effects:[42]}"#,
            ActionHandlerError::Result,
            None,
            "Return each effect as a map with id and set or clear.",
        ),
        (
            r#"#{effects:[#{set:#{name:"Mina"}}]}"#,
            ActionHandlerError::Result,
            None,
            "Give each effect an id from the handler's declared write slots.",
        ),
        (
            r#"#{effects:[#{id:7,set:#{name:"Mina"}}]}"#,
            ActionHandlerError::Result,
            None,
            "Use a string id from the handler's declared write slots.",
        ),
        (
            r#"#{effects:[#{id:"unknown",set:#{name:"Mina"}}]}"#,
            ActionHandlerError::Ceiling,
            None,
            "Use an id from the handler's declared write slots.",
        ),
        (
            r#"#{effects:[#{id:"person",set:"Mina"}]}"#,
            ActionHandlerError::Result,
            Some("person"),
            "Return set as a map of declared fields to values.",
        ),
        (
            r#"#{effects:[],refusal:#{code:"blank-name"}}"#,
            ActionHandlerError::Result,
            None,
            "Return either effects or refusal, never both.",
        ),
        (
            r#"#{refusal:#{code:"private-code-canary"}}"#,
            ActionHandlerError::Result,
            None,
            "Use a code from the handler's declared refusal catalogue.",
        ),
        (
            r#"#{effects:[#{id:"person",private_key_canary:ctx.inputs}]}"#,
            ActionHandlerError::Result,
            Some("person"),
            "An effect may contain only id, set and clear; the declared slot fixes its target and operation.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{name:"Mina"}},#{id:"person",set:#{name:"Sam"}}]}"#,
            ActionHandlerError::Result,
            Some("person"),
            "Emit each declared write slot at most once.",
        ),
        (
            r#"#{effects:[]}"#,
            ActionHandlerError::Ceiling,
            None,
            "Emit at least one declared write slot, or return a declared refusal.",
        ),
        (
            r#"#{effects:[#{id:"person",set:#{private_field_canary:"private-value-canary"}}]}"#,
            ActionHandlerError::Ceiling,
            Some("person"),
            "Set only fields declared by this slot.",
        ),
    ] {
        let action = compile(project(), &runtime_result(expression)).unwrap();
        let diagnostic = evaluate_action_detailed(
            &action,
            inputs().as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(diagnostic.kind, kind);
        assert_eq!(diagnostic.slot.as_deref(), slot);
        assert_eq!(diagnostic.field, None);
        assert_eq!(diagnostic.message, message);
        assert_eq!(diagnostic.evidence_capability, None);
        let rendered = format!("{diagnostic:?}");
        for canary in ["canary", "Mina", "Sam"] {
            assert!(!rendered.contains(canary));
        }
    }
}

#[test]
fn handler_optional_inputs_preserve_absence_and_explicit_null() {
    let action = compile(
        project(),
        r#"fn handle(ctx) {
            let name = "absent";
            if "family-name" in ctx.inputs {
                if ctx.inputs["family-name"] == () {
                    name = "null";
                } else {
                    name = ctx.inputs["family-name"];
                    name.trim();
                }
            }
            #{effects:[#{id:"person",set:#{name:name}}]}
        }"#,
    )
    .unwrap();
    for (optional, expected) in [
        (None, "absent"),
        (Some(Value::Null), "null"),
        (Some(json!(" Rahman ")), "Rahman"),
    ] {
        let mut input = inputs();
        if let Some(value) = optional {
            input["family-name"] = value;
        }
        let ActionHandlerOutcome::Effects(effects) = evaluate_action(
            &action,
            input.as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap() else {
            panic!("effects expected")
        };
        assert_eq!(
            effects[0].mutations,
            vec![CompiledPlanMutation::Set {
                field: "name".into(),
                value: CompiledPlanValue::Literal {
                    value: json!(expected)
                },
            }]
        );
    }
    assert_eq!(
        evaluate(r#"fn handle(ctx) { let name = ctx.inputs["family-name"]; name.trim(); #{effects:[#{id:"person",set:#{name:name}}]} }"#)
            .unwrap_err(),
        ActionHandlerError::Execution
    );
}

#[test]
fn absent_optional_input_copied_into_a_field_names_only_compiled_locations() {
    let action = compile(
        project(),
        r#"fn handle(ctx) {
        #{effects:[#{id:"person",set:#{name:ctx.inputs["family-name"]}}]}
    }"#,
    )
    .unwrap();
    let diagnostic = evaluate_action_detailed(
        &action,
        inputs().as_object().unwrap(),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(diagnostic.kind, ActionHandlerError::Result);
    assert_eq!(diagnostic.slot.as_deref(), Some("person"));
    assert_eq!(diagnostic.field.as_deref(), Some("name"));
    let valid = compile(
        project(),
        r#"fn handle(ctx) {
        let fields = #{};
        if "family-name" in ctx.inputs && ctx.inputs["family-name"] != () {
            fields.name = ctx.inputs["family-name"];
        }
        fields.name = ctx.inputs["given-name"];
        #{effects:[#{id:"person",set:fields}]}
    }"#,
    )
    .unwrap();
    assert!(evaluate_action(
        &valid,
        inputs().as_object().unwrap(),
        Instant::now() + Duration::from_secs(5)
    )
    .is_ok());
}

#[test]
fn directly_returned_literal_outcomes_are_checked_against_the_action_catalogues() {
    for (script, code) in [
        (
            r#"fn handle(ctx) { return #{refusal:#{code:"undeclared-literal-canary"}}; }"#,
            "breg.action.plan-literal-refusal-undeclared",
        ),
        (
            r#"fn handle(ctx) { #{effects:[#{id:"undeclared-literal-canary",set:#{name:ctx.inputs["given-name"]}}]} }"#,
            "breg.action.plan-literal-effect-undeclared",
        ),
        (
            r#"fn handle(ctx) { #{effects:[#{id:"person",set:#{undeclared_literal_canary:ctx.inputs["given-name"]}}]} }"#,
            "breg.action.plan-literal-field-undeclared",
        ),
        (
            r#"fn handle(ctx) { #{effects:[#{id:"person",clear:["undeclared-literal-canary"]}]} }"#,
            "breg.action.plan-literal-field-undeclared",
        ),
    ] {
        let failure = compile(project(), script)
            .expect_err("a definite returned literal typo is refused before execution");
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .unwrap_or_else(|| panic!("bounded literal diagnostic: {failure:?}"));
        assert!(diagnostic.message.contains("line"));
        assert!(!format!("{failure:?}").contains("literal-canary"));
        assert!(!format!("{failure:?}").contains("literal_canary"));
    }
    for script in [
        r#"fn handle(ctx) { #{refusal:#{code:"blank-name"}} }"#,
        r#"fn handle(ctx) { let unrelated=#{id:"unrelated-canary",code:"unrelated-canary"}; #{effects:[#{id:"person",set:#{name:ctx.inputs["given-name"]}}]} }"#,
        r#"fn helper() { #{refusal:#{code:"computed-helper-canary"}} } fn handle(ctx) { helper() }"#,
        r#"fn handle(ctx) { let code=ctx.inputs["given-name"]; #{refusal:#{code:code}} }"#,
        r#"fn handle(ctx) { #{refusal:#{code:"computed-"+ctx.inputs["given-name"]}} }"#,
        r#"fn handle(ctx) { let effects=[]; effects.push(#{id:"dynamic-canary"}); #{effects:effects} }"#,
        r#"fn handle(ctx) { throw #{refusal:#{code:"throw-canary"}}; }"#,
        r#"fn handle(ctx) { let set=#{}; set["computed-canary"]=1; #{effects:[#{id:"person",set:set}]} }"#,
    ] {
        compile(project(), script)
            .expect("uncertain outcomes and unrelated strings remain executable-test concerns");
    }
}

#[test]
fn calls_by_name_to_functions_the_plan_engine_leaves_out_are_refused_at_compile() {
    const EFFECTS: &str = r#"#{effects:[#{id:"person",set:#{name:ctx.inputs["given-name"]}}]}"#;
    for (script, function) in [
        (
            format!("fn handle(ctx) {{ timestamp(); {EFFECTS} }}"),
            "timestamp",
        ),
        (format!("fn handle(ctx) {{ sleep(2); {EFFECTS} }}"), "sleep"),
        (
            format!("fn handle(ctx) {{ let seconds = 2.0; seconds.sleep(); {EFFECTS} }}"),
            "sleep",
        ),
        (
            format!(r#"fn handle(ctx) {{ Fn("sleep").call(2); {EFFECTS} }}"#),
            "sleep",
        ),
        (
            format!(r#"fn handle(ctx) {{ call(Fn("timestamp")); {EFFECTS} }}"#),
            "timestamp",
        ),
        (
            format!("fn wait() {{ sleep(1) }} fn handle(ctx) {{ wait(); {EFFECTS} }}"),
            "sleep",
        ),
        (
            format!(r#"fn handle(ctx) {{ parse_json("{{}}"); {EFFECTS} }}"#),
            "parse_json",
        ),
    ] {
        let failure = compile(project(), &script)
            .expect_err("a call the plan engine cannot resolve is refused before execution");
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == "breg.action.plan-unavailable")
            .unwrap_or_else(|| panic!("{script}: {failure:?}"));
        assert!(
            diagnostic.message.contains(&format!("`{function}`")),
            "{script}"
        );
        assert!(diagnostic.message.contains("line"), "{script}");
        assert_eq!(
            diagnostic.path, "actionPlans[id=register-person-plan].source",
            "{script}"
        );
    }
    for script in [
        format!("fn timestamp() {{ 1 }} fn handle(ctx) {{ timestamp(); {EFFECTS} }}"),
        format!(r#"fn handle(ctx) {{ let word = "sleep"; {EFFECTS} }}"#),
        format!("fn handle(ctx) {{ let tagged = ctx.inputs; tagged.tag; {EFFECTS} }}"),
        format!(r#"fn handle(ctx) {{ let names = ["a"]; names.join(","); {EFFECTS} }}"#),
    ] {
        compile(project(), &script).unwrap_or_else(|failure| {
            panic!("a call the plan engine resolves compiles: {script}: {failure:?}")
        });
    }
}

#[test]
fn handler_compiler_rejects_inputs_outside_the_scalar_abi() {
    let script = result(r#"#{effects:[#{id:"person",set:#{name:"Mina"}}]}"#);
    for (field_type, code, member, repair) in [
        (
            json!({"type":"string","maximumLength":17_000}),
            "breg.action.handler-input-string-bound",
            "maximumLength",
            "4096",
        ),
        (
            json!({"type":"text","maximumLength":20_000}),
            "breg.action.handler-input-string-bound",
            "maximumLength",
            "4096",
        ),
        (
            json!({"type":"crs84-point","precision":6}),
            "breg.action.handler-input-type-unsupported",
            "type",
            "scalar",
        ),
        (
            json!({"type":"structured","maximumBytes":1024,"schema":{
                "type":"object","properties":{"value":{"type":"number"}},
                "additionalProperties":false
            }}),
            "breg.action.handler-input-type-unsupported",
            "type",
            "scalar",
        ),
    ] {
        let mut input = field_type;
        input["id"] = json!("extra");
        input["classification"] = json!("restricted");
        let mut source = project();
        source["actions"]["register-person"]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(input.clone());
        source["actions"]["register-person"]["plan"]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(json!("extra"));
        let failure = compile(source, &script).unwrap_err();
        let diagnostic = failure
            .diagnostics()
            .iter()
            .find(|diagnostic| diagnostic.code == code)
            .unwrap_or_else(|| panic!("expected {code}: {:?}", failure.diagnostics()));
        assert_eq!(
            diagnostic.path,
            format!("actions[register-person].inputs[extra].{member}")
        );
        assert!(diagnostic.message.contains(repair));
        assert!(diagnostic.message.contains("registry.action-plan/v1"));

        // The same declared input is valid for an action with fixed effects.
        let mut fixed = project();
        fixed["actions"]["register-person"]["plan"] = json!({"type":"fixed","effects":[]});
        fixed.as_object_mut().unwrap().remove("actionPlans");
        fixed["actions"]["register-person"]["inputs"] = json!([
            input,
            {"id":"name","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
        ]);
        fixed["actions"]["register-person"]["plan"]["effects"] = json!([{
            "id":"person","target":{"recordType":"person"},"operation":"create",
            "set":{"name":{"fromInput":"name"}}
        }]);
        fixed["accessProfiles"]["registrar"]["permissions"]["actions"][0]["results"] =
            json!(["person"]);
        let fixed = parse_project_json(&serde_json::to_vec(&fixed).unwrap()).unwrap();
        compile_project_with_assets(&fixed, &[], &[], CompileProfile::Authoring).unwrap();
    }
}

#[test]
fn handler_string_declarations_cover_the_full_unicode_boundary() {
    let script = result(r#"#{effects:[#{id:"person",set:#{name:"Mina"}}]}"#);
    for kind in ["string", "text"] {
        let mut source = project();
        source["actions"]["register-person"]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id":"extra","type":kind,"maximumLength":4096,"classification":"restricted"
            }));
        source["actions"]["register-person"]["plan"]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(json!("extra"));
        let action = compile(source.clone(), &script).unwrap();
        let mut input = inputs();
        input["extra"] = json!("\u{1f642}".repeat(4096));
        assert_eq!(
            input["extra"].as_str().unwrap().len(),
            registry_breg::rhai_planner::MAXIMUM_STRING_BYTES
        );
        assert!(matches!(
            evaluate_action(
                &action,
                input.as_object().unwrap(),
                Instant::now() + Duration::from_secs(5)
            ),
            Ok(ActionHandlerOutcome::Effects(_))
        ));
        input["extra"] = json!("\u{1f642}".repeat(4097));
        let diagnostic = evaluate_action_detailed(
            &action,
            input.as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(diagnostic.kind, ActionHandlerError::Input);
        assert_eq!(diagnostic.field.as_deref(), Some("extra"));

        source["actions"]["register-person"]["inputs"][3]["maximumLength"] = json!(4097);
        assert!(compile(source, &script)
            .unwrap_err()
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.action.handler-input-string-bound"));
    }
}

#[test]
fn handler_accepts_supported_scalars_and_rejects_oversized_timestamp_input() {
    let script = result(r#"#{effects:[#{id:"person",set:#{name:"Mina"}}]}"#);
    for (field_type, value) in [
        (json!({"type":"boolean"}), json!(true)),
        (json!({"type":"int64"}), json!(i64::MIN)),
        (
            json!({"type":"decimal","precision":38,"scale":2}),
            json!("-123456789012345678901234567890123456.78"),
        ),
        (json!({"type":"date"}), json!("2026-09-08")),
        (
            json!({"type":"uuid"}),
            json!("550e8400-e29b-41d4-a716-446655440000"),
        ),
        (
            json!({"type":"vocabulary-code","vocabulary":"codes","values":["a".repeat(64)]}),
            json!("a".repeat(64)),
        ),
        (
            json!({"type":"timestamp"}),
            json!("2026-09-08T12:00:00.123456789+07:00"),
        ),
    ] {
        let mut extra = field_type;
        extra["id"] = json!("extra");
        extra["classification"] = json!("restricted");
        let mut source = project();
        source["vocabularies"] = json!({"codes": {"values": ["a".repeat(64)]}});
        source["actions"]["register-person"]["inputs"]
            .as_array_mut()
            .unwrap()
            .push(extra);
        let action = compile(source, &script).unwrap();
        let mut input = inputs();
        input["extra"] = value;
        assert!(matches!(
            evaluate_action(
                &action,
                input.as_object().unwrap(),
                Instant::now() + Duration::from_secs(5)
            ),
            Ok(ActionHandlerOutcome::Effects(_))
        ));
        if input["extra"].as_str() == Some("2026-09-08T12:00:00.123456789+07:00") {
            let oversized = format!("2026-09-08T12:00:00.{}Z", "1".repeat(17_000));
            assert!(time::OffsetDateTime::parse(
                &oversized,
                &time::format_description::well_known::Rfc3339
            )
            .is_ok());
            input["extra"] = json!(oversized);
            let diagnostic = evaluate_action_detailed(
                &action,
                input.as_object().unwrap(),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
            assert_eq!(diagnostic.kind, ActionHandlerError::Input);
            assert_eq!(diagnostic.field.as_deref(), Some("extra"));
            assert_eq!(
                diagnostic.message,
                "Use a handler input string of at most 16,384 UTF-8 bytes."
            );
            assert!(!format!("{diagnostic:?}").contains("2026-09-08"));
        }
    }
}

/// Actions that share a script may each take their own branch of it, so a field
/// is undeclared only when no Action that runs the script declares it.
#[test]
fn a_shared_script_writes_a_field_when_any_action_that_runs_it_declares_it() {
    let script = r#"fn handle(ctx) {
        if "family-name" in ctx.inputs {
            return #{effects:[#{id:"person",set:#{name:ctx.inputs["family-name"],friend:#{fromInput:"person"}}}]};
        }
        #{effects:[#{id:"person",set:#{name:ctx.inputs["given-name"]}}]}
    }"#;
    let mut source = project();
    let mut narrow = source["actions"]["register-person"].clone();
    narrow["plan"]["inputs"] = json!(["given-name", "person"]);
    narrow["plan"]["writes"][0]["fields"] = json!(["name"]);
    source["actions"]["register-name"] = narrow.clone();
    let permission = &mut source["accessProfiles"]["registrar"]["permissions"]["actions"];
    let mut second = permission[0].clone();
    second["action"] = json!("register-name");
    permission.as_array_mut().unwrap().push(second);
    // Another Action Plan may name the same script.
    let mut separate = source.clone();
    separate["actionPlans"]["register-name-plan"] =
        separate["actionPlans"]["register-person-plan"].clone();
    separate["actions"]["register-name"]["plan"]["actionPlan"] = json!("register-name-plan");
    for shared in [&source, &separate] {
        compile(shared.clone(), script).expect("each Action takes its own branch");
    }

    source["actions"]["register-person"]["plan"]["writes"] = narrow["plan"]["writes"].clone();
    let failure = compile(source, script).unwrap_err();
    let refused = failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.severity == registry_breg::DiagnosticSeverity::Error)
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(
        refused,
        [(
            "breg.action.plan-literal-field-undeclared",
            "actionPlans[id=register-person-plan].source"
        )]
    );
}

#[test]
fn handler_cannot_write_an_existing_field_outside_its_narrower_slot() {
    let mut source = project();
    source["actions"]["register-person"]["plan"]["writes"][2]["fields"] = json!(["name"]);
    let outcome = r#"#{effects:[#{id:"existing",set:#{friend:#{fromInput:"person"}}}]}"#;
    let failure = compile(source.clone(), &result(outcome)).unwrap_err();
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.plan-literal-field-undeclared"));
    let action = compile(source, &runtime_result(outcome)).unwrap();
    assert!(action
        .handler
        .as_ref()
        .unwrap()
        .writes
        .iter()
        .any(|slot| { slot.id == "person" && slot.ceiling.fields.contains("friend") }));
    let diagnostic = evaluate_action_detailed(
        &action,
        inputs().as_object().unwrap(),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(diagnostic.kind, ActionHandlerError::Ceiling);
    assert_eq!(diagnostic.slot.as_deref(), Some("existing"));
    assert_eq!(diagnostic.field, None);
    assert_eq!(diagnostic.message, "Set only fields declared by this slot.");
}

#[test]
fn handler_evaluation_requires_a_handler_and_obeys_compiled_result_bounds() {
    let script = result(
        r#"#{effects:[#{id:"person",set:#{name:"Mina"}},#{id:"friend",set:#{name:"Sam"}}]}"#,
    );
    let mut action = compile(project(), &script).unwrap();
    for field_bound in [false, true] {
        action.maximum_targets = if field_bound { 16 } else { 1 };
        action.maximum_field_mutations = if field_bound { 1 } else { 128 };
        let diagnostic = evaluate_action_detailed(
            &action,
            inputs().as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert_eq!(diagnostic.kind, ActionHandlerError::Ceiling);
        assert_eq!(
            diagnostic.message,
            if field_bound {
                "Emit no more field mutations than the action's field-mutation bound."
            } else {
                "Emit no more effects than the action's target bound."
            }
        );
    }
    action.handler = None;
    assert_eq!(
        evaluate_action(
            &action,
            inputs().as_object().unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err(),
        ActionHandlerError::Source
    );
}

#[test]
fn handler_rejects_ambiguous_sources_and_binds_governed_semantics() {
    let valid = result(r#"#{effects:[#{id:"person",set:#{name:"Mina"}}]}"#);
    let action = compile(project(), &valid).unwrap();
    for (pointer, value) in [
        (
            "/actionPlans/register-person-plan/abi",
            json!("registry.action-handler/v2"),
        ),
        (
            "/actionPlans/register-person-plan/source",
            json!("../outside.rhai"),
        ),
        ("/actions/register-person/plan/writes/0/id", json!("friend")),
        (
            "/actions/register-person/plan/writes/0/fields",
            json!(["friend"]),
        ),
        (
            "/actions/register-person/plan/writes/0/fields",
            json!(["name", "name"]),
        ),
        (
            "/actions/register-person/plan/writes/0/fields",
            json!(["name", "unknown"]),
        ),
        (
            "/actions/register-person/plan/refusals",
            json!([{"code":"blank-name","label":""}]),
        ),
        ("/actions/register-person/inputs/2/required", json!(false)),
    ] {
        let mut source = project();
        *source.pointer_mut(pointer).unwrap() = value;
        assert!(compile(source, &valid).is_err(), "{pointer}");
    }
    let mut mixed = project();
    mixed["actions"]["register-person"]["plan"]["effects"] = json!([{"id":"fixed","target":{"recordType":"person"},"operation":"create","set":{"name":{"fromInput":"given-name"}}}]);
    assert!(compile(mixed, &valid).is_err());
    for script in [
        "fn plan(ctx) { #{} }",
        "fn handle() { #{} }",
        "private fn handle(ctx) { #{} }",
        "fn handle(ctx) { #{} } fn handle(ctx, other) { #{} }",
    ] {
        assert!(compile(project(), script).is_err());
    }
    assert_ne!(
        action.definition_revision,
        compile(project(), &(valid.clone() + "\n// governed change"))
            .unwrap()
            .definition_revision
    );
    let mut changed = project();
    changed["actions"]["register-person"]["plan"]["refusals"][0]["label"] =
        json!("A supplied name is required.");
    assert_eq!(
        action.definition_revision,
        compile(changed, &valid).unwrap().definition_revision,
        "a refusal label is presentation, not the governed application contract"
    );
    let mut changed = project();
    changed["actions"]["register-person"]["plan"]["writes"][0]["fields"] = json!(["name"]);
    assert_ne!(
        action.definition_revision,
        compile(changed, &valid).unwrap().definition_revision
    );
    let mut changed = project();
    changed["recordTypes"]["person"]["fields"][0]["pattern"] = json!("^.+$");
    assert_ne!(
        action.definition_revision,
        compile(changed, &valid).unwrap().definition_revision
    );
}

#[test]
fn handler_compiler_diagnostics_name_the_authored_handler_boundary() {
    let script = result(r#"#{effects:[#{id:"person",set:#{name:"Mina"}}]}"#);
    let assert_diagnostic = |source, code, path| {
        let failure = compile(source, &script).unwrap_err();
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| { diagnostic.code == code && diagnostic.path == path }),
            "expected {code} at {path}: {:?}",
            failure.diagnostics()
        );
    };

    let mut source = project();
    source["recordTypes"]["person"]["fields"][0]["classification"] = json!("public");
    assert_diagnostic(
        source,
        "breg.action.handler-classification-ceiling",
        "actions[id=register-person].plan.writes[slot=person].fields[field=name]",
    );

    let mut source = project();
    source["actions"]["register-person"]["plan"]["refusals"] = json!([
        {"code":"blank-name","label":"A name is required."},
        {"code":"blank-name","label":"A second label cannot redefine the same code."},
    ]);
    assert_diagnostic(
        source,
        "breg.action.handler-refusal-invalid",
        "actions[id=register-person].plan.refusals",
    );

    let mut source = project();
    source["actions"]["register-person"]["plan"]["effects"] = json!([{"id":"fixed","target":{"recordType":"person"},"operation":"create","set":{"name":{"fromInput":"given-name"}}}]);
    assert_diagnostic(
        source,
        "config.unknown-key",
        "project.actions.register-person.plan.effects",
    );

    let mut source = project();
    source["actions"]["register-person"]["plan"]["writes"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"overlap","target":{"fromInput":"person"},"operation":"patch","fields":["name"],
        }));
    assert_diagnostic(
        source,
        "breg.action.effect-overlapping-write",
        "actions[id=register-person].plan.writes[slot=overlap].fields[field=name]",
    );

    let mut source = project();
    source["actions"]["register-person"]["inputs"][2]["required"] = json!(false);
    assert_diagnostic(
        source,
        "breg.action.handler-reference-required",
        "actions[register-person].inputs[person]",
    );

    let mut source = project();
    source["actions"]["register-person"]["plan"]["writes"] = Value::Array((0..17).map(|index| json!({
        "id":format!("slot-{index}"),"target":{"recordType":"person"},"operation":"create","fields":["name"],
    })).collect());
    assert_diagnostic(
        source,
        "breg.action.handler-slots-bound",
        "actions[id=register-person].plan.writes",
    );

    let mut source = project();
    for index in 0..128 {
        let field = format!("flag-{index}");
        source["recordTypes"]["person"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id":field,"type":"boolean","classification":"restricted",
            }));
        source["actions"]["register-person"]["plan"]["writes"][0]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!(field));
    }
    assert_diagnostic(
        source,
        "breg.action.bounds-field-mutations",
        "actions[register-person].plan.writes",
    );

    let mut source = project();
    source["recordTypes"]["person"]["fields"][0]["maximumLength"] = json!(1_000_000);
    assert_diagnostic(
        source,
        "breg.action.bounds-snapshot-bytes",
        "actions[register-person].plan.writes",
    );
}

#[test]
fn directly_constructed_refusal_labels_follow_display_text_rules() {
    let script = result(r#"#{effects:[#{id:"person",set:#{name:"Mina"}}]}"#);
    let mut source = parse_project_json(&serde_json::to_vec(&project()).unwrap()).unwrap();

    for label in ["unsafe\u{202e}text", "unsafe\u{fdd0}text"] {
        let ActionPlanSource::Function { refusals, .. } = &mut source.actions[0].plan else {
            panic!("the fixture uses a function plan")
        };
        refusals[0].label = label.to_owned();
        let failure = compile_project_with_assets(
            &source,
            &[],
            &[ModuleAssetSource {
                module: None,
                path: "handlers/register.rhai".into(),
                bytes: script.as_bytes().to_vec(),
            }],
            CompileProfile::Authoring,
        )
        .unwrap_err();
        assert!(failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.action.handler-refusal-invalid"
                && diagnostic.path == "actions[id=register-person].plan.refusals"
        }));
    }

    let ActionPlanSource::Function { refusals, .. } = &mut source.actions[0].plan else {
        panic!("the fixture uses a function plan")
    };
    let accepted = "الاسم مطلوب\u{200f}.";
    refusals[0].label = accepted.to_owned();
    let compiled = compile_project_with_assets(
        &source,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "handlers/register.rhai".into(),
            bytes: script.as_bytes().to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .expect("a multilingual label with an allowed direction mark compiles");
    assert_eq!(
        compiled.actions().actions[0]
            .handler
            .as_ref()
            .unwrap()
            .refusals["blank-name"],
        accepted
    );
}

#[test]
fn handler_source_diagnostics_distinguish_assets_parse_positions_and_entrypoints() {
    let source = parse_project_json(&serde_json::to_vec(&project()).unwrap()).unwrap();
    for (script, code) in [
        (None, "breg.action.handler-source-missing"),
        (
            Some(&[b' '; registry_breg::rhai_planner::MAXIMUM_SOURCE_BYTES + 1][..]),
            "breg.action.handler-source-bound",
        ),
        (Some(&b"\xff"[..]), "breg.action.handler-source-encoding"),
        (
            Some(&b"fn handle(ctx) {\n let private_source_canary = ;\n}"[..]),
            "breg.action.handler-parse",
        ),
        (
            Some(&b"fn private_source_canary(ctx) { #{} }"[..]),
            "breg.action.handler-entrypoint",
        ),
    ] {
        let assets = script
            .map(|bytes| ModuleAssetSource {
                module: None,
                path: "handlers/register.rhai".into(),
                bytes: bytes.to_vec(),
            })
            .into_iter()
            .collect::<Vec<_>>();
        let failure = compile_project_with_assets(&source, &[], &assets, CompileProfile::Authoring)
            .unwrap_err();
        assert!(failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.compile.later-checks-skipped"
                && diagnostic.message.contains("Action compilation")
        }));
        let diagnostics = failure
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == code)
            .collect::<Vec<_>>();
        assert_eq!(diagnostics.len(), 1, "{code}: {:?}", failure.diagnostics());
        assert_eq!(
            diagnostics[0].path,
            if code == "breg.action.handler-entrypoint" {
                "actionPlans[id=register-person-plan].entrypoint"
            } else {
                "actionPlans[id=register-person-plan].source"
            }
        );
        assert!(!diagnostics[0].message.contains("private_source_canary"));
        if code == "breg.action.handler-parse" {
            assert!(diagnostics[0].message.contains("line 2, column "));
        }
        if code == "breg.action.handler-source-missing" {
            assert!(diagnostics[0].message.contains("handlers/register.rhai"));
        }
    }
}

#[test]
fn handler_bounds_execution_inputs_and_decoded_results() {
    assert_eq!(
        evaluate("fn handle(ctx) { loop {} }").unwrap_err(),
        ActionHandlerError::Resource
    );
    assert!(compile_source("import \"private\"; fn handle(ctx) { #{} }").is_err());
    assert!(compile_source("fn handle(ctx) { eval(\"1\"); }").is_err());
    let valid = result(r#"#{effects:[#{id:"person",set:#{name:"Mina"}}]}"#);
    let action = compile(project(), &valid).unwrap();
    assert_eq!(
        evaluate_action(&action, inputs().as_object().unwrap(), Instant::now()).unwrap_err(),
        ActionHandlerError::Deadline
    );
    for input in [
        json!({}),
        json!({"givenName":"Mina"}),
        json!({"given-name":12}),
        json!({"given-name":null}),
        json!({"given-name":"Mina","extra":true}),
    ] {
        assert!(evaluate_action(
            &action,
            input.as_object().unwrap(),
            Instant::now() + Duration::from_secs(5)
        )
        .is_err());
    }
    let mut action = action;
    action.maximum_snapshot_bytes = 100;
    assert_eq!(
        evaluate_action(
            &action,
            inputs().as_object().unwrap(),
            Instant::now() + Duration::from_secs(5)
        )
        .unwrap_err(),
        ActionHandlerError::Resource
    );
    assert!(evaluate("fn handle(ctx) { let a = []; for n in 0..65 { a = [a]; } a }").is_err());
}

#[cfg(all(feature = "tooling", feature = "runtime"))]
#[test]
fn handler_package_captures_exact_project_and_module_script_origins() {
    use registry_breg::package::{
        inspect_package_integrity, prepare_package_with_project_assets, PackageBuildRequest,
        PackageMigrationPlanInput, PackageModuleSource, PackageSourceFile,
    };
    let script = result(r#"#{effects:[#{id:"person",set:#{name:"Mina"}}]}"#);
    let asset = PackageSourceFile {
        path: "handlers/register.rhai".into(),
        bytes: script.as_bytes().to_vec(),
    };
    let mut source = project();
    source["package"] = json!({"sourceRevision":"compiler-source-revision"});
    let request = PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "compiler-source-revision".into(),
        schema_fingerprint: format!("sha256:{}", "2".repeat(64)),
        project: PackageSourceFile {
            path: "source/registry.yaml".into(),
            bytes: serde_json::to_vec(&source).unwrap(),
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".into(),
            bytes: b"apiVersion: id.registrystack.org/formats/breg/journeys/v1\nkind: BRegJourneys\njourneys: []\n"
                .to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    };
    let package =
        prepare_package_with_project_assets(request.clone(), vec![asset.clone()]).unwrap();
    assert_eq!(
        package.package_digest().unwrap(),
        prepare_package_with_project_assets(request.clone(), vec![asset.clone()])
            .unwrap()
            .package_digest()
            .unwrap()
    );
    assert!(prepare_package_with_project_assets(request.clone(), vec![]).is_err());
    let mut revised_asset = asset.clone();
    revised_asset
        .bytes
        .extend_from_slice(b"\n// revised governed source");
    assert_ne!(
        package.package_digest().unwrap(),
        prepare_package_with_project_assets(request.clone(), vec![revised_asset])
            .unwrap()
            .package_digest()
            .unwrap()
    );
    let directory = tempfile::tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let published = directory.path().join("project");
    package.publish_to_directory(&published).unwrap();
    inspect_package_integrity(&published).unwrap();
    std::fs::write(
        published.join("source/project/handlers/register.rhai"),
        b"fn handle(ctx) { throw 1; }",
    )
    .unwrap();
    assert!(inspect_package_integrity(&published).is_err());

    let action = source["actions"].take();
    source.as_object_mut().unwrap().remove("actions");
    let functions = source["actionPlans"].take();
    source.as_object_mut().unwrap().remove("actionPlans");
    let module_value = json!({"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule", "id":"actions","version":"1","actions":action,"actionPlans":functions});
    let module =
        registry_breg::contract::parse_module_json(&serde_json::to_vec(&module_value).unwrap())
            .unwrap();
    let compiler_asset = ModuleAssetSource {
        module: Some("actions".into()),
        path: asset.path.clone(),
        bytes: asset.bytes.clone(),
    };
    source["modules"] = json!({"actions": {"version":"1","digest":registry_breg::compiler::module_digest_with_assets(&module, &[compiler_asset])}});
    let mut module_request = request;
    module_request.project.bytes = serde_json::to_vec(&source).unwrap();
    module_request.modules = vec![PackageModuleSource {
        id: "actions".into(),
        path: "source/modules/actions/module.yaml".into(),
        bytes: serde_json::to_vec(&module_value).unwrap(),
        assets: vec![asset.clone()],
    }];
    let package = prepare_package_with_project_assets(module_request.clone(), vec![]).unwrap();
    let published = directory.path().join("module");
    package.publish_to_directory(&published).unwrap();
    inspect_package_integrity(&published).unwrap();
    module_request.modules[0].assets.clear();
    assert!(prepare_package_with_project_assets(module_request, vec![asset]).is_err());
}

#[test]
fn fixed_action_fingerprints_omit_handler_and_bind_native_patterns() {
    let mut source = project();
    source["actions"]["register-person"]["plan"] = json!({"type":"fixed","effects":[]});
    source.as_object_mut().unwrap().remove("actionPlans");
    source["actions"]["register-person"]["inputs"][0]["maximumLength"] = json!(160);
    source["actions"]["register-person"]["plan"]["effects"] = json!([{"id":"person","target":{"recordType":"person"},"operation":"create","set":{"name":{"fromInput":"given-name"}}}]);
    source["accessProfiles"]["registrar"]["permissions"]["actions"][0]["results"] =
        json!(["person"]);
    let compile = |source: &Value| {
        let project = parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
        registry_breg::compiler::compile_project(&project, &[], CompileProfile::Authoring)
            .unwrap()
            .actions()
            .actions[0]
            .clone()
    };
    let before = compile(&source);
    assert!(serde_json::to_value(&before)
        .unwrap()
        .get("handler")
        .is_none());
    assert_eq!(
        before.definition_revision,
        compile(&source).definition_revision
    );
    source["recordTypes"]["person"]["fields"][0]["pattern"] = json!("^.+$");
    assert_ne!(
        before.definition_revision,
        compile(&source).definition_revision
    );
}

#[test]
fn handler_rejects_reference_to_a_create_of_an_incompatible_entity() {
    let mut source = project();
    let mut second = source["recordTypes"]["person"].clone();
    second["route"] = json!("organizations");
    source["recordTypes"]["organization"] = second;
    source["actions"]["register-person"]["plan"]["writes"][1]["target"]["recordType"] =
        json!("organization");
    source["accessProfiles"]["registrar"]["permissions"]["actions"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"recordType":"organization","rowBoundaries":"unrestricted"}));
    let script = result(
        r#"#{effects:[#{id:"person",set:#{name:"Mina",friend:#{fromEffect:"friend"}}},#{id:"friend",set:#{name:"Company"}}]}"#,
    );
    let action = compile(source, &script).unwrap();
    assert_eq!(
        evaluate_action(
            &action,
            inputs().as_object().unwrap(),
            Instant::now() + Duration::from_secs(5)
        )
        .unwrap_err(),
        ActionHandlerError::Ceiling
    );
}

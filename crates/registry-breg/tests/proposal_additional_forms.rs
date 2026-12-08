// SPDX-License-Identifier: Apache-2.0
#[path = "support/proposal_hooks_model.rs"]
#[allow(dead_code)]
mod model;

use registry_breg::{
    compiler::{compile_project, CompileProfile},
    contract::parse_project_json,
    diagnostics::CompileFailure,
    immediate_actions::migration_review_revision,
    model::CompiledRegistry,
};
use serde_json::{json, Value};

const PROPOSAL: &str = "/actions/correct-name/execution/proposal";

fn reviewed_action() -> Value {
    let mut source = model::source(json!([]));
    source["reviewAuthorities"] =
        json!({"local-review":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    source.pointer_mut(PROPOSAL).unwrap()["review"] = json!({
        "type":"required", "authority":"local-review", "source":"proposal-test",
        "policy":{"id":"name-correction"}
    });
    source
}

fn form() -> Value {
    json!({"inputs":[
        {"id":"explanation","type":"string","maximumLength":240,
            "required":true,"classification":"restricted"},
        {"id":"confirmed","type":"boolean","classification":"restricted"}
    ]})
}

fn compile(source: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap())?;
    compile_project(&project, &[], CompileProfile::Authoring)
}

#[test]
fn additional_forms_compile_as_separate_review_metadata() {
    let mut source = reviewed_action();
    let ordinary = compile(&source).unwrap();
    source.pointer_mut(PROPOSAL).unwrap()["additionalForms"] = json!({"clarification":form()});
    let with_form = compile(&source).unwrap();
    let before = &ordinary.actions().actions[0];
    let after = &with_form.actions().actions[0];
    let before_execution = serde_json::to_value(&before.execution).unwrap();
    let execution = serde_json::to_value(&after.execution).unwrap();
    let fields = &execution["proposal"]["additionalForms"]["clarification"]["inputs"];
    assert_eq!(fields[0]["id"], "explanation");
    assert_eq!(fields[0]["required"], true);
    assert_eq!(fields[0]["classification"], "restricted");
    assert_eq!(fields[1]["id"], "confirmed");
    assert!(before_execution["proposal"]
        .get("additionalForms")
        .is_none());
    assert_eq!(after.inputs, before.inputs);
    assert_eq!(after.effects, before.effects);
    assert_eq!(after.definition_revision, before.definition_revision);
    assert_eq!(
        migration_review_revision(after),
        migration_review_revision(before)
    );
    assert_eq!(
        execution["proposal"]["permissions"],
        before_execution["proposal"]["permissions"]
    );
    assert_eq!(with_form.actions().routes, ordinary.actions().routes);
    assert_ne!(with_form.revision(), ordinary.revision());
}

#[test]
fn additional_forms_refuse_nonreviewed_actions_and_invalid_inputs() {
    let mut source = reviewed_action();
    source.pointer_mut(PROPOSAL).unwrap()["additionalForms"] = json!({"clarification":form()});
    let mut no_review = source.clone();
    no_review.pointer_mut(PROPOSAL).unwrap()["review"] = json!({"type":"none"});
    let mut empty = source.clone();
    empty.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"] = json!([]);
    let mut duplicate = source.clone();
    duplicate.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"][1]
        ["id"] = json!("explanation");
    let mut reference = source.clone();
    reference.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"][1] =
        json!({"id":"linked","type":"reference","target":"target","classification":"restricted"});
    let mut pattern = source.clone();
    pattern.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"][0]
        ["pattern"] = json!("^yes$");
    let mut vocabulary = source.clone();
    vocabulary.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"][1] = json!({"id":"category","type":"vocabulary-code","vocabulary":"categories","values":["a"],"classification":"restricted"});
    let mut invalid_option = source.clone();
    invalid_option.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"]
        [1]["values"] = json!([]);
    let mut lookalike = source.clone();
    lookalike.pointer_mut(PROPOSAL).unwrap()["additionalForms"] =
        json!({"extra-details":form(), "extra_details":form()});
    let mut too_many = source.clone();
    for index in 0..8 {
        too_many.pointer_mut(PROPOSAL).unwrap()["additionalForms"][format!("form-{index}")] =
            form();
    }
    let mut too_many_inputs = source.clone();
    too_many_inputs.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"] =
        json!((0..17).map(|index| json!({"id":format!("input-{index}"),"type":"boolean","classification":"restricted"})).collect::<Vec<_>>());
    for (invalid, code) in [
        (no_review, "breg.additional-form.review-required"),
        (empty, "breg.additional-form.input-count"),
        (duplicate, "breg.action.input-id-duplicate"),
        (reference, "breg.additional-form.input-type"),
        (pattern, "breg.additional-form.input-pattern"),
        (vocabulary, "breg.additional-form.input-type"),
        (invalid_option, "config.invalid-value"),
        (lookalike, "breg.additional-form.id-collision"),
        (too_many, "breg.additional-form.count"),
        (too_many_inputs, "breg.additional-form.input-count"),
    ] {
        let failure = compile(&invalid).unwrap_err();
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "{failure:?}"
        );
    }
}

/// Form values reach only a person reading for themselves. A profile whose
/// callers can never be that person, an agent, a service or a task-granted
/// profile, may not hold a review-context field that shows a form.
#[test]
fn an_additional_form_context_field_is_refused_to_profiles_no_person_reads_through() {
    let mut source = reviewed_action();
    let proposal = source.pointer_mut(PROPOSAL).unwrap();
    proposal["additionalForms"] = json!({"clarification":form()});
    proposal["reviewContext"] = json!({"id":"form-context","fields":{
        "value":{"type":"input","input":"value"},
        "clarification":{"type":"additional-form","form":"clarification"}}});
    let reviewer = |fields: Value| {
        json!({"principalClaim":"sub","requiredScopes":["proposal:review"],"permissions":{"proposals":[
            {"action":"correct-name","operations":["get-review-context"],"readableContextFields":fields,
                "targets":[{"recordType":"target","rowBoundaries":"unrestricted"}]}]}})
    };
    let mut human = source.clone();
    let mut person = reviewer(json!(["value", "clarification"]));
    person["actorKind"] = json!("human");
    human["accessProfiles"]["reviewer"] = person;
    compile(&human).expect("a human reviewer may read the form field");
    let mut unbound = source.clone();
    unbound["accessProfiles"]["reviewer"] = reviewer(json!(["value", "clarification"]));
    compile(&unbound).expect("a profile written for any kind may serve a person");

    for (kind, task) in [("agent", false), ("service", false), ("agent", true)] {
        let mut invalid = source.clone();
        let mut profile = reviewer(json!(["value", "clarification"]));
        profile["actorKind"] = json!(kind);
        profile["requesterClients"] = json!(["agent-client"]);
        if task {
            profile["requiredPurposes"] = json!(["registry-administration"]);
            profile["taskGrant"] = json!({"sourceIssuer":"https://casework.example"});
        }
        invalid["accessProfiles"]["reviewer"] = profile.clone();
        let failure = compile(&invalid).unwrap_err();
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "breg.additional-form.context-reader-invalid"),
            "{kind} task={task}: {failure:?}"
        );
        // The same profile without the form field compiles.
        profile["permissions"]["proposals"][0]["readableContextFields"] = json!(["value"]);
        let mut valid = source.clone();
        valid["accessProfiles"]["reviewer"] = profile;
        compile(&valid).unwrap_or_else(|failure| panic!("{kind} task={task}: {failure:?}"));
    }
}

#[cfg(feature = "schema")]
#[test]
fn author_inspection_exposes_a_closed_form_contract_with_its_own_digest() {
    let mut source = reviewed_action();
    source.pointer_mut(PROPOSAL).unwrap()["additionalForms"] = json!({"clarification":form()});
    let compiled = compile(&source).unwrap();
    let action = &compiled.actions().actions[0];
    let inspected = registry_breg::artifacts::inspect_action(action);
    let contract = &inspected["additionalFormContracts"]["clarification"];
    let digest = contract["digest"].as_str().unwrap();
    registry_review_protocol::ContentDigest::parse(digest).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&contract["schema"])
        .unwrap();
    assert!(validator.is_valid(&json!({"explanation":"Details", "confirmed":true})));
    for rejected in [
        json!({}),
        json!({"confirmed":true}),
        json!({"explanation":"Details", "confirmed":null}),
        json!({"explanation":"Details", "value":"not a form field"}),
        json!({"explanation":"x".repeat(241)}),
    ] {
        assert!(!validator.is_valid(&rejected));
    }

    let mut presented = source.clone();
    let inputs = presented.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]
        ["inputs"]
        .as_array_mut()
        .unwrap();
    inputs[0]["label"] = json!("Explain what changed");
    inputs.swap(0, 1);
    let presented = compile(&presented).unwrap();
    assert_eq!(
        presented.actions().actions[0].definition_revision,
        action.definition_revision
    );
    let presented = registry_breg::artifacts::inspect_action(&presented.actions().actions[0]);
    assert_eq!(
        presented["additionalFormContracts"]["clarification"]["digest"],
        digest
    );
    let field = presented
        .pointer("/execution/proposal/additionalForms/clarification/inputs")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .find(|field| field["id"] == "explanation")
        .unwrap();
    assert_eq!(field["label"], "Explain what changed");
    assert!(field.get("display").is_none());

    source.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"][0]
        ["classification"] = json!("internal");
    let reclassified = compile(&source).unwrap();
    let after = &reclassified.actions().actions[0];
    let reclassified = registry_breg::artifacts::inspect_action(after);
    assert_ne!(
        reclassified["additionalFormContracts"]["clarification"]["digest"],
        digest
    );
    assert_eq!(after.definition_revision, action.definition_revision);
}

#[cfg(feature = "schema")]
#[test]
fn generated_authoring_schema_checks_the_form_shape() {
    let schemas = registry_breg::schema::documents().unwrap();
    let schema: Value = serde_json::from_str(&schemas["registry-project.schema.json"]).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let mut source = reviewed_action();
    source.pointer_mut(PROPOSAL).unwrap()["additionalForms"] = json!({"clarification":form()});
    if let Err(errors) = validator.validate(&source) {
        panic!(
            "the reviewed form must match its schema: {:?}",
            errors.collect::<Vec<_>>()
        );
    }
    let mut over_limit = source.clone();
    for index in 0..8 {
        over_limit.pointer_mut(PROPOSAL).unwrap()["additionalForms"][format!("form-{index}")] =
            form();
    }
    assert!(!validator.is_valid(&over_limit));
    let inputs = &mut over_limit.pointer_mut(PROPOSAL).unwrap()["additionalForms"];
    *inputs = json!({"clarification":{"inputs": []}});
    assert!(!validator.is_valid(&over_limit));
    for input in [
        json!({"id":"missing-bound","type":"string","classification":"restricted"}),
        json!({"id":"linked","type":"reference","target":"target","classification":"restricted"}),
        json!({"id":"invalid-ref","typeRef":"name-type","classification":"restricted"}),
        json!({"id":"category","type":"vocabulary-code","vocabulary":"categories","values":["a"],"classification":"restricted"}),
        json!({"id":"confirmed","type":"boolean","classification":"restricted","values":[]}),
        json!({"id":"pattern","type":"string","maximumLength":64,"classification":"restricted","pattern":"^yes$"}),
    ] {
        source.pointer_mut(PROPOSAL).unwrap()["additionalForms"]["clarification"]["inputs"] =
            json!([input]);
        assert!(!validator.is_valid(&source));
    }
}

#[test]
fn additional_form_entry_count_defaults_to_eight_and_accepts_both_boundaries() {
    for (authored, expected) in [(None, 8), (Some(1), 1), (Some(32), 32)] {
        let mut source = reviewed_action();
        let mut declaration = form();
        if let Some(count) = authored {
            declaration["maximumCount"] = json!(count);
        }
        source.pointer_mut(PROPOSAL).unwrap()["additionalForms"] =
            json!({"clarification":declaration});
        let compiled = compile(&source).expect("a bounded entry count must compile");
        let execution = serde_json::to_value(&compiled.actions().actions[0].execution).unwrap();
        assert_eq!(
            execution["proposal"]["additionalForms"]["clarification"]["maximumCount"],
            expected
        );
    }
}

#[cfg(feature = "schema")]
#[test]
fn additional_form_entry_count_is_bounded_in_the_authoring_schema() {
    let schemas = registry_breg::schema::documents().unwrap();
    let schema: Value = serde_json::from_str(&schemas["registry-project.schema.json"]).unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    for (count, valid) in [(1, true), (32, true), (0, false), (33, false)] {
        let mut source = reviewed_action();
        let mut declaration = form();
        declaration["maximumCount"] = json!(count);
        source.pointer_mut(PROPOSAL).unwrap()["additionalForms"] =
            json!({"clarification":declaration});
        assert_eq!(validator.is_valid(&source), valid, "maximumCount {count}");
        assert_eq!(compile(&source).is_ok(), valid, "maximumCount {count}");
    }
}

#[test]
fn additional_form_grants_require_a_declared_form_and_the_matching_operation() {
    for (key, operation, name, valid) in [
        ("readableForms", "get", "clarification", true),
        ("writableForms", "add", "clarification", true),
        ("readableForms", "get", "unknown", false),
        ("writableForms", "add", "unknown", false),
        ("readableForms", "add", "clarification", false),
        ("writableForms", "get", "clarification", false),
    ] {
        let mut source = reviewed_action();
        source.pointer_mut(PROPOSAL).unwrap()["additionalForms"] = json!({"clarification":form()});
        let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
        grant["operations"] = json!([operation]);
        grant.as_object_mut().unwrap().remove("readableAttachments");
        grant.as_object_mut().unwrap().remove("writableAttachments");
        grant.as_object_mut().unwrap().remove("readableInputs");
        grant[key] = json!([name]);
        if valid {
            compile(&source).expect("a declared form with its matching operation must compile");
        } else {
            assert_diagnostic(&source, "breg.additional-form.grant-invalid");
        }
    }
}

#[test]
fn additional_form_context_fields_must_name_a_declared_form() {
    let mut source = reviewed_action();
    let proposal = source.pointer_mut(PROPOSAL).unwrap();
    proposal["additionalForms"] = json!({"clarification":form()});
    proposal["reviewContext"]["fields"]["clarification"] =
        json!({"type":"additional-form","form":"clarification"});
    compile(&source).expect("a context field may disclose a declared form");
    source.pointer_mut(PROPOSAL).unwrap()["reviewContext"]["fields"]["clarification"]["form"] =
        json!("unknown");
    assert_diagnostic(&source, "breg.additional-form.context-unknown");
}

fn assert_diagnostic(source: &Value, code: &str) {
    let failure = compile(source).unwrap_err();
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == code),
        "expected {code}: {failure:?}"
    );
}

#[test]
fn add_form_openapi_binds_the_input_shape_and_publishes_exact_refusals() {
    let mut source = reviewed_action();
    source.pointer_mut(PROPOSAL).unwrap()["additionalForms"] = json!({"clarification":form()});
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("add"));
    grant["writableForms"] = json!(["clarification"]);
    let registry = compile(&source).unwrap();
    let api: Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    let operation = &api["paths"]["/v1/proposals/{proposal_id}/additional-forms/{form_id}"]["post"];
    assert_eq!(operation["operationId"], "proposals.add-form");
    let schema = &operation["requestBody"]["content"]["application/json"]["schema"];
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(schema)
        .unwrap();
    assert!(validator.is_valid(&json!({"input":{"explanation":"Details","confirmed":true}})));
    assert!(!validator.is_valid(&json!({"input":{"explanation":25}})));
    for (status, code) in [
        ("404", "proposal.form-undeclared"),
        ("409", "proposal.form-limit-reached"),
    ] {
        assert_eq!(
            operation["responses"][status]["content"]["application/problem+json"]["examples"][code]
                ["value"]["code"],
            code,
        );
    }
    assert!(operation
        .pointer("/responses/200/content/application~1json/schema/properties/additionalForms")
        .is_some());
}

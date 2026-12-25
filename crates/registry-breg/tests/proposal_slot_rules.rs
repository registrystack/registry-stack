// SPDX-License-Identifier: Apache-2.0

//! Compile-time validation, revisioning, and the served submission schema of
//! conditional Proposal attachment slots and their document types.

use std::collections::BTreeSet;

use registry_breg::artifacts::{
    action_submission_schema, inspect_action, inspect_registered_action, inspect_registry,
};
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::diagnostics::{CompileFailure, DiagnosticSeverity};
use registry_breg::CompiledRegistry;
use serde_json::{json, Value};

const SLOTS: &str = "/actions/apply-licence/execution/proposal/attachments";

/// A licence application whose documents depend on an answer and on which
/// proof of identity the applicant sends.
fn licence_project() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/examples/conditional-documents/registry.yaml"
        ))
        .expect("the example is valid YAML")
        .expect("the example is nonempty")
        .to_json_value()
}

fn compile(value: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let bytes = serde_json::to_vec(value).expect("fixture serializes");
    compile_project(
        &parse_project_json(&bytes).expect("fixture parses"),
        &[],
        CompileProfile::Authoring,
    )
}

fn codes(value: &Value) -> BTreeSet<(String, String)> {
    compile(value)
        .expect_err("the project is refused")
        .diagnostics()
        .iter()
        .filter(|item| item.severity == DiagnosticSeverity::Error)
        .map(|item| (item.code.clone(), item.path.clone()))
        .collect()
}

fn slot<'a>(project: &'a mut Value, id: &str) -> &'a mut Value {
    project
        .pointer_mut(SLOTS)
        .and_then(Value::as_array_mut)
        .expect("slots")
        .iter_mut()
        .find(|slot| slot["id"] == id)
        .expect("declared slot")
}

fn revision(value: &Value) -> String {
    compile(value).expect("fixture compiles").actions().actions[0]
        .definition_revision
        .clone()
}

#[test]
fn a_slot_condition_may_name_an_input_or_another_slot() {
    compile(&licence_project()).expect("the example compiles");
}

#[test]
fn an_omitted_required_member_means_the_slot_is_optional() {
    let registry = compile(&licence_project()).unwrap();
    let inspected = inspect_action(&registry.actions().actions[0]);
    let slots = &inspected["execution"]["proposal"]["attachments"];
    assert_eq!(slots["birth-certificate"]["required"], false);
    assert_eq!(slots["proof-of-identity"]["required"], true);
}

#[test]
fn slot_condition_mistakes_are_refused_with_the_field_rule_codes() {
    let base = "actions[id=apply-licence].execution.proposal.attachments";
    for (id, member, rule, code, path) in [
        (
            "proof-of-identity",
            "requiredWhen",
            json!({"field":"nationality-status","equals":"foreign"}),
            "breg.field-rule.required-conflict",
            format!("{base}[id=proof-of-identity].requiredWhen"),
        ),
        (
            "birth-certificate",
            "requiredWhen",
            json!({"field":"birth-certificate","isNull":false}),
            "breg.field-rule.self-reference",
            format!("{base}[id=birth-certificate].requiredWhen"),
        ),
        (
            "residence-permit",
            "requiredWhen",
            json!({"field":"proof-of-identity","equals":"library-card"}),
            "predicate.literal-type",
            format!("{base}[id=residence-permit].requiredWhen.equals"),
        ),
        (
            "birth-certificate",
            "requiredWhen",
            json!({"field":"residence-permit","equals":"anything"}),
            "predicate.test-type",
            format!("{base}[id=birth-certificate].requiredWhen.equals"),
        ),
        (
            "birth-certificate",
            "allowedWhen",
            json!({"field":"no-such-subject","isNull":false}),
            "predicate.field-unknown",
            format!("{base}[id=birth-certificate].allowedWhen.field"),
        ),
    ] {
        let mut project = licence_project();
        slot(&mut project, id)[member] = rule;
        let found = codes(&project);
        assert!(
            found.contains(&(code.to_owned(), path.clone())),
            "{id}.{member}: expected {code} at {path}, found {found:?}"
        );
    }
}

#[test]
fn a_cycle_between_slots_is_refused() {
    let mut project = licence_project();
    slot(&mut project, "residence-permit")["requiredWhen"] =
        json!({"field":"birth-certificate","isNull":true});
    slot(&mut project, "birth-certificate")["requiredWhen"] =
        json!({"field":"residence-permit","isNull":true});
    assert!(codes(&project)
        .iter()
        .any(|(code, _)| code == "breg.field-rule.cycle"));
}

#[test]
fn an_input_condition_may_not_name_a_slot() {
    let mut project = licence_project();
    let input = project["actions"]["apply-licence"]["inputs"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|input| input["id"] == "permit-number")
        .unwrap();
    input["requiredWhen"] = json!({"field":"residence-permit","isNull":false});
    assert!(codes(&project)
        .iter()
        .any(|(code, _)| code == "predicate.field-unknown"));
}

#[test]
fn document_types_are_bounded_unique_and_labelled() {
    let entry = |id: usize| json!({"id":format!("type-{id}"),"label":"Type"});
    for (types, code) in [
        (json!([]), "breg.attachment.document-types-bounds-invalid"),
        (
            json!((0..17).map(entry).collect::<Vec<_>>()),
            "breg.attachment.document-types-bounds-invalid",
        ),
        (
            json!([entry(1), entry(1)]),
            "breg.attachment.document-type-duplicate",
        ),
        (
            json!([{"id":"passport","label":"Pass\u{202e}port"}]),
            "breg.display-text.invalid",
        ),
        (
            json!([{"id":"passport","label":""}]),
            "breg.display-text.invalid",
        ),
    ] {
        let mut project = licence_project();
        slot(&mut project, "residence-permit")["documentTypes"] = types.clone();
        assert!(
            codes(&project).iter().any(|(found, _)| found == code),
            "{types}: expected {code}, found {:?}",
            codes(&project)
        );
    }
}

#[test]
fn the_revision_follows_rules_and_type_ids_but_not_wording_or_type_order() {
    let base = revision(&licence_project());
    let changed = |edit: &dyn Fn(&mut Value)| {
        let mut project = licence_project();
        edit(&mut project);
        revision(&project)
    };
    assert_eq!(
        base,
        changed(&|project| {
            let identity = slot(project, "proof-of-identity");
            identity["label"] = json!("Identity document");
            identity["description"] = json!("Any clear copy.");
            identity["documentTypes"][0]["label"] = json!("Passport booklet");
        })
    );
    assert_eq!(
        base,
        changed(
            &|project| slot(project, "proof-of-identity")["documentTypes"]
                .as_array_mut()
                .unwrap()
                .reverse()
        )
    );
    let mut reordered = licence_project();
    slot(&mut reordered, "proof-of-identity")["documentTypes"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let review_revision = |project: &Value| {
        inspect_action(&compile(project).unwrap().actions().actions[0])["migrationReviewRevision"]
            .clone()
    };
    assert_eq!(
        review_revision(&licence_project()),
        review_revision(&reordered)
    );
    assert_ne!(
        base,
        changed(
            &|project| slot(project, "proof-of-identity")["documentTypes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"id":"refugee-card","label":"Refugee card"}))
        )
    );
    assert_ne!(
        base,
        changed(
            &|project| slot(project, "residence-permit")["requiredWhen"] =
                json!({"field":"nationality-status","equals":"national"})
        )
    );
    assert_ne!(
        base,
        changed(&|project| {
            slot(project, "residence-permit")
                .as_object_mut()
                .unwrap()
                .remove("allowedWhen");
        })
    );
}

#[test]
fn the_submission_schema_accepts_only_complete_submissions() {
    let registry = compile(&licence_project()).unwrap();
    let schema =
        action_submission_schema(&registry.actions().actions[0], registry.entities()).unwrap();
    assert!(
        schema.get("x-registry-serverChecked").is_none(),
        "every rule of the example is portable: {schema}"
    );
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let passport = json!({"documentType":"passport"});
    let national_id = json!({"documentType":"national-id"});
    let national =
        json!({"applicantName":"Ada","jurisdiction":"zone-a","nationalityStatus":"national"});
    let foreign = json!({"applicantName":"Ada","jurisdiction":"zone-a","nationalityStatus":"foreign","permitNumber":"P-1"});
    for (name, input, attachments, valid) in [
        (
            "complete national",
            &national,
            json!({"proof-of-identity":passport}),
            true,
        ),
        ("no identity", &national, json!({}), false),
        (
            "untyped identity",
            &national,
            json!({"proof-of-identity":{}}),
            false,
        ),
        (
            "unknown type",
            &national,
            json!({"proof-of-identity":{"documentType":"library-card"}}),
            false,
        ),
        (
            "national ID without birth certificate",
            &national,
            json!({"proof-of-identity":national_id}),
            false,
        ),
        (
            "national ID with birth certificate",
            &national,
            json!({"proof-of-identity":national_id,"birth-certificate":{}}),
            true,
        ),
        (
            "birth certificate beside a passport",
            &national,
            json!({"proof-of-identity":passport,"birth-certificate":{}}),
            false,
        ),
        (
            "foreign without permit",
            &foreign,
            json!({"proof-of-identity":passport}),
            false,
        ),
        (
            "foreign with permit",
            &foreign,
            json!({"proof-of-identity":passport,"residence-permit":{}}),
            true,
        ),
        (
            "national with permit",
            &national,
            json!({"proof-of-identity":passport,"residence-permit":{}}),
            false,
        ),
        (
            "foreign without the conditional input",
            &json!({"applicantName":"Ada","jurisdiction":"zone-a","nationalityStatus":"foreign"}),
            json!({"proof-of-identity":passport,"residence-permit":{}}),
            false,
        ),
        (
            "missing required input",
            &json!({"nationalityStatus":"national","jurisdiction":"zone-a"}),
            json!({"proof-of-identity":passport}),
            false,
        ),
    ] {
        assert_eq!(
            validator.is_valid(&json!({"input":input,"attachments":attachments})),
            valid,
            "{name}"
        );
    }
}

#[test]
fn a_rule_a_client_cannot_evaluate_is_listed_and_not_guessed() {
    let mut project = licence_project();
    project["project"]["timezone"] = json!("UTC");
    project["actions"]["apply-licence"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"permit-expiry","type":"date","classification":"internal"}));
    project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("permit-expiry"));
    slot(&mut project, "residence-permit")["requiredWhen"] =
        json!({"field":"permit-expiry","atMost":{"today":{}}});
    let registry = compile(&project).unwrap();
    let schema =
        action_submission_schema(&registry.actions().actions[0], registry.entities()).unwrap();
    assert_eq!(
        schema["x-registry-serverChecked"],
        json!(["residence-permit.required-when"])
    );

    // Submit and its link would have no date to compare with.
    project["project"]
        .as_object_mut()
        .unwrap()
        .remove("timezone");
    let refused = compile(&project).expect_err("a rule over today needs the registry's time zone");
    let error = &refused.diagnostics()[0];
    assert_eq!(error.code, "breg.timezone.required");
    assert!(
        error.message.contains("`residence-permit`"),
        "{}",
        error.message
    );
}

#[test]
fn metadata_and_inspection_describe_slots_and_rules() {
    let registry = compile(&licence_project()).unwrap();
    let action = &registry.actions().actions[0];
    let inspected = inspect_registered_action(&registry, action);
    assert_eq!(
        inspected["submissionSchema"],
        action_submission_schema(action, registry.entities()).unwrap()
    );
    assert!(inspected.get("inputSchema").is_none());
    let input = inspected["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|input| input["id"] == "permit-number")
        .unwrap();
    assert_eq!(
        input["requiredWhen"],
        json!({"field":"nationality-status","equals":"foreign"})
    );
    let record = &inspect_registry(&registry)["recordTypes"][0];
    assert_eq!(record["inputSchema"]["type"], "object");

    let metadata: Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get("generated/metadata/registry.json")
            .expect("metadata artifact")
            .bytes,
    )
    .unwrap();
    let served = &metadata["actions"][0];
    assert_eq!(served["submissionSchema"], inspected["submissionSchema"]);
    let identity = served["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|slot| slot["id"] == "proof-of-identity")
        .unwrap();
    assert_eq!(identity["label"], "Proof of identity");
    assert_eq!(identity["documentTypes"][1]["id"], "national-id");
}

#[test]
fn lookalike_type_ids_are_refused_and_equivalent_labels_warn() {
    let read = |project: &Value| {
        registry_breg::contract::read_project_yaml(
            "registry.json",
            &serde_json::to_vec(project).unwrap(),
        )
    };
    let warned = |project: &Value| {
        read(project)
            .unwrap()
            .document
            .warnings()
            .diagnostics()
            .iter()
            .filter(|item| item.code.starts_with("breg.attachment."))
            .map(|item| (item.code.clone(), item.path.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(warned(&licence_project()), []);

    let mut lookalike = licence_project();
    slot(&mut lookalike, "proof-of-identity")["documentTypes"] = json!([
        {"id":"national-id","label":"Card"},{"id":"national_id","label":"Paper"}]);
    let refused = read(&lookalike).expect_err("lookalike type ids are refused");
    assert!(refused.diagnostics().iter().any(|item| {
        item.code == "breg.attachment.document-type-lookalike"
            && item.path == format!("{SLOTS}/0/documentTypes/1/id")
    }));

    let mut types = licence_project();
    slot(&mut types, "proof-of-identity")["documentTypes"] = json!([
        {"id":"passport","label":"Café"},{"id":"national-id","label":"CAFÉ"}]);
    assert_eq!(
        warned(&types),
        [(
            "breg.attachment.document-type-duplicate-label".to_owned(),
            format!("{SLOTS}/0/documentTypes/1/label")
        )]
    );

    let mut slots = licence_project();
    for id in ["birth-certificate", "residence-permit"] {
        slot(&mut slots, id)["label"] = json!("Certificate");
    }
    assert_eq!(
        warned(&slots)
            .into_iter()
            .map(|(code, _)| code)
            .collect::<Vec<_>>(),
        ["breg.attachment.duplicate-label"]
    );
}

#[test]
fn an_upload_describes_the_document_type_header_only_where_a_slot_declares_types() {
    let registry = compile(&licence_project()).expect("the example compiles");
    let openapi: Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get("generated/openapi.json")
            .expect("the OpenAPI document is generated")
            .bytes,
    )
    .expect("the OpenAPI document parses");
    let header = |slot: &str| {
        openapi["paths"][format!("/v1/proposals/{{proposal_id}}/attachments/{slot}")]["patch"]
            ["parameters"]
            .as_array()
            .expect("the upload has parameters")
            .iter()
            .find(|parameter| parameter["name"] == "Registry-Document-Type")
            .cloned()
    };
    let typed = header("proof-of-identity").expect("a slot with types names the header");
    assert_eq!(typed["in"], "header");
    assert_eq!(typed["required"], true);
    assert_eq!(typed["schema"]["enum"], json!(["passport", "national-id"]));
    assert_eq!(header("birth-certificate"), None);
}

#[test]
fn a_slot_takes_no_empty_label_or_description() {
    for member in ["label", "description"] {
        let mut project = licence_project();
        slot(&mut project, "residence-permit")[member] = json!("");
        assert_eq!(
            codes(&project),
            BTreeSet::from([(
                "breg.display-text.invalid".to_owned(),
                format!(
                    "actions[id=apply-licence].execution.proposal.attachments[id=residence-permit].{member}"
                )
            )])
        );
    }
}

/// Two Actions share the upload of one slot name. Its header accepts what
/// either Action accepts, whichever comes first.
#[test]
fn a_shared_slot_name_accepts_the_document_types_of_each_action() {
    for ids in [
        ["apply-licence", "renew-licence"],
        ["apply-licence", "a-renewal"],
    ] {
        for (types, accepted, required) in [
            (
                json!([{"id":"driving-licence","label":"Driving licence"}]),
                BTreeSet::from(["passport", "national-id", "driving-licence"]),
                true,
            ),
            (
                Value::Null,
                BTreeSet::from(["passport", "national-id"]),
                false,
            ),
        ] {
            let mut project = licence_project();
            let mut second = project["actions"][ids[0]].clone();
            let slots = second["execution"]["proposal"]["attachments"]
                .as_array_mut()
                .unwrap();
            let identity = slots
                .iter_mut()
                .find(|slot| slot["id"] == "proof-of-identity")
                .unwrap();
            if types.is_null() {
                identity.as_object_mut().unwrap().remove("documentTypes");
            } else {
                identity["documentTypes"] = types.clone();
            }
            // The birth certificate depends on a type the second Action does not have.
            slots.retain(|slot| slot["id"] != "birth-certificate");
            project["actions"][ids[1]] = second;
            let grants = project["accessProfiles"]["clerk"]["permissions"]["proposals"]
                .as_array_mut()
                .unwrap();
            let mut grant = grants[0].clone();
            grant["action"] = json!(ids[1]);
            for member in ["readableAttachments", "writableAttachments"] {
                if let Some(granted) = grant[member].as_array_mut() {
                    granted.retain(|slot| slot != "birth-certificate");
                }
            }
            grants.push(grant);
            if let Some(actions) =
                project["accessProfiles"]["clerk"]["permissions"]["actions"].as_array_mut()
            {
                let mut action = actions[0].clone();
                action["action"] = json!(ids[1]);
                actions.push(action);
            }
            let registry = compile(&project)
                .unwrap_or_else(|failure| panic!("{ids:?}: {:?}", failure.diagnostics()));
            let openapi: Value = serde_json::from_slice(
                &registry
                    .artifacts()
                    .get("generated/openapi.json")
                    .unwrap()
                    .bytes,
            )
            .unwrap();
            let path =
                &openapi["paths"]["/v1/proposals/{proposal_id}/attachments/proof-of-identity"];
            let headers = path["patch"]["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|parameter| parameter["name"] == "Registry-Document-Type")
                .collect::<Vec<_>>();
            assert_eq!(headers.len(), 1, "{ids:?} {types}");
            assert_eq!(headers[0]["required"], required, "{ids:?} {types}");
            let stated = headers[0]["schema"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .map(|id| id.as_str().unwrap())
                .collect::<BTreeSet<_>>();
            assert_eq!(stated, accepted, "{ids:?} {types}");
            assert!(
                path["delete"]["responses"]["422"]["content"]["application/problem+json"]
                    ["examples"]
                    .get("attachment.document-type")
                    .is_some(),
                "a removal that states a type is refused with the same code"
            );
        }
    }
}

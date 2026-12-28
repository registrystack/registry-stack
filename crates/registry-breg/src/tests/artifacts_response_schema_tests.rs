// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use jsonschema::{Draft, JSONSchema};
use serde_json::{json, Value};

use crate::compiler::{compile_project, compile_project_with_assets, CompileProfile};
use crate::contract::{parse_project_json, ModuleAssetSource, Operation, ProposalOperation};
use crate::model::{CompiledRegistry, HttpMethod};

#[test]
fn unconditioned_action_schema_accepts_only_empty_optional_preconditions() {
    let registry = compiled_asset_result_action_registry();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-asset")
        .unwrap();
    assert!(crate::plan::condition_inputs(action).is_empty());
    let schema = inline_validator(&super::openapi_action_input_schema(action));
    assert_valid(&schema, &json!({"input":{"assetCode":"ASSET-1"}}));
    assert_valid(
        &schema,
        &json!({"input":{"assetCode":"ASSET-1"},"preconditions":{}}),
    );
    assert_invalid(
        &schema,
        &json!({"input":{"assetCode":"ASSET-1"},"preconditions":{"assetCode":{"ifMatch":"\"opaque\""}}}),
    );
    assert_invalid(
        &schema,
        &json!({"input":{"assetCode":"ASSET-1"},"preconditions":null}),
    );
}

#[test]
fn prospective_row_boundary_refusal_is_documented_only_where_it_can_apply() {
    for operation in [Operation::Create, Operation::Patch, Operation::Batch] {
        for may_refuse_write in [false, true] {
            let responses =
                super::problem_responses(operation, may_refuse_write, false, false, false, false);
            assert_eq!(
                responses["403"]
                    .iter()
                    .any(|example| example.code == "write.outside-boundary"),
                may_refuse_write,
            );
        }
    }
    assert!(
        !super::problem_responses(Operation::Create, true, false, false, false, false)
            .contains_key("412")
    );
    assert!(
        super::problem_responses(Operation::Batch, true, false, false, false, false)
            .contains_key("412")
    );
    assert!(
        super::problem_responses(Operation::Patch, false, false, false, false, false)
            .contains_key("412")
    );
    let example = super::problem_example(
        "403",
        "write.outside-boundary",
        "The write falls outside what the selected access profile may write: its row boundary or a disclosure condition.",
    );
    assert_eq!(example["title"], "Forbidden");
}

#[test]
fn only_a_governed_write_documents_the_proposal_refusal() {
    use crate::ingestion_artifacts::test_support::{compile_governed_entry_project, profile_spec};

    let documented = |governed: &[&str]| {
        let registry = compile_governed_entry_project(
            Some((4, 8192)),
            &[("label", true)],
            governed,
            [(
                "editor",
                profile_spec(
                    true,
                    &["create", "get", "list", "patch", "batch"],
                    &["label"],
                    &["label"],
                    false,
                ),
            )],
        );
        let openapi = generated_openapi(&registry);
        let validator = inline_validator(&openapi["components"]["schemas"]["Problem"]);
        let mut operations = Vec::new();
        for (path, methods) in openapi["paths"].as_object().unwrap() {
            for (method, operation) in methods.as_object().unwrap() {
                let example = &operation["responses"]["409"]["content"]["application/problem+json"]
                    ["examples"]["mutation.proposal-required"]["value"];
                if example.is_null() {
                    continue;
                }
                assert_valid(&validator, example);
                operations.push(format!("{method} {path}"));
            }
        }
        operations.sort_unstable();
        operations
    };

    assert!(documented(&[]).is_empty());
    let chunks = "post /v1/records/entries/ingestion-runs/{run_id}/chunks";
    assert_eq!(
        documented(&["patch"]),
        [
            "patch /v1/records/entries/{record_id}",
            chunks,
            "post /v1/records/entries:batch",
        ]
    );
    assert_eq!(
        documented(&["create"]),
        [
            "post /v1/records/entries",
            chunks,
            "post /v1/records/entries:batch",
        ]
    );
}

#[test]
fn the_problem_schema_carries_actions_with_the_proposal_refusal_alone() {
    let openapi = generated_openapi(&compiled_facility_registry());
    let validator = inline_validator(&openapi["components"]["schemas"]["Problem"]);
    let code = crate::problem::ProblemCode::MutationProposalRequired;
    let example = super::problem_example("409", code.code(), code.description());
    assert_valid(&validator, &example);

    let mut none_startable = example.clone();
    none_startable["actions"] = json!([]);
    assert_valid(&validator, &none_startable);

    let mut missing = example.clone();
    missing.as_object_mut().unwrap().remove("actions");
    assert_invalid(&validator, &missing);

    let mut other_status = example.clone();
    other_status["status"] = json!(400);
    assert_invalid(&validator, &other_status);

    let conflict = crate::problem::ProblemCode::MutationConflict;
    let mut other_code = super::problem_example("409", conflict.code(), conflict.description());
    assert_valid(&validator, &other_code);
    other_code["actions"] = json!(["action-a"]);
    assert_invalid(&validator, &other_code);
}

#[test]
fn generated_record_and_action_responses_document_access_profile_refusals() {
    let openapi = generated_openapi(&compiled_facility_registry());
    let validator = inline_validator(&openapi["components"]["schemas"]["Problem"]);
    for (path, method) in [
        ("/v1/records/facilities", "get"),
        ("/v1/actions/register-facility", "post"),
        ("/v1/actions/register-facility/availability", "post"),
    ] {
        let responses = &openapi["paths"][path][method]["responses"];
        for (status, code) in [
            ("400", "access-profile.ambiguous"),
            ("403", "profile.not-authorized"),
        ] {
            let body = &responses[status]["content"]["application/problem+json"]["examples"][code]
                ["value"];
            assert_eq!(body["code"], code, "{method} {path}");
            assert_valid(&validator, body);
        }
    }
}

#[test]
fn availability_response_admits_a_bounded_guard_label_beside_its_reason() {
    let registry = compiled_asset_result_action_registry();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-asset")
        .unwrap();
    let schema = inline_validator(&super::openapi_action_availability_response_schema(action));
    let unavailable = |members: Value| {
        let mut availability = json!({
            "available": false, "observedRevision": 3,
            "reason": "guard-not-satisfied",
            "checked": ["authority", "guards"],
            "notChecked": {}
        });
        for (key, value) in members.as_object().unwrap() {
            availability[key] = value.clone();
        }
        json!({"availability": availability})
    };
    assert_valid(&schema, &unavailable(json!({})));
    assert_valid(
        &schema,
        &unavailable(
            json!({"code": "not-submitted", "label": "Only a submitted application can be approved."}),
        ),
    );
    assert_invalid(&schema, &unavailable(json!({"label": ""})));
    assert_invalid(&schema, &unavailable(json!({"label": "a".repeat(257)})));
    assert_invalid(
        &schema,
        &json!({"availability": {"available": true, "observedRevision": 3, "checked": ["authority"], "notChecked": {}, "label": "Misplaced."}}),
    );
}

#[test]
fn write_outside_boundary_problem_is_exact_and_does_not_narrow_located_problems() {
    let schema = inline_validator(&super::problem_schema());
    let boundary = crate::problem::ProblemCode::WriteOutsideBoundary;
    let exact = json!({
        "type": boundary.type_uri(),
        "title": boundary.title(),
        "status": boundary.status(),
        "detail": boundary.description(),
        "code": boundary.code(),
        "traceId": "11111111111111111111111111111111"
    });
    assert_valid(&schema, &exact);
    let mut development = exact.clone();
    development["failedCheck"] = json!("row-boundary");
    assert_valid(&schema, &development);
    development["failedCheck"] = json!(false);
    assert_invalid(&schema, &development);

    for (member, value) in [
        ("fieldPath", json!("/data/jurisdiction")),
        ("refusalCode", json!("outside-boundary")),
        ("guardReason", json!("outside-boundary")),
        ("reasonCode", json!("disclosure-risk")),
        ("recordType", json!("contact")),
        ("fieldId", json!("jurisdiction")),
        ("constraintId", json!("row-boundary")),
        ("constraintKind", json!("vocabulary")),
        ("left", json!("jurisdiction")),
        ("right", json!("selected-jurisdiction")),
        ("field", json!("jurisdiction")),
        ("rule", json!("vocabulary")),
        (
            "constraint",
            json!({"recordType": "contact", "constraintId": "row-boundary", "field": "jurisdiction"}),
        ),
    ] {
        let mut extended = exact.clone();
        extended[member] = value;
        assert_invalid(&schema, &extended);
    }

    for (member, value) in [
        (
            "type",
            json!(crate::problem::ProblemCode::PreconditionFailed.type_uri()),
        ),
        ("title", json!("Precondition Failed")),
        ("status", json!(412)),
        ("detail", json!("The mutation precondition failed.")),
    ] {
        let mut altered = exact.clone();
        altered[member] = value;
        assert_invalid(&schema, &altered);
    }

    let query = crate::problem::ProblemCode::QueryInvalid;
    let located_query = json!({
        "type": query.type_uri(),
        "title": query.title(),
        "status": query.status(),
        "detail": query.description(),
        "code": query.code(),
        "traceId": "22222222222222222222222222222222",
        "fieldPath": "$filter"
    });
    assert_valid(&schema, &located_query);
}

#[test]
fn change_context_request_schema_rejects_present_empty_text() {
    let schema = JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(&super::change_context_request_schema())
        .expect("generated ChangeContext request schema compiles");
    assert!(schema
        .validate(&json!({"reasonText": "why", "sourceReferences": ["case-1"]}))
        .is_ok());
    assert!(schema.validate(&json!({"reasonText": ""})).is_err());
    assert!(schema.validate(&json!({"sourceReferences": [""]})).is_err());
}

#[test]
fn served_field_projection_keeps_response_data_strict_but_subsettable() {
    let registry = compiled_registry();
    let openapi = generated_openapi(&registry);
    let schema = response_validator(
        &openapi,
        route_path(&registry, "contact", Operation::Get),
        "get",
        "200",
    );
    let mut record = json!({"data":{"recordId":"00000000-0000-4000-8000-000000000001", "revisionId":"1", "domainData":{"name":"Example"}}, "meta":{"registryId":"local-directory", "datasetId":"directory", "recordTypeId":"contact"}});
    assert_valid(&schema, &record);
    record["data"]["domainData"]["undeclared"] = json!("refused");
    assert_invalid(&schema, &record);
    record["data"]["domainData"]
        .as_object_mut()
        .unwrap()
        .remove("undeclared");
    record["data"]["request"] = json!({"bregState":"submitted"});
    assert_invalid(&schema, &record);
}

#[test]
fn record_response_schema_uses_only_record_type_identifier_in_meta() {
    let registry = compiled_registry();
    let openapi = generated_openapi(&registry);
    let schema = response_validator(
        &openapi,
        route_path(&registry, "contact", Operation::Get),
        "get",
        "200",
    );
    let canonical = json!({
        "data": {
            "recordId": "00000000-0000-4000-8000-000000000001",
            "revisionId": "1",
            "domainData": {"name": "Example"}
        },
        "meta": {
            "registryId": "local-directory",
            "datasetId": "directory",
            "recordTypeId": "contact"
        }
    });
    assert_valid(&schema, &canonical);

    let retired: Value = serde_json::from_str(include_str!(
        "../../../../products/registry-record/fixtures/negative/retired-record-type-member.json"
    ))
    .expect("retired fixture parses");
    assert_invalid(&schema, &retired);
}

#[test]
fn immediate_action_response_schema_filters_results_by_selected_profile() {
    let registry = compiled_action_registry();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-household-contact")
        .expect("compiled action exists");
    let selected = BTreeSet::from(["household".to_owned()]);
    let schema = inline_validator(&super::openapi_action_response_schema(
        action,
        registry.entities(),
        Some(&selected),
    ));

    assert_valid(
        &schema,
        &json!({
            "action": "register-household-contact",
            "applicationId": "00000000-0000-4000-8000-000000000200",
            "results": {
                "household": {
                    "recordType": "household",
                    "recordId": "00000000-0000-4000-8000-000000000100",
                    "revision": 13
                }
            }
        }),
    );
    assert_invalid(
        &schema,
        &json!({
            "action": "register-household-contact",
            "applicationId": "00000000-0000-4000-8000-000000000200",
            "results": {
                "person": {
                    "recordType": "person",
                    "recordId": "00000000-0000-4000-8000-000000000201",
                    "revision": 1
                }
            }
        }),
    );
}

#[test]
fn immediate_action_all_profile_response_schema_preserves_grant_result_shapes() {
    let registry = compiled_action_registry();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-household-contact")
        .expect("compiled action exists");
    let schema_value = super::openapi_action_response_schema(action, registry.entities(), None);
    let result_shapes = schema_value["properties"]["results"]["oneOf"]
        .as_array()
        .expect("different grant result sets are represented as oneOf");
    assert_eq!(result_shapes.len(), 2);
    let schema = inline_validator(&schema_value);

    assert_valid(
        &schema,
        &json!({
            "action": "register-household-contact",
            "applicationId": "00000000-0000-4000-8000-000000000200",
            "results": {
                "household": {
                    "recordType": "household",
                    "recordId": "00000000-0000-4000-8000-000000000100",
                    "revision": 13
                }
            }
        }),
    );
    assert_valid(
        &schema,
        &json!({
            "action": "register-household-contact",
            "applicationId": "00000000-0000-4000-8000-000000000200",
            "results": {
                "person": {
                    "recordType": "person",
                    "recordId": "00000000-0000-4000-8000-000000000201",
                    "revision": 1
                },
                "membership": {
                    "recordType": "group-membership",
                    "recordId": "00000000-0000-4000-8000-000000000202",
                    "revision": 1
                },
                "household": {
                    "recordType": "household",
                    "recordId": "00000000-0000-4000-8000-000000000100",
                    "revision": 14
                }
            }
        }),
    );
    assert_invalid(
        &schema,
        &json!({
            "action": "register-household-contact",
            "applicationId": "00000000-0000-4000-8000-000000000200",
            "results": {
                "person": {
                    "recordType": "person",
                    "recordId": "00000000-0000-4000-8000-000000000201",
                    "revision": 1
                },
                "household": {
                    "recordType": "household",
                    "recordId": "00000000-0000-4000-8000-000000000100",
                    "revision": 14
                }
            }
        }),
    );
}

#[test]
fn immediate_action_all_profile_response_schema_allows_exact_sole_grant_results() {
    let registry = compiled_asset_result_action_registry();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-asset")
        .expect("compiled action exists");
    let schema_value = super::openapi_action_response_schema(action, registry.entities(), None);
    assert!(schema_value["properties"]["results"].get("oneOf").is_none());
    let schema = inline_validator(&schema_value);

    assert_valid(
        &schema,
        &json!({
            "action": "register-asset",
            "applicationId": "00000000-0000-4000-8000-000000000300",
            "results": {
                "asset": {
                    "recordType": "asset",
                    "recordId": "00000000-0000-4000-8000-000000000301",
                    "revision": 1
                }
            }
        }),
    );
    assert_invalid(
        &schema,
        &json!({
            "action": "register-asset",
            "applicationId": "00000000-0000-4000-8000-000000000300",
            "results": {
                "asset": {
                    "recordType": "asset",
                    "recordId": "00000000-0000-4000-8000-000000000301",
                    "revision": 1
                },
                "initial-inspection": {
                    "recordType": "inspection",
                    "recordId": "00000000-0000-4000-8000-000000000302",
                    "revision": 1
                }
            }
        }),
    );
}

#[test]
fn immediate_action_metadata_and_operation_filter_selected_profile() {
    let registry = compiled_action_registry();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-household-contact")
        .expect("compiled action exists");
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.id == "actions.register-household-contact.invoke")
        .expect("compiled invoke route exists");

    let metadata =
        super::public_action_metadata_entry(action, registry.entities(), Some("contact-auditor"));
    assert_eq!(
        metadata["access"],
        json!({"selectedProfile": "contact-auditor"})
    );
    assert_eq!(
        metadata["resultEffects"],
        json!([{
            "effect": "household",
            "recordType": "household",
            "operation": "patch"
        }])
    );
    // The auditor cannot verify the other committed effects.
    assert!(metadata.get("immediateBinding").is_none());
    let registrar =
        super::public_action_metadata_entry(action, registry.entities(), Some("contact-registrar"));
    assert_eq!(
        registrar["immediateBinding"],
        json!({
            "version":1,"receiptLookup":true,"targets":{"household":"householdId"},"approvalDigest":null
        })
    );
    assert_eq!(metadata["inputMode"], "fixed");
    assert!(metadata["maximumInputStringBytes"].is_null());
    assert!(metadata["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .all(|input| input["nullable"] == false));
    let operation = super::openapi_action_operation(
        route,
        action,
        registry.entities(),
        super::OpenApiAccessProfiles::Selected("contact-auditor"),
    );
    assert_eq!(operation["x-registry-accessProfile"], "contact-auditor");
    assert!(operation.get("x-registry-accessProfiles").is_none());
    let rendered = serde_json::to_string(&operation).expect("operation serializes");
    assert!(!rendered.contains("private_claim_name"));
    assert!(!rendered.contains("other_private_claim"));
    assert!(!rendered.contains("rowBoundaries"));
    assert!(!rendered.contains("contact-registrar"));
}

#[test]
fn action_metadata_execution_names_review_and_application_only_for_proposals() {
    let facility = compiled_facility_registry();
    let minimal = compiled_registry();
    for (registry, action_id, execution) in [
        (
            &facility,
            "correct-address",
            json!({"mode": "proposal", "review": "required", "application": "automatic"}),
        ),
        (
            &facility,
            "deactivate-facility",
            json!({"mode": "proposal", "review": "none", "application": "manual"}),
        ),
        (
            &minimal,
            "register-contact",
            json!({"mode": "proposal", "review": "none", "application": "automatic"}),
        ),
        (&facility, "register-facility", json!({"mode": "immediate"})),
        (
            &minimal,
            "update-contact-email",
            json!({"mode": "immediate"}),
        ),
    ] {
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == action_id)
            .expect("compiled action exists");
        let profiles = super::action_profile_ids(action);
        for selected_profile in [None, profiles.first().map(String::as_str)] {
            let metadata =
                super::public_action_metadata_entry(action, registry.entities(), selected_profile);
            assert_eq!(metadata["execution"], execution, "{action_id}");
        }
    }
}

#[test]
fn immediate_action_input_and_condition_schemas_are_strict_envelopes() {
    let registry = compiled_action_registry();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-household-contact")
        .expect("compiled action exists");
    let invoke = inline_validator(&super::openapi_action_input_schema(action));
    let condition_read = inline_validator(&super::openapi_action_condition_request_schema(action));
    let condition_response =
        inline_validator(&super::openapi_action_condition_response_schema(action));

    assert_valid(
        &invoke,
        &json!({
            "input": {
                "householdId": "00000000-0000-4000-8000-000000000100",
                "personCode": "P-001",
                "legalName": "Alex Example"
            },
            "preconditions": {
                "householdId": {"ifMatch": "\"rsac-0123456789abcdef\""}
            }
        }),
    );
    assert_valid(
        &condition_response,
        &json!({
            "preconditions": {
                "householdId": {"ifMatch": "\"rsac-0123456789abcdef\""}
            }
        }),
    );
    for condition in ["W/\"rsac-weak\"", "*", "rsac-unquoted"] {
        assert_invalid(
            &invoke,
            &json!({
                "input": {
                    "householdId": "00000000-0000-4000-8000-000000000100",
                    "personCode": "P-001",
                    "legalName": "Alex Example"
                },
                "preconditions": {
                    "householdId": {"ifMatch": condition}
                }
            }),
        );
        assert_invalid(
            &condition_response,
            &json!({
                "preconditions": {
                    "householdId": {"ifMatch": condition}
                }
            }),
        );
    }
    assert_invalid(
        &invoke,
        &json!({
            "input": {
                "householdId": "00000000-0000-4000-8000-000000000100",
                "personCode": "P-001",
                "legalName": "Alex Example"
            },
            "preconditions": {}
        }),
    );
    assert_valid(
        &condition_read,
        &json!({
            "input": {
                "householdId": "00000000-0000-4000-8000-000000000100"
            }
        }),
    );
    assert_invalid(
        &condition_read,
        &json!({
            "input": {
                "householdId": "00000000-0000-4000-8000-000000000100",
                "personCode": "P-001"
            }
        }),
    );
}

fn openapi_schema_validator(components: &Value, schema: &Value) -> JSONSchema {
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": "#/$defs/response",
            "$defs": {"response": schema},
            "components": components
        }))
        .expect("OpenAPI schema compiles")
}

fn response_validator(openapi: &Value, path: &str, method: &str, status: &str) -> JSONSchema {
    openapi_schema_validator(
        &openapi["components"],
        &openapi["paths"][path][method]["responses"][status]["content"]["application/json"]
            ["schema"],
    )
}

fn problem_response_validator(components: &Value, response: &Value) -> JSONSchema {
    openapi_schema_validator(
        components,
        &response["content"]["application/problem+json"]["schema"],
    )
}

fn inline_validator(schema: &Value) -> JSONSchema {
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(schema)
        .expect("schema compiles")
}

fn assert_valid(schema: &JSONSchema, value: &Value) {
    if let Err(errors) = schema.validate(value) {
        panic!(
            "expected value to satisfy schema:\n{}",
            errors
                .map(|error| error.to_string())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

fn assert_invalid(schema: &JSONSchema, value: &Value) {
    assert!(
        schema.validate(value).is_err(),
        "expected value to be rejected by schema: {value}"
    );
}

fn generated_openapi(registry: &CompiledRegistry) -> Value {
    generated_json(registry, "generated/openapi.json")
}

fn generated_json(registry: &CompiledRegistry, path: &str) -> Value {
    let artifact = registry
        .artifacts()
        .get(path)
        .unwrap_or_else(|| panic!("missing generated artifact: {path}"));
    serde_json::from_slice(&artifact.bytes).unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn route_path<'a>(
    registry: &'a CompiledRegistry,
    entity_id: &str,
    operation: Operation,
) -> &'a str {
    registry
        .routes()
        .routes
        .iter()
        .find(|route| {
            route.entity_id == entity_id
                && route.operation == operation
                && route.method == HttpMethod::Get
                && route.query_kind.is_none()
        })
        .map(|route| route.path.as_str())
        .expect("route exists")
}

fn compiled_registry() -> CompiledRegistry {
    let project = crate::contract::parse_project_yaml(include_bytes!(
        "../../../../products/breg/examples/minimal/registry.yaml"
    ))
    .unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).unwrap()
}

#[test]
fn action_contracts_export_the_subject_and_guards_of_a_guarded_action() {
    let unguarded = compiled_registry();
    let unguarded_contracts = super::action_contracts(unguarded.actions(), unguarded.entities());
    let unguarded_action = unguarded_contracts["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|action| action["id"] == "register-contact")
        .unwrap();
    assert!(unguarded_action.get("subject").is_none());
    assert!(unguarded_action.get("submitGuards").is_none());
    // Submissions frozen under an earlier guarded package keep their
    // receipt, so the sealed document declares the optional member for
    // every package, guarded or not.
    let unguarded_openapi = generated_openapi(&unguarded);
    assert!(unguarded_openapi["paths"]
        ["/v1/proposals/{proposal_id}/submissions/{submission_version}"]["get"]["responses"]
        ["200"]["content"]["application/json"]["schema"]["properties"]
        .get("submitGuards")
        .is_some());
    let visible = BTreeSet::from([(
        "register-contact".to_owned(),
        "directory-editor".to_owned(),
        ProposalOperation::Get,
    )]);
    let mut live_paths = serde_json::Map::new();
    super::proposal_artifacts::append_proposal_openapi(
        &mut live_paths,
        unguarded.actions(),
        unguarded.entities(),
        Some(&visible),
    )
    .unwrap();
    assert!(
        live_paths["/v1/proposals/{proposal_id}/submissions/{submission_version}"]["get"]
            ["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
            .get("submitGuards")
            .is_some()
    );

    let guarded = compiled_subject_registry(true);
    let contracts = super::action_contracts(guarded.actions(), guarded.entities());
    let action_index = contracts["actions"]
        .as_array()
        .unwrap()
        .iter()
        .position(|action| action["id"] == "register-contact")
        .unwrap();
    let guarded_action = &contracts["actions"][action_index];
    assert_eq!(guarded_action["subject"], json!({"input":"applicantId"}));
    assert_eq!(
        guarded_action["submitGuards"],
        json!([{"id":"applicant-identity","kind":"identity","label":"Applicant identity"}])
    );
    assert!(guarded_action.to_string().contains("Applicant identity"));
    assert!(!guarded_action.to_string().contains("National eID"));
    let guarded_openapi = generated_openapi(&guarded);
    assert!(guarded_openapi["paths"]
        ["/v1/proposals/{proposal_id}/submissions/{submission_version}"]["get"]["responses"]
        ["200"]["content"]["application/json"]["schema"]["properties"]
        .get("submitGuards")
        .is_some());

    let schema = inline_validator(&super::action_contracts_schema());
    assert_valid(&schema, &contracts);
    let mut missing_subject = contracts.clone();
    missing_subject["actions"][action_index]
        .as_object_mut()
        .unwrap()
        .remove("subject");
    assert_invalid(&schema, &missing_subject);
    let mut field_subject = contracts;
    field_subject["actions"][action_index]["subject"]["field"] = json!("identity-code");
    assert_invalid(&schema, &field_subject);
}

fn minimal_project_source() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../../products/breg/examples/minimal/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value()
}

#[test]
fn action_contracts_export_the_field_of_a_referenced_record_subject() {
    let mut source = minimal_project_source();
    source["recordTypes"]["contact"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"identity-code", "apiName":"identityCode", "type":"string",
            "maximumLength":64, "required":false, "classification":"internal"
        }));
    source["actions"]["register-contact"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"source-contact", "apiName":"sourceContactId", "type":"reference",
            "target":"contact", "required":true, "classification":"internal"
        }));
    source["actions"]["register-contact"]["execution"]["proposal"]["subject"] =
        json!({"input":"source-contact","field":"identity-code"});
    source["accessProfiles"]["directory-editor"]["permissions"]["proposals"][0]["readableInputs"] =
        json!(["name", "email", "jurisdiction", "source-contact"]);
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let mut contracts = generated_json(&registry, "generated/action-contracts.json");
    let schema = inline_validator(&generated_json(
        &registry,
        "generated/action-contracts.schema.json",
    ));
    let action_index = contracts["actions"]
        .as_array()
        .unwrap()
        .iter()
        .position(|action| action["id"] == "register-contact")
        .unwrap();
    let action = &contracts["actions"][action_index];
    assert_eq!(
        action["subject"],
        json!({"input":"sourceContactId","field":"identity-code"})
    );
    assert_eq!(
        action["input"]["properties"]["input"]["properties"]["sourceContactId"]["format"],
        "uuid"
    );
    assert!(action.get("submitGuards").is_none());
    let compiled_action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-contact")
        .unwrap();
    assert_eq!(
        action["revision"],
        json!(compiled_action.definition_revision)
    );
    // Pin the pre-export-fix Action revision for this authored selector.
    assert_eq!(
        compiled_action.definition_revision,
        "sha256:69db3f613876a7f4f9f96275a88855a77e5a289f4d0f34d68df343207f537389"
    );
    assert_valid(&schema, &contracts);
    contracts["actions"][action_index]["subject"]["value"] = json!("example-subject");
    assert_invalid(&schema, &contracts);
    contracts["actions"][action_index]["subject"] = json!({"input":"sourceContactId","field":null});
    assert_invalid(&schema, &contracts);
}

/// The minimal example with a subject input on `register-contact`, guarded
/// by an identity Submit guard when `guarded` is set.
fn compiled_subject_registry(guarded: bool) -> CompiledRegistry {
    let mut source = minimal_project_source();
    source["actions"]["register-contact"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"applicant",
            "apiName":"applicantId",
            "type":"string",
            "maximumLength":64,
            "required":true,
            "classification":"internal"
        }));
    source["actions"]["register-contact"]["execution"]["proposal"]["subject"] =
        json!({"input":"applicant"});
    source["accessProfiles"]["directory-editor"]["actorKind"] = json!("human");
    source["accessProfiles"]["directory-editor"]["permissions"]["proposals"][0]["readableInputs"] =
        json!(["name", "email", "jurisdiction", "applicant"]);
    if guarded {
        source["actions"]["register-contact"]["execution"]["proposal"]["submitGuards"] = json!({
            "identity":[{"id":"applicant-identity","label":"Applicant identity"}]
        });
        source["accessProfiles"]["directory-editor"]["permissions"]["proposals"][0]["attests"] =
            json!([{"guard":"applicant-identity","sourceLabel":"National eID"}]);
    }
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).unwrap()
}

#[test]
fn action_contracts_export_a_declared_subject_without_a_guard() {
    let registry = compiled_subject_registry(false);
    let contracts = super::action_contracts(registry.actions(), registry.entities());
    let action = contracts["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|action| action["id"] == "register-contact")
        .unwrap();
    assert_eq!(action["subject"], json!({"input":"applicantId"}));
    assert!(action.get("submitGuards").is_none(), "{action}");
    let compiled = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-contact")
        .unwrap();
    // Exporting the subject changes the contract document, never the
    // Action's revision, which stays pinned here.
    assert_eq!(action["revision"], json!(compiled.definition_revision));
    assert_eq!(
        compiled.definition_revision,
        "sha256:4971ee73a84ecd2c59cee383c98575bbde0da563b6f7c18deada833c2975e6e1"
    );
    let schema = inline_validator(&super::action_contracts_schema());
    assert_valid(&schema, &contracts);
}

fn compiled_facility_registry() -> CompiledRegistry {
    let project = crate::contract::parse_project_yaml(include_bytes!(
        "../../../../products/breg/examples/facility/registry.yaml"
    ))
    .unwrap();
    crate::compiler::compile_project_with_assets(
        &project,
        &[],
        &[crate::contract::ModuleAssetSource {
            module: None,
            path: "plans/correct-address.rhai".into(),
            bytes: include_bytes!(
                "../../../../products/breg/examples/facility/plans/correct-address.rhai"
            )
            .to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn compiled_action_registry() -> CompiledRegistry {
    let project = parse_project_json(
        br#"{
  "apiVersion": "id.registrystack.org/formats/breg/project/v1",
  "kind": "BRegProject",
  "project": {
    "id": "action-openapi",
    "version": "1",
    "defaultLanguage": "en",
    "canonicalBaseIri": "https://action-openapi.example.test"
  },
  "actions": {
    "register-household-contact": {
      "inputs": [
        {
          "id": "household",
          "apiName": "householdId",
          "type": "reference",
          "target": "household",
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "person-code",
          "apiName": "personCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "legal-name",
          "apiName": "legalName",
          "type": "string",
          "maximumLength": 160,
          "required": true,
          "classification": "restricted"
        }
      ],
      "execution": {
        "mode": "immediate"
      },
      "plan": {
        "type": "fixed",
        "effects": [
          {
            "id": "person",
            "target": {
              "recordType": "person"
            },
            "operation": "create",
            "set": {
              "person-code": {
                "fromInput": "person-code"
              },
              "legal-name": {
                "fromInput": "legal-name"
              }
            }
          },
          {
            "id": "membership",
            "target": {
              "recordType": "group-membership"
            },
            "operation": "create",
            "set": {
              "person": {
                "fromEffect": "person"
              },
              "household": {
                "fromInput": "household"
              }
            }
          },
          {
            "id": "household",
            "target": {
              "fromInput": "household"
            },
            "operation": "patch",
            "set": {
              "contact-person": {
                "fromEffect": "person"
              }
            }
          }
        ]
      }
    }
  },
  "accessProfiles": {
    "contact-registrar": {
      "default": true,
      "principalClaim": "private_claim_name",
      "requiredScopes": [
        "registry:contact:register"
      ],
      "requiredPurposes": [
        "contact-registration"
      ],
      "permissions": {
        "actions": [
          {
            "action": "register-household-contact",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "rowBoundaries": "unrestricted",
                "recordType": "household"
              },
              {
                "rowBoundaries": "unrestricted",
                "recordType": "person"
              },
              {
                "rowBoundaries": "unrestricted",
                "recordType": "group-membership"
              }
            ],
            "results": [
              "person",
              "membership",
              "household"
            ]
          }
        ]
      }
    },
    "contact-auditor": {
      "principalClaim": "other_private_claim",
      "requiredScopes": [
        "registry:contact:audit"
      ],
      "requiredPurposes": [
        "contact-audit"
      ],
      "permissions": {
        "actions": [
          {
            "action": "register-household-contact",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "rowBoundaries": "unrestricted",
                "recordType": "household"
              },
              {
                "rowBoundaries": "unrestricted",
                "recordType": "person"
              },
              {
                "rowBoundaries": "unrestricted",
                "recordType": "group-membership"
              }
            ],
            "results": [
              "household"
            ]
          }
        ]
      }
    }
  },
  "recordTypes": {
    "household": {
      "primaryDataset": "test-dataset",
      "route": "households",
      "mutationMode": "mutable",
      "fields": [
        {
          "id": "household-code",
          "apiName": "householdCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "internal"
        },
        {
          "id": "contact-person",
          "apiName": "contactPerson",
          "type": "reference",
          "target": "person",
          "classification": "restricted"
        }
      ]
    },
    "person": {
      "primaryDataset": "test-dataset",
      "route": "people",
      "mutationMode": "mutable",
      "fields": [
        {
          "id": "person-code",
          "apiName": "personCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "legal-name",
          "apiName": "legalName",
          "type": "string",
          "maximumLength": 160,
          "required": true,
          "classification": "restricted"
        }
      ]
    },
    "group-membership": {
      "primaryDataset": "test-dataset",
      "route": "group-memberships",
      "mutationMode": "create-only",
      "fields": [
        {
          "id": "person",
          "type": "reference",
          "target": "person",
          "required": true,
          "classification": "restricted"
        },
        {
          "id": "household",
          "type": "reference",
          "target": "household",
          "required": true,
          "classification": "restricted"
        }
      ]
    }
  },
  "datasets": {"test-dataset": {}}
}"#,
    )
    .expect("fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles")
}

fn compiled_asset_result_action_registry() -> CompiledRegistry {
    let project = parse_project_json(
        br#"{
  "apiVersion": "id.registrystack.org/formats/breg/project/v1",
  "kind": "BRegProject",
  "project": {
    "id": "asset-action-openapi",
    "version": "1",
    "defaultLanguage": "en",
    "canonicalBaseIri": "https://asset-action-openapi.example.test"
  },
  "actions": {
    "register-asset": {
      "inputs": [
        {
          "id": "asset-code",
          "apiName": "assetCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "internal"
        }
      ],
      "execution": {
        "mode": "immediate"
      },
      "plan": {
        "type": "fixed",
        "effects": [
          {
            "id": "asset",
            "target": {
              "recordType": "asset"
            },
            "operation": "create",
            "set": {
              "asset-code": {
                "fromInput": "asset-code"
              }
            }
          },
          {
            "id": "initial-inspection",
            "target": {
              "recordType": "inspection"
            },
            "operation": "create",
            "set": {
              "asset": {
                "fromEffect": "asset"
              }
            }
          }
        ]
      }
    }
  },
  "accessProfiles": {
    "asset-registrar": {
      "default": true,
      "principalClaim": "principal",
      "requiredScopes": [
        "registry:asset:register"
      ],
      "permissions": {
        "actions": [
          {
            "action": "register-asset",
            "operations": [
              "invoke"
            ],
            "targets": [
              {
                "rowBoundaries": "unrestricted",
                "recordType": "asset"
              },
              {
                "rowBoundaries": "unrestricted",
                "recordType": "inspection"
              }
            ],
            "results": [
              "asset"
            ]
          }
        ]
      }
    }
  },
  "recordTypes": {
    "asset": {
      "primaryDataset": "test-dataset",
      "route": "assets",
      "mutationMode": "create-only",
      "fields": [
        {
          "id": "asset-code",
          "apiName": "assetCode",
          "type": "string",
          "maximumLength": 64,
          "required": true,
          "classification": "internal"
        }
      ]
    },
    "inspection": {
      "primaryDataset": "test-dataset",
      "route": "inspections",
      "mutationMode": "create-only",
      "fields": [
        {
          "id": "asset",
          "type": "reference",
          "target": "asset",
          "required": true,
          "classification": "internal"
        }
      ]
    }
  },
  "datasets": {"test-dataset": {}}
}"#,
    )
    .expect("fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles")
}

fn declares_write_boundary_refusal(operation: &Value) -> bool {
    operation
        .pointer("/responses/403/content/application~1problem+json/examples/write.outside-boundary")
        .is_some()
}

#[test]
fn a_caller_document_declares_the_workflow_write_refusal_only_to_a_bound_writer() {
    let registry = compiled_bound_writer_registry();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "set-person-phone")
        .expect("compiled action exists");
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.id == "actions.set-person-phone.invoke")
        .expect("compiled invoke route exists");
    for (profile, declared) in [("registrar", true), ("officer", false)] {
        let operation = super::openapi_action_operation(
            route,
            action,
            registry.entities(),
            super::OpenApiAccessProfiles::Selected(profile),
        );
        assert_eq!(
            declares_write_boundary_refusal(&operation),
            declared,
            "{profile} invoke"
        );
        let visible = BTreeSet::from([(
            "propose-person-phone".to_owned(),
            profile.to_owned(),
            crate::model::ProposalOperation::Apply,
        )]);
        let mut paths = serde_json::Map::new();
        super::append_proposal_openapi(
            &mut paths,
            registry.actions(),
            registry.entities(),
            Some(&visible),
        )
        .unwrap();
        assert_eq!(
            declares_write_boundary_refusal(&paths["/v1/proposals/{proposal_id}/apply"]["post"]),
            declared,
            "{profile} apply"
        );
    }
}

/// `registrar` and `officer` both set the phone number through an immediate
/// Action and apply a manual Proposal that sets it. A condition withholds the
/// number of a protected person from every profile but `officer`.
fn compiled_bound_writer_registry() -> CompiledRegistry {
    let inputs = json!([
        {"id": "person", "apiName": "personId", "type": "reference", "target": "person",
         "required": true, "classification": "internal"},
        {"id": "phone", "apiName": "phone", "type": "string", "maximumLength": 32,
         "required": true, "classification": "internal"}]);
    let plan = json!({"type": "fixed", "effects": [
        {"id": "contact", "target": {"fromInput": "person"}, "operation": "patch",
         "set": {"phone": {"fromInput": "phone"}}}]});
    let targets = json!([{"recordType": "person", "rowBoundaries": "unrestricted"}]);
    let profile = |id: &str, default: bool| {
        json!({"default": default, "principalClaim": "registry_principal",
            "requiredScopes": [format!("registry.{id}")],
            "permissions": {
                "records": [{"recordType": "person", "operations": ["get", "list"],
                    "rowBoundaries": "unrestricted",
                    "readableFields": ["family-name", "protected", "phone"]}],
                "actions": [
                    {"action": "set-person-phone", "operations": ["invoke"], "targets": targets},
                    {"action": "propose-person-phone", "operations": ["start"], "targets": targets}],
                "proposals": [{"action": "propose-person-phone", "party": "owner",
                    "operations": ["get", "list", "edit", "submit", "cancel", "apply"],
                    "readableInputs": ["person", "phone"], "targets": targets}]}})
    };
    let source = json!({"datasets": {"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1", "kind": "BRegProject",
        "project": {"id": "bound-writer", "version": "1", "defaultLanguage": "en",
            "canonicalBaseIri": "https://bound-writer.example.test"},
        "recordTypes": {"person": {"primaryDataset": "test-dataset", "route": "people",
            "mutationMode": "mutable", "classification": "internal",
            "fields": [
                {"id": "family-name", "type": "string", "maximumLength": 64, "classification": "internal"},
                {"id": "protected", "type": "boolean", "classification": "internal"},
                {"id": "phone", "type": "string", "maximumLength": 32, "classification": "internal"}],
            "disclosureConditions": {"hide-phone": {"when": {"field": "protected", "equals": true},
                "withhold": "fields", "fields": ["phone"], "exemptProfiles": ["officer"]}}}},
        "actions": {
            "set-person-phone": {"inputs": inputs, "plan": plan,
             "execution": {"mode": "immediate"}},
            "propose-person-phone": {"inputs": inputs, "plan": plan,
             "commitGuards": {"targets": [{"input": "person", "revision": "unchanged"}]},
             "execution": {"mode": "proposal", "proposal": {"review": {"type": "none"},
                 "application": {"mode": "manual"}, "retention": {"mode": "operator-erase"}}}}},
        "accessProfiles": {"registrar": profile("registrar", true), "officer": profile("officer", false)}
    });
    let project =
        parse_project_json(&serde_json::to_vec(&source).unwrap()).expect("fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles")
}

#[test]
fn a_caller_document_declares_a_record_condition_write_refusal_to_a_bound_writer() {
    for effect in ["patch", "create"] {
        let registry =
            compiled_record_condition_writer_registry(effect, json!("unrestricted"), true);
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == "write-person")
            .expect("compiled action exists");
        let route = registry
            .actions()
            .routes
            .iter()
            .find(|route| route.id == "actions.write-person.invoke")
            .expect("compiled invoke route exists");
        for (profile, declared) in [("registrar", true), ("officer", false)] {
            let operation = super::openapi_action_operation(
                route,
                action,
                registry.entities(),
                super::OpenApiAccessProfiles::Selected(profile),
            );
            assert_eq!(
                declares_write_boundary_refusal(&operation),
                declared,
                "{profile} invoke of a {effect}"
            );
            let visible = BTreeSet::from([(
                "propose-person".to_owned(),
                profile.to_owned(),
                crate::model::ProposalOperation::Apply,
            )]);
            let mut paths = serde_json::Map::new();
            super::append_proposal_openapi(
                &mut paths,
                registry.actions(),
                registry.entities(),
                Some(&visible),
            )
            .unwrap();
            assert_eq!(
                declares_write_boundary_refusal(
                    &paths["/v1/proposals/{proposal_id}/apply"]["post"]
                ),
                declared,
                "{profile} apply of a {effect}"
            );
        }
    }
}

#[test]
fn bounded_proposal_apply_documents_admission_and_write_refusals() {
    let row_boundaries = json!([{"field": "phone", "claim": "phone", "operator": "equals"}]);
    for (effect, bound_condition, declares_refusal) in [
        ("create", false, false),
        ("patch", false, true),
        ("create", true, true),
    ] {
        let registry = compiled_record_condition_writer_registry(
            effect,
            row_boundaries.clone(),
            bound_condition,
        );
        let visible = BTreeSet::from([(
            "propose-person".to_owned(),
            "registrar".to_owned(),
            crate::model::ProposalOperation::Apply,
        )]);
        for filter in [None, Some(&visible)] {
            let mut paths = serde_json::Map::new();
            super::append_proposal_openapi(
                &mut paths,
                registry.actions(),
                registry.entities(),
                filter,
            )
            .unwrap();
            let apply = &paths["/v1/proposals/{proposal_id}/apply"]["post"];
            let case = format!("{effect}, bound condition: {bound_condition}, filter: {filter:?}");
            assert_eq!(
                apply["responses"]["412"]["content"]["application/problem+json"]["examples"]
                    ["precondition.failed"]["value"]["status"],
                412,
                "{case}"
            );
            let forbidden = &apply["responses"]["403"]["content"]["application/problem+json"];
            assert_eq!(
                forbidden["schema"]["allOf"][1]["properties"]["code"]["enum"],
                if declares_refusal {
                    json!(["profile.not-authorized", "write.outside-boundary"])
                } else {
                    json!(["profile.not-authorized"])
                },
                "{case}"
            );
            assert_eq!(
                declares_write_boundary_refusal(apply),
                declares_refusal,
                "{case}"
            );
        }
    }
}

/// `registrar` and `officer` both write a person through an immediate Action
/// and apply a manual Proposal whose plan runs one `effect`, `patch` or
/// `create`. When `bound_condition` is set, a `record` condition also
/// withholds protected people from `registrar`.
fn compiled_record_condition_writer_registry(
    effect: &str,
    row_boundaries: Value,
    bound_condition: bool,
) -> CompiledRegistry {
    let phone = json!({"id": "phone", "apiName": "phone", "type": "string",
        "maximumLength": 32, "required": true, "classification": "internal"});
    let protected = json!({"id": "protected", "type": "boolean",
        "required": true, "classification": "internal"});
    let set = json!({"phone": {"fromInput": "phone"}, "protected": {"fromInput": "protected"}});
    let targets = json!([{"recordType": "person", "rowBoundaries": row_boundaries}]);
    let (inputs, plan, commit_guards) = if effect == "patch" {
        (
            json!([{"id": "person", "apiName": "personId", "type": "reference",
                "target": "person", "required": true, "classification": "internal"}, phone, protected]),
            json!({"type": "fixed", "effects": [
                {"id": "contact", "target": {"fromInput": "person"}, "operation": "patch", "set": set}]}),
            json!({"targets": [{"input": "person", "revision": "unchanged"}]}),
        )
    } else {
        (
            json!([phone, protected]),
            json!({"type": "fixed", "effects": [
                {"id": "contact", "target": {"recordType": "person"}, "operation": "create", "set": set}]}),
            json!({}),
        )
    };
    let profile = |id: &str, default: bool| {
        json!({"default": default, "principalClaim": "registry_principal",
            "requiredScopes": [format!("registry.{id}")],
            "permissions": {
                "records": [{"recordType": "person", "operations": ["get", "list"],
                    "rowBoundaries": "unrestricted",
                    "readableFields": ["family-name", "protected", "phone"]}],
                "actions": [
                    {"action": "write-person", "operations": ["invoke"], "targets": targets},
                    {"action": "propose-person", "operations": ["start"], "targets": targets}],
                "proposals": [{"action": "propose-person", "party": "owner",
                    "operations": ["get", "list", "edit", "submit", "cancel", "apply"],
                    "readableInputs": if effect == "patch" { json!(["person", "phone", "protected"]) } else { json!(["phone", "protected"]) },
                    "targets": targets}]}})
    };
    let mut source = json!({"datasets": {"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1", "kind": "BRegProject",
        "project": {"id": "record-condition-writer", "version": "1", "defaultLanguage": "en",
            "canonicalBaseIri": "https://record-condition-writer.example.test"},
        "recordTypes": {"person": {"primaryDataset": "test-dataset", "route": "people",
            "mutationMode": "mutable", "classification": "internal",
            "fields": [
                {"id": "family-name", "type": "string", "maximumLength": 64, "classification": "internal"},
                {"id": "protected", "type": "boolean", "classification": "internal"},
                {"id": "phone", "type": "string", "maximumLength": 32, "classification": "internal"}]}},
        "actions": {
            "write-person": {"inputs": inputs, "plan": plan,
             "execution": {"mode": "immediate"}},
            "propose-person": {"inputs": inputs, "plan": plan,
             "commitGuards": commit_guards,
             "execution": {"mode": "proposal", "proposal": {"review": {"type": "none"},
                 "application": {"mode": "manual"}, "retention": {"mode": "operator-erase"}}}}},
        "accessProfiles": {"registrar": profile("registrar", true), "officer": profile("officer", false)}
    });
    if bound_condition {
        source["recordTypes"]["person"]["disclosureConditions"] = json!({
            "hide-protected": {"when": {"field": "protected", "equals": true},
                "withhold": "record", "exemptProfiles": ["officer"]}
        });
    }
    let project =
        parse_project_json(&serde_json::to_vec(&source).unwrap()).expect("fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles")
}

#[test]
fn the_required_filter_refusal_is_documented_only_where_a_profile_requires_a_filter() {
    let declares = |responses: &Value| {
        responses["400"]["content"]["application/problem+json"]["examples"]
            .get("query.filter-required")
            .is_some()
    };
    let static_list = |registry: &CompiledRegistry| {
        let openapi: Value = serde_json::from_slice(
            &registry
                .artifacts()
                .get("generated/openapi.json")
                .expect("OpenAPI is generated")
                .bytes,
        )
        .unwrap();
        openapi["paths"]["/v1/records/people"]["get"]["responses"].clone()
    };

    let registry = compiled_required_filter_registry(true);
    assert!(declares(&static_list(&registry)));
    let route = registry
        .routes()
        .routes
        .iter()
        .find(|route| route.entity_id == "person" && route.operation == Operation::List)
        .expect("compiled list route exists");
    let entity = &registry.entities()["person"];
    for (profile, declared) in [("registrar", true), ("clerk", false)] {
        let operation = super::openapi_operation(super::OpenApiOperationSpec {
            registry_identifier: registry.registry_id(),
            route,
            entity,
            entities: registry.entities(),
            response_entity: entity,
            query: registry.queries(),
            schema_ref: "person",
            request_schema_ref: "person",
            readable_fields: None,
            access_profiles: super::OpenApiAccessProfiles::Selected(profile),
            proposal_links: false,
            inline_actions: false,
        });
        assert_eq!(declares(&operation["responses"]), declared, "{profile}");
    }

    assert!(!declares(&static_list(&compiled_required_filter_registry(
        false
    ))));

    let validator = inline_validator(&super::problem_schema());
    let valid_problem = |required_filters: Value| {
        json!({
            "type": "https://id.registrystack.org/problems/registry-breg/query/filter-required",
            "title": "Bad Request",
            "status": 400,
            "detail": "The list did not carry the search criteria its access profile requires.",
            "code": "query.filter-required",
            "traceId": "11111111111111111111111111111111",
            "requiredFilters": required_filters,
        })
    };
    assert_valid(
        &validator,
        &valid_problem(json!([
            {"fields": ["familyName", "nationalId"], "minimumLength": 4},
            {"fields": ["nationalId"]}
        ])),
    );
    for invalid in [
        valid_problem(json!([["nationalId"]])),
        valid_problem(json!([])),
        valid_problem(json!([{"fields": []}])),
        valid_problem(json!([{"fields": ["nationalId"], "minimumLength": 0}])),
        valid_problem(json!([{"fields": ["nationalId"], "minimumLength": 1025}])),
        valid_problem(json!([{"fields": ["nationalId"], "extra": true}])),
        json!({
            "type": "https://id.registrystack.org/problems/registry-breg/query/filter-required",
            "title": "Bad Request",
            "status": 400,
            "detail": "The list did not carry the search criteria its access profile requires.",
            "code": "query.filter-required",
            "traceId": "11111111111111111111111111111111",
        }),
        json!({
            "type": "https://id.registrystack.org/problems/registry-breg/query/invalid",
            "title": "Bad Request",
            "status": 400,
            "detail": "The query request is invalid.",
            "code": "query.invalid",
            "traceId": "11111111111111111111111111111111",
            "requiredFilters": [{"fields": ["nationalId"]}],
        }),
    ] {
        assert_invalid(&validator, &invalid);
    }
}

/// `registrar` and `clerk` both list `person`. With `required`, the registrar
/// must filter its list by the national identifier.
fn compiled_required_filter_registry(required: bool) -> CompiledRegistry {
    let grant = json!({"recordType": "person", "operations": ["get", "list"],
        "rowBoundaries": "unrestricted", "readableFields": ["national-id", "family-name"],
        "filterableFields": ["national-id"]});
    let mut registrar = grant.clone();
    if required {
        registrar["requiredFilters"] = json!([{"fields": ["national-id"]}]);
    }
    let source = json!({"datasets": {"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1", "kind": "BRegProject",
        "project": {"id": "required-filter", "version": "1", "defaultLanguage": "en",
            "canonicalBaseIri": "https://required-filter.example.test"},
        "recordTypes": {"person": {"primaryDataset": "test-dataset", "route": "people",
            "mutationMode": "mutable", "classification": "internal",
            "fields": [
                {"id": "national-id", "type": "string", "maximumLength": 32, "classification": "internal"},
                {"id": "family-name", "type": "string", "maximumLength": 64, "classification": "internal"}]}},
        "accessProfiles": {
            "registrar": {"default": true, "principalClaim": "registry_principal",
             "requiredScopes": ["registry.registrar"], "permissions": {"records": [registrar]}},
            "clerk": {"principalClaim": "registry_principal",
             "requiredScopes": ["registry.clerk"], "permissions": {"records": [grant]}}}
    });
    let project =
        parse_project_json(&serde_json::to_vec(&source).unwrap()).expect("fixture parses");
    compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles")
}

/// An immediate Action that creates into a row-bounded target grant answers
/// `403 write.outside-boundary` for a row outside the boundary, so its
/// invoke route documents that refusal; an unrestricted grant does not.
#[test]
fn an_action_create_into_a_bounded_target_documents_the_boundary_refusal() {
    let compile = |row_boundaries: Value| {
        let source = json!({"datasets": {"test-dataset": {}},
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "bounded-create", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://bounded-create.example.test"},
            "recordTypes": {"person": {"primaryDataset": "test-dataset", "route": "people",
                "mutationMode": "mutable", "classification": "internal",
                "fields": [
                    {"id": "name", "type": "string", "maximumLength": 64, "required": true,
                     "classification": "internal"},
                    {"id": "jurisdiction", "type": "string", "maximumLength": 16,
                     "required": true, "classification": "internal"}]}},
            "actions": {"register-person": {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {"id": "name", "type": "string", "maximumLength": 64, "required": true,
                     "classification": "internal"},
                    {"id": "jurisdiction", "type": "string", "maximumLength": 16,
                     "required": true, "classification": "internal"}],
                "plan": {"type": "fixed", "effects": [
                    {"id": "person", "target": {"recordType": "person"}, "operation": "create",
                     "set": {"name": {"fromInput": "name"},
                             "jurisdiction": {"fromInput": "jurisdiction"}}}]}}},
            "accessProfiles": {"registrar": {"default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["registry.register"],
                "permissions": {"actions": [{"action": "register-person",
                    "operations": ["invoke"],
                    "targets": [{"recordType": "person", "rowBoundaries": row_boundaries}],
                    "results": ["person"]}]}}}});
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        compile_project(&project, &[], CompileProfile::Authoring).unwrap()
    };
    for (row_boundaries, documented) in [
        (
            json!([{"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}]),
            true,
        ),
        (json!("unrestricted"), false),
    ] {
        let registry = compile(row_boundaries);
        let action = &registry.actions().actions[0];
        assert_eq!(
            super::action_may_refuse_write(action, registry.entities(), "registrar"),
            documented
        );
    }
}

/// An immediate Action that patches a field of the row boundary documents the
/// same refusal. A patch of another field cannot leave the boundary.
#[test]
fn an_action_patch_of_a_boundary_field_documents_the_boundary_refusal() {
    for (field, scripted, documented) in [
        ("jurisdiction", false, true),
        ("name", false, false),
        ("jurisdiction", true, true),
        ("name", true, false),
    ] {
        let plan = if scripted {
            json!({"type": "scripted", "actionPlan": "change-plan",
                "inputs": ["person", "value"], "writes": [
                    {"id": "person", "target": {"fromInput": "person"}, "operation": "patch",
                     "fields": [field]}]})
        } else {
            json!({"type": "fixed", "effects": [
                {"id": "person", "target": {"fromInput": "person"}, "operation": "patch",
                 "set": {field: {"fromInput": "value"}}}]})
        };
        let mut source = json!({"datasets": {"test-dataset": {}},
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "bounded-patch", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://bounded-patch.example.test"},
            "recordTypes": {"person": {"primaryDataset": "test-dataset", "route": "people",
                "mutationMode": "mutable", "classification": "internal",
                "fields": [
                    {"id": "name", "type": "string", "maximumLength": 16, "required": true,
                     "classification": "internal"},
                    {"id": "jurisdiction", "type": "string", "maximumLength": 16,
                     "required": true, "classification": "internal"}]}},
            "actions": {"change-person": {
                "execution": {"mode": "immediate"},
                "inputs": [
                    {"id": "person", "type": "reference", "target": "person", "required": true,
                     "classification": "internal"},
                    {"id": "value", "type": "string", "maximumLength": 16, "required": true,
                     "classification": "internal"}],
                "plan": plan}},
            "accessProfiles": {"registrar": {"default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["registry.register"],
                "permissions": {"actions": [{"action": "change-person",
                    "operations": ["invoke"],
                    "targets": [{"recordType": "person", "rowBoundaries": [
                        {"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}]}],
                    "results": ["person"]}]}}}});
        let mut assets = Vec::new();
        if scripted {
            source["actionPlans"] = json!({"change-plan": {"runtime": "rhai",
                "source": "plans/change.rhai", "entrypoint": "plan",
                "abi": "registry.action-plan/v1", "capabilities": []}});
            assets.push(ModuleAssetSource {
                module: None,
                path: "plans/change.rhai".into(),
                bytes: format!(
                    r#"fn plan(ctx) {{
                        #{{effects: [#{{id: "person", set: #{{{field}: ctx.inputs.value}}}}]}}
                    }}"#
                )
                .into_bytes(),
            });
        }
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let registry =
            compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring).unwrap();
        let openapi = generated_openapi(&registry);
        let examples = &openapi["paths"]["/v1/actions/change-person"]["post"]["responses"]["403"]
            ["content"]["application/problem+json"]["examples"];
        assert_eq!(
            !examples["write.outside-boundary"].is_null(),
            documented,
            "{field}, scripted: {scripted}"
        );
    }
}

#[test]
fn scripted_create_documents_the_boundary_refusal_when_its_row_can_be_request_only() {
    for (case, required_reference, reference_input, scalar_write, documented) in [
        (
            "required reference from another effect",
            true,
            false,
            true,
            false,
        ),
        (
            "optional reference may be omitted",
            false,
            false,
            true,
            true,
        ),
        ("required reference from input", true, true, true, true),
        (
            "only optional reference from another effect",
            false,
            false,
            false,
            false,
        ),
        (
            "only optional reference from input",
            false,
            true,
            false,
            true,
        ),
    ] {
        let person_fields = if scalar_write {
            json!(["group", "jurisdiction"])
        } else {
            json!(["group"])
        };
        let boundary_field = if scalar_write { "jurisdiction" } else { "id" };
        let mut source = json!({"datasets": {"test-dataset": {}},
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "scripted-create", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://scripted-create.example.test"},
            "recordTypes": {
                "group": {"primaryDataset": "test-dataset", "route": "groups",
                    "mutationMode": "mutable", "classification": "internal", "fields": [
                        {"id": "name", "type": "string", "maximumLength": 64,
                         "required": true, "classification": "internal"}]},
                "person": {"primaryDataset": "test-dataset", "route": "people",
                    "mutationMode": "mutable", "classification": "internal", "fields": [
                        {"id": "group", "type": "reference", "target": "group",
                         "required": required_reference, "classification": "internal"},
                        {"id": "jurisdiction", "type": "string", "maximumLength": 16,
                         "required": scalar_write, "classification": "internal"}]}},
            "actionPlans": {"register-plan": {"runtime": "rhai", "source": "plans/register.rhai",
                "entrypoint": "plan", "abi": "registry.action-plan/v1", "capabilities": []}},
            "actions": {"register-person": {"execution": {"mode": "immediate"},
                "inputs": [{"id": "jurisdiction", "type": "string", "maximumLength": 16,
                            "required": true, "classification": "internal"}],
                "plan": {"type": "scripted", "actionPlan": "register-plan",
                    "inputs": ["jurisdiction"], "writes": [
                        {"id": "group", "target": {"recordType": "group"},
                         "operation": "create", "fields": ["name"]},
                        {"id": "person", "target": {"recordType": "person"},
                         "operation": "create", "fields": person_fields}]}}},
            "accessProfiles": {"registrar": {"default": true,
                "principalClaim": "registry_principal", "requiredScopes": ["registry.register"],
                "permissions": {"actions": [{"action": "register-person", "operations": ["invoke"],
                    "targets": [
                        {"recordType": "group", "rowBoundaries": "unrestricted"},
                        {"recordType": "person", "rowBoundaries": [
                            {"field": boundary_field, "claim": "boundary", "operator": "equals"}]}],
                    "results": ["person"]}]}}}});
        let mut person_values = Vec::new();
        if scalar_write {
            person_values.push("jurisdiction: ctx.inputs.jurisdiction");
        }
        if reference_input {
            source["actions"]["register-person"]["inputs"]
                .as_array_mut()
                .unwrap()
                .push(
                    json!({"id": "group", "type": "reference", "target": "group",
                             "required": true, "classification": "internal"}),
                );
            source["actions"]["register-person"]["plan"]["inputs"] =
                json!(["jurisdiction", "group"]);
            person_values.push(r#"group: #{fromInput: "group"}"#);
        } else if required_reference || !scalar_write {
            person_values.push(r#"group: #{fromEffect: "group"}"#);
        }
        let person_values = person_values.join(", ");
        let script = format!(
            r#"fn plan(ctx) {{
                #{{effects: [
                    #{{id: "group", set: #{{name: "Example"}}}},
                    #{{id: "person", set: #{{{person_values}}}}}
                ]}}
            }}"#
        );
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let registry = compile_project_with_assets(
            &project,
            &[],
            &[ModuleAssetSource {
                module: None,
                path: "plans/register.rhai".into(),
                bytes: script.into_bytes(),
            }],
            CompileProfile::Authoring,
        )
        .unwrap();
        let openapi = generated_openapi(&registry);
        let invoke = &openapi["paths"]["/v1/actions/register-person"]["post"];
        assert_eq!(
            invoke["responses"]["412"]["content"]["application/problem+json"]["examples"]
                ["precondition.failed"]["value"]["status"],
            412,
            "{case}"
        );
        assert_eq!(
            declares_write_boundary_refusal(invoke),
            documented,
            "{case}"
        );
    }
}

fn compile_scripted_immediate_action(refusals: Value) -> CompiledRegistry {
    let mut source = minimal_project_source();
    source["actionPlans"] = json!({"update-plan": {
        "runtime": "rhai",
        "source": "plans/update.rhai",
        "entrypoint": "plan",
        "abi": "registry.action-plan/v1",
        "capabilities": []
    }});
    source["actions"]["update-contact-email"]["plan"] = json!({
        "type": "scripted",
        "actionPlan": "update-plan",
        "inputs": ["contact", "email"],
        "refusals": refusals,
        "writes": [{
            "id": "contact-email",
            "target": {"fromInput": "contact"},
            "operation": "patch",
            "fields": ["email"]
        }]
    });
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    compile_project_with_assets(
        &project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "plans/update.rhai".into(),
            bytes: b"fn plan(ctx) { #{effects: [#{id: \"contact-email\", set: #{email: ctx.inputs.email}}]} }"
                .to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .unwrap()
}

fn simple_problem_example(code: crate::problem::ProblemCode) -> Value {
    super::problem_example(&code.status().to_string(), code.code(), code.description())
}

fn out_of_set_problem_example(status: u16, expected_codes: &[&str]) -> Value {
    use crate::problem::ProblemCode;

    // Explicit known valid out-of-set probes per status (same-status whenever
    // the closed catalog has another code at that status outside expected_codes),
    // without scanning DOCUMENTED in order or fabricating unrelated extra fields.
    let code = match status {
        400 => ProblemCode::QueryInvalid,
        403 => ProblemCode::IngestionProfileMismatch,
        404 => ProblemCode::LookupUnresolved,
        409 => ProblemCode::ProposalRejected,
        410 => ProblemCode::ProposalSubmissionExpired,
        412 => ProblemCode::ProposalReviewResultMismatch,
        415 if !expected_codes.contains(&ProblemCode::AttachmentContentType.code()) => {
            ProblemCode::AttachmentContentType
        }
        500 => ProblemCode::StatisticalDatasetDomainViolation,
        503 => ProblemCode::RuntimeNotReady,
        // Statuses with no remaining documented code outside expected_codes.
        401 | 413 | 415 | 504 => ProblemCode::ResourceNotFound,
        other => panic!("unexpected immediate action problem status {other}"),
    };
    assert!(
        !expected_codes.contains(&code.code()),
        "status {status}: out-of-set probe {} is in expected_codes {expected_codes:?}",
        code.code()
    );
    simple_problem_example(code)
}

fn assert_narrowed_problem_schema(
    components: &Value,
    problem_validator: &JSONSchema,
    response: &Value,
    expected_codes: &[&str],
    out_of_set_example: &Value,
    context: &str,
) -> JSONSchema {
    let content = &response["content"]["application/problem+json"];
    assert_eq!(
        content["schema"],
        super::problem_code_schema(expected_codes),
        "{context}: schema retains shared Problem $ref under allOf with narrowed code.enum"
    );
    let validator = problem_response_validator(components, response);
    let examples = content["examples"]
        .as_object()
        .unwrap_or_else(|| panic!("{context}: missing problem examples"));
    assert!(!examples.is_empty(), "{context}: expected problem examples");
    for (key, example) in examples {
        let value = &example["value"];
        assert_valid(problem_validator, value);
        assert_valid(&validator, value);
        assert!(
            expected_codes.contains(&value["code"].as_str().unwrap_or_default()),
            "{context}: example {key} code is outside narrowed enum"
        );
    }
    // Missing a required shared Problem field proves allOf[0] ($ref Problem) is enforced.
    let mut missing_trace_id = examples.values().next().unwrap()["value"].clone();
    missing_trace_id.as_object_mut().unwrap().remove("traceId");
    assert_invalid(&validator, &missing_trace_id);
    // A valid out-of-set Problem passes the shared schema but is rejected by the narrowed enum.
    assert_valid(problem_validator, out_of_set_example);
    assert_invalid(&validator, out_of_set_example);
    validator
}

fn assert_narrowed_422_response(
    components: &Value,
    problem_validator: &JSONSchema,
    response_422: &Value,
    expected_example_keys: &[&str],
    expected_codes: &[&str],
    out_of_set_example: &Value,
    context: &str,
) -> JSONSchema {
    let content = &response_422["content"]["application/problem+json"];
    let examples = content["examples"].as_object().unwrap();
    assert_eq!(
        examples.keys().map(String::as_str).collect::<Vec<_>>(),
        expected_example_keys,
        "{context}"
    );
    assert!(
        content["schema"]["allOf"][1]["properties"]
            .get("refusalCode")
            .is_none(),
        "{context}: refusalCode is not constrained on the 422 response schema"
    );
    assert_narrowed_problem_schema(
        components,
        problem_validator,
        response_422,
        expected_codes,
        out_of_set_example,
        context,
    )
}

#[test]
fn immediate_action_422_response_schema_narrows_to_applicable_wire_codes() {
    use crate::problem::ProblemCode;

    let registry = compile_scripted_immediate_action(json!([
        {"code": "blank-email", "label": "A non-empty email address is required."},
        {"code": "attachment.digest-mismatch", "label": "Declared refusal sharing a wire code spelling."}
    ]));
    let openapi = generated_openapi(&registry);
    let problem_validator = inline_validator(&openapi["components"]["schemas"]["Problem"]);

    // Full and caller-filtered documents emit identical narrowed 422 responses.
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "update-contact-email")
        .unwrap();
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.id == "actions.update-contact-email.invoke")
        .unwrap();
    let filtered = super::openapi_action_operation(
        route,
        action,
        registry.entities(),
        super::OpenApiAccessProfiles::Selected("directory-editor"),
    );

    let mut arbitrary_refusal = super::problem_example("422", "action.refused", "Any refusal.");
    arbitrary_refusal["refusalCode"] = json!("any-declared-code");
    let digest_mismatch = simple_problem_example(ProblemCode::AttachmentDigestMismatch);

    for (case, operation) in [
        (
            "full",
            &openapi["paths"]["/v1/actions/update-contact-email"]["post"],
        ),
        ("selected", &filtered),
    ] {
        let validator = assert_narrowed_422_response(
            &openapi["components"],
            &problem_validator,
            &operation["responses"]["422"],
            &[
                "action.refused/attachment.digest-mismatch",
                "action.refused/blank-email",
            ],
            &["action.refused"],
            &digest_mismatch,
            case,
        );
        assert_valid(&validator, &arbitrary_refusal);
        assert_invalid(
            &validator,
            &super::problem_example("422", "action.refused", "Missing code."),
        );
        let response_statuses = operation["responses"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            response_statuses,
            BTreeSet::from([
                "200", "400", "401", "403", "404", "409", "410", "412", "415", "422", "500", "503",
                "504",
            ]),
            "{case}: documented scripted invoke statuses"
        );
        let mut invoke_400 = BASE_400.to_vec();
        invoke_400.push(ProblemCode::IdempotencyKeyInvalid);
        for (status, expected) in [
            (400u16, &invoke_400[..]),
            (401, &[ProblemCode::AuthenticationRefused][..]),
            (403, BASE_403),
            (404, &[ProblemCode::ResourceNotFound][..]),
            (409, BASE_409),
            (410, &[ProblemCode::IdempotencyExpired][..]),
            (412, PRECONDITION_ONLY_412),
            (415, &[ProblemCode::UnsupportedMediaType][..]),
            (500, &[ProblemCode::ActionHandlerFailed][..]),
            (503, BASE_503),
            (504, &[ProblemCode::RequestTimeout][..]),
        ] {
            assert_problem_examples_match_codes(
                &openapi["components"],
                &problem_validator,
                &operation["responses"][&status.to_string()],
                status,
                expected,
                case,
            );
        }
    }

    // Scripted immediate Action without declared refusals omits 422.
    let without_refusals = generated_openapi(&compile_scripted_immediate_action(json!([])));
    assert!(
        without_refusals["paths"]["/v1/actions/update-contact-email"]["post"]["responses"]
            .get("422")
            .is_none()
    );

    // Synthetic mixed action (handler refusals + attachments): verifies no
    // example-key collision when a refusalCode matches a wire code spelling,
    // narrows code.enum to both wire codes, and preserves 409 slot-write-once.
    let mut mixed_action = action.clone();
    mixed_action.attachments.insert(
        "evidence".to_owned(),
        crate::model::CompiledActionAttachment {
            effect_id: "contact-email".to_owned(),
            entity_id: "contact".to_owned(),
            slot_id: "evidence".to_owned(),
            maximum_bytes: 4096,
            content_types: vec!["application/pdf".to_owned()],
        },
    );
    let mixed_responses = super::action_operation_responses(
        route,
        &mixed_action,
        super::ImmediateActionProblemCapabilities::default(),
    );
    let mut attachment_required = simple_problem_example(ProblemCode::AttachmentRequired);
    attachment_required["fieldPath"] = json!("/attachments/evidence");
    assert_narrowed_422_response(
        &openapi["components"],
        &problem_validator,
        &mixed_responses["422"],
        &[
            "action.refused/attachment.digest-mismatch",
            "action.refused/blank-email",
            "attachment.digest-mismatch",
        ],
        &["action.refused", "attachment.digest-mismatch"],
        &attachment_required,
        "mixed",
    );
    let mixed_examples = &mixed_responses["422"]["content"]["application/problem+json"]["examples"];
    assert_eq!(
        mixed_examples["action.refused/attachment.digest-mismatch"]["value"]["code"],
        "action.refused"
    );
    assert_eq!(
        mixed_examples["action.refused/attachment.digest-mismatch"]["value"]["refusalCode"],
        "attachment.digest-mismatch"
    );
    assert_eq!(
        mixed_examples["attachment.digest-mismatch"]["value"]["code"],
        "attachment.digest-mismatch"
    );
    assert!(mixed_examples["attachment.digest-mismatch"]["value"]
        .get("refusalCode")
        .is_none());
    assert_problem_examples_match_codes(
        &openapi["components"],
        &problem_validator,
        &mixed_responses["409"],
        409,
        &[
            ProblemCode::AttachmentSlotWriteOnce,
            ProblemCode::IdempotencyConflict,
            ProblemCode::MutationConflict,
        ],
        "mixed 409",
    );
    assert_problem_examples_match_codes(
        &openapi["components"],
        &problem_validator,
        &mixed_responses["413"],
        413,
        &[ProblemCode::AttachmentTooLarge],
        "mixed 413",
    );
    assert_problem_examples_match_codes(
        &openapi["components"],
        &problem_validator,
        &mixed_responses["415"],
        415,
        &[
            ProblemCode::AttachmentContentType,
            ProblemCode::UnsupportedMediaType,
        ],
        "mixed 415",
    );

    // A handler with no declared refusals beside an attachment narrows 422 to
    // the attachment wire code alone.
    mixed_action.handler.as_mut().unwrap().refusals.clear();
    let attachment_only_responses = super::action_operation_responses(
        route,
        &mixed_action,
        super::ImmediateActionProblemCapabilities::default(),
    );
    let attachment_only_validator = assert_narrowed_422_response(
        &openapi["components"],
        &problem_validator,
        &attachment_only_responses["422"],
        &["attachment.digest-mismatch"],
        &["attachment.digest-mismatch"],
        &attachment_required,
        "empty-refusals-with-attachment",
    );
    assert_invalid(&attachment_only_validator, &arbitrary_refusal);
}

fn assert_problem_examples_match_codes(
    components: &Value,
    problem_validator: &JSONSchema,
    response: &Value,
    status: u16,
    expected_codes: &[crate::problem::ProblemCode],
    context: &str,
) {
    let expected_keys = expected_codes
        .iter()
        .map(|code| code.code())
        .collect::<BTreeSet<_>>();
    let expected_wire_codes = expected_keys.iter().copied().collect::<Vec<_>>();
    let out_of_set = out_of_set_problem_example(status, &expected_wire_codes);
    assert_narrowed_problem_schema(
        components,
        problem_validator,
        response,
        &expected_wire_codes,
        &out_of_set,
        &format!("{context}: status {status}"),
    );
    let content = &response["content"]["application/problem+json"];
    let examples = content["examples"]
        .as_object()
        .unwrap_or_else(|| panic!("{context}: missing examples for status {status}"));
    let actual_keys = examples.keys().map(String::as_str).collect::<BTreeSet<_>>();
    assert_eq!(
        actual_keys, expected_keys,
        "{context}: status {status} examples"
    );
    for code in expected_codes {
        let body = &examples[code.code()]["value"];
        assert_eq!(body["status"], status, "{context}: {}", code.code());
        assert_eq!(body["code"], code.code(), "{context}: {}", code.code());
        assert_eq!(body["title"], code.title(), "{context}: {}", code.code());
        assert_eq!(
            body["detail"],
            code.description(),
            "{context}: {}",
            code.code()
        );
        assert_eq!(body["type"], code.type_uri(), "{context}: {}", code.code());
    }
}

#[test]
fn immediate_action_400_and_503_examples_cover_middleware_and_handler_outcomes() {
    use crate::model::ActionRouteKind;
    use crate::problem::ProblemCode;

    let expected_400 = [
        ProblemCode::AccessProfileAmbiguous,
        ProblemCode::CallContextInvalid,
        ProblemCode::RequestActingForInvalid,
        ProblemCode::RequestActingForNotApplicable,
        ProblemCode::RequestActingForStatementNotAccepted,
        ProblemCode::RequestInvalid,
    ];

    for (fixture, registry, action_id, profile_id, invoke_403, expected_kinds) in [
        (
            "minimal",
            compiled_registry(),
            "update-contact-email",
            "directory-editor",
            BASE_403,
            vec![
                ActionRouteKind::Invoke,
                ActionRouteKind::Availability,
                ActionRouteKind::TargetConditions,
            ],
        ),
        (
            "facility",
            compiled_facility_registry(),
            "register-facility",
            "facility-registrar",
            &[
                ProblemCode::ProfileNotAuthorized,
                ProblemCode::WriteOutsideBoundary,
            ][..],
            vec![ActionRouteKind::Invoke, ActionRouteKind::Availability],
        ),
    ] {
        let openapi = generated_openapi(&registry);
        let problem_validator = inline_validator(&openapi["components"]["schemas"]["Problem"]);
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == action_id)
            .unwrap();
        let routes = registry
            .actions()
            .routes
            .iter()
            .filter(|route| route.action_id == action_id)
            .collect::<Vec<_>>();
        for kind in expected_kinds {
            let route = routes
                .iter()
                .copied()
                .find(|route| route.kind == kind)
                .unwrap_or_else(|| panic!("{fixture}: missing route kind {kind:?}"));
            let filtered = super::openapi_action_operation(
                route,
                action,
                registry.entities(),
                super::OpenApiAccessProfiles::Selected(profile_id),
            );
            let expected_403 = if kind == ActionRouteKind::Invoke {
                invoke_403
            } else {
                BASE_403
            };
            for (view, operation) in [
                ("full", &openapi["paths"][&route.path]["post"]),
                ("selected", &filtered),
            ] {
                let context = format!("{fixture} {kind:?} ({view})");
                let mut expected_400_for_kind = expected_400.to_vec();
                if kind == ActionRouteKind::Invoke {
                    expected_400_for_kind.push(ProblemCode::IdempotencyKeyInvalid);
                }
                for (status, expected) in [
                    (400u16, &expected_400_for_kind[..]),
                    (401, &[ProblemCode::AuthenticationRefused][..]),
                    (403, expected_403),
                    (404, &[ProblemCode::ResourceNotFound][..]),
                    (415, &[ProblemCode::UnsupportedMediaType][..]),
                    (503, BASE_503),
                    (504, &[ProblemCode::RequestTimeout][..]),
                ] {
                    let response = &operation["responses"][&status.to_string()];
                    assert_eq!(
                        response["description"], "Problem response",
                        "{context}: {status}"
                    );
                    assert!(
                        response["headers"]["traceparent"].is_object(),
                        "{context}: {status} traceparent header"
                    );
                    assert_eq!(
                        response["headers"]["Cache-Control"]["schema"]["const"], "no-store",
                        "{context}: {status} Cache-Control header"
                    );
                    assert_eq!(
                        response["headers"].get("WWW-Authenticate").is_some(),
                        status == 401,
                        "{context}: {status} WWW-Authenticate header"
                    );
                    assert_problem_examples_match_codes(
                        &openapi["components"],
                        &problem_validator,
                        response,
                        status,
                        expected,
                        &context,
                    );
                }
                if kind == ActionRouteKind::Invoke {
                    for (status, expected) in [
                        (409u16, BASE_409),
                        (410, &[ProblemCode::IdempotencyExpired][..]),
                        (412, PRECONDITION_ONLY_412),
                    ] {
                        assert_problem_examples_match_codes(
                            &openapi["components"],
                            &problem_validator,
                            &operation["responses"][&status.to_string()],
                            status,
                            expected,
                            &context,
                        );
                    }
                } else {
                    for status in ["409", "410", "412"] {
                        assert!(
                            operation["responses"].get(status).is_none(),
                            "{context}: non-invoke routes omit {status}"
                        );
                    }
                }
            }
        }
    }
}

fn compile_availability_access_reason_registry(
    module_profile_id: &str,
    module_grant: Value,
    action_target_boundaries: Value,
    commit_guards: Option<Value>,
) -> CompiledRegistry {
    let mut source = minimal_project_source();
    if let Some(guards) = commit_guards {
        source["actions"]["update-contact-email"]["commitGuards"] = guards;
    }
    source["accessProfiles"]["reason-editor"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["registry:directory:write"],
        "requiredPurposes": ["directory-administration"],
        "permissions": {
            "actions": [{
                "action": "update-contact-email",
                "operations": ["invoke"],
                "targets": [{
                    "recordType": "contact",
                    "rowBoundaries": action_target_boundaries
                }],
                "results": ["contact-email"]
            }]
        }
    });
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let module = crate::contract::parse_module_yaml(
        &serde_json::to_vec(&json!({
            "apiVersion": "id.registrystack.org/formats/breg/module/v1",
            "kind": "BRegModule",
            "id": "contact-reason-read",
            "version": "1",
            "extendRecordTypes": {
                "contact": {
                    "accessProfiles": {
                        module_profile_id: module_grant
                    }
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    compile_project(&project, &[module], CompileProfile::Authoring).unwrap()
}

#[test]
fn availability_400_documents_access_reason_required_only_when_reachable() {
    use crate::model::ActionRouteKind;
    use crate::problem::ProblemCode;

    let base_400 = [
        ProblemCode::AccessProfileAmbiguous,
        ProblemCode::CallContextInvalid,
        ProblemCode::RequestActingForInvalid,
        ProblemCode::RequestActingForNotApplicable,
        ProblemCode::RequestActingForStatementNotAccepted,
        ProblemCode::RequestInvalid,
    ];
    let with_reason_400 = [
        ProblemCode::AccessProfileAmbiguous,
        ProblemCode::CallContextInvalid,
        ProblemCode::RequestAccessReasonRequired,
        ProblemCode::RequestActingForInvalid,
        ProblemCode::RequestActingForNotApplicable,
        ProblemCode::RequestActingForStatementNotAccepted,
        ProblemCode::RequestInvalid,
    ];
    let get_grant = |principal_claim: &str, readable_fields: Value| {
        json!({
            "principalClaim": principal_claim,
            "requiredScopes": ["registry:directory:write"],
            "requiredPurposes": ["directory-administration"],
            "requireAccessReason": true,
            "operations": ["get"],
            "readableFields": readable_fields,
            "rowBoundaries": "unrestricted"
        })
    };
    let jurisdiction_boundary =
        json!([{"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}]);

    // Positive: admitted profile has a compatible GET grant on the reference-input
    // target with requireAccessReason and reads every observed boundary field.
    let reachable = compile_availability_access_reason_registry(
        "reason-editor",
        get_grant("registry_principal", json!(["jurisdiction"])),
        jurisdiction_boundary.clone(),
        None,
    );
    let openapi = generated_openapi(&reachable);
    let problem_validator = inline_validator(&openapi["components"]["schemas"]["Problem"]);
    let action = reachable
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "update-contact-email")
        .unwrap();
    for kind in [
        ActionRouteKind::Availability,
        ActionRouteKind::Invoke,
        ActionRouteKind::TargetConditions,
    ] {
        let route = reachable
            .actions()
            .routes
            .iter()
            .find(|route| route.action_id == "update-contact-email" && route.kind == kind)
            .unwrap();
        let mut full_expected_vec = if kind == ActionRouteKind::Availability {
            with_reason_400.to_vec()
        } else {
            base_400.to_vec()
        };
        if kind == ActionRouteKind::Invoke {
            full_expected_vec.push(ProblemCode::IdempotencyKeyInvalid);
        }
        let full_expected = &full_expected_vec[..];
        let mut editor_expected_vec = base_400.to_vec();
        if kind == ActionRouteKind::Invoke {
            editor_expected_vec.push(ProblemCode::IdempotencyKeyInvalid);
        }
        let editor_expected = &editor_expected_vec[..];
        assert_problem_examples_match_codes(
            &openapi["components"],
            &problem_validator,
            &openapi["paths"][&route.path]["post"]["responses"]["400"],
            400,
            full_expected,
            &format!("reachable {kind:?} full"),
        );
        for (profile, expected) in [
            ("reason-editor", full_expected),
            ("directory-editor", editor_expected),
        ] {
            let filtered = super::openapi_action_operation(
                route,
                action,
                reachable.entities(),
                super::OpenApiAccessProfiles::Selected(profile),
            );
            assert_problem_examples_match_codes(
                &openapi["components"],
                &problem_validator,
                &filtered["responses"]["400"],
                400,
                expected,
                &format!("reachable {kind:?} selected {profile}"),
            );
        }
    }

    // Positive: canonical id boundary is not a readable field and does not block observe_target.
    let canonical_id_boundary = compile_availability_access_reason_registry(
        "reason-editor",
        get_grant("registry_principal", json!(["name"])),
        json!([{"field": "id", "claim": "contact_id", "operator": "equals"}]),
        None,
    );
    let canonical_openapi = generated_openapi(&canonical_id_boundary);
    assert_problem_examples_match_codes(
        &canonical_openapi["components"],
        &problem_validator,
        &canonical_openapi["paths"]["/v1/actions/update-contact-email/availability"]["post"]
            ["responses"]["400"],
        400,
        &with_reason_400,
        "canonical-id boundary full",
    );

    // Positive vs negative on non-revision commit guard field readability.
    let email_guard = Some(json!({
        "targets": [{"input": "contact", "when": {"field": "email", "equals": "old@example.gov"}}]
    }));
    let readable_guard = compile_availability_access_reason_registry(
        "reason-editor",
        get_grant("registry_principal", json!(["jurisdiction", "email"])),
        jurisdiction_boundary.clone(),
        email_guard.clone(),
    );
    let readable_guard_openapi = generated_openapi(&readable_guard);
    assert_problem_examples_match_codes(
        &readable_guard_openapi["components"],
        &problem_validator,
        &readable_guard_openapi["paths"]["/v1/actions/update-contact-email/availability"]["post"]
            ["responses"]["400"],
        400,
        &with_reason_400,
        "readable guard field full",
    );

    // Negative cases where observe_target cannot reach bind_access_attribution:
    for (case, registry) in [
        (
            "list grant without get",
            compile_availability_access_reason_registry(
                "reason-editor",
                json!({
                    "principalClaim": "registry_principal",
                    "requiredScopes": ["registry:directory:write"],
                    "requiredPurposes": ["directory-administration"],
                    "requireAccessReason": true,
                    "operations": ["list"],
                    "readableFields": ["jurisdiction"],
                    "rowBoundaries": "unrestricted"
                }),
                jurisdiction_boundary.clone(),
                None,
            ),
        ),
        (
            "row boundary field undisclosed on get grant",
            compile_availability_access_reason_registry(
                "reason-editor",
                get_grant("registry_principal", json!(["name"])),
                jurisdiction_boundary.clone(),
                None,
            ),
        ),
        (
            "guard field undisclosed on get grant",
            compile_availability_access_reason_registry(
                "reason-editor",
                get_grant("registry_principal", json!(["jurisdiction"])),
                jurisdiction_boundary.clone(),
                email_guard,
            ),
        ),
        (
            "unadmitted profile carries reason requirement",
            compile_availability_access_reason_registry(
                "unadmitted-reader",
                get_grant("registry_principal", json!(["jurisdiction"])),
                jurisdiction_boundary.clone(),
                None,
            ),
        ),
        (
            "incompatible principalClaim between action and get grant",
            compile_availability_access_reason_registry(
                "reason-editor",
                get_grant("sub", json!(["jurisdiction"])),
                jurisdiction_boundary,
                None,
            ),
        ),
    ] {
        let doc = generated_openapi(&registry);
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == "update-contact-email")
            .unwrap();
        let route = registry
            .actions()
            .routes
            .iter()
            .find(|route| {
                route.action_id == "update-contact-email"
                    && route.kind == ActionRouteKind::Availability
            })
            .unwrap();
        assert_problem_examples_match_codes(
            &doc["components"],
            &problem_validator,
            &doc["paths"][&route.path]["post"]["responses"]["400"],
            400,
            &base_400,
            &format!("{case} full"),
        );
        let filtered = super::openapi_action_operation(
            route,
            action,
            registry.entities(),
            super::OpenApiAccessProfiles::Selected("reason-editor"),
        );
        assert_problem_examples_match_codes(
            &doc["components"],
            &problem_validator,
            &filtered["responses"]["400"],
            400,
            &base_400,
            &format!("{case} selected reason-editor"),
        );
    }
}

const BASE_400: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::AccessProfileAmbiguous,
    crate::problem::ProblemCode::CallContextInvalid,
    crate::problem::ProblemCode::RequestActingForInvalid,
    crate::problem::ProblemCode::RequestActingForNotApplicable,
    crate::problem::ProblemCode::RequestActingForStatementNotAccepted,
    crate::problem::ProblemCode::RequestInvalid,
];
const BASE_403: &[crate::problem::ProblemCode] =
    &[crate::problem::ProblemCode::ProfileNotAuthorized];
const WITH_ACTING_FOR_403: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ActingForNotHeld,
    crate::problem::ProblemCode::ProfileNotAuthorized,
];
const BASE_409: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ActionReceiptAbsent,
    crate::problem::ProblemCode::IdempotencyConflict,
    crate::problem::ProblemCode::MutationConflict,
];
const WITH_ACTING_FOR_CREATE_409: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ActionReceiptAbsent,
    crate::problem::ProblemCode::ActingForTargetOutsideParty,
    crate::problem::ProblemCode::IdempotencyConflict,
    crate::problem::ProblemCode::MutationConflict,
];
const WITH_ACTING_FOR_PATCH_409: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ActionReceiptAbsent,
    crate::problem::ProblemCode::ActingForTargetOutsideParty,
    crate::problem::ProblemCode::ActingForTransferRefused,
    crate::problem::ProblemCode::IdempotencyConflict,
    crate::problem::ProblemCode::MutationConflict,
];
const WITH_VALIDITY_409: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ActionReceiptAbsent,
    crate::problem::ProblemCode::IdempotencyConflict,
    crate::problem::ProblemCode::MembershipValidityOverlap,
    crate::problem::ProblemCode::MutationConflict,
];
const WITH_ACTING_FOR_CREATE_VALIDITY_409: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ActionReceiptAbsent,
    crate::problem::ProblemCode::ActingForTargetOutsideParty,
    crate::problem::ProblemCode::IdempotencyConflict,
    crate::problem::ProblemCode::MembershipValidityOverlap,
    crate::problem::ProblemCode::MutationConflict,
];
const WITH_ACTING_FOR_PATCH_VALIDITY_409: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ActionReceiptAbsent,
    crate::problem::ProblemCode::ActingForTargetOutsideParty,
    crate::problem::ProblemCode::ActingForTransferRefused,
    crate::problem::ProblemCode::IdempotencyConflict,
    crate::problem::ProblemCode::MembershipValidityOverlap,
    crate::problem::ProblemCode::MutationConflict,
];
const PRECONDITION_ONLY_412: &[crate::problem::ProblemCode] =
    &[crate::problem::ProblemCode::PreconditionFailed];
const WITH_GUARD_412: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ActionGuardFailed,
    crate::problem::ProblemCode::PreconditionFailed,
];
const BASE_503: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::ServiceUnavailable,
    crate::problem::ProblemCode::SourceUnavailable,
];
const WITH_ENCRYPTION_503: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::RuntimeFieldEncryptionUnavailable,
    crate::problem::ProblemCode::ServiceUnavailable,
    crate::problem::ProblemCode::SourceUnavailable,
];
const WITH_ACCESS_REASON_400: &[crate::problem::ProblemCode] = &[
    crate::problem::ProblemCode::AccessProfileAmbiguous,
    crate::problem::ProblemCode::CallContextInvalid,
    crate::problem::ProblemCode::RequestAccessReasonRequired,
    crate::problem::ProblemCode::RequestActingForInvalid,
    crate::problem::ProblemCode::RequestActingForNotApplicable,
    crate::problem::ProblemCode::RequestActingForStatementNotAccepted,
    crate::problem::ProblemCode::RequestInvalid,
];

type SelectedCodes<'a> = (&'a str, &'a [crate::problem::ProblemCode]);
type RouteExpectation<'a> = (
    &'a str,
    crate::model::ActionRouteKind,
    u16,
    &'a [crate::problem::ProblemCode],
    &'a [SelectedCodes<'a>],
    &'a str,
);
type ContactGetGrant<'a> = (&'a str, &'a str, &'a [&'a str], bool);

fn compile_contact_action_source(source: &Value, modules: &[Value]) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    let parsed_modules = modules
        .iter()
        .map(|module| {
            crate::contract::parse_module_yaml(&serde_json::to_vec(module).unwrap()).unwrap()
        })
        .collect::<Vec<_>>();
    compile_project(&project, &parsed_modules, CompileProfile::Authoring).unwrap()
}

fn compiled_action<'a>(
    registry: &'a CompiledRegistry,
    action_id: &str,
    context: &str,
) -> &'a crate::model::CompiledAction {
    registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == action_id)
        .unwrap_or_else(|| panic!("{context}: missing action {action_id}"))
}

fn openapi_and_problem_validator(registry: &CompiledRegistry) -> (Value, JSONSchema) {
    let openapi = generated_openapi(registry);
    let validator = inline_validator(&openapi["components"]["schemas"]["Problem"]);
    (openapi, validator)
}

fn for_each_action_view<T: Copy>(
    registry: &CompiledRegistry,
    openapi: &Value,
    route_key: (&str, crate::model::ActionRouteKind),
    full: T,
    selected: &[(&str, T)],
    context: &str,
    mut check: impl FnMut(&Value, T, &str),
) {
    let (action_id, kind) = route_key;
    let action = compiled_action(registry, action_id, context);
    let route = registry
        .actions()
        .routes
        .iter()
        .find(|route| route.action_id == action_id && route.kind == kind)
        .unwrap_or_else(|| panic!("{context}: missing {kind:?} route for {action_id}"));
    check(
        &openapi["paths"][&route.path]["post"],
        full,
        &format!("{context} {kind:?} full"),
    );
    for &(profile_id, expected) in selected {
        let filtered = super::openapi_action_operation(
            route,
            action,
            registry.entities(),
            super::OpenApiAccessProfiles::Selected(profile_id),
        );
        check(
            &filtered,
            expected,
            &format!("{context} {kind:?} selected {profile_id}"),
        );
    }
}

fn assert_route_in_openapi(
    registry: &CompiledRegistry,
    openapi: &Value,
    validator: &JSONSchema,
    check: RouteExpectation<'_>,
) {
    let (action_id, kind, status, full, selected, context) = check;
    let status_key = status.to_string();
    for_each_action_view(
        registry,
        openapi,
        (action_id, kind),
        full,
        selected,
        context,
        |operation, expected, ctx| {
            assert_problem_examples_match_codes(
                &openapi["components"],
                validator,
                &operation["responses"][&status_key],
                status,
                expected,
                ctx,
            );
        },
    );
}

fn assert_action_routes(registry: &CompiledRegistry, checks: &[RouteExpectation<'_>]) -> Value {
    let (openapi, validator) = openapi_and_problem_validator(registry);
    for &check in checks {
        assert_route_in_openapi(registry, &openapi, &validator, check);
    }
    openapi
}

fn assert_editor_503(
    registry: &CompiledRegistry,
    routes: &[(
        &str,
        crate::model::ActionRouteKind,
        &[crate::problem::ProblemCode],
        &str,
    )],
) -> Value {
    let (openapi, validator) = openapi_and_problem_validator(registry);
    for &(action_id, kind, expected, context) in routes {
        assert_route_in_openapi(
            registry,
            &openapi,
            &validator,
            (
                action_id,
                kind,
                503,
                expected,
                &[("directory-editor", expected)],
                context,
            ),
        );
    }
    openapi
}

fn jurisdiction_row_boundary() -> Value {
    json!([{"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"}])
}

fn email_commit_guard() -> Value {
    json!({"targets": [{"input": "contact", "when": {"field": "email", "equals": "old@example.gov"}}]})
}

fn encrypted_contact_source() -> Value {
    let mut source = minimal_project_source();
    source["recordTypes"]["contact"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "secret-note", "apiName": "secretNote", "type": "string",
            "maximumLength": 64, "required": false, "classification": "restricted", "encrypted": true
        }));
    source
}

fn add_create_contact_action(source: &mut Value, extra_input: Option<Value>) {
    let mut inputs = vec![
        json!({"id": "name", "type": "string", "required": true, "minimumLength": 1, "maximumLength": 160, "classification": "internal"}),
        json!({"id": "email", "type": "string", "required": true, "minimumLength": 1, "maximumLength": 254, "classification": "internal"}),
        json!({"id": "jurisdiction", "type": "string", "required": true, "minimumLength": 1, "maximumLength": 40, "classification": "internal"}),
    ];
    let mut set = json!({
        "name": {"fromInput": "name"},
        "email": {"fromInput": "email"},
        "jurisdiction": {"fromInput": "jurisdiction"}
    });
    if let Some(input) = extra_input {
        let id = input["id"].as_str().unwrap().to_owned();
        set[id.as_str()] = json!({"fromInput": id});
        inputs.push(input);
    }
    source["actions"]["create-contact"] = json!({
        "execution": {"mode": "immediate"},
        "inputs": inputs,
        "plan": {"type": "fixed", "effects": [{
            "id": "created", "target": {"recordType": "contact"}, "operation": "create", "set": set
        }]}
    });
    source["accessProfiles"]["directory-editor"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "action": "create-contact", "operations": ["invoke"],
            "targets": [{"recordType": "contact", "rowBoundaries": "unrestricted"}],
            "results": ["created"]
        }));
}

fn contact_observer_registry(
    contact_encrypted: bool,
    directory_editor_gets_contact: bool,
    observer_grant: Option<ContactGetGrant<'_>>,
    action_target_boundaries: Value,
    commit_guards: Option<Value>,
) -> CompiledRegistry {
    let mut source = if contact_encrypted {
        encrypted_contact_source()
    } else {
        minimal_project_source()
    };
    if !directory_editor_gets_contact {
        source["accessProfiles"]["directory-editor"]["permissions"]["records"][0]["operations"] =
            json!(["create", "list", "patch"]);
    }
    if let Some(guards) = commit_guards {
        source["actions"]["update-contact-email"]["commitGuards"] = guards;
    }
    source["accessProfiles"]["observer"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["registry:directory:write"],
        "requiredPurposes": ["directory-administration"],
        "permissions": {"actions": [{
            "action": "update-contact-email", "operations": ["invoke"],
            "targets": [{"recordType": "contact", "rowBoundaries": action_target_boundaries}],
            "results": ["contact-email"]
        }]}
    });
    let modules = observer_grant
        .map(
            |(profile_id, principal_claim, readable_fields, require_access_reason)| {
                let grant = json!({
                    "principalClaim": principal_claim,
                    "requiredScopes": ["registry:directory:write"],
                    "requiredPurposes": ["directory-administration"],
                    "requireAccessReason": require_access_reason,
                    "operations": ["get"],
                    "readableFields": readable_fields,
                    "rowBoundaries": "unrestricted"
                });
                vec![json!({
                    "apiVersion": "id.registrystack.org/formats/breg/module/v1",
                    "kind": "BRegModule",
                    "id": "contact-observer-read",
                    "version": "1",
                    "extendRecordTypes": {"contact": {"accessProfiles": {profile_id: grant}}}
                })]
            },
        )
        .unwrap_or_default();
    compile_contact_action_source(&source, &modules)
}

#[test]
fn immediate_action_412_documents_guard_failed_only_for_observable_field_guards() {
    use crate::model::ActionRouteKind::Invoke;

    let grant = |profile: &'static str, claim: &'static str, fields: &'static [&'static str]| {
        Some((profile, claim, fields, false))
    };
    let (base, with_guard) = (PRECONDITION_ONLY_412, WITH_GUARD_412);
    let both_base = &[("observer", base), ("directory-editor", base)];

    // Positive + caller-filtered split: observer can read guard + boundary fields,
    // while directory-editor has no GET grant so its filtered doc falls back to 412 precondition.failed.
    let split = contact_observer_registry(
        false,
        false,
        grant("observer", "registry_principal", &["jurisdiction", "email"]),
        jurisdiction_row_boundary(),
        Some(email_commit_guard()),
    );
    let split_openapi = assert_action_routes(
        &split,
        &[(
            "update-contact-email",
            Invoke,
            412,
            with_guard,
            &[("observer", with_guard), ("directory-editor", base)],
            "observable field guard split",
        )],
    );
    for path in [
        "/v1/actions/update-contact-email/availability",
        "/v1/actions/update-contact-email/target-conditions",
    ] {
        assert!(
            split_openapi["paths"][path]["post"]["responses"]
                .get("412")
                .is_none(),
            "{path} never emits 412"
        );
    }

    // Positive: canonical id boundary is not a readable field and does not block observation.
    let canonical_id_boundary = contact_observer_registry(
        false,
        false,
        grant("observer", "registry_principal", &["email"]),
        json!([{"field": "id", "claim": "contact_id", "operator": "equals"}]),
        Some(email_commit_guard()),
    );
    assert_action_routes(
        &canonical_id_boundary,
        &[(
            "update-contact-email",
            Invoke,
            412,
            with_guard,
            &[("observer", with_guard)],
            "canonical id boundary guard",
        )],
    );

    // Negatives: revision-only guard or unobservable target falls back to generic 412.
    let email_guard = email_commit_guard();
    let rev_guard = json!({"targets": [{"input": "contact", "revision": "unchanged"}]});
    for (case, editor_gets, observer_grant, guards) in [
        (
            "revisionUnchanged guard only",
            true,
            grant("observer", "registry_principal", &["jurisdiction", "email"]),
            &rev_guard,
        ),
        ("no GET grant on target", false, None, &email_guard),
        (
            "guard field undisclosed on GET grant",
            false,
            grant("observer", "registry_principal", &["jurisdiction"]),
            &email_guard,
        ),
        (
            "row boundary field undisclosed on GET grant",
            false,
            grant("observer", "registry_principal", &["email"]),
            &email_guard,
        ),
        (
            "incompatible principalClaim on GET grant",
            false,
            grant("observer", "sub", &["jurisdiction", "email"]),
            &email_guard,
        ),
        (
            "only unadmitted profile holds GET grant",
            false,
            grant(
                "unadmitted-reader",
                "registry_principal",
                &["jurisdiction", "email"],
            ),
            &email_guard,
        ),
    ] {
        let reg = contact_observer_registry(
            false,
            editor_gets,
            observer_grant,
            jurisdiction_row_boundary(),
            Some(guards.clone()),
        );
        assert_action_routes(
            &reg,
            &[("update-contact-email", Invoke, 412, base, both_base, case)],
        );
    }

    // Negative: two reference inputs where only the unguarded target is observable.
    let mut two_target = minimal_project_source();
    two_target["recordTypes"]["audit-target"] = json!({
        "route": "audit-targets", "primaryDataset": "directory", "mutationMode": "mutable",
        "fields": [{"id": "status", "type": "string", "required": true, "maximumLength": 32, "classification": "internal"}]
    });
    two_target["actions"]["update-contact-email"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "audit", "type": "reference", "target": "audit-target",
            "required": true, "classification": "internal"
        }));
    two_target["actions"]["update-contact-email"]["commitGuards"] = json!({
        "targets": [{"input": "audit", "when": {"field": "status", "equals": "open"}}]
    });
    two_target["accessProfiles"]["directory-editor"]["permissions"]["actions"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"recordType": "audit-target", "rowBoundaries": "unrestricted"}));
    assert_action_routes(
        &compile_contact_action_source(&two_target, &[]),
        &[(
            "update-contact-email",
            Invoke,
            412,
            base,
            &[("directory-editor", base)],
            "guarded target unobservable while sibling target observable",
        )],
    );
}

fn timer_contact_source(
    predicate_field: &str,
    patch_clears_at: bool,
    create_sets_at: bool,
) -> Value {
    let mut source = encrypted_contact_source();
    source["recordTypes"]["contact"]["fields"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({"id": "activates-at", "type": "timestamp", "required": false, "classification": "internal"}),
            json!({"id": "processed", "type": "boolean", "required": false, "classification": "internal"}),
        ]);
    source["recordTypes"]["contact"]["timers"] = json!([{
        "id": "activate", "at": "activates-at",
        "when": {"field": predicate_field, "equals": "ready"},
        "invoke": "activate-contact", "input": {"contact": {"fromRecordId": true}}
    }]);
    source["timerGrants"] = json!([{"recordType": "contact", "timer": "activate"}]);
    source["actions"]["activate-contact"] = json!({
        "execution": {"mode": "immediate"},
        "inputs": [{"id": "contact", "type": "reference", "target": "contact", "required": true, "classification": "internal"}],
        "plan": {"type": "fixed", "effects": [{
            "id": "mark-processed", "target": {"fromInput": "contact"},
            "operation": "patch", "set": {"processed": {"value": true}}
        }]}
    });
    if patch_clears_at {
        source["actions"]["update-contact-email"]["plan"]["effects"][0]["clear"] =
            json!(["activates-at"]);
    }
    add_create_contact_action(
        &mut source,
        create_sets_at.then(|| {
            json!({"id": "activates-at", "type": "timestamp", "required": false, "classification": "internal"})
        }),
    );
    source
}

#[test]
fn immediate_action_503_documents_field_encryption_only_when_reachable() {
    use crate::model::ActionRouteKind::{Availability, Invoke, TargetConditions};

    let (base, enc) = (BASE_503, WITH_ENCRYPTION_503);
    let both_base = &[("observer", base), ("directory-editor", base)];
    let grant = |profile: &'static str, claim: &'static str, fields: &'static [&'static str]| {
        Some((profile, claim, fields, false))
    };

    // Availability positive + caller-filtered split + shared access-reason traversal:
    // contact has an encrypted field (`secret-note`), not even in observer's readableFields;
    // update-contact-email writes only plaintext `email` so Invoke omits encryption 503.
    let avail_split = contact_observer_registry(
        true,
        false,
        Some(("observer", "registry_principal", &["jurisdiction"], true)),
        jurisdiction_row_boundary(),
        None,
    );
    assert_action_routes(
        &avail_split,
        &[
            (
                "update-contact-email",
                Availability,
                503,
                enc,
                &[("observer", enc), ("directory-editor", base)],
                "availability encrypted target split",
            ),
            (
                "update-contact-email",
                Availability,
                400,
                WITH_ACCESS_REASON_400,
                &[("observer", WITH_ACCESS_REASON_400)],
                "availability shared access-reason and encryption traversal",
            ),
            (
                "update-contact-email",
                Invoke,
                503,
                base,
                both_base,
                "invoke writing plaintext only on entity with unrelated encrypted field",
            ),
            (
                "update-contact-email",
                TargetConditions,
                503,
                base,
                both_base,
                "target-conditions never uses field encryption",
            ),
        ],
    );

    // Availability negatives when encrypted target is unreachable by observe_target.
    for (case, observer_grant, guards) in [
        ("availability encrypted target without GET", None, None),
        (
            "availability encrypted target with undisclosed row boundary",
            grant("observer", "registry_principal", &["name"]),
            None,
        ),
        (
            "availability encrypted target with undisclosed guard field",
            grant("observer", "registry_principal", &["jurisdiction"]),
            Some(email_commit_guard()),
        ),
        (
            "availability encrypted target with incompatible principalClaim",
            grant("observer", "sub", &["jurisdiction"]),
            None,
        ),
        (
            "availability encrypted target with unadmitted GET profile",
            grant("unadmitted-reader", "registry_principal", &["jurisdiction"]),
            None,
        ),
    ] {
        let reg = contact_observer_registry(
            true,
            false,
            observer_grant,
            jurisdiction_row_boundary(),
            guards,
        );
        assert_action_routes(
            &reg,
            &[(
                "update-contact-email",
                Availability,
                503,
                base,
                both_base,
                case,
            )],
        );
    }

    // Invoke positives and negatives: Patch (set and clear) and Create (with and without encrypted field).
    let secret_input = || {
        json!({
            "id": "secret-note", "type": "string", "maximumLength": 64,
            "required": false, "classification": "restricted"
        })
    };

    let mut patch_set = encrypted_contact_source();
    patch_set["actions"]["update-contact-email"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(secret_input());
    patch_set["actions"]["update-contact-email"]["plan"]["effects"][0]["set"]["secret-note"] =
        json!({"fromInput": "secret-note"});

    let mut patch_clear = encrypted_contact_source();
    patch_clear["actions"]["update-contact-email"]["plan"]["effects"][0]["clear"] =
        json!(["secret-note"]);

    let mut create_with_secret = encrypted_contact_source();
    add_create_contact_action(&mut create_with_secret, Some(secret_input()));

    let mut create_without_secret = encrypted_contact_source();
    add_create_contact_action(&mut create_without_secret, None);

    assert_editor_503(
        &compile_contact_action_source(&patch_set, &[]),
        &[
            (
                "update-contact-email",
                Invoke,
                enc,
                "patch setting encrypted field",
            ),
            (
                "update-contact-email",
                TargetConditions,
                base,
                "patch setting encrypted field target-conditions",
            ),
        ],
    );
    for (source, action, expected, case) in [
        (
            patch_clear,
            "update-contact-email",
            enc,
            "patch clearing encrypted field",
        ),
        (
            create_with_secret,
            "create-contact",
            enc,
            "create writing encrypted field",
        ),
        (
            create_without_secret,
            "create-contact",
            base,
            "create omitting optional encrypted field",
        ),
    ] {
        assert_editor_503(
            &compile_contact_action_source(&source, &[]),
            &[(action, Invoke, expected, case)],
        );
    }

    // Read-only reference input to an encrypted entity: Availability (with GET)
    // documents 503 encryption, while Invoke (creating only an unencrypted entity) omits it.
    let mut readonly_ref = encrypted_contact_source();
    readonly_ref["recordTypes"]["note"] = json!({
        "route": "notes", "primaryDataset": "directory", "mutationMode": "mutable",
        "fields": [
            {"id": "contact", "type": "reference", "target": "contact", "required": true, "classification": "internal"},
            {"id": "body", "type": "string", "required": true, "maximumLength": 64, "classification": "internal"}
        ]
    });
    readonly_ref["actions"]["add-note"] = json!({
        "execution": {"mode": "immediate"},
        "inputs": [
            {"id": "contact", "type": "reference", "target": "contact", "required": true, "classification": "internal"},
            {"id": "body", "type": "string", "required": true, "maximumLength": 64, "classification": "internal"}
        ],
        "plan": {"type": "fixed", "effects": [{
            "id": "created-note", "target": {"recordType": "note"}, "operation": "create",
            "set": {"contact": {"fromInput": "contact"}, "body": {"fromInput": "body"}}
        }]}
    });
    readonly_ref["accessProfiles"]["directory-editor"]["permissions"]["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "action": "add-note", "operations": ["invoke"],
            "targets": [
                {"recordType": "contact", "rowBoundaries": "unrestricted"},
                {"recordType": "note", "rowBoundaries": "unrestricted"}
            ],
            "results": ["created-note"]
        }));
    assert_editor_503(
        &compile_contact_action_source(&readonly_ref, &[]),
        &[
            (
                "add-note",
                Availability,
                enc,
                "read-only reference to encrypted target availability",
            ),
            (
                "add-note",
                Invoke,
                base,
                "read-only reference to encrypted target invoke",
            ),
        ],
    );

    // Scripted handler writing encrypted field preserves 422 refusal examples and documents 503 encryption.
    let mut scripted = encrypted_contact_source();
    scripted["actionPlans"] = json!({"update-plan": {
        "runtime": "rhai", "source": "plans/update.rhai", "entrypoint": "plan",
        "abi": "registry.action-plan/v1", "capabilities": []
    }});
    scripted["actions"]["update-contact-email"]["plan"] = json!({
        "type": "scripted", "actionPlan": "update-plan", "inputs": ["contact", "email"],
        "refusals": [{"code": "reserved-email", "label": "That email is reserved."}],
        "writes": [{
            "id": "contact-email", "target": {"fromInput": "contact"},
            "operation": "patch", "fields": ["email", "secret-note"]
        }]
    });
    let scripted_project = parse_project_json(&serde_json::to_vec(&scripted).unwrap()).unwrap();
    let scripted_registry = compile_project_with_assets(
        &scripted_project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "plans/update.rhai".into(),
            bytes: br#"fn plan(ctx) { #{effects: []} }"#.to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .unwrap();
    let scripted_openapi = assert_editor_503(
        &scripted_registry,
        &[(
            "update-contact-email",
            Invoke,
            enc,
            "scripted handler writing encrypted field",
        )],
    );
    assert!(
        scripted_openapi["paths"]["/v1/actions/update-contact-email"]["post"]["responses"]["422"]
            ["content"]["application/problem+json"]["examples"]
            .get("action.refused/reserved-email")
            .is_some()
    );

    // Timer predicate paths: encrypted timer predicate materialization during stage_record_timers.
    // row_to_current keeps all fields (including null) in the row map, materialize_timer_predicate_fields
    // requires field_encryption whenever timer.at is set (even for a null predicate member), and
    // Availability is only emitted for immediate actions with reference inputs.
    for (case, predicate_field, patch_clears_at, create_sets_at, patch_503, create_503) in [
        (
            "encrypted timer predicate",
            "secret-note",
            false,
            true,
            enc,
            enc,
        ),
        ("skipped timer.at", "secret-note", true, false, base, base),
        ("plaintext timer predicate", "name", false, true, base, base),
    ] {
        let reg = compile_contact_action_source(
            &timer_contact_source(predicate_field, patch_clears_at, create_sets_at),
            &[],
        );
        assert_editor_503(
            &reg,
            &[
                ("update-contact-email", Invoke, patch_503, case),
                ("update-contact-email", TargetConditions, base, case),
                ("create-contact", Invoke, create_503, case),
            ],
        );
    }
}

type ActingForExpectation<'a> = (
    &'a [crate::problem::ProblemCode],
    &'a [crate::problem::ProblemCode],
);
type SelectedActingFor<'a> = (&'a str, ActingForExpectation<'a>);
type ActingForCheck<'a> = (
    &'a str,
    &'a [crate::model::ActionRouteKind],
    ActingForExpectation<'a>,
    &'a [SelectedActingFor<'a>],
    &'a [crate::problem::ProblemCode],
);

fn organisation_stewardship_source() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../../products/breg/examples/organisation-stewardship/registry.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value()
}

fn permission_acting_for(
    registry: &CompiledRegistry,
    action_id: &str,
    profile_id: &str,
) -> Option<crate::access::ActingForExplanation> {
    let permission = compiled_action(registry, action_id, "permission_acting_for")
        .permissions
        .iter()
        .find(|permission| permission.profile_id == profile_id)
        .unwrap_or_else(|| panic!("missing permission {profile_id} on {action_id}"));
    crate::acting_for::explain_grant(
        registry.entities(),
        permission
            .entity_target_locks()
            .map(|t| (t.entity_id.as_str(), t.membership_boundaries.as_slice())),
    )
}

fn assert_acting_for_headers(operation: &Value, expected: bool, context: &str) {
    const HEADER: &str = "Registry-Acting-For";
    let uuid_schema = json!({"type": "string", "format": "uuid"});
    let check_uuid = |entry: &Value, site: &str| {
        assert_eq!(
            entry["required"], false,
            "{context}: {HEADER} {site} optional"
        );
        assert_eq!(
            entry["schema"], uuid_schema,
            "{context}: {HEADER} {site} schema"
        );
    };
    let request_headers = operation["parameters"]
        .as_array()
        .unwrap_or_else(|| panic!("{context}: missing parameters"))
        .iter()
        .filter(|param| param["in"] == "header" && param["name"] == HEADER)
        .collect::<Vec<_>>();
    assert_eq!(
        request_headers.len(),
        usize::from(expected),
        "{context}: {HEADER} param count"
    );
    if let Some(&header) = request_headers.first() {
        check_uuid(header, "request");
    }
    let mut saw_2xx = false;
    for (status, response) in operation["responses"]
        .as_object()
        .unwrap_or_else(|| panic!("{context}: missing responses"))
    {
        let echo = response["headers"].get(HEADER);
        let is_2xx = status.starts_with('2');
        saw_2xx |= is_2xx;
        if is_2xx && expected {
            let header = echo.unwrap_or_else(|| panic!("{context}: missing {HEADER} on {status}"));
            check_uuid(header, status);
        } else {
            assert!(echo.is_none(), "{context}: unexpected {HEADER} on {status}");
        }
    }
    assert!(saw_2xx, "{context}: expected a 2xx response");
}

fn assert_acting_for_routes(
    registry: &CompiledRegistry,
    case: &str,
    checks: &[ActingForCheck<'_>],
) {
    use crate::problem::ProblemCode::{
        ActingForNotHeld, AuthenticationRefused, IdempotencyExpired, RequestTimeout,
        ResourceNotFound, UnsupportedMediaType,
    };

    let (openapi, validator) = openapi_and_problem_validator(registry);
    for &(action_id, kinds, full, selected, invoke_412) in checks {
        let context = format!("{case} {action_id}");
        for &kind in kinds {
            for_each_action_view(
                registry,
                &openapi,
                (action_id, kind),
                full,
                selected,
                &context,
                |op, (expected_403, expected_409), ctx| {
                    assert_acting_for_headers(op, expected_403.contains(&ActingForNotHeld), ctx);
                    let responses = &op["responses"];
                    let check = |status: u16, expected: &[crate::problem::ProblemCode]| {
                        assert_problem_examples_match_codes(
                            &openapi["components"],
                            &validator,
                            &responses[&status.to_string()],
                            status,
                            expected,
                            ctx,
                        );
                    };
                    let mut expected_400_for_kind = BASE_400.to_vec();
                    if kind == crate::model::ActionRouteKind::Invoke {
                        expected_400_for_kind
                            .push(crate::problem::ProblemCode::IdempotencyKeyInvalid);
                    }
                    for (status, expected) in [
                        (400, &expected_400_for_kind[..]),
                        (401, &[AuthenticationRefused][..]),
                        (403, expected_403),
                        (404, &[ResourceNotFound][..]),
                        (415, &[UnsupportedMediaType][..]),
                        (503, BASE_503),
                        (504, &[RequestTimeout][..]),
                    ] {
                        check(status, expected);
                    }
                    if kind == crate::model::ActionRouteKind::Invoke {
                        check(409, expected_409);
                        check(410, &[IdempotencyExpired]);
                        check(412, invoke_412);
                    } else {
                        for status in ["409", "410", "412"] {
                            assert!(responses.get(status).is_none(), "{ctx}: omits {status}");
                        }
                    }
                },
            );
        }
    }
}

fn membership_target(record_type: &str, field: &str, membership: &str) -> Value {
    json!({"recordType": record_type, "rowBoundaries": [{"field": field, "membership": membership}]})
}

fn grant_facility_action(source: &mut Value, profile_id: &str, action_id: &str, targets: Value) {
    let grant = json!({
        "action": action_id, "operations": ["invoke"], "results": ["facility"], "targets": targets
    });
    if let Some(actions) = source["accessProfiles"]
        .get_mut(profile_id)
        .and_then(|profile| profile["permissions"]["actions"].as_array_mut())
    {
        actions.push(grant);
    } else {
        source["accessProfiles"][profile_id] = json!({
            "principalClaim": "registry_principal",
            "requiredScopes": ["registry:organisations:steward"],
            "requiredPurposes": ["organisation-administration"],
            "permissions": {"actions": [grant]}
        });
    }
}

fn add_facility_relabel_action(
    source: &mut Value,
    action_id: &str,
    extra_reference_target: Option<&str>,
) {
    let mut inputs = vec![
        json!({"id": "facility", "apiName": "facilityId", "type": "reference", "target": "facility", "required": true, "classification": "internal"}),
        json!({"id": "label", "type": "string", "required": true, "minimumLength": 1, "maximumLength": 160, "classification": "internal"}),
    ];
    if let Some(target) = extra_reference_target {
        inputs.push(json!({"id": target, "apiName": format!("{target}Id"), "type": "reference", "target": target, "required": true, "classification": "internal"}));
    }
    source["actions"][action_id] = json!({
        "execution": {"mode": "immediate"},
        "inputs": inputs,
        "plan": {"type": "fixed", "effects": [{
            "id": "facility", "target": {"fromInput": "facility"},
            "operation": "patch", "set": {"label": {"fromInput": "label"}}
        }]}
    });
}

#[test]
fn immediate_action_acting_for_headers_and_403_follow_usable_permissions() {
    use crate::model::ActionRouteKind::{Availability, Invoke, TargetConditions};
    use crate::problem::ProblemCode::{
        ActingForNotHeld, ProfileNotAuthorized, WriteOutsideBoundary,
    };

    let all = &[Invoke, TargetConditions, Availability];
    let inv_avail = &[Invoke, Availability];
    let write_outside_403: &[_] = &[ProfileNotAuthorized, WriteOutsideBoundary];
    let acting_for_and_write_outside_403: &[_] =
        &[ActingForNotHeld, ProfileNotAuthorized, WriteOutsideBoundary];
    let (registrar, steward) = ("registrar", "organisation-steward");

    // Part 1: authored organisation-stewardship covers usable single-profile
    // actions plus no-membership controls (including conditional write.outside-boundary).
    let authored = compile_contact_action_source(&organisation_stewardship_source(), &[]);
    for (action_id, profile_id, usable) in [
        ("appoint-member", steward, Some(true)),
        ("remove-member", steward, Some(true)),
        ("name-steward", registrar, None),
        ("end-stewardship", registrar, None),
        ("rename-organisation", registrar, None),
        ("register-facility", registrar, None),
    ] {
        assert_eq!(
            permission_acting_for(&authored, action_id, profile_id).map(|g| g.usable),
            usable,
            "{action_id} {profile_id}"
        );
    }

    assert_acting_for_routes(
        &authored,
        "authored",
        &[
            (
                "rename-organisation",
                all,
                (BASE_403, BASE_409),
                &[(registrar, (BASE_403, BASE_409))],
                PRECONDITION_ONLY_412,
            ),
            (
                "register-facility",
                &[Invoke],
                (write_outside_403, BASE_409),
                &[(registrar, (write_outside_403, BASE_409))],
                PRECONDITION_ONLY_412,
            ),
            (
                "register-facility",
                &[Availability],
                (BASE_403, BASE_409),
                &[(registrar, (BASE_403, BASE_409))],
                PRECONDITION_ONLY_412,
            ),
            (
                "name-steward",
                &[Invoke],
                (write_outside_403, BASE_409),
                &[(registrar, (write_outside_403, BASE_409))],
                PRECONDITION_ONLY_412,
            ),
            (
                "name-steward",
                &[Availability],
                (BASE_403, BASE_409),
                &[(registrar, (BASE_403, BASE_409))],
                PRECONDITION_ONLY_412,
            ),
            (
                "end-stewardship",
                inv_avail,
                (BASE_403, BASE_409),
                &[(registrar, (BASE_403, BASE_409))],
                WITH_GUARD_412,
            ),
            (
                "appoint-member",
                inv_avail,
                (WITH_ACTING_FOR_403, WITH_ACTING_FOR_CREATE_409),
                &[(steward, (WITH_ACTING_FOR_403, WITH_ACTING_FOR_CREATE_409))],
                PRECONDITION_ONLY_412,
            ),
            (
                "remove-member",
                inv_avail,
                (WITH_ACTING_FOR_403, WITH_ACTING_FOR_PATCH_409),
                &[(steward, (WITH_ACTING_FOR_403, WITH_ACTING_FOR_PATCH_409))],
                WITH_GUARD_412,
            ),
        ],
    );

    // Part 2: multi-profile split across Invoke, TargetConditions, and Availability
    // (including Availability without a target GET grant, per availability.rs:95-125),
    // plus combined acting-for.not-held and write.outside-boundary on Invoke.
    let mut split_source = organisation_stewardship_source();
    add_facility_relabel_action(&mut split_source, "relabel-facility", None);
    for (profile_id, action_id, targets) in [
        (
            registrar,
            "relabel-facility",
            json!([{"recordType": "facility", "rowBoundaries": jurisdiction_row_boundary()}]),
        ),
        (
            steward,
            "relabel-facility",
            json!([membership_target("facility", "organization", "stewardship")]),
        ),
        (
            steward,
            "register-facility",
            json!([
                {
                    "recordType": "facility",
                    "rowBoundaries": [
                        {"field": "jurisdiction", "claim": "jurisdiction", "operator": "equals"},
                        {"field": "organization", "membership": "stewardship"}
                    ]
                },
                membership_target("organization", "id", "stewardship")
            ]),
        ),
    ] {
        grant_facility_action(&mut split_source, profile_id, action_id, targets);
    }
    let split = compile_contact_action_source(&split_source, &[]);
    for (action_id, profile_id, usable) in [
        ("relabel-facility", steward, Some(true)),
        ("relabel-facility", registrar, None),
        ("register-facility", steward, Some(true)),
    ] {
        assert_eq!(
            permission_acting_for(&split, action_id, profile_id).map(|g| g.usable),
            usable,
            "{action_id} {profile_id}"
        );
    }

    assert_acting_for_routes(
        &split,
        "split",
        &[
            (
                "relabel-facility",
                all,
                (WITH_ACTING_FOR_403, WITH_ACTING_FOR_PATCH_409),
                &[
                    (steward, (WITH_ACTING_FOR_403, WITH_ACTING_FOR_PATCH_409)),
                    (registrar, (BASE_403, BASE_409)),
                ],
                PRECONDITION_ONLY_412,
            ),
            (
                "register-facility",
                &[Invoke],
                (acting_for_and_write_outside_403, WITH_ACTING_FOR_CREATE_409),
                &[
                    (
                        steward,
                        (acting_for_and_write_outside_403, WITH_ACTING_FOR_CREATE_409),
                    ),
                    (registrar, (write_outside_403, BASE_409)),
                ],
                PRECONDITION_ONLY_412,
            ),
            (
                "register-facility",
                &[Availability],
                (WITH_ACTING_FOR_403, WITH_ACTING_FOR_CREATE_409),
                &[
                    (steward, (WITH_ACTING_FOR_403, WITH_ACTING_FOR_CREATE_409)),
                    (registrar, (BASE_403, BASE_409)),
                ],
                PRECONDITION_ONLY_412,
            ),
        ],
    );
}

#[test]
fn immediate_action_unusable_membership_omits_acting_for_headers_and_403() {
    use crate::model::ActionRouteKind::{Availability, Invoke, TargetConditions};

    let all = &[Invoke, TargetConditions, Availability];
    let (partial, dual, steward) = (
        "partial-steward",
        "dual-key-steward",
        "organisation-steward",
    );
    let mut source = organisation_stewardship_source();
    source["recordTypes"]["region"] = json!({
        "route": "regions", "primaryDataset": "organisations", "mutationMode": "mutable",
        "fields": [{"id": "name", "type": "string", "required": true, "minimumLength": 1, "maximumLength": 80, "classification": "internal"}]
    });
    source["recordTypes"]["region-stewardship"] = json!({
        "route": "region-stewardships", "primaryDataset": "organisations",
        "mutationMode": "mutable", "classification": "restricted",
        "membership": {"key": "region", "principal": "principal", "active": "active", "profiles": [dual]},
        "fields": [
            {"id": "region", "type": "reference", "target": "region", "required": true, "classification": "internal"},
            {"id": "principal", "type": "string", "required": true, "minimumLength": 1, "maximumLength": 80, "classification": "restricted"},
            {"id": "active", "type": "boolean", "required": true, "classification": "internal"}
        ]
    });
    source["recordTypes"]["stewardship"]["membership"]["profiles"]
        .as_array_mut()
        .unwrap()
        .extend([json!(partial), json!(dual)]);

    let facility_stewardship = membership_target("facility", "organization", "stewardship");
    for (profile_id, action_id, extra_target, second_target) in [
        (
            partial,
            "partial-relabel-facility",
            "organization",
            json!({"recordType": "organization", "rowBoundaries": "unrestricted"}),
        ),
        (
            dual,
            "dual-key-relabel-facility",
            "region",
            membership_target("region", "id", "region-stewardship"),
        ),
    ] {
        add_facility_relabel_action(&mut source, action_id, Some(extra_target));
        grant_facility_action(
            &mut source,
            profile_id,
            action_id,
            json!([facility_stewardship.clone(), second_target]),
        );
    }

    // Unusable grants alone must omit Registry-Acting-For headers and 403 acting-for.not-held
    // in both Full and Selected documents across all three immediate Action route kinds.
    let unusable_only = compile_contact_action_source(&source, &[]);
    for (action_id, profile_id, unbounded, keys) in [
        (
            "partial-relabel-facility",
            partial,
            &["organization"][..],
            &["organization"][..],
        ),
        (
            "dual-key-relabel-facility",
            dual,
            &[][..],
            &["organization", "region"][..],
        ),
    ] {
        let grant = permission_acting_for(&unusable_only, action_id, profile_id)
            .unwrap_or_else(|| panic!("{profile_id} carries a membership explanation"));
        assert!(!grant.usable, "{profile_id}");
        assert_eq!(grant.unbounded_targets, unbounded, "{profile_id}");
        assert_eq!(grant.key_record_types, keys, "{profile_id}");
    }

    assert_acting_for_routes(
        &unusable_only,
        "unusable",
        &[
            (
                "partial-relabel-facility",
                all,
                (BASE_403, BASE_409),
                &[(partial, (BASE_403, BASE_409))],
                PRECONDITION_ONLY_412,
            ),
            (
                "dual-key-relabel-facility",
                all,
                (BASE_403, BASE_409),
                &[(dual, (BASE_403, BASE_409))],
                PRECONDITION_ONLY_412,
            ),
        ],
    );

    // Adding a usable permission beside the unusable one advertises acting-for in Full
    // and Selected(usable), while Selected(unusable) still omits headers and 403 acting-for.not-held.
    grant_facility_action(
        &mut source,
        steward,
        "partial-relabel-facility",
        json!([
            facility_stewardship,
            membership_target("organization", "id", "stewardship")
        ]),
    );
    let mixed = compile_contact_action_source(&source, &[]);
    assert!(
        permission_acting_for(&mixed, "partial-relabel-facility", steward)
            .is_some_and(|grant| grant.usable)
    );
    assert_acting_for_routes(
        &mixed,
        "mixed",
        &[(
            "partial-relabel-facility",
            all,
            (WITH_ACTING_FOR_403, WITH_ACTING_FOR_PATCH_409),
            &[
                (steward, (WITH_ACTING_FOR_403, WITH_ACTING_FOR_PATCH_409)),
                (partial, (BASE_403, BASE_409)),
            ],
            PRECONDITION_ONLY_412,
        )],
    );
}

#[test]
fn immediate_action_409_gates_validity_overlap_and_handler_targets() {
    use crate::model::ActionRouteKind::{Availability, Invoke, TargetConditions};

    let (registrar, steward) = ("registrar", "organisation-steward");
    let mut source = organisation_stewardship_source();
    let timestamp_field = |id: &str| json!({"id": id, "type": "timestamp", "required": false, "classification": "internal"});
    source["recordTypes"]["membership"]["fields"]
        .as_array_mut()
        .unwrap()
        .extend([
            timestamp_field("valid-from"),
            timestamp_field("valid-until"),
        ]);
    source["recordTypes"]["membership"]["membership"]["validity"] =
        json!({"from": "valid-from", "until": "valid-until"});
    source["recordTypes"]["stewardship"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(timestamp_field("valid-from"));
    source["recordTypes"]["stewardship"]["membership"]["validity"] = json!({"from": "valid-from"});

    // Read-only reference to validity-bearing membership while only creating facility.
    let mut note_action = source["actions"]["register-facility"].clone();
    note_action["inputs"].as_array_mut().unwrap().push(json!({
        "id": "membership", "apiName": "membershipId", "type": "reference",
        "target": "membership", "required": true, "classification": "internal"
    }));
    source["actions"]["note-facility-for-member"] = note_action;
    grant_facility_action(
        &mut source,
        registrar,
        "note-facility-for-member",
        json!([
            {"recordType": "membership", "rowBoundaries": "unrestricted"},
            {"recordType": "organization", "rowBoundaries": jurisdiction_row_boundary()},
            {"recordType": "facility", "rowBoundaries": jurisdiction_row_boundary()}
        ]),
    );

    // Scripted handlers: Create/Patch on facility (no validity) and membership (with validity).
    source["actionPlans"] = json!({"handler-plan": {
        "runtime": "rhai", "source": "plans/handler.rhai", "entrypoint": "plan",
        "abi": "registry.action-plan/v1", "capabilities": []
    }});
    add_facility_relabel_action(&mut source, "scripted-patch-facility", None);
    let mut scripted_membership_create = source["actions"]["appoint-member"].clone();
    scripted_membership_create["inputs"][1]["classification"] = json!("internal");
    let organization_jurisdiction =
        json!({"recordType": "organization", "rowBoundaries": jurisdiction_row_boundary()});
    let facility_jurisdiction =
        json!({"recordType": "facility", "rowBoundaries": jurisdiction_row_boundary()});
    let membership_unrestricted =
        json!({"recordType": "membership", "rowBoundaries": "unrestricted"});
    let organization_stewardship = membership_target("organization", "id", "stewardship");
    let facility_stewardship = membership_target("facility", "organization", "stewardship");
    let membership_stewardship = membership_target("membership", "organization", "stewardship");

    for (id, base, inputs, write, result, steward_targets, registrar_targets) in [
        (
            "scripted-create-facility",
            source["actions"]["register-facility"].clone(),
            json!(["organization", "label", "jurisdiction"]),
            json!({"id": "facility", "target": {"recordType": "facility"}, "operation": "create", "fields": ["organization", "label", "jurisdiction"]}),
            "facility",
            json!([
                facility_stewardship.clone(),
                organization_stewardship.clone()
            ]),
            json!([
                facility_jurisdiction.clone(),
                organization_jurisdiction.clone()
            ]),
        ),
        (
            "scripted-patch-facility",
            source["actions"]["scripted-patch-facility"].clone(),
            json!(["facility", "label"]),
            json!({"id": "facility", "target": {"fromInput": "facility"}, "operation": "patch", "fields": ["label"]}),
            "facility",
            json!([facility_stewardship]),
            json!([facility_jurisdiction]),
        ),
        (
            "scripted-create-membership",
            scripted_membership_create,
            json!(["organization", "principal"]),
            json!({"id": "membership", "target": {"recordType": "membership"}, "operation": "create", "fields": ["organization", "principal", "active"]}),
            "membership",
            json!([membership_stewardship.clone(), organization_stewardship]),
            json!([membership_unrestricted.clone(), organization_jurisdiction]),
        ),
        (
            "scripted-patch-membership",
            source["actions"]["remove-member"].clone(),
            json!(["membership"]),
            json!({"id": "membership", "target": {"fromInput": "membership"}, "operation": "patch", "fields": ["active"]}),
            "membership",
            json!([membership_stewardship]),
            json!([membership_unrestricted]),
        ),
    ] {
        let mut action = base;
        action.as_object_mut().unwrap().remove("commitGuards");
        action["execution"] = json!({"mode": "immediate"});
        action["plan"] = json!({
            "type": "scripted", "actionPlan": "handler-plan",
            "inputs": inputs, "writes": [write]
        });
        source["actions"][id] = action;
        for (profile, targets) in [(steward, steward_targets), (registrar, registrar_targets)] {
            source["accessProfiles"][profile]["permissions"]["actions"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "action": id, "operations": ["invoke"], "results": [result], "targets": targets
                }));
        }
    }

    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project_with_assets(
        &project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "plans/handler.rhai".into(),
            bytes: br#"fn plan(ctx) { #{effects: []} }"#.to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .unwrap();

    let (openapi, validator) = openapi_and_problem_validator(&registry);
    let invoke_checks: &[(&str, &[crate::problem::ProblemCode], &[SelectedCodes<'_>])] = &[
        (
            "appoint-member",
            WITH_ACTING_FOR_CREATE_VALIDITY_409,
            &[
                (steward, WITH_ACTING_FOR_CREATE_VALIDITY_409),
                (registrar, BASE_409),
            ],
        ),
        (
            "remove-member",
            WITH_ACTING_FOR_PATCH_VALIDITY_409,
            &[
                (steward, WITH_ACTING_FOR_PATCH_VALIDITY_409),
                (registrar, BASE_409),
            ],
        ),
        (
            "name-steward",
            WITH_VALIDITY_409,
            &[(registrar, WITH_VALIDITY_409)],
        ),
        (
            "end-stewardship",
            WITH_VALIDITY_409,
            &[(registrar, WITH_VALIDITY_409)],
        ),
        ("register-facility", BASE_409, &[(registrar, BASE_409)]),
        ("rename-organisation", BASE_409, &[(registrar, BASE_409)]),
        (
            "note-facility-for-member",
            BASE_409,
            &[(registrar, BASE_409)],
        ),
        (
            "scripted-create-facility",
            WITH_ACTING_FOR_CREATE_409,
            &[(steward, WITH_ACTING_FOR_CREATE_409), (registrar, BASE_409)],
        ),
        (
            "scripted-patch-facility",
            WITH_ACTING_FOR_PATCH_409,
            &[(steward, WITH_ACTING_FOR_PATCH_409), (registrar, BASE_409)],
        ),
        (
            "scripted-create-membership",
            WITH_ACTING_FOR_CREATE_VALIDITY_409,
            &[
                (steward, WITH_ACTING_FOR_CREATE_VALIDITY_409),
                (registrar, WITH_VALIDITY_409),
            ],
        ),
        (
            "scripted-patch-membership",
            WITH_ACTING_FOR_PATCH_VALIDITY_409,
            &[
                (steward, WITH_ACTING_FOR_PATCH_VALIDITY_409),
                (registrar, WITH_VALIDITY_409),
            ],
        ),
    ];
    for &(action_id, full, selected) in invoke_checks {
        assert_route_in_openapi(
            &registry,
            &openapi,
            &validator,
            (action_id, Invoke, 409, full, selected, action_id),
        );
    }

    for (action_id, kind) in [
        ("appoint-member", Availability),
        ("remove-member", Availability),
        ("scripted-patch-facility", TargetConditions),
        ("scripted-patch-facility", Availability),
        ("scripted-patch-membership", TargetConditions),
        ("scripted-patch-membership", Availability),
    ] {
        let route = registry
            .actions()
            .routes
            .iter()
            .find(|route| route.action_id == action_id && route.kind == kind)
            .unwrap_or_else(|| panic!("missing {kind:?} route for {action_id}"));
        assert!(
            openapi["paths"][&route.path]["post"]["responses"]
                .get("409")
                .is_none(),
            "{action_id} {kind:?} omits 409"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0

use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::{parse_project_json, Operation};
use registry_breg::diagnostics::DiagnosticSeverity;
use registry_breg::model::{
    ActionRouteKind, CompiledActionTargetPermission, CompiledActionTargetUseSource,
    CompiledPlanTargetBinding, CompiledPlanValue,
};

fn compile_json(
    source: &[u8],
) -> Result<registry_breg::CompiledRegistry, registry_breg::CompileFailure> {
    let project = parse_project_json(source)?;
    compile_project(&project, &[], CompileProfile::Authoring)
}

#[test]
fn permission_targets_without_discriminators_are_refused() {
    let error = serde_json::from_value::<CompiledActionTargetPermission>(serde_json::json!({
        "recordType": "person",
        "rowBoundaries": []
    }))
    .expect_err("a permission target names its operation and source");

    assert!(
        error.to_string().contains("missing field `operation`"),
        "{error}"
    );

    let error = serde_json::from_value::<CompiledActionTargetPermission>(serde_json::json!({
        "recordType": "person",
        "operation": "create",
        "rowBoundaries": []
    }))
    .expect_err("a permission target names its source");

    assert!(
        error.to_string().contains("missing field `source`"),
        "{error}"
    );
}

fn optional_patch_target_project() -> serde_json::Value {
    let mut source: serde_json::Value =
        serde_json::from_str(&household_contact_project("")).unwrap();
    source["actions"]["register-household-contact"]["inputs"][0]["required"] =
        serde_json::json!(false);
    // This input also supplies a membership link. Keep that link nullable so
    // the fixture reaches patch-target admission rather than value typing.
    source["recordTypes"]["group-membership"]["fields"][1]["required"] = serde_json::json!(false);
    source
}

fn assert_optional_patch_target_refused(source: serde_json::Value) {
    let failure = compile_json(&serde_json::to_vec(&source).unwrap())
        .expect_err("a fixed patch target must be required");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.action.effect-target-required"
                && diagnostic.path
                    == "actions[register-household-contact].plan.effects[].target.fromInput"
                && diagnostic.message.contains("`household`")
        }),
        "{failure:?}"
    );
}

#[test]
fn fixed_patch_target_from_an_optional_input_is_refused_at_compile() {
    assert_optional_patch_target_refused(optional_patch_target_project());
}

#[test]
fn proposal_patch_target_from_an_optional_input_is_refused_at_compile() {
    use serde_json::json;

    let mut source = optional_patch_target_project();
    source["actions"]["register-household-contact"]["execution"] = json!({
        "mode": "proposal",
        "proposal": {
            "review": {"type": "none"},
            "application": {"mode": "manual"},
            "retention": {"mode": "retain"}
        }
    });
    source["accessProfiles"]["contact-registrar"]["permissions"]["actions"][0]["operations"] =
        json!(["start"]);
    assert_optional_patch_target_refused(source);
}

fn structured_input_project(schema: serde_json::Value) -> serde_json::Value {
    let mut source: serde_json::Value =
        serde_json::from_str(&household_contact_project("")).unwrap();
    source["actions"]["register-household-contact"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "details", "type": "structured", "classification": "restricted",
            "maximumBytes": 1024, "schema": schema
        }));
    source
}

#[test]
fn structured_input_schema_accepting_null_is_refused_at_compile() {
    use serde_json::json;

    // Structured schemas must declare a closed object at the root even with anyOf.
    for schema in [
        json!({"type": ["object", "null"], "additionalProperties": false}),
        json!({
            "type": ["object", "null"], "additionalProperties": false,
            "anyOf": [{"type": "object", "additionalProperties": false}, {"type": "null"}]
        }),
    ] {
        let source = structured_input_project(schema);
        let failure = compile_json(&serde_json::to_vec(&source).unwrap())
            .expect_err("a structured input must reject null");
        assert!(
            failure.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "breg.action.input-structured-nullable"
                    && diagnostic.path == "actions[register-household-contact].inputs[]"
            }),
            "{failure:?}"
        );
    }
}

#[test]
fn structured_input_schema_without_null_still_compiles() {
    let source = structured_input_project(serde_json::json!({
        "type": "object", "additionalProperties": false
    }));
    compile_json(&serde_json::to_vec(&source).unwrap()).expect("non-null structured input");
}

#[test]
fn invoke_schema_requires_fixed_patch_targets() {
    let compiled = compile_json(household_contact_project("").as_bytes()).unwrap();
    let schema: serde_json::Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/action-schemas/register-household-contact.invoke.input.schema.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let mut input = serde_json::json!({
        "input": {
            "householdId": "550e8400-e29b-41d4-a716-446655440000",
            "personCode": "PERSON-1", "legalName": "Example Person"
        },
        "preconditions": {"householdId": {"ifMatch": "\"condition\""}}
    });
    assert!(validator.is_valid(&input));
    input["input"]["householdId"] = serde_json::Value::Null;
    assert!(!validator.is_valid(&input));
    input["input"]
        .as_object_mut()
        .unwrap()
        .remove("householdId");
    assert!(!validator.is_valid(&input));
}

#[test]
fn handler_response_schema_accepts_omitted_slots_across_overlapping_grant_results() {
    use registry_breg::compiler::compile_project_with_assets;
    use registry_breg::contract::ModuleAssetSource;
    use serde_json::{json, Value};

    let mut source: Value = serde_json::from_str(&household_contact_project("")).unwrap();
    let effects = source["actions"]["register-household-contact"]["plan"]["effects"].take();
    let writes = effects
        .as_array()
        .unwrap()
        .iter()
        .map(|effect| {
            json!({
                "id": effect["id"], "target": effect["target"], "operation": effect["operation"],
                "fields": effect["set"].as_object().unwrap().keys().collect::<Vec<_>>()
            })
        })
        .collect::<Vec<_>>();
    source["actionPlans"] = json!({"contact-plan": {"runtime":"rhai","source":"scripts/handler.rhai","entrypoint":"handle","abi":"registry.action-plan/v1"}});
    source["actions"]["register-household-contact"]["plan"] = json!({"type":"scripted","actionPlan":"contact-plan","inputs":["household","person-code","legal-name"],"writes":writes});

    let mut limited = source["accessProfiles"]["contact-registrar"].clone();
    limited["default"] = json!(false);
    limited["permissions"]["actions"][0]["results"] = json!(["person"]);
    source["accessProfiles"]["person-result-only"] = limited;
    let source = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let compiled = compile_project_with_assets(&source, &[], &[ModuleAssetSource {
        module: None, path: "scripts/handler.rhai".to_owned(),
        bytes: br#"fn handle(ctx) { #{effects:[#{id:"person",set:#{"person-code":ctx.inputs["person-code"],"legal-name":ctx.inputs["legal-name"]}}]} }"#.to_vec(),
    }], CompileProfile::Authoring).unwrap();
    let schema: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/action-schemas/register-household-contact.invoke.response.schema.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let reference = json!({"recordType":"person", "recordId":"550e8400-e29b-41d4-a716-446655440000", "revision":1});
    let mut receipt = json!({"action":"register-household-contact", "applicationId":"550e8400-e29b-41d4-a716-446655440001", "results":{"person":reference}});
    assert!(
        validator.is_valid(&receipt),
        "overlapping disclosure ceilings permit the same subset"
    );
    receipt["results"] = json!({});
    assert!(
        validator.is_valid(&receipt),
        "selected effects need not be disclosed by the selected grant"
    );
    receipt["results"]["undeclared-result"] = reference;
    assert!(
        !validator.is_valid(&receipt),
        "optional slots do not open the result contract"
    );
}

#[test]
fn the_retired_v2_abi_is_refused_at_the_named_plan() {
    use registry_breg::compiler::compile_project_with_assets;
    use registry_breg::contract::{parse_project_json, ModuleAssetSource, ACTION_PLAN_ABI_V1};
    use serde_json::{json, Value};

    let mut source: Value = serde_json::from_str(&household_contact_project("")).unwrap();
    let effects = source["actions"]["register-household-contact"]["plan"]["effects"].take();
    let writes = effects
        .as_array()
        .unwrap()
        .iter()
        .map(|effect| {
            json!({
                "id": effect["id"], "target": effect["target"], "operation": effect["operation"],
                "fields": effect["set"].as_object().unwrap().keys().collect::<Vec<_>>()
            })
        })
        .collect::<Vec<_>>();

    let mut compile_with_abi = |abi: &str| {
        let path = "scripts/handler.rhai";
        let assets = [ModuleAssetSource {
            module: None,
            path: path.to_owned(),
            bytes: br#"fn handle(ctx) { #{effects:[]} }"#.to_vec(),
        }];
        source["actionPlans"] = json!({"contact-plan": {"runtime":"rhai","source":path,"entrypoint":"handle","abi":abi}});
        source["actions"]["register-household-contact"]["plan"] = json!({"type":"scripted","actionPlan":"contact-plan","inputs":["household","person-code","legal-name"],"writes":writes});
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring)
    };

    let refused = compile_with_abi("registry.action-handler/v2")
        .expect_err("an ABI identifier other than v1 is refused")
        .diagnostics()
        .to_vec();
    let unsupported_abi = refused
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.action.handler-abi-invalid")
        .unwrap_or_else(|| panic!("expected the ABI refusal, got {refused:?}"));
    assert_eq!(unsupported_abi.path, "actionPlans[id=contact-plan].abi");
    assert!(unsupported_abi.message.contains(ACTION_PLAN_ABI_V1));
    compile_with_abi(ACTION_PLAN_ABI_V1)
        .expect("a Rhai handler with the same shape still compiles");
}

fn household_contact_project(extra: &str) -> String {
    r#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"immediate-actions","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"person": {"primaryDataset":"test-dataset","route":"people","mutationMode":"mutable",
            "fields":[
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"legal-name","apiName":"legalName","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
            ]
          },"household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable",
            "fields":[
              {"id":"household-code","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"contact-person","apiName":"contactPerson","type":"reference","target":"person","classification":"restricted"}
            ]
          },"group-membership": {"primaryDataset":"test-dataset","route":"group-memberships","mutationMode":"mutable",
            "fields":[
              {"id":"person","type":"reference","target":"person","required":true,"classification":"restricted"},
              {"id":"household","type":"reference","target":"household","required":true,"classification":"restricted"}
            ]
          }},
          "actions":{"register-household-contact": {"execution":{"mode":"immediate"},
            "inputs":[
              {"id":"household","apiName":"householdId","type":"reference","target":"household","required":true,"classification":"restricted"},
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"required":true,"classification":"restricted"},
              {"id":"legal-name","apiName":"legalName","type":"string","maximumLength":160,"required":true,"classification":"restricted"}
            ],
            "plan":{"type":"fixed","effects":[
              {"id":"person","target":{"recordType":"person"},"operation":"create",
                "set":{"person-code":{"fromInput":"person-code"},"legal-name":{"fromInput":"legal-name"}}},
              {"id":"membership","target":{"recordType":"group-membership"},"operation":"create",
                "set":{"person":{"fromEffect":"person"},"household":{"fromInput":"household"}}},
              {"id":"household","target":{"fromInput":"household"},"operation":"patch",
                "set":{"contact-person":{"fromEffect":"person"}}}
            ]}
          }},
          "accessProfiles":{"contact-registrar": {
            "default":true,
            "principalClaim":"registry_principal",
            "requiredScopes":["registry:contact:register"],
            "requiredPurposes":["contact-registration"],
            "permissions":{"actions":[{
              "action":"register-household-contact",
              "operations":["invoke"],
              "targets":[
                {"recordType":"household","rowBoundaries":"unrestricted"},
                {"recordType":"person","rowBoundaries":"unrestricted"},
                {"recordType":"group-membership","rowBoundaries":"unrestricted"}
              ],
              "results":["person","membership","household"]
            }]}
          }}

        __EXTRA__}"#
    .replace("__EXTRA__", extra)
}

#[test]
fn household_contact_action_compiles_routes_effects_and_authority() {
    let compiled = compile_json(household_contact_project("").as_bytes())
        .expect("household contact action compiles");
    assert!(
        compiled.routes().routes.is_empty(),
        "no CRUD route is granted"
    );

    let inventory = compiled.actions();
    assert_eq!(inventory.actions.len(), 1);
    let action = &inventory.actions[0];
    assert_eq!(action.id, "register-household-contact");
    assert_eq!(action.route, "/v1/actions/register-household-contact");
    assert_eq!(
        action.condition_route.as_deref(),
        Some("/v1/actions/register-household-contact/target-conditions")
    );
    assert_eq!(action.maximum_targets, 16);
    assert_eq!(action.maximum_field_mutations, 128);
    assert_eq!(action.maximum_snapshot_bytes, 2_097_152);
    assert!(action.definition_revision.starts_with("sha256:"));

    assert_eq!(
        action
            .inputs
            .iter()
            .map(|input| (input.id.as_str(), input.api_name.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("household", "householdId"),
            ("person-code", "personCode"),
            ("legal-name", "legalName")
        ]
    );
    let effect_ids = action
        .effects
        .iter()
        .map(|effect| effect.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(effect_ids.len(), 3);
    let person_position = effect_ids
        .iter()
        .position(|id| *id == "person")
        .expect("person effect is present");
    let membership_position = effect_ids
        .iter()
        .position(|id| *id == "membership")
        .expect("membership effect is present");
    let household_position = effect_ids
        .iter()
        .position(|id| *id == "household")
        .expect("household effect is present");
    assert!(person_position < membership_position);
    assert!(person_position < household_position);

    let person_effect = action
        .effects
        .iter()
        .find(|effect| effect.id == "person")
        .expect("person effect compiled");
    let membership_effect = action
        .effects
        .iter()
        .find(|effect| effect.id == "membership")
        .expect("membership effect compiled");
    let household_effect = action
        .effects
        .iter()
        .find(|effect| effect.id == "household")
        .expect("household effect compiled");
    assert!(matches!(
        person_effect.target.binding,
        CompiledPlanTargetBinding::Create
    ));
    assert!(matches!(
        household_effect.target.binding,
        CompiledPlanTargetBinding::Existing { ref input } if input == "household"
    ));
    assert!(membership_effect.mutations.iter().any(|mutation| matches!(
        mutation,
        registry_breg::model::CompiledPlanMutation::Set {
            field,
            value: CompiledPlanValue::FromEffect { effect, target_entity_id }
        } if field == "person" && effect == "person" && target_entity_id == "person"
    )));

    let household_use = action
        .target_uses
        .iter()
        .find(|use_| {
            use_.entity_id == "household"
                && matches!(
                    use_.source,
                    CompiledActionTargetUseSource::Input { ref input } if input == "household"
                )
        })
        .expect("household reference input is a derived target use");
    assert_eq!(household_use.operation, Operation::Patch);
    assert!(household_use.condition_required);
    assert_eq!(
        household_use.fields.iter().cloned().collect::<Vec<_>>(),
        vec!["contact-person".to_owned()]
    );

    assert_eq!(action.permissions.len(), 1);
    let grant = &action.permissions[0];
    assert_eq!(grant.profile_id, "contact-registrar");
    assert!(grant.default);
    assert_eq!(grant.principal_claim.as_deref(), Some("registry_principal"));
    assert_eq!(grant.operations, [Operation::Invoke].into_iter().collect());
    assert!(grant.targets.iter().any(|target| {
        target.entity_id == "group-membership"
            && target.operation == Operation::Create
            && matches!(
                &target.source,
                CompiledActionTargetUseSource::Effect { effect } if effect == "membership"
            )
    }));
    assert!(grant.targets.iter().any(|target| {
        target.entity_id == "household"
            && target.operation == Operation::Patch
            && matches!(
                &target.source,
                CompiledActionTargetUseSource::Input { input } if input == "household"
            )
    }));
    assert!(grant.targets.iter().any(|target| {
        target.entity_id == "person"
            && target.operation == Operation::Create
            && matches!(
                &target.source,
                CompiledActionTargetUseSource::Effect { effect } if effect == "person"
            )
    }));
    assert_eq!(
        grant.results.iter().cloned().collect::<Vec<_>>(),
        vec![
            "household".to_owned(),
            "membership".to_owned(),
            "person".to_owned()
        ]
    );
    assert_eq!(inventory.routes.len(), 3);
    assert!(inventory.routes.iter().any(|route| {
        route.kind == ActionRouteKind::Invoke
            && route.path == "/v1/actions/register-household-contact"
            && route.access_profiles == vec!["contact-registrar".to_owned()]
            && route.default_access_profile.as_deref() == Some("contact-registrar")
    }));
    assert!(inventory.routes.iter().any(|route| {
        route.kind == ActionRouteKind::TargetConditions
            && route.path == "/v1/actions/register-household-contact/target-conditions"
    }));
    assert!(inventory.routes.iter().any(|route| {
        route.id == "actions.register-household-contact.availability"
            && route.kind == ActionRouteKind::Availability
            && route.path == "/v1/actions/register-household-contact/availability"
            && route.operation == Operation::Invoke
            && route.access_profiles == vec!["contact-registrar".to_owned()]
            && route.default_access_profile.as_deref() == Some("contact-registrar")
    }));
    assert_eq!(inventory.access.len(), 3);
    let availability_access = inventory
        .access
        .iter()
        .find(|entry| entry.route_id == "actions.register-household-contact.availability")
        .expect("availability carries the Action profile binding");
    assert_eq!(availability_access.action_id, "register-household-contact");
    assert_eq!(availability_access.operation, Operation::Invoke);
    assert_eq!(
        availability_access
            .profile_ids
            .iter()
            .cloned()
            .collect::<Vec<_>>(),
        vec!["contact-registrar"]
    );
    assert_eq!(
        availability_access.default_profile_id.as_deref(),
        Some("contact-registrar")
    );
}

#[test]
fn create_effects_still_require_an_explicit_identifier() {
    let mut source: serde_json::Value =
        serde_json::from_str(&household_contact_project("")).unwrap();
    source["actions"]["register-household-contact"]["plan"]["effects"][0]
        .as_object_mut()
        .unwrap()
        .remove("id");

    let failure = compile_json(&serde_json::to_vec(&source).unwrap())
        .expect_err("an implicit create effect identifier is refused");
    assert!(
        failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.action.effect-create-id-required"
                && diagnostic.path == "actions[register-household-contact].plan.effects[].id"
        }),
        "{failure:?}"
    );
}

#[test]
fn create_effects_may_rely_entirely_on_server_generated_fields() {
    use serde_json::json;

    for (execution, operation) in [
        (json!({"mode": "immediate"}), "invoke"),
        (
            json!({
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "manual"},
                    "retention": {"mode": "retain"}
                }
            }),
            "start",
        ),
    ] {
        let project = json!({
            "datasets": {"test-dataset": {}},
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "generated-only-action",
                "version": "1",
                "defaultLanguage": "en",
                "canonicalBaseIri": "https://authoring.example.test"
            },
            "recordTypes": {"registration": {
                "primaryDataset": "test-dataset",
                "route": "registrations",
                "mutationMode": "mutable",
                "fields": [{
                    "id": "number",
                    "type": "string",
                    "minimumLength": 1,
                    "maximumLength": 32,
                    "required": true,
                    "classification": "internal",
                    "generate": {"type": "sequence", "minimumDigits": 1}
                }]
            }},
            "actions": {"register": {
                "inputs": [{
                    "id": "confirmed",
                    "type": "boolean",
                    "required": true,
                    "classification": "internal"
                }],
                "execution": execution,
                "plan": {"type": "fixed", "effects": [{
                    "id": "registration",
                    "target": {"recordType": "registration"},
                    "operation": "create",
                    "set": {}
                }]}
            }},
            "accessProfiles": {"operator": {
                "default": true,
                "principalClaim": "principal",
                "requiredScopes": ["records:write"],
                "permissions": {"actions": [{
                    "action": "register",
                    "operations": [operation],
                    "targets": [{
                        "recordType": "registration",
                        "rowBoundaries": "unrestricted"
                    }]
                }]}
            }}
        });

        let compiled = compile_json(&serde_json::to_vec(&project).unwrap())
            .expect("a create effect may contain only generated fields");
        assert!(compiled.actions().actions[0].effects[0]
            .mutations
            .is_empty());
    }
}

#[test]
fn action_grants_refuse_request_metadata_projection_overrides() {
    let mut source: serde_json::Value =
        serde_json::from_str(&household_contact_project("")).unwrap();
    compile_json(&serde_json::to_vec(&source).unwrap())
        .expect("action grant with omitted request metadata settings compiles");
    source["accessProfiles"]["contact-registrar"]["permissions"]["actions"][0]
        ["readableRequestFields"] = serde_json::json!([]);
    let failure = registry_breg::parse_project_yaml(&serde_json::to_vec(&source).unwrap())
        .expect_err("request metadata permissions do not apply to immediate actions");
    let refusals: Vec<_> = failure
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect();
    assert_eq!(
        refusals,
        [(
            "config.unknown-key",
            "project.accessProfiles.contact-registrar.permissions.actions[0].readableRequestFields"
        )]
    );
}

#[test]
fn action_grants_must_cover_every_derived_target_and_result() {
    let source = household_contact_project("").replace(
        r#""targets":[
                {"recordType":"household","rowBoundaries":"unrestricted"},
                {"recordType":"person","rowBoundaries":"unrestricted"},
                {"recordType":"group-membership","rowBoundaries":"unrestricted"}
              ],
              "results":["person","membership","household"]"#,
        r#""targets":[{"recordType":"household","rowBoundaries":"unrestricted"}],
              "results":["person","missing"]"#,
    );

    let failure = compile_json(source.as_bytes())
        .expect_err("partial target authority and unknown results are refused");
    assert_eq!(
        diagnostics_of(&failure, "breg.action.permission-targets-incomplete"),
        [(
            "accessProfiles[id=contact-registrar].permissions.actions[action=register-household-contact].targets",
            "action permissions must cover every created, patched, and referenced Record type; for Action `register-household-contact`, the `targets` of access profile `contact-registrar` also need: `group-membership`, `person`"
        )]
    );
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.permission-result-unknown"));
}

/// The path and message of each diagnostic with `code`.
fn diagnostics_of<'a>(
    failure: &'a registry_breg::CompileFailure,
    code: &str,
) -> Vec<(&'a str, &'a str)> {
    failure
        .diagnostics()
        .iter()
        .filter(|diagnostic| diagnostic.code == code)
        .map(|diagnostic| (diagnostic.path.as_str(), diagnostic.message.as_str()))
        .collect()
}

#[test]
fn an_immediate_action_nobody_may_call_is_named() {
    let mut source: serde_json::Value =
        serde_json::from_str(&household_contact_project("")).unwrap();
    source["accessProfiles"]["contact-registrar"]["permissions"] = serde_json::json!({});
    let failure = compile_json(&serde_json::to_vec(&source).unwrap())
        .expect_err("no access profile may call the Action");
    assert_eq!(
        diagnostics_of(&failure, "breg.action.permission-missing"),
        [(
            "actions[id=register-household-contact]",
            "no access profile may call Action `register-household-contact`; name it in `permissions.actions` of an access profile, with `operations: [invoke]` and its `targets`"
        )]
    );
}

#[test]
fn action_grants_refuse_unused_target_locks() {
    let mut source: serde_json::Value =
        serde_json::from_str(&household_contact_project("")).unwrap();
    source["recordTypes"]
        .as_object_mut()
        .unwrap()
        .insert("unused-record".to_owned(), serde_json::json!({"primaryDataset":"test-dataset",
            "route":"unused-records", "mutationMode":"mutable",
            "fields":[{"id":"label", "type":"string", "maximumLength":32, "classification":"internal"}]
        }));
    source["accessProfiles"]["contact-registrar"]["permissions"]["actions"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"recordType":"unused-record", "rowBoundaries":"unrestricted"}));

    let failure = compile_json(&serde_json::to_vec(&source).unwrap())
        .expect_err("a target lock without an action target use is refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.permission-targets-unused"));
}

#[test]
fn immediate_actions_preserve_proposal_required_target_policy() {
    let controlled = household_contact_project("").replace(
        r#""household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable","#,
        r#""household": {"primaryDataset":"test-dataset","route":"households","mutationMode":"mutable","mutationPolicy":{"patch":"proposal-required"},"#,
    );
    let failure =
        compile_json(controlled.as_bytes()).expect_err("controlled target patches are refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.effect-controlled-target"));
}

#[test]
fn action_effect_graph_rejects_invalid_sources_cycles_and_overlaps() {
    let nullable_required = household_contact_project("").replace(
        r#""inputs":[
              {"id":"household","apiName":"householdId","type":"reference","target":"household","required":true,"classification":"restricted"},
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"required":true,"classification":"restricted"},"#,
        r#""inputs":[
              {"id":"household","apiName":"householdId","type":"reference","target":"household","required":true,"classification":"restricted"},
              {"id":"person-code","apiName":"personCode","type":"string","maximumLength":64,"classification":"restricted"},"#,
    );
    let failure = compile_json(nullable_required.as_bytes())
        .expect_err("nullable inputs cannot populate required fields");
    assert_eq!(
        diagnostics_of(&failure, "breg.action.effect-value-nullable"),
        [(
            "actions[id=register-household-contact].plan.effects[id=person].set.person-code",
            "Action `register-household-contact` sets the required field `person-code` of Record type `person` from the optional input `person-code`; write `required: true` on the input, or make the field optional (`onMissing: clear` clears only an optional field)"
        )]
    );

    let overlap = household_contact_project("").replace(
        r#""set":{"contact-person":{"fromEffect":"person"}}"#,
        r#""set":{"contact-person":{"fromEffect":"person"}},"clear":["contact-person"]"#,
    );
    let failure = compile_json(overlap.as_bytes()).expect_err("overlapping writes are refused");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.effect-overlapping-write"));

    let cycle = br#"{"datasets":{"test-dataset": {}},
      "apiVersion":"id.registrystack.org/formats/breg/project/v1",
      "kind":"BRegProject",
      "project":{"id":"action-cycle","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
      "recordTypes":{"alpha": {"primaryDataset":"test-dataset","route":"alphas","mutationMode":"mutable",
        "fields":[
          {"id":"label","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"beta","type":"reference","target":"beta","classification":"internal"}
        ]
      },"beta": {"primaryDataset":"test-dataset","route":"betas","mutationMode":"mutable",
        "fields":[
          {"id":"label","type":"string","maximumLength":32,"required":true,"classification":"internal"},
          {"id":"alpha","type":"reference","target":"alpha","classification":"internal"}
        ]
      }},
      "actions":{"make-cycle": {"execution":{"mode":"immediate"},
        "inputs":[{"id":"label","type":"string","maximumLength":32,"required":true,"classification":"internal"}],
        "plan":{"type":"fixed","effects":[{
          "id":"alpha",
          "target":{"recordType":"alpha"},
          "operation":"create",
          "set":{"label":{"fromInput":"label"},"beta":{"fromEffect":"beta"}}
        },{
          "id":"beta",
          "target":{"recordType":"beta"},
          "operation":"create",
          "set":{"label":{"fromInput":"label"},"alpha":{"fromEffect":"alpha"}}
        }]}
      }},
      "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"actions":[{
        "action":"make-cycle",
        "operations":["invoke"],
        "targets":[{"recordType":"alpha","rowBoundaries":"unrestricted"},{"recordType":"beta","rowBoundaries":"unrestricted"}]
      }]}}}
    }"#;
    let failure = compile_json(cycle).expect_err("create dependencies cannot cycle");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.effect-reference-not-earlier-create"));
}

#[test]
fn action_inputs_resolve_project_vocabulary_values_for_type_compatibility() {
    let compiled = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"action-vocabulary","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "vocabularies":{"asset-type": {"values":["bridge","road"]}},
          "recordTypes":{"asset": {"primaryDataset":"test-dataset","route":"assets","mutationMode":"mutable",
            "fields":[{"id":"kind","type":"vocabulary-code","vocabulary":"asset-type","required":true,"classification":"internal"}]
          }},
          "actions":{"create-asset": {"execution":{"mode":"immediate"},
            "inputs":[{"id":"kind","type":"vocabulary-code","vocabulary":"asset-type","required":true,"classification":"internal"}],
            "plan":{"type":"fixed","effects":[{"id":"asset","target":{"recordType":"asset"},"operation":"create","set":{"kind":{"fromInput":"kind"}}}]}
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"actions":[{
            "action":"create-asset",
            "operations":["invoke"],
            "targets":[{"recordType":"asset","rowBoundaries":"unrestricted"}],
            "results":["asset"]
          }]}}}
        }"#,
    )
    .expect("action input vocabulary values resolve from project vocabularies");
    let input_type = &compiled.actions().actions[0].inputs[0].field_type;
    assert!(matches!(
        input_type,
        registry_breg::contract::FieldTypeSource::VocabularyCode { vocabulary, values }
            if vocabulary == "asset-type" && values == &vec!["bridge".to_owned(), "road".to_owned()]
    ));
}

#[test]
fn action_inputs_reject_unknown_project_vocabulary_references() {
    let failure = compile_json(
        br#"{"datasets":{"test-dataset": {}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{"id":"action-vocabulary","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
          "recordTypes":{"asset": {"primaryDataset":"test-dataset","route":"assets","mutationMode":"mutable",
            "fields":[{"id":"kind","type":"string","maximumLength":32,"required":true,"classification":"internal"}]
          }},
          "actions":{"create-asset": {"execution":{"mode":"immediate"},
            "inputs":[{"id":"kind","type":"vocabulary-code","vocabulary":"asset-type","required":true,"classification":"internal"}],
            "plan":{"type":"fixed","effects":[{"id":"asset","target":{"recordType":"asset"},"operation":"create","set":{"kind":{"fromInput":"kind"}}}]}
          }},
          "accessProfiles":{"operator": {"default":true,"principalClaim":"principal","requiredScopes":["records:write"],"permissions":{"actions":[{
            "action":"create-asset",
            "operations":["invoke"],
            "targets":[{"recordType":"asset","rowBoundaries":"unrestricted"}]
          }]}}}
        }"#,
    )
    .expect_err("unknown action input vocabularies are refused");
    assert!(failure.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "breg.action.input-vocabulary-unknown"
            && diagnostic.path == "actions[id=create-asset].inputs[id=kind].vocabulary"
    }));
}

#[test]
fn action_bounds_apply_before_runtime_target_work() {
    let mut inputs = Vec::new();
    let mut effects = Vec::new();
    let mut targets = Vec::new();
    for index in 0..17 {
        let input = format!("target-{index}");
        inputs.push(format!(
            r#"{{"id":"{input}","type":"reference","target":"record","required":true,"classification":"internal"}}"#
        ));
        effects.push(format!(
            r#"{{"target":{{"fromInput":"{input}"}},"operation":"patch","set":{{"label":{{"fromInput":"label"}}}}}}"#
        ));
        targets.push(r#"{"recordType":"record","rowBoundaries":"unrestricted"}"#.to_owned());
    }
    inputs.push(
        r#"{"id":"label","type":"string","maximumLength":32,"required":true,"classification":"internal"}"#
            .to_owned(),
    );
    let source = format!(
        r#"{{"datasets":{{"test-dataset": {{}}}},
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{{"id":"action-bounds","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"}},
          "recordTypes":{{"record":{{"primaryDataset":"test-dataset","route":"records","mutationMode":"mutable",
            "fields":[{{"id":"label","type":"string","maximumLength":32,"classification":"internal"}}]}}}},
          "actions":{{"bulk-fix":{{"execution":{{"mode":"immediate"}},"inputs":[{}],"plan":{{"type":"fixed","effects":[{}]}}}}}},
          "accessProfiles":{{"operator":{{"default":true,"principalClaim":"principal","requiredScopes":["records:write"],
            "permissions":{{"actions":[{{"action":"bulk-fix","operations":["invoke"],"targets":[{}]}}]}}}}}}
        }}"#,
        inputs.join(","),
        effects.join(","),
        targets.join(",")
    );

    let failure = compile_json(source.as_bytes()).expect_err("target ceiling is enforced");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.bounds-targets"));
}

#[test]
fn action_field_and_snapshot_ceilings_refuse_otherwise_valid_plans() {
    use serde_json::{json, Map, Value};

    for (field_count, field_type, expected_code) in [
        (
            129,
            json!({"type": "boolean"}),
            "breg.action.bounds-field-mutations",
        ),
        (
            1,
            json!({"type": "string", "maximumLength": 1_000_000}),
            "breg.action.bounds-snapshot-bytes",
        ),
    ] {
        let mut fields = Vec::new();
        let mut assignments = Map::new();
        for index in 0..field_count {
            let id = format!("field-{index}");
            let mut field = json!({"id": id, "classification": "internal"});
            field
                .as_object_mut()
                .unwrap()
                .extend(field_type.as_object().unwrap().clone());
            fields.push(field);
            assignments.insert(id, json!({"fromInput": "value"}));
        }
        let mut input = json!({"id": "value", "required": true, "classification": "internal"});
        input
            .as_object_mut()
            .unwrap()
            .extend(field_type.as_object().unwrap().clone());
        let project = json!({"datasets":{"test-dataset": {}},
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "action-size-bounds", "version": "1", "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"},
            "recordTypes": {"bounded-record": { "primaryDataset": "test-dataset", "route": "bounded-records", "mutationMode": "mutable",
                "fields": fields
            }},
            "actions": {"create-bounded-record": {"execution":{"mode":"immediate"}, "inputs": [input],
                "plan": {"type":"fixed","effects":[{
                    "id": "created-record", "target": {"recordType": "bounded-record"},
                    "operation": "create", "set": Value::Object(assignments)
                }]}
            }},
            "accessProfiles": {"operator": { "default": true, "principalClaim": "principal", "requiredScopes": ["records:write"],
                "permissions": {"actions": [{
                    "action": "create-bounded-record", "operations": ["invoke"],
                    "targets": [{"recordType": "bounded-record", "rowBoundaries": "unrestricted"}]
                }]}
            }}
        });
        let failure = compile_json(&serde_json::to_vec(&project).unwrap())
            .expect_err("over-budget action plans are refused before runtime");
        assert_eq!(
            failure
                .diagnostics()
                .iter()
                .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
                .map(|diagnostic| diagnostic.code.as_str())
                .collect::<Vec<_>>(),
            vec![expected_code]
        );
        assert!(failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.severity == DiagnosticSeverity::Finding
                && diagnostic.code == "breg.package.identity-missing"
                && diagnostic.path == "project.package"
        }));
    }
}

#[test]
fn generated_create_fields_count_toward_the_proposal_snapshot_ceiling() {
    use serde_json::{json, Map, Value};

    let mut fields = vec![json!({
        "id": "description",
        "type": "string",
        "maximumLength": 100_000,
        "required": true,
        "classification": "internal"
    })];
    for index in 0..127 {
        fields.push(json!({
            "id": format!("generated-{index}"),
            "type": "string",
            "minimumLength": 1,
            "maximumLength": 256,
            "required": true,
            "classification": "internal",
            "generate": {
                "type": "random",
                "length": 128
            }
        }));
    }
    let project = json!({
        "datasets": {"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "generated-proposal-snapshot-bound",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://authoring.example.test"
        },
        "recordTypes": {"bounded-record": {
            "primaryDataset": "test-dataset",
            "route": "bounded-records",
            "mutationMode": "mutable",
            "fields": fields
        }},
        "actions": {"create-bounded-record": {
            "execution": {
                "mode": "proposal",
                "proposal": {
                    "review": {"type": "none"},
                    "application": {"mode": "manual"},
                    "retention": {"mode": "retain"}
                }
            },
            "inputs": [{
                "id": "description",
                "type": "string",
                "maximumLength": 100_000,
                "required": true,
                "classification": "internal"
            }],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "created-record",
                    "target": {"recordType": "bounded-record"},
                    "operation": "create",
                    "set": Value::Object(Map::from_iter([(
                        "description".to_owned(),
                        json!({"fromInput": "description"})
                    )]))
                }]
            }
        }},
        "accessProfiles": {"operator": {
            "default": true,
            "principalClaim": "principal",
            "requiredScopes": ["proposals:write"],
            "permissions": {"actions": [{
                "action": "create-bounded-record",
                "operations": ["start"],
                "targets": [{"recordType": "bounded-record", "rowBoundaries": "unrestricted"}]
            }]}
        }}
    });

    let failure = compile_json(&serde_json::to_vec(&project).unwrap())
        .expect_err("generated fields must not overflow the Proposal snapshot at Submit");
    assert_eq!(
        failure
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>(),
        vec!["breg.action.bounds-snapshot-bytes"]
    );
}

#[test]
fn ambiguous_action_can_require_explicit_profile_but_cannot_have_two_defaults() {
    let mut project =
        registry_breg::parse_project_yaml(include_bytes!("fixtures/action-authority-mapping.yaml"))
            .unwrap();
    project
        .access_profiles
        .iter_mut()
        .for_each(|profile| profile.default = false);
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    assert!(registry
        .actions()
        .routes
        .iter()
        .all(|route| route.default_access_profile.is_none()));
    let openapi: serde_json::Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    for route in &registry.actions().routes {
        let parameters = openapi["paths"][&route.path]["post"]["parameters"]
            .as_array()
            .unwrap();
        let selector = parameters
            .iter()
            .find(|parameter| parameter["name"] == "accessProfile")
            .unwrap();
        assert_eq!(selector["required"], false);
    }
    project
        .access_profiles
        .iter_mut()
        .for_each(|profile| profile.default = true);
    let error = compile_project(&project, &[], CompileProfile::Authoring).unwrap_err();
    assert!(error
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.route-access-default-multiple"));
}

#[test]
fn current_revision_refuses_a_function_plan_that_writes_an_existing_record() {
    use registry_breg::compiler::compile_project_with_assets;
    use registry_breg::contract::ModuleAssetSource;
    use serde_json::{json, Value};

    let mut source: Value = serde_json::from_str(&household_contact_project("")).unwrap();
    let effects = source["actions"]["register-household-contact"]["plan"]["effects"].take();
    let writes = effects
        .as_array()
        .unwrap()
        .iter()
        .map(|effect| {
            json!({
                "id": effect["id"], "target": effect["target"], "operation": effect["operation"],
                "fields": effect["set"].as_object().unwrap().keys().collect::<Vec<_>>()
            })
        })
        .collect::<Vec<_>>();
    source["actionPlans"] = json!({"contact-plan": {"runtime":"rhai","source":"scripts/handler.rhai","entrypoint":"handle","abi":"registry.action-plan/v1"}});
    source["actions"]["register-household-contact"]["plan"] = json!({"type":"scripted","actionPlan":"contact-plan","inputs":["household","person-code","legal-name"],"writes":writes});
    source["actions"]["register-household-contact"]["execution"] =
        json!({"mode":"immediate","concurrency":"current-revision"});
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let failure = compile_project_with_assets(
        &project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "scripts/handler.rhai".to_owned(),
            bytes: br#"fn handle(ctx) { #{effects:[]} }"#.to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .expect_err("a function plan cannot write an existing record without a condition");
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.action.concurrency-caller-value"),
        "{failure:?}"
    );
}

fn submitted_record_source() -> serde_json::Value {
    let source = include_bytes!("../../../products/breg/examples/event-permits/registry.yaml");
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(source)
        .unwrap()
        .unwrap()
        .to_json_value()
}

#[test]
fn submission_values_are_host_owned_and_restricted() {
    let mut source = submitted_record_source();
    let compiled = compile_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let deliveries = &compiled.event_deliveries().deliveries;
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].event_id, "application_submitted");
    assert_eq!(deliveries[0].projection_fields, ["replaces-revision"]);
    for id in ["submit_application", "resubmit_application"] {
        let action = compiled
            .actions()
            .actions
            .iter()
            .find(|action| action.id == id)
            .unwrap();
        assert!(action
            .inputs
            .iter()
            .all(|input| !input.id.starts_with("submitter")));
        assert!(action.condition_route.is_some());
    }
    source["actions"]["submit_application"]["plan"]["effects"][0]["set"]["submitter-issuer"]
        ["fromInput"] = serde_json::json!("venue");
    let err = compile_json(&serde_json::to_vec(&source).unwrap()).unwrap_err();
    assert!(err
        .diagnostics()
        .iter()
        .any(|d| d.code == "breg.action.system-value-invalid"));
}

#[test]
fn approval_requires_a_pinned_policy_and_a_conditional_patch() {
    for (pointer, replacement) in [
        ("/commitGuards/approval/target", serde_json::json!("band")),
        (
            "/commitGuards/approval/contextInputs",
            serde_json::json!([]),
        ),
        (
            "/commitGuards/approval/authority",
            serde_json::json!("unknown"),
        ),
        (
            "/commitGuards/approval/policy",
            serde_json::json!({"id":"street_event"}),
        ),
        (
            "/commitGuards/approval/contextFields",
            serde_json::json!(["unknown"]),
        ),
        (
            "/commitGuards/approval/contextInputs",
            serde_json::json!(["approval-submission"]),
        ),
        (
            "/commitGuards/approval/initiator/subject",
            serde_json::json!("venue"),
        ),
        (
            "/execution/concurrency",
            serde_json::json!("current-revision"),
        ),
    ] {
        let mut source = submitted_record_source();
        let action = &mut source["actions"]["issue_permit"];
        if pointer == "/execution/concurrency" {
            action["execution"]["concurrency"] = replacement;
        } else {
            *action.pointer_mut(pointer).unwrap() = replacement;
        }
        let failure = compile_json(&serde_json::to_vec(&source).unwrap()).unwrap_err();
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|d| d.code == "breg.action.approval-invalid"),
            "{pointer}: {failure:?}"
        );
    }
}

#[test]
fn approval_requires_each_filing_to_record_a_complete_trusted_identity() {
    let mut partial = submitted_record_source();
    partial["actions"]["resubmit_application"]["plan"]["effects"][0]["set"]
        .as_object_mut()
        .unwrap()
        .remove("submitter-issuer")
        .unwrap();
    let mut direct = submitted_record_source();
    let grant = &mut direct["accessProfiles"]["counter"]["permissions"]["records"][0];
    grant["operations"] = serde_json::json!(["get", "patch"]);
    grant["writableFields"] = serde_json::json!(["submitter-issuer"]);
    for (case, source) in [("direct", direct), ("partial", partial)] {
        let result = compile_json(&serde_json::to_vec(&source).unwrap());
        let Err(failure) = result else {
            panic!("{case} identity writer accepted")
        };
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|d| d.code == "breg.action.approval-invalid"),
            "{case}: {failure:?}"
        );
    }
}

#[test]
fn approval_uses_local_references_for_members_including_the_issuer_field() {
    let source = submitted_record_source();
    let guard = &source["actions"]["issue_permit"]["commitGuards"]["approval"];
    for pointer in [
        "/authority",
        "/initiator/issuer",
        "/initiator/principalClaim",
        "/initiator/subject",
        "/subjectFields/0",
        "/contextInputs/0",
        "/target",
        "/firstSubmittedAt",
    ] {
        let mut changed = guard.clone();
        *changed.pointer_mut(pointer).unwrap() = serde_json::json!("https://other.example.test");
        assert!(
            serde_json::from_value::<registry_breg::contract::ApprovalGuardSource>(changed)
                .is_err(),
            "{pointer}"
        );
    }
}

#[test]
fn required_answers_are_explicit_distinct_policy_ids() {
    use registry_breg::contract::ApprovalGuardSource;
    use serde_json::json;

    let mut source = submitted_record_source();
    let guard = &mut source["actions"]["issue_permit"]["commitGuards"]["approval"];
    let plain: ApprovalGuardSource = serde_json::from_value(guard.clone()).unwrap();
    assert!(plain.required_answers.is_empty());
    assert!(serde_json::to_value(plain)
        .unwrap()
        .get("requiredAnswers")
        .is_none());
    for invalid in [
        json!(null),
        json!([]),
        json!(["same", "same"]),
        json!(["https://other.example.test"]),
    ] {
        guard["requiredAnswers"] = invalid;
        assert!(serde_json::from_value::<ApprovalGuardSource>(guard.clone()).is_err());
    }
    guard["requiredAnswers"] = json!(["first", "second"]);
    let compiled = compile_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let action = compiled
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "issue_permit")
        .unwrap();
    let names = &action.approval.as_ref().unwrap().required_answers;
    assert!(names.contains("first") && names.contains("second"));
    assert_eq!(names.len(), 2);
}

fn grouped_application() -> serde_json::Value {
    use serde_json::json;
    let mut source = submitted_record_source();
    source["recordTypes"]["venue"] = json!({
        "route":"venues", "primaryDataset":"events", "mutationMode":"mutable",
        "classification":"restricted",
        "fields":[{"id":"name","type":"string","maximumLength":80,"required":true,"classification":"restricted"}]
    });
    source["recordTypes"]["application-venue"] = json!({
        "route":"application-venues", "primaryDataset":"events", "mutationMode":"mutable",
        "classification":"restricted",
        "fields":[
            {"id":"application","type":"reference","target":"application","required":true,"classification":"restricted"},
            {"id":"venue","type":"reference","target":"venue","required":true,"classification":"restricted"}
        ]
    });
    source["recordTypes"]["application"]["readPaths"] = json!([{
        "id":"venues","through":"application-venue","to":"venue","route":"venues"
    }]);
    source["accessProfiles"]["permit_issuer"]["permissions"]["records"] = json!([{
        "recordType":"application", "operations":["get"], "readableFields":["status"],
        "rowBoundaries":"unrestricted", "readPaths":[{"path":"venues","readableFields":["name"]}]
    }]);
    let guard = &mut source["actions"]["issue_permit"]["commitGuards"]["approval"];
    guard["requiredAnswers"] = json!(["documents", "inspections"]);
    guard["answerGroups"] = json!({"inspections":{"relationship":"venues","maximumItems":2}});
    source
}

#[test]
fn grouped_approval_pins_a_bounded_authorized_relationship() {
    use serde_json::json;
    let source = grouped_application();
    let compile = |value: &serde_json::Value| compile_json(&serde_json::to_vec(value).unwrap());
    let compiled = compile(&source).unwrap();
    let guard = compiled
        .actions()
        .actions
        .iter()
        .find(|a| a.id == "issue_permit")
        .unwrap()
        .approval
        .as_ref()
        .unwrap();
    let approval = "/actions/issue_permit/commitGuards/approval";
    let groups = &source.pointer(approval).unwrap()["answerGroups"];
    assert_eq!(
        &serde_json::to_value(guard).unwrap()["answerGroups"],
        groups
    );
    for invalid in [
        json!(null),
        json!({}),
        json!({"unknown":{"relationship":"venues","maximumItems":2}}),
        json!({"inspections":{"relationship":"unrelated","maximumItems":2}}),
        json!({"inspections":{"relationship":"venues","maximumItems":0}}),
        json!({"inspections":{"relationship":"venues","maximumItems":101}}),
        json!({"inspections":{"relationship":"venues","maximumItems":2,"filter":"subset"}}),
    ] {
        let mut changed = source.clone();
        changed.pointer_mut(approval).unwrap()["answerGroups"] = invalid;
        assert!(compile(&changed).is_err());
    }
    let mut ungranted = source.clone();
    ungranted["accessProfiles"]["permit_issuer"]["permissions"]["records"][0]
        .as_object_mut()
        .unwrap()
        .remove("readPaths");
    let err = compile(&ungranted).unwrap_err();
    assert!(
        err.diagnostics()
            .iter()
            .any(|d| d.code == "breg.action.approval-invalid" && d.path.contains("answerGroups")),
        "{err:?}"
    );
    for id in ["application", "application-venue", "venue"] {
        let mut hidden = source.clone();
        let record = &mut hidden["recordTypes"][id];
        // An unconditional hook projection would reject a withheld record before
        // the compiler can check whether the invoking profile sees the whole set.
        if id == "application" {
            record.as_object_mut().unwrap().remove("hooks");
        }
        record["fields"].as_array_mut().unwrap().push(json!({
            "id":"concealed", "type":"boolean", "classification":"restricted"
        }));
        record["disclosureConditions"] = json!({
            "hide":{"when":{"field":"concealed","equals":true},
                "withhold":"record","exemptProfiles":["permit_review"]}
        });
        let err = compile(&hidden).unwrap_err();
        assert!(
            err.diagnostics().iter().any(
                |d| d.code == "breg.action.approval-invalid" && d.path.contains("answerGroups")
            ),
            "{id}: {err:?}"
        );
    }
    let mut legacy = source;
    legacy
        .pointer_mut(approval)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("answerGroups");
    let compiled = compile(&legacy).unwrap();
    let guard = compiled
        .actions()
        .actions
        .iter()
        .find(|a| a.id == "issue_permit")
        .unwrap()
        .approval
        .as_ref()
        .unwrap();
    assert!(serde_json::to_value(guard)
        .unwrap()
        .get("answerGroups")
        .is_none());
}

#[test]
fn a_separate_permit_version_binds_attendance_and_both_answers() {
    use registry_breg::contract::{ComparisonOperator, ConstraintSource};
    let source =
        include_bytes!("../../../products/breg/examples/event-permits-cross-office/registry.yaml");
    let project = registry_breg::parse_project_yaml(source).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let actions = &registry.actions().actions;
    let issue = actions
        .iter()
        .find(|action| action.id == "issue_permit")
        .unwrap();
    assert!(issue.condition_route.is_some());
    let guard = issue.approval.as_ref().unwrap();
    assert_eq!(guard.policy.id, "street_event");
    assert_eq!(guard.policy.version.as_deref(), Some("2"));
    assert_eq!(
        guard
            .required_answers
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["fire_safety", "public_places"]
    );
    assert!(guard.subject_fields.contains("attendance"));
    assert_eq!(guard.subject_fields, guard.context_fields);
    for field in ["site", "access", "capacity", "conditions", "band"] {
        assert!(guard.context_inputs.contains(field));
        assert!(issue
            .inputs
            .iter()
            .any(|item| item.id == field && item.required));
    }
    assert!(!issue.inputs.iter().any(|item| item.id == "attendance"));
    let application = &registry.entities()["application"];
    assert!(matches!(
        &application.constraints["safe-attendance"],
        ConstraintSource::Compare { left, operator: ComparisonOperator::LessThanOrEqual, right, .. }
            if left == "attendance" && right == "approved-capacity"
    ));
    let delivery = &registry.event_deliveries().deliveries[0];
    assert_eq!(delivery.event_id, "application_submitted");
    assert_eq!(delivery.projection_fields, ["replaces-revision"]);
}

#[test]
fn approval_display_files_need_a_distinct_restricted_input_and_retained_answer() {
    use serde_json::json;
    let mut source = submitted_record_source();
    let action = &mut source["actions"]["issue_permit"];
    action["inputs"].as_array_mut().unwrap().push(json!({
        "id":"inspection-report","apiName":"siteReport","type":"string",
        "maximumLength":16384,"required":true,"classification":"restricted"
    }));
    let guard = &mut action["commitGuards"]["approval"];
    guard["requiredAnswers"] = json!(["inspection"]);
    guard["contextFiles"] = json!(["inspection-report"]);
    let checked = compile_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let pin = checked
        .actions()
        .actions
        .iter()
        .find(|a| a.id == "issue_permit")
        .unwrap()
        .approval
        .as_ref()
        .unwrap();
    assert!(pin.context_files.contains("inspection-report"));
    assert!(pin.result_files.is_empty());
    for name in [
        "optional",
        "public",
        "scalar",
        "result-file",
        "result-field",
        "no-role",
        "submission",
        "non-string",
        "stored",
        "display-collision",
    ] {
        let mut candidate = source.clone();
        let action = &mut candidate["actions"]["issue_permit"];
        match name {
            "optional" => action["inputs"][5]["required"] = json!(false),
            "public" => action["inputs"][5]["classification"] = json!("public"),
            "scalar" => {
                action["commitGuards"]["approval"]["contextInputs"] =
                    json!(["band", "inspection-report"])
            }
            "result-file" => {
                action["commitGuards"]["approval"]["resultFiles"] = json!(["inspection-report"])
            }
            "result-field" => {
                action["commitGuards"]["approval"]["resultFields"] = json!(["inspection-report"])
            }
            "no-role" => {
                action["commitGuards"]["approval"]
                    .as_object_mut()
                    .unwrap()
                    .remove("requiredAnswers");
            }
            "submission" => {
                action["commitGuards"]["approval"]["contextFiles"] =
                    json!(["approval-submission", "inspection-report"])
            }
            "non-string" => {
                action["inputs"][5]["type"] = json!("uuid");
                action["inputs"][5]
                    .as_object_mut()
                    .unwrap()
                    .remove("maximumLength");
            }
            "stored" => {
                action["plan"]["effects"][1]["set"]["band"] =
                    json!({"fromInput":"inspection-report"})
            }
            "display-collision" => action["inputs"][5]["apiName"] = json!("venue"),
            _ => unreachable!(),
        }
        let failure = compile_json(&serde_json::to_vec(&candidate).unwrap()).unwrap_err();
        assert!(
            failure
                .diagnostics()
                .iter()
                .any(|d| d.code == "breg.action.approval-invalid"),
            "{name}: {failure:?}"
        );
    }
}

#[test]
fn scalar_approval_inputs_cannot_bind_structured_answers() {
    use serde_json::json;
    let mut source = submitted_record_source();
    let action = &mut source["actions"]["issue_permit"];
    action["inputs"].as_array_mut().unwrap().push(json!({
        "id":"inspection-report","apiName":"siteReport","type":"structured",
        "maximumBytes":16384,"required":true,"classification":"restricted",
        "schema":{"type":"object","additionalProperties":false,
                  "properties":{"documentId":{"type":"string"}}}
    }));
    let guard = &mut action["commitGuards"]["approval"];
    guard["requiredAnswers"] = json!(["inspection"]);
    guard["contextInputs"] = json!(["band", "inspection-report"]);
    let failure = compile_json(&serde_json::to_vec(&source).unwrap()).unwrap_err();
    assert!(failure
        .diagnostics()
        .iter()
        .any(|d| d.code == "breg.action.approval-invalid"));
}

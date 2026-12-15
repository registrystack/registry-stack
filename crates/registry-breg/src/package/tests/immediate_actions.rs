// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::contract::{ModuleAssetSource, Operation};
use crate::model::ActionRouteKind;
use crate::{compile_project, compile_project_with_assets, parse_project_json, CompileProfile};
use serde_json::json;

fn source() -> Value {
    json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"action-package", "version":"1", "defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
        "datasets":{"test-dataset": {}},"recordTypes":{"item": { "primaryDataset":"test-dataset", "route":"items", "mutationMode":"mutable",
            "fields":[{"id":"label", "type":"string", "maximumLength":40, "required":true, "classification":"internal"}]}},
        "actions":{"rename-item": { "execution":{"mode":"immediate"}, "inputs":[
            {"id":"item", "apiName":"itemId", "type":"reference", "target":"item", "required":true, "classification":"internal"},
            {"id":"label", "apiName":"newLabel", "type":"string", "maximumLength":40, "required":true, "classification":"internal"}
        ], "plan":{"type":"fixed","effects":[{"id":"renamed", "target":{"fromInput":"item"}, "operation":"patch", "set":{"label":{"fromInput":"label"}}}]}}},
        "accessProfiles":{"operator": { "default":true, "principalClaim":"principal", "requiredScopes":["item.rename"],
            "permissions":{"actions":[{"action":"rename-item", "operations":["invoke"], "targets":[{"recordType":"item", "rowBoundaries":"unrestricted"}], "results":["renamed"]}]}}}
    })
}

fn compile(value: &Value) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(value).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).unwrap()
}

fn compile_with_assets(value: &Value, assets: &[ModuleAssetSource]) -> CompiledRegistry {
    let project = parse_project_json(&serde_json::to_vec(value).unwrap()).unwrap();
    compile_project_with_assets(&project, &[], assets, CompileProfile::Authoring).unwrap()
}

fn generated_openapi(compiled: &CompiledRegistry) -> Value {
    serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap()
}

fn assert_narrowed_problem_codes(response: &Value, expected_codes: &[&str], context: &str) {
    assert_eq!(
        response["content"]["application/problem+json"]["schema"],
        json!({
            "allOf": [
                {"$ref": "#/components/schemas/Problem"},
                {
                    "type": "object",
                    "properties": {
                        "code": {"enum": expected_codes}
                    }
                }
            ]
        }),
        "{context}"
    );
}

fn source_without_actions() -> Value {
    let mut value = source();
    value["actions"] = json!({});
    value["accessProfiles"] = json!({});
    value
}

fn source_with_record_attachment() -> Value {
    let mut value = source();
    value["recordTypes"]["item"]["attachments"] = json!([{
        "id": "evidence",
        "maximumBytes": 4096,
        "contentTypes": ["application/pdf"],
        "classification": "restricted",
        "writeOnce": true
    }]);
    value
}

#[test]
fn record_attachment_successors_allow_additions_and_refuse_existing_slot_changes() {
    let before = compile(&source_with_record_attachment());

    let mut added_source = source_with_record_attachment();
    added_source["recordTypes"]["item"]["attachments"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "certificate",
            "maximumBytes": 4096,
            "contentTypes": ["application/pdf"],
            "classification": "restricted",
            "writeOnce": true
        }));
    let added = compiled_registry_change_set(&before, &compile(&added_source), "prior-package");
    assert!(added.changes.iter().any(|change| {
        change.class == CompiledRegistryChangeClass::CompatibleAdditive
            && change.code == CompiledRegistryChangeCode::RecordAttachmentSlotAdded
            && change.target.kind == CompiledRegistryChangeTargetKind::RecordAttachmentSlot
            && change.target.record_type_id.as_deref() == Some("item")
            && change.target.member_id.as_deref() == Some("certificate")
    }));
    change_set_to_applicable_migration_plan(&added)
        .expect("a new record attachment slot is a safe additive successor");

    let mut removed_source = source_with_record_attachment();
    removed_source["recordTypes"]["item"]["attachments"] = json!([]);
    let removed_registry = compile(&removed_source);
    let removed = compiled_registry_change_set(&before, &removed_registry, "prior-package");
    assert!(removed.changes.iter().any(|change| {
        change.class == CompiledRegistryChangeClass::Unsupported
            && change.code == CompiledRegistryChangeCode::RecordAttachmentSlotRemoved
            && change.target.kind == CompiledRegistryChangeTargetKind::RecordAttachmentSlot
            && change.target.record_type_id.as_deref() == Some("item")
            && change.target.member_id.as_deref() == Some("evidence")
    }));
    assert_eq!(
        change_set_to_applicable_migration_plan(&removed).err(),
        Some(PackageError::MigrationPlan),
        "a successor cannot strand retained bytes under a removed slot id"
    );
    let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior-package", &before);
    assert_eq!(
        reviewed_successor_migration_plan(
            &baseline,
            &removed_registry,
            &removed,
            vec!["modules/core/migrations/attachment-slot/descriptor.json".to_owned()],
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
        )
        .err(),
        Some(PackageError::MigrationPlan),
        "reviewed SQL cannot override the retained slot-id invariant"
    );

    let mut renamed_source = source_with_record_attachment();
    renamed_source["recordTypes"]["item"]["attachments"][0]["id"] = json!("certificate");
    let renamed = compiled_registry_change_set(&before, &compile(&renamed_source), "prior-package");
    assert!(renamed.changes.iter().any(|change| {
        change.class == CompiledRegistryChangeClass::Unsupported
            && change.code == CompiledRegistryChangeCode::RecordAttachmentSlotRemoved
            && change.target.member_id.as_deref() == Some("evidence")
    }));
    assert!(renamed.changes.iter().any(|change| {
        change.class == CompiledRegistryChangeClass::CompatibleAdditive
            && change.code == CompiledRegistryChangeCode::RecordAttachmentSlotAdded
            && change.target.member_id.as_deref() == Some("certificate")
    }));
    assert_eq!(
        change_set_to_applicable_migration_plan(&renamed).err(),
        Some(PackageError::MigrationPlan),
        "renaming is a refused removal plus a safe addition"
    );

    let mut changed_source = source_with_record_attachment();
    changed_source["recordTypes"]["item"]["attachments"][0]["maximumBytes"] = json!(8192);
    let changed = compiled_registry_change_set(&before, &compile(&changed_source), "prior-package");
    assert!(changed.changes.iter().any(|change| {
        change.class == CompiledRegistryChangeClass::Unsupported
            && change.code == CompiledRegistryChangeCode::RecordAttachmentSlotChanged
            && change.target.kind == CompiledRegistryChangeTargetKind::RecordAttachmentSlot
            && change.target.record_type_id.as_deref() == Some("item")
            && change.target.member_id.as_deref() == Some("evidence")
    }));
    assert_eq!(
        change_set_to_applicable_migration_plan(&changed).err(),
        Some(PackageError::MigrationPlan),
        "a successor cannot reinterpret a retained slot id"
    );
}

fn ordinary_policy_source(auditor_operations: Option<&[&str]>) -> Value {
    let mut source = json!({
        "apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"policy-package", "version":"1", "defaultLanguage":"en","canonicalBaseIri":"https://authoring.example.test"},
        "datasets":{"test-dataset": {}},"recordTypes":{"person": { "primaryDataset":"test-dataset", "route":"people", "mutationMode":"mutable",
            "fields":[
                {"id":"person-code", "type":"string", "maximumLength":40, "required":true, "classification":"internal"},
                {"id":"sensitive-note", "type":"string", "maximumLength":120, "classification":"internal"}
            ]}},
        "accessProfiles":{"operator": { "default":true, "principalClaim":"principal","requiredScopes":["records:write"],
            "permissions":{"records":[{"recordType":"person", "operations":["create","get","list"],
                "readableFields":["person-code","sensitive-note"],
                "writableFields":["person-code","sensitive-note"], "rowBoundaries":"unrestricted"}]}}}
    });
    if let Some(operations) = auditor_operations {
        let mut permission = json!({
            "recordType":"person", "operations":operations, "rowBoundaries":"unrestricted"
        });
        if operations
            .iter()
            .any(|operation| matches!(*operation, "get" | "list"))
        {
            permission["readableFields"] = json!(["person-code", "sensitive-note"]);
        }
        if operations.contains(&"create") {
            permission["writableFields"] = json!(["person-code", "sensitive-note"]);
        }
        source["accessProfiles"]["auditor"] = json!({
            "principalClaim":"principal",
            "requiredScopes":["registry.audit"], "permissions":{"records":[permission]}
        });
    }
    source
}

fn assert_complete_person_policy_drops(
    before: &CompiledRegistry,
    after: &CompiledRegistry,
    plan: &MigrationPlan,
) {
    let before = before
        .ddl()
        .tables
        .iter()
        .find(|table| table.entity_id == "person")
        .expect("predecessor person table is compiled")
        .policies
        .iter()
        .map(|policy| (policy.name.as_str(), policy))
        .collect::<BTreeMap<_, _>>();
    let after = after
        .ddl()
        .tables
        .iter()
        .find(|table| table.entity_id == "person")
        .expect("candidate person table is compiled")
        .policies
        .iter()
        .map(|policy| (policy.name.as_str(), policy))
        .collect::<BTreeMap<_, _>>();
    let expected_drops = before
        .iter()
        .filter(|(name, policy)| after.get(*name) != Some(policy))
        .map(|(name, _)| format!("entity.person.policy.{name}.drop"))
        .collect::<BTreeSet<_>>();
    let actual_drop_ids = plan
        .statements
        .iter()
        .filter(|statement| statement.sql.starts_with("DROP POLICY "))
        .map(|statement| statement.id.clone())
        .collect::<Vec<_>>();
    let actual_drops = actual_drop_ids.iter().cloned().collect::<BTreeSet<_>>();
    assert_eq!(actual_drop_ids.len(), actual_drops.len());
    assert_eq!(actual_drops, expected_drops);
    assert!(plan
        .statements
        .iter()
        .all(|statement| !statement.sql.starts_with("CREATE POLICY ")));
}

#[test]
fn compiler_successor_drops_every_policy_for_removed_read_profile() {
    let before = compile(&ordinary_policy_source(Some(&["get", "list"])));
    let after = compile(&ordinary_policy_source(None));
    let changes = compiled_registry_change_set(&before, &after, "prior-package");
    let plan = change_set_to_applicable_migration_plan(&changes)
        .expect("ordinary profile removal is compiler-applicable");

    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::AccessProfileRemoved));
    assert_complete_person_policy_drops(&before, &after, &plan);
    assert!(drop_policy_sql(&plan)
        .iter()
        .any(|statement| statement.contains("registry_rls_select_")));
}

#[test]
fn compiler_successor_drops_create_returning_policy_for_removed_create_profile() {
    let before = compile(&ordinary_policy_source(Some(&["create"])));
    let after = compile(&ordinary_policy_source(None));
    let changes = compiled_registry_change_set(&before, &after, "prior-package");
    let plan = change_set_to_applicable_migration_plan(&changes)
        .expect("create-only profile removal is compiler-applicable");

    assert_complete_person_policy_drops(&before, &after, &plan);
    let drops = drop_policy_sql(&plan);
    assert!(drops
        .iter()
        .any(|statement| statement.contains("registry_rls_insert_")));
    assert!(drops
        .iter()
        .any(|statement| statement.contains("registry_create_returning_rls_")));
}

#[test]
fn compiler_successor_replaces_complete_policy_set_when_profile_is_narrowed() {
    let before = compile(&ordinary_policy_source(Some(&["get", "list"])));
    let after = compile(&ordinary_policy_source(Some(&["create"])));
    let changes = compiled_registry_change_set(&before, &after, "prior-package");
    let plan = change_set_to_applicable_migration_plan(&changes)
        .expect("ordinary profile narrowing is compiler-applicable");

    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::AccessProfileChanged));
    assert_complete_person_policy_drops(&before, &after, &plan);
    let drops = drop_policy_sql(&plan);
    assert!(drops
        .iter()
        .any(|statement| statement.contains("registry_rls_select_")));
    assert_eq!(create_policy_sql(&plan), Vec::<String>::new());
}

#[test]
fn reviewed_successor_uses_the_same_complete_ordinary_policy_drops() {
    let before = compile(&ordinary_policy_source(Some(&["get", "list"])));
    let after = compile(&ordinary_policy_source(None));
    let plan = reviewed_plan(&before, &after);

    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::AccessProfileRemoved));
    assert_complete_person_policy_drops(&before, &after, &plan);
}

#[test]
fn action_configuration_and_disclosure_changes_are_visible_in_package_diffs() {
    let value = source();
    let before = compile(&value);
    let mut renamed = value.clone();
    renamed["actions"]["rename-item"]["inputs"][0]["apiName"] = json!("selectedItem");
    let mut scoped = value.clone();
    scoped["accessProfiles"]["operator"]["requiredScopes"] = json!(["item.rename.restricted"]);
    let mut no_results = value;
    no_results["accessProfiles"]["operator"]["permissions"]["actions"][0]["results"] = json!([]);
    for variant in [renamed, scoped, no_results] {
        let after = compile(&variant);
        let changes = compiled_registry_change_set(&before, &after, "prior-package");
        assert_eq!(changes.changes.len(), 1);
        let change = &changes.changes[0];
        assert_eq!(change.code, CompiledRegistryChangeCode::ActionChanged);
        assert_eq!(
            change.class,
            CompiledRegistryChangeClass::AccessOrDisclosureChange
        );
        assert_eq!(change.target.kind, CompiledRegistryChangeTargetKind::Action);
        assert_eq!(change.target.record_type_id, None);
        assert_eq!(change.target.member_id.as_deref(), Some("rename-item"));
        assert!(change_set_to_applicable_migration_plan(&changes).is_err());
    }
}

#[test]
fn action_schemas_and_authority_inventory_are_in_the_rederived_package_closure() {
    let compiled = compile(&source());
    let mut files = BTreeMap::new();
    add_compiled_artifacts(&compiled, &initial_migration_plan(&compiled), &mut files).unwrap();
    assert_eq!(
        package_role_for_path("inventories/actions.json").unwrap(),
        PackageFileRole::ActionInventory
    );
    let inventory: Value = serde_json::from_slice(&files["inventories/actions.json"]).unwrap();
    assert_eq!(inventory["actions"][0]["id"], "rename-item");
    for suffix in [
        "availability.input",
        "availability.response",
        "invoke.input",
        "invoke.response",
        "target-conditions.input",
        "target-conditions.response",
    ] {
        let path = format!("action-schemas/rename-item.{suffix}.schema.json");
        assert_eq!(
            package_role_for_path(&path).unwrap(),
            PackageFileRole::ActionJsonSchema
        );
        assert_eq!(
            files[&path],
            compiled
                .artifacts()
                .get(&format!("generated/{path}"))
                .unwrap()
                .bytes
        );
    }
    let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior-package", &compiled);
    let serialized = serde_json::to_value(&baseline).unwrap();
    assert_eq!(serialized["actions"], inventory);
    let decoded: CompiledRegistryMigrationBaseline = serde_json::from_value(serialized).unwrap();
    assert_eq!(decoded.actions, *compiled.actions());
}

#[test]
fn reference_target_actions_publish_bounded_availability_contracts() {
    let compiled = compile(&source());
    let action = &compiled.actions().actions[0];
    let route = compiled
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Availability)
        .expect("the immediate action has a reference target");
    assert_eq!(route.id, "actions.rename-item.availability");
    assert_eq!(route.path, "/v1/actions/rename-item/availability");
    assert_eq!(route.operation, Operation::Invoke);
    assert_eq!(route.access_profiles, vec!["operator"]);

    let metadata: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/metadata/registry.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert_eq!(
        metadata["actions"][0]["routes"]["availability"],
        json!({
            "method": "POST",
            "path": "/v1/actions/rename-item/availability",
            "operationId": "actions.rename-item.availability",
            "requiresIdempotencyKey": false,
            "inputSchema": "action-rename-item-availability-input",
            "responseSchema": "action-rename-item-availability-response",
        })
    );

    let openapi: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    fn problem_examples<'a>(doc: &'a Value, path: &str, status: &str) -> &'a Value {
        &doc["paths"][path]["post"]["responses"][status]["content"]["application/problem+json"]
            ["examples"]
    }

    let invoke = compiled
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    let target_conditions = compiled
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::TargetConditions)
        .unwrap();
    for path in [&route.path, &invoke.path, &target_conditions.path] {
        let examples_503 = problem_examples(&openapi, path, "503");
        assert!(examples_503["service.unavailable"].is_object());
        assert_eq!(
            examples_503["source.unavailable"]["value"]["detail"],
            crate::problem::ProblemCode::SourceUnavailable.description()
        );
        assert!(examples_503
            .get("runtime.field-encryption.unavailable")
            .is_none());
        let bad_request = problem_examples(&openapi, path, "400");
        for code in [
            crate::problem::ProblemCode::RequestInvalid,
            crate::problem::ProblemCode::AccessProfileAmbiguous,
            crate::problem::ProblemCode::RequestActingForInvalid,
            crate::problem::ProblemCode::RequestActingForNotApplicable,
        ] {
            assert_eq!(
                bad_request[code.code()]["value"]["detail"],
                code.description(),
                "{path} 400 {}",
                code.code()
            );
        }
        assert!(
            bad_request.get("request.access-reason-required").is_none(),
            "{path} omits unreachable request.access-reason-required"
        );
        assert_narrowed_problem_codes(
            &openapi["paths"][path]["post"]["responses"]["400"],
            &[
                "access-profile.ambiguous",
                "request.acting-for-invalid",
                "request.acting-for-not-applicable",
                "request.invalid",
            ],
            &format!("{path} 400 narrows code.enum"),
        );
        assert_narrowed_problem_codes(
            &openapi["paths"][path]["post"]["responses"]["503"],
            &["service.unavailable", "source.unavailable"],
            &format!("{path} 503 omits runtime.field-encryption.unavailable"),
        );
    }
    for path in [&route.path, &target_conditions.path] {
        assert!(openapi["paths"][path]["post"]["responses"]
            .get("412")
            .is_none());
    }
    let invoke_precondition_examples = problem_examples(&openapi, &invoke.path, "412");
    assert_eq!(
        invoke_precondition_examples["precondition.failed"]["value"]["detail"],
        crate::problem::ProblemCode::PreconditionFailed.description()
    );
    assert!(invoke_precondition_examples
        .get("action.guard-failed")
        .is_none());
    assert_narrowed_problem_codes(
        &openapi["paths"][&invoke.path]["post"]["responses"]["412"],
        &["precondition.failed"],
        "guardless invoke 412 narrows code.enum",
    );

    let mut guarded_encrypted = source();
    guarded_encrypted["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "secret",
            "type": "string",
            "maximumLength": 40,
            "required": false,
            "classification": "restricted",
            "encrypted": true
        }));
    guarded_encrypted["actions"]["rename-item"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "secret",
            "type": "string",
            "maximumLength": 40,
            "required": false,
            "classification": "restricted"
        }));
    guarded_encrypted["actions"]["rename-item"]["plan"]["effects"][0]["set"]["secret"] =
        json!({"fromInput": "secret"});
    guarded_encrypted["actions"]["rename-item"]["commitGuards"] = json!({
        "targets": [{"input": "item", "field": "label", "equals": "draft"}]
    });
    guarded_encrypted["accessProfiles"]["operator"]["permissions"]["records"] = json!([{
        "recordType": "item",
        "operations": ["get"],
        "readableFields": ["label"],
        "rowBoundaries": "unrestricted"
    }]);
    let guarded_openapi = generated_openapi(&compile(&guarded_encrypted));
    assert_eq!(
        problem_examples(&guarded_openapi, &route.path, "503")
            ["runtime.field-encryption.unavailable"]["value"],
        json!({
            "type": "https://id.registrystack.org/problems/registry-breg/runtime/field-encryption/unavailable",
            "title": "Service Unavailable",
            "status": 503,
            "detail": "The Registry field-encryption service is unavailable.",
            "code": "runtime.field-encryption.unavailable",
            "traceId": "11111111111111111111111111111111",
        })
    );
    assert!(problem_examples(&guarded_openapi, &invoke.path, "503")
        ["runtime.field-encryption.unavailable"]
        .is_object());
    for path in [&route.path, &invoke.path] {
        assert_narrowed_problem_codes(
            &guarded_openapi["paths"][path]["post"]["responses"]["503"],
            &[
                "runtime.field-encryption.unavailable",
                "service.unavailable",
                "source.unavailable",
            ],
            &format!("{path} 503 includes runtime.field-encryption.unavailable"),
        );
    }
    assert!(
        problem_examples(&guarded_openapi, &target_conditions.path, "503")
            .get("runtime.field-encryption.unavailable")
            .is_none()
    );
    assert_narrowed_problem_codes(
        &guarded_openapi["paths"][&target_conditions.path]["post"]["responses"]["503"],
        &["service.unavailable", "source.unavailable"],
        "target-conditions 503 omits runtime.field-encryption.unavailable",
    );
    assert_eq!(
        problem_examples(&guarded_openapi, &invoke.path, "412")["action.guard-failed"]["value"],
        json!({
            "type": "https://id.registrystack.org/problems/registry-breg/action/guard-failed",
            "title": "Precondition Failed",
            "status": 412,
            "detail": "The action guard was not satisfied.",
            "code": "action.guard-failed",
            "traceId": "11111111111111111111111111111111",
        })
    );
    assert_narrowed_problem_codes(
        &guarded_openapi["paths"][&invoke.path]["post"]["responses"]["412"],
        &["action.guard-failed", "precondition.failed"],
        "guarded invoke 412 includes action.guard-failed",
    );
    for path in [&route.path, &target_conditions.path] {
        assert!(guarded_openapi["paths"][path]["post"]["responses"]
            .get("412")
            .is_none());
    }

    let proposal = compile(&proposal_source(
        &["get", "edit", "submit", "cancel", "apply"],
        &["item", "label"],
    ));
    let proposal_route = proposal
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    let proposal_openapi: Value = serde_json::from_slice(
        &proposal
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert!(
        proposal_openapi["paths"][&proposal_route.path]["post"]["responses"]["503"]["content"]
            ["application/problem+json"]["examples"]
            .get("runtime.field-encryption.unavailable")
            .is_none()
    );
    let proposal_precondition_examples = &proposal_openapi["paths"][&proposal_route.path]["post"]
        ["responses"]["412"]["content"]["application/problem+json"]["examples"];
    assert!(proposal_precondition_examples["precondition.failed"].is_object());
    assert!(proposal_precondition_examples
        .get("action.guard-failed")
        .is_none());
    let proposal_responses = &proposal_openapi["paths"][&proposal_route.path]["post"]["responses"];
    assert!(proposal_responses.get("200").is_none());
    assert_eq!(proposal_responses["201"]["description"], "Proposal created");
    assert_eq!(
        proposal_responses["201"]["content"]["application/json"]["schema"],
        json!({"$ref": "#/components/schemas/action-rename-item-invoke-response"})
    );
    assert_eq!(
        proposal_openapi["components"]["schemas"]["action-rename-item-invoke-response"],
        crate::artifacts::proposal_schema()
    );
    assert_eq!(
        proposal_responses["201"]["headers"]["ETag"]["description"],
        "Strong Registry ETag for the created Proposal."
    );
    assert_eq!(
        proposal_responses["201"]["headers"]["Location"]["description"],
        "Relative URL of the created Proposal."
    );
    assert!(proposal_responses["201"]["headers"]["traceparent"].is_object());
    assert_eq!(
        proposal_responses["201"]["headers"]["Cache-Control"]["schema"]["const"],
        "no-store"
    );

    let request_schema: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/action-schemas/rename-item.availability.input.schema.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let request_validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&request_schema)
        .unwrap();
    assert!(request_validator
        .validate(&json!({"targetInput":"itemId", "input":{"itemId":"00000000-0000-0000-0000-000000000001"}}))
        .is_ok());
    assert!(request_validator
        .validate(&json!({"targetInput":"itemId", "input":{"newLabel":"renamed"}}))
        .is_err());

    let response_schema: Value = serde_json::from_slice(
        &compiled
            .artifacts()
            .get("generated/action-schemas/rename-item.availability.response.schema.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let response_validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&response_schema)
        .unwrap();
    for response in [
        json!({"availability":{"available":true,"observedRevision":3}}),
        json!({"availability":{"available":false,"observedRevision":3,"reason":"guard-not-satisfied","recovery":"none"}}),
        json!({"availability":{"available":null,"observedRevision":3,"reason":"input-required","recovery":"correct-input","missingInputs":["newLabel"]}}),
        json!({"availability":{"available":null,"observedRevision":null,"reason":"not-disclosed","recovery":"none"}}),
    ] {
        assert!(response_validator.validate(&response).is_ok(), "{response}");
    }
    assert!(response_validator
        .validate(&json!({"availability":{"available":false,"observedRevision":3,"reason":"guard-not-satisfied","recovery":"correct-input"}}))
        .is_err());

    assert!(!action.execution.is_proposal());
}

#[test]
fn reviewed_successor_adds_action_policies_for_existing_entity() {
    let before = compile(&source_without_actions());
    let after = compile(&source());
    let plan = reviewed_plan(&before, &after);

    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::ActionAdded));
    assert!(
        change_set_to_applicable_migration_plan(&CompiledRegistryChangeSet {
            from_package_digest: format!("sha256:{}", "a".repeat(64)),
            changes: plan.changes.clone(),
            migration_plan: None,
        })
        .is_err(),
        "action authority changes still require reviewed activation"
    );
    assert!(
        plan.statements
            .iter()
            .all(|statement| statement.kind == DdlStatementKind::Policy),
        "action-only review adds no table or view DDL"
    );
    assert_eq!(drop_policy_sql(&plan), Vec::<String>::new());
    assert_eq!(
        sorted(create_policy_sql(&plan)),
        sorted(action_policy_sql(&after))
    );
}

#[test]
fn reviewed_successor_does_not_duplicate_action_policies_for_new_entity() {
    let before = compile(&source_without_actions());
    let mut candidate = source_without_actions();
    candidate["recordTypes"]
        .as_object_mut()
        .expect("entities are an array")
        .insert("task".to_owned(), json!({
            "primaryDataset":"test-dataset",
            "route":"tasks",
            "mutationMode":"mutable",
            "fields":[{"id":"label", "type":"string", "maximumLength":40, "required":true, "classification":"internal"}]
        }));
    candidate["actions"] = json!({"create-task": {"execution":{"mode":"immediate"},
        "inputs":[{"id":"label", "apiName":"label", "type":"string", "maximumLength":40, "required":true, "classification":"internal"}],
        "plan":{"type":"fixed","effects":[{"id":"task", "target":{"recordType":"task"}, "operation":"create", "set":{"label":{"fromInput":"label"}}}]}
    }});
    candidate["accessProfiles"] = json!({"task-operator": {
        "default":true,
        "principalClaim":"principal",
        "requiredScopes":["records:write"],
        "permissions":{"actions":[{"action":"create-task", "operations":["invoke"], "targets":[{"recordType":"task", "rowBoundaries":"unrestricted"}], "results":["task"]}]}
    }});
    let after = compile(&candidate);
    let plan = reviewed_plan(&before, &after);
    let creates = create_policy_sql(&plan);

    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::ActionAdded));
    assert_eq!(sorted(creates.clone()), sorted(action_policy_sql(&after)));
    assert_eq!(
        creates
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        creates.len(),
        "new-entity additive DDL must not duplicate action policies"
    );
}

#[test]
fn reviewed_successor_replaces_action_policies_when_contract_changes() {
    let before = compile(&source());
    let mut changed = source();
    changed["accessProfiles"]["operator"]["permissions"]["actions"][0]["targets"][0]
        ["rowBoundaries"] = json!([{"field":"label","claim":"itemLabel","operator":"equals"}]);
    let after = compile(&changed);
    let plan = reviewed_plan(&before, &after);

    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::ActionChanged));
    let drops = drop_policy_sql(&plan);
    let creates = create_policy_sql(&plan);
    assert_eq!(drops.len(), action_policy_sql(&before).len());
    assert_eq!(sorted(creates.clone()), sorted(action_policy_sql(&after)));
    for create in creates {
        assert!(
            create.contains(&after.actions().actions[0].definition_revision),
            "candidate policy must bind the new action contract fingerprint"
        );
    }
}

#[test]
fn reviewed_successor_drops_removed_action_policies_for_existing_entity() {
    let before = compile(&source());
    let after = compile(&source_without_actions());
    let plan = reviewed_plan(&before, &after);

    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::ActionRemoved));
    assert_eq!(
        drop_policy_sql(&plan).len(),
        action_policy_sql(&before).len()
    );
    assert_eq!(create_policy_sql(&plan), Vec::<String>::new());
}

#[test]
fn reviewed_successor_tracks_link_only_reference_policies() {
    let mut without_action = source_without_actions();
    without_action["recordTypes"]
        .as_object_mut()
        .unwrap()
        .insert(
            "group".to_owned(),
            json!({"primaryDataset":"test-dataset", "route":"groups", "mutationMode":"mutable",
                "fields":[{"id":"label", "type":"string", "maximumLength":40,
                    "required":true, "classification":"internal"}]
            }),
        );
    without_action["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"group", "type":"reference", "target":"group", "classification":"internal"
        }));
    let mut with_action = without_action.clone();
    with_action["actions"] = source()["actions"].clone();
    with_action["accessProfiles"] = source()["accessProfiles"].clone();
    with_action["actions"]["rename-item"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id":"group", "apiName":"groupId", "type":"reference", "target":"group",
            "required":true, "classification":"internal"
        }));
    with_action["actions"]["rename-item"]["plan"]["effects"][0]["set"]["group"] =
        json!({"fromInput":"group"});
    with_action["accessProfiles"]["operator"]["permissions"]["actions"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType":"group", "rowBoundaries":"unrestricted"
        }));
    let before = compile(&without_action);
    let after = compile(&with_action);
    let links = after
        .ddl()
        .tables
        .iter()
        .flat_map(|table| &table.policies)
        .filter(|policy| policy.name.starts_with("registry_action_link_rls_"))
        .map(|policy| policy.name.clone())
        .collect::<Vec<_>>();
    assert!(
        !links.is_empty(),
        "a link-only input needs its own row authority"
    );
    let added = reviewed_plan(&before, &after);
    let removed = reviewed_plan(&after, &before);
    for name in &links {
        assert!(create_policy_sql(&added)
            .iter()
            .any(|sql| sql.contains(name)));
        assert!(drop_policy_sql(&removed)
            .iter()
            .any(|sql| sql.contains(name)));
    }
    with_action["accessProfiles"]["operator"]["permissions"]["actions"][0]["targets"][1]
        ["rowBoundaries"] = json!([{"field":"label","claim":"groupLabel","operator":"equals"}]);
    let changed = compile(&with_action);
    let replaced = reviewed_plan(&after, &changed);
    for name in links {
        assert!(drop_policy_sql(&replaced)
            .iter()
            .any(|sql| sql.contains(&name)));
        assert!(create_policy_sql(&replaced)
            .iter()
            .any(|sql| sql.contains(&name)
                && sql.contains(&changed.actions().actions[0].definition_revision)));
    }
}

#[test]
fn reviewed_successor_does_not_drop_action_policies_for_absent_entity_table() {
    let before = compile(&source());
    let mut removed_entity = source_without_actions();
    removed_entity["recordTypes"] = json!({"other": {"primaryDataset":"test-dataset",
        "route":"others",
        "mutationMode":"mutable",
        "fields":[{"id":"label", "type":"string", "maximumLength":40, "required":true, "classification":"internal"}]
    }});
    removed_entity["accessProfiles"] = json!({});
    let after = compile(&removed_entity);
    let plan = reviewed_plan(&before, &after);

    assert!(plan
        .changes
        .iter()
        .any(|change| change.code == CompiledRegistryChangeCode::EntityRemoved));
    assert_eq!(drop_policy_sql(&plan), Vec::<String>::new());
    assert_eq!(create_policy_sql(&plan), Vec::<String>::new());
}

fn proposal_source(operations: &[&str], readable_inputs: &[&str]) -> Value {
    let mut value = source();
    value["recordTypes"]["item"]["mutationPolicy"] = json!({"patch":"proposal-required"});
    value["actions"]["rename-item"]["execution"] = json!({"mode":"proposal","proposal":{
        "review":{"type":"none"}, "application":{"mode":"manual"}, "retention":{"mode":"retain"}
    }});
    value["accessProfiles"]["operator"]["permissions"]["actions"][0]["operations"] =
        json!(["start"]);
    value["accessProfiles"]["operator"]["permissions"]["proposals"] = json!([{
        "action":"rename-item", "operations":operations, "readableInputs":readable_inputs,
        "targets":[{"recordType":"item","rowBoundaries":"unrestricted"}]
    }]);
    value
}

#[test]
fn proposal_draft_schema_omits_required_presence_without_changing_non_null_fixed_inputs() {
    let registry = compile(&proposal_source(
        &["get", "edit", "submit"],
        &["item", "label"],
    ));
    let action = &registry.actions().actions[0];
    assert!(action.inputs.iter().all(|input| input.required));
    let draft = crate::artifacts::openapi_action_input_schema(action);
    assert_eq!(draft["properties"]["input"]["required"], json!([]));
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&draft)
        .unwrap();
    assert!(validator.is_valid(&json!({"input":{}})));
    assert!(!validator.is_valid(&json!({"input":{"newLabel":null}})));
    assert!(!validator.is_valid(&json!({"input":{"newLabel":42}})));
    let immediate = compile(&source());
    let schema = crate::artifacts::openapi_action_input_schema(&immediate.actions().actions[0]);
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    assert!(!validator.is_valid(&json!({"input":{}})));
}

fn compile_diagnostics(value: &Value) -> String {
    let project = parse_project_json(&serde_json::to_vec(value).unwrap()).unwrap();
    format!(
        "{:?}",
        compile_project(&project, &[], CompileProfile::Authoring).unwrap_err()
    )
}

fn proposal_permission(registry: &CompiledRegistry) -> crate::model::CompiledProposalPermission {
    let crate::model::CompiledActionExecution::Proposal { proposal } =
        &registry.actions().actions[0].execution
    else {
        panic!("proposal action");
    };
    proposal.permissions[0].clone()
}

#[test]
fn proposal_task_context_requires_service_authority_and_a_declared_field_subset() {
    let mut value = proposal_source(&["get-task-grant-context"], &[]);
    value["actions"]["rename-item"]["execution"]["proposal"]["reviewContext"] = json!({
        "id":"booking-context",
        "fields":{"applicationId":{"type":"input","input":"label"}}
    });
    value["accessProfiles"]["operator"]["actorKind"] = json!("service");
    value["accessProfiles"]["operator"]["requesterClients"] = json!(["casework-service"]);
    value["accessProfiles"]["operator"]["permissions"]["proposals"][0]["readableContextFields"] =
        json!(["applicationId"]);
    let permission = proposal_permission(&compile(&value));
    assert!(permission
        .operations
        .contains(&crate::model::ProposalOperation::GetTaskGrantContext));
    assert_eq!(
        permission.readable_context_fields,
        std::collections::BTreeSet::from(["applicationId".to_owned()])
    );

    for invalid in [
        {
            let mut invalid = value.clone();
            invalid["accessProfiles"]["operator"]["actorKind"] = json!("human");
            invalid
        },
        {
            let mut invalid = value.clone();
            invalid["accessProfiles"]["operator"]["permissions"]["proposals"][0]
                ["readableContextFields"] = json!([]);
            invalid
        },
        {
            let mut invalid = value.clone();
            invalid["accessProfiles"]["operator"]["permissions"]["proposals"][0]
                ["readableContextFields"] = json!(["missing"]);
            invalid
        },
    ] {
        let diagnostics = compile_diagnostics(&invalid);
        assert!(
            diagnostics.contains("breg.proposal.task-context-grant-invalid")
                || diagnostics.contains("breg.proposal.context-field-unknown"),
            "{diagnostics}"
        );
    }
}

#[test]
fn proposal_writable_inputs_compile_to_the_named_input_ids() {
    let mut value = proposal_source(&["get", "edit", "submit"], &["item", "label"]);
    value["accessProfiles"]["operator"]["permissions"]["proposals"][0]["writableInputs"] =
        json!(["label"]);
    let permission = proposal_permission(&compile(&value));
    assert_eq!(
        permission.writable_inputs,
        Some(std::collections::BTreeSet::from(["label".to_owned()]))
    );
    let compiled = serde_json::to_value(&permission).unwrap();
    assert_eq!(compiled["writableInputs"], json!(["label"]));
}

#[test]
fn proposal_grant_without_writable_inputs_compiles_without_the_field() {
    let value = proposal_source(&["get", "edit", "submit"], &["item", "label"]);
    let permission = proposal_permission(&compile(&value));
    assert_eq!(permission.writable_inputs, None);
    let compiled = serde_json::to_value(&permission).unwrap();
    assert!(compiled.get("writableInputs").is_none());
}

#[test]
fn proposal_writable_inputs_refuse_invalid_grants() {
    let unknown = {
        let mut value = proposal_source(&["get", "edit"], &["item", "label"]);
        value["accessProfiles"]["operator"]["permissions"]["proposals"][0]["writableInputs"] =
            json!(["missing"]);
        value
    };
    let no_write_authority = {
        let mut value = proposal_source(&["get", "submit"], &["item", "label"]);
        value["accessProfiles"]["operator"]["permissions"]["actions"] = json!([]);
        value["accessProfiles"]["operator"]["permissions"]["proposals"][0]["writableInputs"] =
            json!(["label"]);
        value
    };
    let unreadable_fixed_input = {
        let mut value = proposal_source(&["get", "edit"], &["label"]);
        value["accessProfiles"]["operator"]["permissions"]["proposals"][0]["writableInputs"] =
            json!(["label"]);
        value
    };
    for value in [unknown, no_write_authority, unreadable_fixed_input] {
        let diagnostics = compile_diagnostics(&value);
        assert!(
            diagnostics.contains("breg.proposal.input-grant-invalid")
                && diagnostics.contains("writableInputs"),
            "{diagnostics}"
        );
    }
}

#[test]
fn proposal_writable_inputs_accept_start_only_or_fully_writable_grants() {
    let mut start_only = proposal_source(&["get", "submit"], &[]);
    start_only["accessProfiles"]["operator"]["permissions"]["proposals"][0]["writableInputs"] =
        json!(["item", "label"]);
    assert!(proposal_permission(&compile(&start_only))
        .writable_inputs
        .is_some());
    let mut edit_with_get = proposal_source(&["get", "edit", "submit"], &["item", "label"]);
    edit_with_get["accessProfiles"]["operator"]["permissions"]["proposals"][0]["writableInputs"] =
        json!(["item", "label"]);
    assert!(proposal_permission(&compile(&edit_with_get))
        .writable_inputs
        .is_some());
}

#[test]
fn proposal_write_grants_must_read_every_input_they_may_write() {
    for operation in ["edit", "revise", "rebase"] {
        // writableInputs absent: every declared input may be written, so every one must be readable.
        let value = proposal_source(&["get", operation], &["label"]);
        let diagnostics = compile_diagnostics(&value);
        assert!(
            diagnostics.contains("breg.proposal.input-write-unreadable")
                && diagnostics.contains("operator")
                && diagnostics.contains("rename-item")
                && diagnostics.contains("item")
                && diagnostics.contains(
                    "accessProfiles[id=operator].permissions.proposals[action=rename-item].readableInputs"
                ),
            "{operation}: {diagnostics}"
        );
        // The fixed-input rule keeps every input outside writableInputs readable, so
        // narrowing writableInputs never resolves this refusal.
        assert!(
            !diagnostics.contains("narrow writableInputs"),
            "{operation}: {diagnostics}"
        );
        // writableInputs present: only the writable inputs must be readable.
        let mut narrowed = proposal_source(&["get", operation], &["label"]);
        narrowed["accessProfiles"]["operator"]["permissions"]["proposals"][0]["writableInputs"] =
            json!(["item", "label"]);
        let diagnostics = compile_diagnostics(&narrowed);
        assert!(
            diagnostics.contains("breg.proposal.input-write-unreadable"),
            "{operation}: {diagnostics}"
        );
        let accepted = proposal_source(&["get", operation], &["item", "label"]);
        compile(&accepted);
    }
}

#[test]
fn proposal_grants_without_write_authority_need_no_readable_inputs() {
    compile(&proposal_source(&["get", "submit"], &[]));
}

fn evidence_contract_asset() -> ModuleAssetSource {
    ModuleAssetSource {
        module: None,
        path: "evidence/contracts.json".into(),
        bytes: include_bytes!(
            "../../../../../products/breg/acceptance/farmer-landholding-evidence/evidence/farmer-contracts.json"
        )
        .to_vec(),
    }
}

fn proposal_handler_evidence_source() -> Value {
    let mut value = proposal_source(
        &["get", "edit", "submit", "cancel", "apply"],
        &["item", "label"],
    );
    value["actionPlans"] = json!({"rename-plan": {"runtime": "rhai",
        "source": "handlers/rename.rhai",
        "entrypoint": "plan",
        "abi": "registry.action-plan/v1",
    }});
    value["evidenceProviders"] = json!({"provider": {"contracts": "evidence/contracts.json",
        "subjectResolution": "trusted-provider-exact-selector",
    }});
    value["recordTypes"]["item"]["fields"][0]["minimumLength"] = json!(3);
    value["actions"]["rename-item"]["inputs"][1]["minimumLength"] = json!(3);
    value["actions"]["rename-item"]["commitGuards"] = json!({"evidence": [{
        "id": "commit-status",
        "provider": "provider",
        "requirement": "urn:example:farmer:status-v1",
        "subjects": {"farmer": {
            "profile": "farmer-number-v1",
            "selectors": {"farmer-number": {"type": "input", "input": "label"}},
        }},
        "requires": [{"output": "active", "equals": true}],
        "maximumObservationAgeSeconds": 60,
    }]});
    value["actions"]["rename-item"]["plan"] = json!({
        "type": "scripted",
        "actionPlan": "rename-plan",
        "inputs": ["item", "label"],
        "refusals": [{"code": "rename-refused", "label": "The rename was refused."}],
        "writes": [{
            "id": "renamed",
            "target": {"fromInput": "item"},
            "operation": "patch",
            "fields": ["label"],
        }],
    });
    value
}

#[test]
fn sealed_package_sources_decode_historical_action_plan_spelling() {
    let project = proposal_handler_evidence_source();
    let module = json!({
        "apiVersion": "id.registrystack.org/formats/breg/module/v1",
        "kind": "BRegModule",
        "id": "test-module",
        "version": "1",
        "actionPlans": project["actionPlans"],
        "actions": project["actions"],
    });
    let previous_spelling = |source: &Value| {
        let current = serde_json::to_string(source).expect("source serializes");
        current
            .replace("\"actionPlans\":", "\"functions\":")
            .replace("\"type\":\"scripted\"", "\"type\":\"function\"")
            .replace("\"actionPlan\":", "\"function\":")
    };

    let old_project = previous_spelling(&project);
    let old_module = previous_spelling(&module);
    let project = serde_json::to_vec(&project).unwrap();
    let module = serde_json::to_vec(&module).unwrap();
    assert_eq!(
        parse_sealed_project_yaml(old_project.as_bytes()).unwrap(),
        (parse_project_yaml(&project).unwrap(), true)
    );
    assert_eq!(
        parse_sealed_module_yaml(old_module.as_bytes()).unwrap(),
        (parse_module_yaml(&module).unwrap(), true)
    );
}

#[test]
fn sealed_package_sources_refuse_conflicting_action_plan_spellings() {
    let mut project = proposal_handler_evidence_source();
    project["functions"] = json!({});
    let error = parse_sealed_project_yaml(&serde_json::to_vec(&project).unwrap())
        .expect_err("a sealed source cannot specify both Action Plan maps");
    assert_eq!(error.diagnostics()[0].code, "yaml.duplicate-key");
    assert_eq!(error.diagnostics()[0].path, "project.functions");

    project.as_object_mut().unwrap().remove("functions");
    project["actions"]["rename-item"]["plan"]["function"] = json!("other-plan");
    let error = parse_sealed_project_yaml(&serde_json::to_vec(&project).unwrap())
        .expect_err("a sealed source cannot specify both Action Plan references");
    assert_eq!(error.diagnostics()[0].code, "yaml.duplicate-key");
    assert_eq!(
        error.diagnostics()[0].path,
        "project.actions.rename-item.plan.function"
    );

    let plan = project["actions"]["rename-item"]["plan"]
        .as_object_mut()
        .unwrap();
    let action_plan = plan.remove("actionPlan").unwrap();
    assert!(parse_sealed_project_yaml(&serde_json::to_vec(&project).unwrap()).is_err());

    let plan = project["actions"]["rename-item"]["plan"]
        .as_object_mut()
        .unwrap();
    plan.remove("function");
    plan.insert("actionPlan".to_owned(), action_plan);
    plan.insert("type".to_owned(), json!("function"));
    assert!(parse_sealed_project_yaml(&serde_json::to_vec(&project).unwrap()).is_err());
}

#[test]
fn sealed_package_sources_require_one_action_plan_spelling_per_file() {
    let mut project = proposal_handler_evidence_source();
    let root = project.as_object_mut().unwrap();
    let plans = root.remove("actionPlans").unwrap();
    root.insert("functions".into(), plans);
    let error = parse_sealed_project_yaml(&serde_json::to_vec(&project).unwrap())
        .expect_err("historical root keys and current Action plans cannot share a file");
    assert_eq!(
        error.diagnostics()[0].code,
        "breg.action-plan.mixed-spelling"
    );
    assert_eq!(
        error.diagnostics()[0].path,
        "project.actions.rename-item.plan.type"
    );

    let current_action = project["actions"]["rename-item"].clone();
    let mut legacy_action = current_action.clone();
    let plan = legacy_action["plan"].as_object_mut().unwrap();
    let reference = plan.remove("actionPlan").unwrap();
    plan.insert("function".into(), reference);
    plan.insert("type".into(), json!("function"));
    let module = json!({
        "apiVersion": "id.registrystack.org/formats/breg/module/v1",
        "kind": "BRegModule",
        "id": "test-module",
        "version": "1",
        "actions": {"first": legacy_action, "second": current_action},
    });
    let error = parse_sealed_module_yaml(&serde_json::to_vec(&module).unwrap())
        .expect_err("historical and current Action plans cannot share a file");
    assert_eq!(
        error.diagnostics()[0].code,
        "breg.action-plan.mixed-spelling"
    );
    assert_eq!(
        error.diagnostics()[0].path,
        "module.actions.second.plan.type"
    );
}

/// The closure of a prepared package with one scripted Action Plan, and the
/// same project bytes in the historical Action Plan spelling.
fn scripted_action_package() -> (PackageManifest, BTreeMap<String, Vec<u8>>, Vec<u8>) {
    let mut request = package_capacity_request("scripted-source");
    let mut value: Value = serde_json::from_slice(&request.project.bytes).unwrap();
    value["actionPlans"] = json!({"rename-plan": {"runtime": "rhai",
        "source": "handlers/rename.rhai",
        "entrypoint": "plan",
        "abi": "registry.action-plan/v1",
    }});
    value["actions"]["rename-item"]["plan"] = json!({
        "type": "scripted",
        "actionPlan": "rename-plan",
        "inputs": ["item", "label"],
        "writes": [{
            "id": "renamed",
            "target": {"fromInput": "item"},
            "operation": "patch",
            "fields": ["label"],
        }],
    });
    request.project.bytes = serde_json::to_vec(&value).unwrap();
    let historical = String::from_utf8(request.project.bytes.clone())
        .unwrap()
        .replace("\"actionPlans\":", "\"functions\":")
        .replace("\"type\":\"scripted\"", "\"type\":\"function\"")
        .replace("\"actionPlan\":", "\"function\":")
        .into_bytes();
    let prepared = prepare_package_with_project_assets(
        request,
        vec![PackageSourceFile {
            path: "handlers/rename.rhai".to_owned(),
            bytes: b"fn plan(ctx) { #{effects: []} }".to_vec(),
        }],
    )
    .expect("the scripted package prepares");
    (prepared.manifest, prepared.files, historical)
}

#[test]
fn strict_package_sources_refuse_translated_action_plan_spelling() {
    let (manifest, mut loaded, historical) = scripted_action_package();
    let (current, _) = compile_package_sources(&manifest, &loaded, PackageSourceMode::Strict)
        .expect("the current spelling compiles strictly");

    loaded.insert(manifest.sources.project.clone(), historical);
    assert_eq!(
        compile_package_sources(&manifest, &loaded, PackageSourceMode::Strict).err(),
        Some(PackageError::GeneratedArtifactsMismatch)
    );
    let (predecessor, _) =
        compile_package_sources(&manifest, &loaded, PackageSourceMode::Predecessor)
            .expect("a predecessor reads the historical spelling");
    assert_eq!(predecessor.registry_id(), current.registry_id());
    assert_eq!(predecessor.artifacts(), current.artifacts());
}

#[test]
fn package_sources_mixing_action_plan_spellings_are_integrity_refusals() {
    let (manifest, mut loaded, historical) = scripted_action_package();
    let project = manifest.sources.project.clone();
    let mixed = String::from_utf8(historical.clone())
        .unwrap()
        .replace("\"functions\":", "\"actionPlans\":");
    let doubled = String::from_utf8(historical).unwrap().replace(
        "\"function\":",
        "\"actionPlan\":\"rename-plan\",\"function\":",
    );
    for source in [mixed, doubled] {
        loaded.insert(project.clone(), source.into_bytes());
        for mode in [PackageSourceMode::Strict, PackageSourceMode::Predecessor] {
            assert_eq!(
                compile_package_sources(&manifest, &loaded, mode).err(),
                Some(PackageError::Integrity)
            );
        }
    }
}

fn commit_evidence_source() -> Value {
    let mut value = source();
    value["evidenceProviders"] = json!({"provider": {"contracts": "evidence/contracts.json",
        "subjectResolution": "trusted-provider-exact-selector",
    }});
    value["recordTypes"]["item"]["fields"][0]["minimumLength"] = json!(3);
    value["actions"]["rename-item"]["inputs"][1]["minimumLength"] = json!(3);
    value["actions"]["rename-item"]["commitGuards"] = json!({"evidence": [{
        "id": "commit-status",
        "provider": "provider",
        "requirement": "urn:example:farmer:status-v1",
        "subjects": {"farmer": {
            "profile": "farmer-number-v1",
            "selectors": {"farmer-number": {"type": "input", "input": "label"}},
        }},
        "requires": [{"output": "active", "equals": true}],
        "maximumObservationAgeSeconds": 60,
    }]});
    value
}

#[test]
fn action_problem_examples_follow_the_execution_that_can_emit_them() {
    let proposal_assets = vec![
        ModuleAssetSource {
            module: None,
            path: "handlers/rename.rhai".into(),
            bytes: b"fn plan(ctx) { #{effects: []} }".to_vec(),
        },
        evidence_contract_asset(),
    ];
    let proposal = compile_with_assets(&proposal_handler_evidence_source(), &proposal_assets);
    let proposal_route = proposal
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    let proposal_openapi: Value = serde_json::from_slice(
        &proposal
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let proposal_responses = &proposal_openapi["paths"][&proposal_route.path]["post"]["responses"];
    assert!(proposal_responses.get("500").is_none());
    assert!(proposal_responses.get("422").is_none());
    assert!(
        proposal_responses["503"]["content"]["application/problem+json"]["examples"]
            .get("action.evidence-failed")
            .is_none()
    );
    assert_narrowed_problem_codes(
        &proposal_responses["503"],
        &["service.unavailable", "source.unavailable"],
        "proposal start 503 omits action.evidence-failed",
    );

    let commit_evidence =
        compile_with_assets(&commit_evidence_source(), &[evidence_contract_asset()]);
    let action = &commit_evidence.actions().actions[0];
    assert!(action.handler.is_none());
    assert!(action.evidence.is_empty());
    assert_eq!(action.commit_evidence.len(), 1);
    let invoke = commit_evidence
        .actions()
        .routes
        .iter()
        .find(|route| route.kind == ActionRouteKind::Invoke)
        .unwrap();
    let openapi: Value = serde_json::from_slice(
        &commit_evidence
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let invoke_503 = &openapi["paths"][&invoke.path]["post"]["responses"]["503"];
    assert!(
        invoke_503["content"]["application/problem+json"]["examples"]["action.evidence-failed"]
            .is_object()
    );
    assert_narrowed_problem_codes(
        invoke_503,
        &[
            "action.evidence-failed",
            "service.unavailable",
            "source.unavailable",
        ],
        "commit-evidence invoke 503 includes action.evidence-failed",
    );
}

#[test]
fn immediate_action_422_examples_and_schema_follow_declared_refusals() {
    let mut scripted = source();
    scripted["actionPlans"] = json!({"rename-plan": {
        "runtime": "rhai",
        "source": "handlers/rename.rhai",
        "entrypoint": "plan",
        "abi": "registry.action-plan/v1",
    }});
    scripted["actions"]["rename-item"]["plan"] = json!({
        "type": "scripted",
        "actionPlan": "rename-plan",
        "inputs": ["item", "label"],
        "refusals": [
            {"code": "blank-label", "label": "A non-empty label is required."},
            {"code": "reserved-label", "label": "That label is reserved."}
        ],
        "writes": [{
            "id": "renamed",
            "target": {"fromInput": "item"},
            "operation": "patch",
            "fields": ["label"],
        }],
    });
    let script_asset = ModuleAssetSource {
        module: None,
        path: "handlers/rename.rhai".into(),
        bytes: b"fn plan(ctx) { #{effects: []} }".to_vec(),
    };
    let compiled = compile_with_assets(&scripted, std::slice::from_ref(&script_asset));
    let openapi = generated_openapi(&compiled);
    let invoke_responses = &openapi["paths"]["/v1/actions/rename-item"]["post"]["responses"];
    let unprocessable = &invoke_responses["422"]["content"]["application/problem+json"];
    let examples = unprocessable["examples"].as_object().unwrap();
    assert_eq!(
        examples.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "action.refused/blank-label",
            "action.refused/reserved-label"
        ]
    );
    for (refusal_code, label) in [
        ("blank-label", "A non-empty label is required."),
        ("reserved-label", "That label is reserved."),
    ] {
        let key = format!("action.refused/{refusal_code}");
        assert!(examples.get(refusal_code).is_none());
        let body = &examples[&key]["value"];
        assert_eq!(body["status"], 422);
        assert_eq!(body["code"], "action.refused");
        assert_eq!(body["refusalCode"], refusal_code);
        assert_eq!(body["detail"], label);
        assert_eq!(
            body["type"],
            crate::problem::ProblemCode::ActionRefused.type_uri()
        );
    }
    assert_eq!(
        unprocessable["schema"],
        json!({
            "allOf": [
                {"$ref": "#/components/schemas/Problem"},
                {
                    "type": "object",
                    "properties": {
                        "code": {"enum": ["action.refused"]}
                    }
                }
            ]
        })
    );
    for (status, expected_codes) in [
        (
            "400",
            &[
                "access-profile.ambiguous",
                "request.acting-for-invalid",
                "request.acting-for-not-applicable",
                "request.invalid",
            ][..],
        ),
        ("401", &["authentication.refused"][..]),
        ("403", &["profile.not-authorized"][..]),
        ("404", &["resource.not-found"][..]),
        ("409", &["idempotency.key-reused", "mutation.conflict"][..]),
        ("410", &["idempotency.expired"][..]),
        ("412", &["precondition.failed"][..]),
        ("415", &["unsupported.media-type"][..]),
        ("500", &["action.handler-failed"][..]),
        ("503", &["service.unavailable", "source.unavailable"][..]),
        ("504", &["request.timeout"][..]),
    ] {
        assert_narrowed_problem_codes(
            &invoke_responses[status],
            expected_codes,
            &format!(
                "status {status} retains shared Problem $ref under allOf with narrowed code.enum"
            ),
        );
    }
    assert!(
        openapi["paths"]["/v1/actions/rename-item/availability"]["post"]["responses"]
            .get("422")
            .is_none()
    );

    // A scripted immediate Action without declared refusals and a fixed immediate
    // Action without attachments both omit 422.
    let mut no_refusals = scripted;
    no_refusals["actions"]["rename-item"]["plan"]["refusals"] = json!([]);
    for compiled_without_422 in [
        compile_with_assets(&no_refusals, std::slice::from_ref(&script_asset)),
        compile(&source()),
    ] {
        let doc = generated_openapi(&compiled_without_422);
        assert!(doc["paths"]["/v1/actions/rename-item"]["post"]["responses"]
            .get("422")
            .is_none());
    }

    // Proposal separation: Proposal start omits 422 while Proposal submit keeps
    // its action.refused/<refusalCode> key and narrowed 422 schema.
    let proposal = compile_with_assets(
        &proposal_handler_evidence_source(),
        &[script_asset, evidence_contract_asset()],
    );
    let proposal_openapi = generated_openapi(&proposal);
    assert!(
        proposal_openapi["paths"]["/v1/actions/rename-item/proposals"]["post"]["responses"]
            .get("422")
            .is_none()
    );
    let submit_422 = &proposal_openapi["paths"]["/v1/proposals/{proposal_id}/submit"]["post"]
        ["responses"]["422"]["content"]["application/problem+json"];
    assert_eq!(
        submit_422["examples"]["action.refused/rename-refused"]["value"]["refusalCode"],
        "rename-refused"
    );
    assert_eq!(
        submit_422["schema"]["allOf"][1]["properties"]["code"]["enum"],
        json!(["action.refused"])
    );
}

#[test]
fn reviewed_successor_drops_removed_proposal_preparation_and_application_policies() {
    let before = compile(&proposal_source(
        &["get", "edit", "submit", "cancel", "apply"],
        &["item", "label"],
    ));
    let after = compile(&proposal_source(&["get", "cancel"], &["item", "label"]));
    assert_eq!(
        before.actions().actions[0].definition_revision,
        after.actions().actions[0].definition_revision
    );
    let plan = reviewed_plan(&before, &after);
    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::ActionChanged));
    let drops = drop_policy_sql(&plan);
    assert!(
        !drops.is_empty(),
        "revoked Proposal target policies must be removed"
    );
    assert!(drops.iter().all(|sql| !sql.contains("registry_cr_")));
}

#[test]
fn proposal_input_disclosure_change_is_reported_without_changing_frozen_execution() {
    let before = compile(&proposal_source(&["get", "cancel"], &["item", "label"]));
    let after = compile(&proposal_source(&["get", "cancel"], &["item"]));
    assert_eq!(
        before.actions().actions[0].definition_revision,
        after.actions().actions[0].definition_revision
    );
    let plan = reviewed_plan(&before, &after);
    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::ActionChanged));
}

#[test]
fn action_only_claim_change_is_a_reviewable_successor() {
    let before = compile(&source());
    let mut changed = source();
    changed["accessProfiles"]["operator"]["requiredScopes"] = json!(["item.rename.restricted"]);
    let after = compile(&changed);
    assert_eq!(
        before.actions().actions[0].definition_revision,
        after.actions().actions[0].definition_revision
    );
    let plan = reviewed_plan(&before, &after);
    assert!(change_codes(&plan).contains(&CompiledRegistryChangeCode::ActionChanged));
}

#[test]
fn target_record_type_changes_are_reviewed_by_record_type_rules_not_as_action_changes() {
    let value = source();
    let before = compile(&value);

    let mut reclassified = value.clone();
    reclassified["recordTypes"]["item"]["fields"][0]["classification"] = json!("restricted");
    let mut constrained = value;
    constrained["recordTypes"]["item"]["constraints"] =
        json!([{"id":"label-unique", "type":"unique", "fields":["label"]}]);

    for (variant, expected) in [
        (
            reclassified,
            CompiledRegistryChangeCode::FieldClassificationChanged,
        ),
        (constrained, CompiledRegistryChangeCode::ConstraintAdded),
    ] {
        let after = compile(&variant);
        assert_ne!(
            before.actions().actions[0].definition_revision,
            after.actions().actions[0].definition_revision,
            "the Action definition revision tracks its target record type"
        );
        assert_eq!(
            crate::immediate_actions::migration_review_revision(&before.actions().actions[0]),
            crate::immediate_actions::migration_review_revision(&after.actions().actions[0]),
            "the migration review revision ignores the target record type"
        );
        let changes = compiled_registry_change_set(&before, &after, "prior-package");
        let codes = changes
            .changes
            .iter()
            .map(|change| change.code)
            .collect::<Vec<_>>();
        assert!(
            codes.contains(&expected),
            "{expected:?} missing from {codes:?}"
        );
        assert!(
            !codes.contains(&CompiledRegistryChangeCode::ActionChanged),
            "{codes:?}"
        );
    }
}

fn reviewed_plan(before: &CompiledRegistry, after: &CompiledRegistry) -> MigrationPlan {
    let change_set = compiled_registry_change_set(before, after, "prior-package");
    let baseline = CompiledRegistryMigrationBaseline::from_compiled("prior-package", before);
    reviewed_successor_migration_plan(
        &baseline,
        after,
        &change_set,
        vec!["modules/core/migrations/action-policy/descriptor.json".to_owned()],
        "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
    )
    .expect("reviewed successor migration plan is derived")
}

fn change_codes(plan: &MigrationPlan) -> Vec<CompiledRegistryChangeCode> {
    plan.changes.iter().map(|change| change.code).collect()
}

fn action_policy_sql(registry: &CompiledRegistry) -> Vec<String> {
    registry
        .ddl()
        .statements
        .iter()
        .filter(|statement| {
            statement.kind == DdlStatementKind::Policy
                && statement
                    .sql
                    .contains("CREATE POLICY \"registry_action_rls_")
        })
        .map(|statement| statement.sql.clone())
        .collect()
}

fn create_policy_sql(plan: &MigrationPlan) -> Vec<String> {
    plan.statements
        .iter()
        .filter(|statement| statement.sql.starts_with("CREATE POLICY "))
        .map(|statement| statement.sql.clone())
        .collect()
}

fn drop_policy_sql(plan: &MigrationPlan) -> Vec<String> {
    plan.statements
        .iter()
        .filter(|statement| statement.sql.starts_with("DROP POLICY "))
        .map(|statement| statement.sql.clone())
        .collect()
}

fn sorted(mut statements: Vec<String>) -> Vec<String> {
    statements.sort();
    statements
}

#[test]
fn reviewed_successor_installs_added_proposal_operation_policies() {
    let before = compile(&proposal_source(&["get", "cancel"], &[]));
    let after = compile(&proposal_source(
        &["get", "cancel", "edit", "submit", "apply"],
        &["item", "label"],
    ));
    let plan = reviewed_plan(&before, &after);
    let before_sql = before
        .ddl()
        .statements
        .iter()
        .filter(|s| s.kind == DdlStatementKind::Policy)
        .map(|s| s.sql.clone())
        .collect::<BTreeSet<_>>();
    let expected = after
        .ddl()
        .statements
        .iter()
        .filter(|s| {
            s.kind == DdlStatementKind::Policy
                && s.sql.contains("registry_proposal_")
                && !before_sql.contains(&s.sql)
        })
        .map(|s| s.sql.clone())
        .collect::<BTreeSet<_>>();
    assert!(!expected.is_empty());
    let actual = create_policy_sql(&plan)
        .into_iter()
        .filter(|s| s.contains("registry_proposal_"))
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}

#[test]
fn package_migration_plan_accepts_the_statement_bound_and_refuses_one_more() {
    let compiled = compile(&source());
    let mut plan = initial_migration_plan(&compiled);
    let statement = plan
        .statements
        .first()
        .expect("the fixture compiles at least one DDL statement")
        .clone();
    plan.statements = vec![statement.clone(); MAX_MIGRATION_STATEMENTS];
    validate_migration_plan_bounds(&plan, 0).expect("the exact package statement bound validates");

    plan.statements.push(statement);
    assert_eq!(
        validate_migration_plan_bounds(&plan, 0),
        Err(PackageError::Bounds)
    );

    plan.statements.truncate(1_025);
    validate_migration_plan_bounds(&plan, MAX_MIGRATION_STATEMENTS - 1_025)
        .expect("compiler and reviewed statements may fill the aggregate bound exactly");
    assert_eq!(
        validate_migration_plan_bounds(&plan, MAX_MIGRATION_STATEMENTS - 1_024),
        Err(PackageError::Bounds)
    );
}

fn package_capacity_request(source_revision: &str) -> PackageBuildRequest {
    let mut value = source();
    value["package"] = json!({"sourceRevision": source_revision});
    value["manifestProjection"] = json!({
        "accessProfile": "operator",
        "classificationCeiling": "internal",
        "catalog": {
            "baseUrl": "https://action-package.example.test",
            "title": "Action Package",
            "publisher": {"id": "action-authority", "name": "Action Authority"}
        },
        "authorities": [{"id": "action-authority", "name": "Action Authority"}],
        "publicServices": [{"id": "action-service", "title": "Action Service", "competentAuthority": "action-authority"}],
        "datasets": [{
            "id": "test-dataset", "title": "Test Dataset",
            "owner": "Action Authority", "status": "active"
        }],
        "dataServices": [{
            "id": "action-api", "title": "Action API",
            "endpointUrl": "https://action-package.example.test",
            "servesDatasets": ["test-dataset"]
        }],
        "distributions": []
    });
    value["accessProfiles"]["operator"]["permissions"]["records"] = json!([{
        "recordType": "item", "operations": ["get", "list"],
        "readableFields": ["label"], "rowBoundaries": "unrestricted"
    }]);
    PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: source_revision.to_owned(),
        schema_fingerprint:
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
        project: PackageSourceFile {
            path: "source/registry.json".to_owned(),
            bytes: serde_json::to_vec(&value).expect("package fixture serializes"),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"capacity guard fixture".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }
}

#[test]
fn oversized_canonical_manifest_is_refused_before_a_package_can_be_left_behind() {
    let mut prepared =
        prepare_package(package_capacity_request("capacity-source")).expect("fixture prepares");
    let oversized_revision = "x".repeat(MAX_MANIFEST_BYTES as usize);
    prepared.manifest.compiler.source_revision = oversized_revision;
    assert_eq!(
        finish_prepared_package(
            prepared.manifest.clone(),
            prepared.registry.clone(),
            prepared.files.clone(),
        )
        .err(),
        Some(PackageError::Bounds),
        "the preparation finalizer refuses a manifest the loader cannot read"
    );

    assert_eq!(prepared.package_digest(), Err(PackageError::Bounds));

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock follows epoch")
        .as_nanos();
    let destination = std::env::temp_dir().join(format!(
        "breg-manifest-capacity-{}-{nanos}",
        std::process::id()
    ));
    assert_eq!(
        prepared.publish_to_directory(&destination).err(),
        Some(PackageError::Bounds)
    );
    assert!(
        !destination.exists(),
        "refused publication does not create a package directory"
    );
}

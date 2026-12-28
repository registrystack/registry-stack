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
            crate::problem::ProblemCode::CallContextInvalid,
            crate::problem::ProblemCode::RequestActingForInvalid,
            crate::problem::ProblemCode::RequestActingForNotApplicable,
            crate::problem::ProblemCode::RequestActingForStatementNotAccepted,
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
        assert!(
            bad_request
                .get("request.acting-for-statement-required")
                .is_none(),
            "{path} omits unreachable request.acting-for-statement-required"
        );
        assert!(
            bad_request.get("call-context.required").is_none(),
            "{path} omits unreachable call-context.required"
        );
        let expected_400: &[&str] = if path == &invoke.path {
            &[
                "access-profile.ambiguous",
                "call-context.invalid",
                "idempotency.key-invalid",
                "request.acting-for-invalid",
                "request.acting-for-not-applicable",
                "request.acting-for-statement-not-accepted",
                "request.invalid",
            ]
        } else {
            &[
                "access-profile.ambiguous",
                "call-context.invalid",
                "request.acting-for-invalid",
                "request.acting-for-not-applicable",
                "request.acting-for-statement-not-accepted",
                "request.invalid",
            ]
        };
        assert_narrowed_problem_codes(
            &openapi["paths"][path]["post"]["responses"]["400"],
            expected_400,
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
        "targets": [{"input": "item", "when": {"field": "label", "equals": "draft"}}]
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
        json!({"availability":{"available":true,"observedRevision":3,"checked":["authority","guards"],"notChecked":{}}}),
        json!({"availability":{"available":false,"observedRevision":3,"reason":"guard-not-satisfied","checked":["authority","guards"],"notChecked":{}}}),
        json!({"availability":{"available":null,"observedRevision":3,"reason":"input-required","missingInputs":["newLabel"],"checked":["authority","guards"],"notChecked":{}}}),
        json!({"availability":{"available":null,"observedRevision":null,"reason":"not-disclosed","checked":["authority","guards"],"notChecked":{}}}),
    ] {
        assert!(response_validator.validate(&response).is_ok(), "{response}");
    }
    assert!(response_validator
        .validate(&json!({"availability":{"available":false,"observedRevision":3,"reason":"guard-not-satisfied","recovery":"correct-input","checked":["authority","guards"],"notChecked":{}}}))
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
    let before_action_policies = before
        .ddl()
        .tables
        .iter()
        .flat_map(|table| &table.policies)
        .filter(|policy| policy.name.starts_with("registry_action_rls_"))
        .collect::<Vec<_>>();
    let after_action_policies = after
        .ddl()
        .tables
        .iter()
        .flat_map(|table| &table.policies)
        .filter(|policy| policy.name.starts_with("registry_action_rls_"))
        .collect::<Vec<_>>();
    assert!(!before_action_policies.is_empty());
    assert!(!after_action_policies.is_empty());
    let drops = drop_policy_sql(&plan);
    let creates = create_policy_sql(&plan);
    assert_eq!(drops.len(), before_action_policies.len());
    // Role-scoped policies are created by ACL reconciliation, not in compiler DDL statements.
    assert!(creates.is_empty());
    for policy in after_action_policies {
        let expression = policy
            .using_expression
            .as_deref()
            .or(policy.check_expression.as_deref())
            .expect("action policy expression");
        assert!(
            expression.contains(&after.actions().actions[0].definition_revision),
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
    let before_count = before
        .ddl()
        .tables
        .iter()
        .flat_map(|table| &table.policies)
        .filter(|policy| policy.name.starts_with("registry_action_rls_"))
        .count();
    let after_count = after
        .ddl()
        .tables
        .iter()
        .flat_map(|table| &table.policies)
        .filter(|policy| policy.name.starts_with("registry_action_rls_"))
        .count();
    assert!(before_count > 0);
    assert_eq!(after_count, 0);
    assert_eq!(drop_policy_sql(&plan).len(), before_count);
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
    // Role-scoped policies are created by ACL reconciliation; successor plans drop removed/replaced ones.
    assert!(create_policy_sql(&added).is_empty());
    for name in &links {
        assert!(drop_policy_sql(&removed)
            .iter()
            .any(|sql| sql.contains(name)));
    }
    with_action["accessProfiles"]["operator"]["permissions"]["actions"][0]["targets"][1]
        ["rowBoundaries"] = json!([{"field":"label","claim":"groupLabel","operator":"equals"}]);
    let changed = compile(&with_action);
    let replaced = reviewed_plan(&after, &changed);
    assert!(create_policy_sql(&replaced).is_empty());
    for name in links {
        assert!(drop_policy_sql(&replaced)
            .iter()
            .any(|sql| sql.contains(&name)));
        let policy = changed
            .ddl()
            .tables
            .iter()
            .flat_map(|table| &table.policies)
            .find(|policy| policy.name == name)
            .expect("changed inventory carries link-only policy");
        let expression = policy
            .using_expression
            .as_deref()
            .or(policy.check_expression.as_deref())
            .expect("link-only policy expression");
        assert!(expression.contains(&changed.actions().actions[0].definition_revision));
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
        "when": {"output": "active", "equals": true},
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
        "when": {"output": "active", "equals": true},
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
                "call-context.invalid",
                "idempotency.key-invalid",
                "request.acting-for-invalid",
                "request.acting-for-not-applicable",
                "request.acting-for-statement-not-accepted",
                "request.invalid",
            ][..],
        ),
        ("401", &["authentication.refused"][..]),
        ("403", &["profile.not-authorized"][..]),
        ("404", &["resource.not-found"][..]),
        (
            "409",
            &[
                "action.receipt-absent",
                "idempotency.key-reused",
                "mutation.conflict",
            ][..],
        ),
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
    let before_policies = before
        .ddl()
        .tables
        .iter()
        .flat_map(|table| &table.policies)
        .filter(|policy| policy.name.starts_with("registry_proposal_"))
        .map(|policy| {
            (
                policy.name.clone(),
                policy.using_expression.clone(),
                policy.check_expression.clone(),
            )
        })
        .collect::<BTreeSet<_>>();
    let expected = after
        .ddl()
        .tables
        .iter()
        .flat_map(|table| &table.policies)
        .filter(|policy| policy.name.starts_with("registry_proposal_"))
        .map(|policy| {
            (
                policy.name.clone(),
                policy.using_expression.clone(),
                policy.check_expression.clone(),
            )
        })
        .filter(|entry| !before_policies.contains(entry))
        .collect::<BTreeSet<_>>();
    assert!(!expected.is_empty());
    // Role-scoped policies are created by ACL reconciliation, not in compiler DDL statements.
    assert!(create_policy_sql(&plan)
        .iter()
        .all(|s| !s.contains("registry_proposal_")));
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

fn find_action<'a>(
    registry: &'a CompiledRegistry,
    action_id: &str,
) -> &'a crate::model::CompiledAction {
    registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == action_id)
        .expect("declared action compiles")
}

fn rhai_plan_asset(script: &[u8]) -> ModuleAssetSource {
    ModuleAssetSource {
        module: None,
        path: "handlers/rename.rhai".into(),
        bytes: script.to_vec(),
    }
}

fn scripted_immediate_source() -> Value {
    let mut value = source();
    value["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "note",
            "type": "string",
            "maximumLength": 40,
            "classification": "internal"
        }));
    value["actionPlans"] = json!({
        "rename-plan": {
            "runtime": "rhai",
            "source": "handlers/rename.rhai",
            "entrypoint": "plan",
            "abi": "registry.action-plan/v1",
            "capabilities": ["evidence"]
        }
    });
    value["evidenceProviders"] = json!({
        "provider": {
            "contracts": "evidence/contracts.json",
            "subjectResolution": "trusted-provider-exact-selector"
        }
    });
    value["actions"]["rename-item"]["plan"] = json!({
        "type": "scripted",
        "actionPlan": "rename-plan",
        "inputs": ["item", "label"],
        "refusals": [{"code": "rename-refused", "label": "The rename was refused."}],
        "writes": [{
            "id": "renamed",
            "target": {"fromInput": "item"},
            "operation": "patch",
            "fields": ["label"]
        }]
    });
    value
}

fn assert_action_diff_requires_review(
    before: &CompiledRegistry,
    after: &CompiledRegistry,
    action_id: &str,
    expect_definition_change: bool,
    context: &str,
) {
    let before_action = find_action(before, action_id);
    let after_action = find_action(after, action_id);
    assert_ne!(
        crate::immediate_actions::migration_review_revision(before_action),
        crate::immediate_actions::migration_review_revision(after_action),
        "{context}: migration_review_revision must change"
    );
    if expect_definition_change {
        assert_ne!(
            before_action.definition_revision, after_action.definition_revision,
            "{context}: definition_revision must change for frozen snapshot safety"
        );
    } else {
        assert_eq!(
            before_action.definition_revision, after_action.definition_revision,
            "{context}: permission-only change must leave definition_revision unchanged"
        );
    }
    let changes = compiled_registry_change_set(before, after, "prior-package");
    assert_eq!(
        changes.changes.len(),
        1,
        "{context}: expected only ActionChanged, got {:?}",
        changes.changes
    );
    let change = &changes.changes[0];
    assert_eq!(
        change.code,
        CompiledRegistryChangeCode::ActionChanged,
        "{context}"
    );
    assert_eq!(
        change.class,
        CompiledRegistryChangeClass::AccessOrDisclosureChange,
        "{context}"
    );
    assert_eq!(
        change.target.kind,
        CompiledRegistryChangeTargetKind::Action,
        "{context}"
    );
    assert_eq!(change.target.record_type_id, None, "{context}");
    assert_eq!(
        change.target.member_id.as_deref(),
        Some(action_id),
        "{context}"
    );
    assert_eq!(
        change_set_to_applicable_migration_plan(&changes).err(),
        Some(PackageError::MigrationPlan),
        "{context}: ActionChanged must require reviewed migration"
    );
    let plan = reviewed_plan(before, after);
    assert!(
        change_codes(&plan).contains(&CompiledRegistryChangeCode::ActionChanged),
        "{context}: reviewed successor plan must include ActionChanged"
    );
}

fn assert_action_changed_requires_review(
    before: &CompiledRegistry,
    after: &CompiledRegistry,
    action_id: &str,
    context: &str,
) {
    assert_action_diff_requires_review(before, after, action_id, true, context);
}

fn assert_display_change_needs_no_review(
    before: &CompiledRegistry,
    after: &CompiledRegistry,
    action_id: &str,
    context: &str,
) {
    let before_action = find_action(before, action_id);
    let after_action = find_action(after, action_id);
    assert_ne!(
        before.revision(),
        after.revision(),
        "{context}: display metadata change must enter the compiled registry revision"
    );
    assert_eq!(
        before_action.definition_revision, after_action.definition_revision,
        "{context}: display-only metadata must leave definition_revision unchanged"
    );
    assert_eq!(
        crate::immediate_actions::migration_review_revision(before_action),
        crate::immediate_actions::migration_review_revision(after_action),
        "{context}: display-only metadata must leave migration_review_revision unchanged"
    );
    let changes = compiled_registry_change_set(before, after, "prior-package");
    assert!(
        changes.changes.is_empty(),
        "{context}: display-only metadata must emit no migration changes, got {:?}",
        changes.changes
    );
    change_set_to_applicable_migration_plan(&changes)
        .expect("display-only metadata change applies without migration review");
}

fn assert_optional_field_needs_no_action_review(
    before: &CompiledRegistry,
    after: &CompiledRegistry,
    action_id: &str,
    record_type_id: &str,
    field_id: &str,
    expect_definition_change: bool,
    context: &str,
) {
    let before_action = find_action(before, action_id);
    let after_action = find_action(after, action_id);
    if expect_definition_change {
        assert_ne!(
            before_action.definition_revision, after_action.definition_revision,
            "{context}: frozen definition_revision must track full Create/Patch target schema"
        );
    } else {
        assert_eq!(
            before_action.definition_revision, after_action.definition_revision,
            "{context}: read-only target field addition must leave definition_revision unchanged"
        );
    }
    assert_eq!(
        crate::immediate_actions::migration_review_revision(before_action),
        crate::immediate_actions::migration_review_revision(after_action),
        "{context}: unrelated plain optional target field must leave migration_review_revision unchanged"
    );
    let changes = compiled_registry_change_set(before, after, "prior-package");
    assert_eq!(
        changes.changes.len(),
        1,
        "{context}: expected only FieldAddedOptional, got {:?}",
        changes.changes
    );
    let change = &changes.changes[0];
    assert_eq!(
        change.class,
        CompiledRegistryChangeClass::CompatibleAdditive,
        "{context}"
    );
    assert_eq!(
        change.code,
        CompiledRegistryChangeCode::FieldAddedOptional,
        "{context}"
    );
    assert_eq!(
        change.target.kind,
        CompiledRegistryChangeTargetKind::Field,
        "{context}"
    );
    assert_eq!(
        change.target.record_type_id.as_deref(),
        Some(record_type_id),
        "{context}"
    );
    assert_eq!(
        change.target.member_id.as_deref(),
        Some(field_id),
        "{context}"
    );
    change_set_to_applicable_migration_plan(&changes)
        .expect("unrelated plain optional target field applies without Action review");
}

#[test]
fn action_plan_and_script_changes_require_migration_review() {
    let mut fixed_source = source();
    fixed_source["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "note",
            "type": "string",
            "maximumLength": 40,
            "classification": "internal"
        }));
    let fixed = compile(&fixed_source);

    let scripted_source = scripted_immediate_source();
    let base_script = b"fn plan(ctx) { #{effects: []} }";
    let base_assets = vec![rhai_plan_asset(base_script), evidence_contract_asset()];
    let scripted = compile_with_assets(&scripted_source, &base_assets);
    assert_action_changed_requires_review(&fixed, &scripted, "rename-item", "fixed to scripted");
    assert_action_changed_requires_review(&scripted, &fixed, "rename-item", "scripted to fixed");

    let updated_script =
        br#"fn plan(ctx) { #{effects: [#{id: "renamed", set: #{label: ctx.inputs.label}}]} }"#;
    let script_changed = compile_with_assets(
        &scripted_source,
        &[rhai_plan_asset(updated_script), evidence_contract_asset()],
    );
    assert_ne!(
        find_action(&scripted, "rename-item")
            .handler
            .as_ref()
            .unwrap()
            .script_sha256,
        find_action(&script_changed, "rename-item")
            .handler
            .as_ref()
            .unwrap()
            .script_sha256
    );
    assert_action_changed_requires_review(
        &scripted,
        &script_changed,
        "rename-item",
        "Rhai script body change",
    );

    let mut writes_widened_source = scripted_source.clone();
    writes_widened_source["actions"]["rename-item"]["plan"]["writes"][0]["fields"] =
        json!(["label", "note"]);
    let writes_widened = compile_with_assets(&writes_widened_source, &base_assets);
    assert_action_changed_requires_review(
        &scripted,
        &writes_widened,
        "rename-item",
        "scripted handler writes ceiling change",
    );

    let mut with_evidence_source = scripted_source;
    with_evidence_source["actions"]["rename-item"]["evidence"] = json!([{
        "id": "farmer-status",
        "provider": "provider",
        "requirement": "urn:example:farmer:status-v1",
        "subjects": {"farmer": {"profile": "farmer-number-v1"}},
        "outputs": ["active"],
        "maximumObservationAgeSeconds": 60
    }]);
    let with_evidence = compile_with_assets(&with_evidence_source, &base_assets);
    assert_eq!(find_action(&with_evidence, "rename-item").evidence.len(), 1);
    assert_action_changed_requires_review(
        &scripted,
        &with_evidence,
        "rename-item",
        "adding plan-time action evidence",
    );

    let mut evidence_age_source = with_evidence_source.clone();
    evidence_age_source["actions"]["rename-item"]["evidence"][0]["maximumObservationAgeSeconds"] =
        json!(120);
    let evidence_age = compile_with_assets(&evidence_age_source, &base_assets);
    assert_action_changed_requires_review(
        &with_evidence,
        &evidence_age,
        "rename-item",
        "changing plan-time action evidence observation age",
    );

    let mut evidence_requirement_source = with_evidence_source.clone();
    evidence_requirement_source["actions"]["rename-item"]["evidence"][0]["requirement"] =
        json!("urn:example:farmer:category-v1");
    evidence_requirement_source["actions"]["rename-item"]["evidence"][0]["outputs"] =
        json!(["category"]);
    let evidence_requirement = compile_with_assets(&evidence_requirement_source, &base_assets);
    assert_action_changed_requires_review(
        &with_evidence,
        &evidence_requirement,
        "rename-item",
        "changing plan-time action evidence requirement and output",
    );

    let mut revised_contracts: Value =
        serde_json::from_slice(&evidence_contract_asset().bytes).unwrap();
    revised_contracts["definitions"][0]["configurationRevision"] =
        json!(format!("sha256:{}", "2".repeat(64)));
    let evidence_contract_changed = compile_with_assets(
        &with_evidence_source,
        &[
            rhai_plan_asset(base_script),
            ModuleAssetSource {
                module: None,
                path: "evidence/contracts.json".into(),
                bytes: serde_json::to_vec(&revised_contracts).unwrap(),
            },
        ],
    );
    assert_action_changed_requires_review(
        &with_evidence,
        &evidence_contract_changed,
        "rename-item",
        "changing plan-time action evidence contract revision",
    );
}

#[test]
fn action_effect_changes_require_migration_review() {
    let mut base_source = source_with_record_attachment();
    base_source["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .extend([
            json!({
                "id": "note",
                "type": "string",
                "maximumLength": 40,
                "classification": "internal"
            }),
            json!({
                "id": "parent",
                "type": "reference",
                "target": "item",
                "classification": "internal"
            }),
        ]);
    let base = compile(&base_source);

    let mut added_effect_source = base_source.clone();
    added_effect_source["actions"]["rename-item"]["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "duplicate",
            "target": {"recordType": "item"},
            "operation": "create",
            "set": {"label": {"fromInput": "label"}}
        }));
    let added_effect = compile(&added_effect_source);
    assert_action_changed_requires_review(&base, &added_effect, "rename-item", "adding an effect");
    assert_action_changed_requires_review(
        &added_effect,
        &base,
        "rename-item",
        "removing an effect",
    );

    let mut set_note_source = base_source.clone();
    set_note_source["actions"]["rename-item"]["plan"]["effects"][0]["set"]["note"] =
        json!({"fromInput": "label"});
    let set_note = compile(&set_note_source);
    assert_action_changed_requires_review(
        &base,
        &set_note,
        "rename-item",
        "adding a set field on an effect",
    );

    let mut literal_note_source = set_note_source.clone();
    literal_note_source["actions"]["rename-item"]["plan"]["effects"][0]["set"]["note"] =
        json!({"value": "fixed-note"});
    let literal_note = compile(&literal_note_source);
    assert_action_changed_requires_review(
        &set_note,
        &literal_note,
        "rename-item",
        "changing effect mutation value from FromInput to Literal",
    );

    let mut clear_note_source = base_source.clone();
    clear_note_source["actions"]["rename-item"]["plan"]["effects"][0]["clear"] = json!(["note"]);
    let clear_note = compile(&clear_note_source);
    assert_action_changed_requires_review(
        &base,
        &clear_note,
        "rename-item",
        "adding a clear field on an effect",
    );
    assert_action_changed_requires_review(
        &set_note,
        &clear_note,
        "rename-item",
        "switching an effect field from set to clear",
    );

    let mut input_parent_source = base_source;
    input_parent_source["actions"]["rename-item"]["plan"]["effects"] = json!([
        {
            "id": "created",
            "target": {"recordType": "item"},
            "operation": "create",
            "set": {"label": {"fromInput": "label"}}
        },
        {
            "id": "renamed",
            "target": {"fromInput": "item"},
            "operation": "patch",
            "set": {
                "label": {"fromInput": "label"},
                "parent": {"fromInput": "item"}
            }
        }
    ]);
    let input_parent = compile(&input_parent_source);

    let mut from_effect_parent_source = input_parent_source;
    from_effect_parent_source["actions"]["rename-item"]["plan"]["effects"][1]["set"]["parent"] =
        json!({"fromEffect": "created"});
    let from_effect_parent = compile(&from_effect_parent_source);
    let before_renamed = find_action(&input_parent, "rename-item")
        .effects
        .iter()
        .find(|effect| effect.id == "renamed")
        .expect("baseline renamed effect compiles");
    let after_renamed = find_action(&from_effect_parent, "rename-item")
        .effects
        .iter()
        .find(|effect| effect.id == "renamed")
        .expect("candidate renamed effect compiles");
    assert!(before_renamed.depends_on.is_empty());
    assert_eq!(
        after_renamed.depends_on,
        BTreeSet::from(["created".to_owned()])
    );
    assert_action_changed_requires_review(
        &input_parent,
        &from_effect_parent,
        "rename-item",
        "changing effect value from FromInput to FromEffect and adding depends_on",
    );

    let mut with_attachment_source = added_effect_source;
    with_attachment_source["actions"]["rename-item"]["plan"]["effects"][1]["attachments"] =
        json!({"evidence": {"fromAttachment": "proof"}});
    let with_attachment = compile(&with_attachment_source);
    assert!(find_action(&with_attachment, "rename-item")
        .attachments
        .contains_key("proof"));
    assert_action_changed_requires_review(
        &added_effect,
        &with_attachment,
        "rename-item",
        "adding an immediate create attachment binding",
    );
}

#[test]
fn action_display_only_metadata_changes_do_not_require_migration_review() {
    let plain = compile(&source());

    let mut decorated_source = source();
    decorated_source["actions"]["rename-item"]["label"] = json!("Rename item");
    decorated_source["actions"]["rename-item"]["description"] =
        json!("Update the label of an item.");
    decorated_source["actions"]["rename-item"]["titleField"] = json!("label");
    decorated_source["actions"]["rename-item"]["presentation"] = json!({
        "purpose": "domain",
        "group": "Items"
    });
    decorated_source["actions"]["rename-item"]["inputs"][0]["label"] = json!("Item");
    decorated_source["actions"]["rename-item"]["inputs"][0]["description"] =
        json!("Target item reference.");
    decorated_source["actions"]["rename-item"]["inputs"][1]["label"] = json!("New label");
    decorated_source["actions"]["rename-item"]["inputs"][1]["description"] =
        json!("Replacement item label.");
    let decorated = compile(&decorated_source);
    let decorated_action = find_action(&decorated, "rename-item");
    assert_eq!(
        decorated_action.display.label.as_deref(),
        Some("Rename item")
    );
    assert_eq!(
        decorated_action.display.description.as_deref(),
        Some("Update the label of an item.")
    );
    assert_eq!(
        decorated_action.display.title_field.as_deref(),
        Some("label")
    );
    assert_eq!(
        decorated_action.grouping,
        Some(crate::model::CompiledGrouping {
            purpose: Some(crate::contract::DisplayPurpose::Domain),
            group: Some("Items".to_owned()),
        })
    );
    assert_eq!(
        decorated_action.inputs[0].display.label.as_deref(),
        Some("Item")
    );
    assert_display_change_needs_no_review(
        &plain,
        &decorated,
        "rename-item",
        "adding Action display, titleField, presentation grouping, and input display",
    );

    let mut reworded_source = decorated_source;
    reworded_source["actions"]["rename-item"]["label"] = json!("Update item label");
    reworded_source["actions"]["rename-item"]["description"] =
        json!("Reworded operator description.");
    reworded_source["actions"]["rename-item"]["titleField"] = json!("item");
    reworded_source["actions"]["rename-item"]["presentation"] = json!({
        "purpose": "processing",
        "group": "Catalog"
    });
    reworded_source["actions"]["rename-item"]["inputs"][0]["label"] = json!("Target item");
    reworded_source["actions"]["rename-item"]["inputs"][0]["description"] =
        json!("Selected item record.");
    reworded_source["actions"]["rename-item"]["inputs"][1]["label"] = json!("Replacement label");
    reworded_source["actions"]["rename-item"]["inputs"][1]["description"] =
        json!("Updated text label.");
    let reworded = compile(&reworded_source);
    let reworded_action = find_action(&reworded, "rename-item");
    assert_eq!(reworded_action.display.title_field.as_deref(), Some("item"));
    assert_eq!(
        reworded_action.grouping,
        Some(crate::model::CompiledGrouping {
            purpose: Some(crate::contract::DisplayPurpose::Processing),
            group: Some("Catalog".to_owned()),
        })
    );
    assert_display_change_needs_no_review(
        &decorated,
        &reworded,
        "rename-item",
        "rewording Action display, titleField, presentation grouping, and input display",
    );

    let scripted_source = scripted_immediate_source();
    let assets = vec![
        rhai_plan_asset(b"fn plan(ctx) { #{effects: []} }"),
        evidence_contract_asset(),
    ];
    let scripted = compile_with_assets(&scripted_source, &assets);

    let mut reworded_refusal_source = scripted_source;
    reworded_refusal_source["actions"]["rename-item"]["plan"]["refusals"][0]["label"] =
        json!("Choose a different item label.");
    let reworded_refusal = compile_with_assets(&reworded_refusal_source, &assets);
    assert_eq!(
        find_action(&reworded_refusal, "rename-item")
            .handler
            .as_ref()
            .unwrap()
            .refusals
            .get("rename-refused")
            .map(String::as_str),
        Some("Choose a different item label.")
    );
    assert_display_change_needs_no_review(
        &scripted,
        &reworded_refusal,
        "rename-item",
        "rewording scripted refusal label",
    );

    let mut renamed_refusal_code_source = reworded_refusal_source;
    renamed_refusal_code_source["actions"]["rename-item"]["plan"]["refusals"][0]["code"] =
        json!("rename-blocked");
    let renamed_refusal_code = compile_with_assets(&renamed_refusal_code_source, &assets);
    assert_action_changed_requires_review(
        &reworded_refusal,
        &renamed_refusal_code,
        "rename-item",
        "changing scripted refusal code",
    );
}

#[test]
fn unrelated_plain_optional_target_fields_keep_strict_definitions_without_action_review() {
    let optional_note = json!({
        "id": "note",
        "type": "string",
        "maximumLength": 80,
        "classification": "internal"
    });

    // Immediate fixed Patch Action: frozen definition tracks full target schema,
    // while migration review stays additive without ActionChanged.
    let before_patch = compile(&source());
    let mut after_patch_source = source();
    after_patch_source["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(optional_note.clone());
    let after_patch = compile(&after_patch_source);
    assert_optional_field_needs_no_action_review(
        &before_patch,
        &after_patch,
        "rename-item",
        "item",
        "note",
        true,
        "immediate fixed Patch Action with unrelated plain optional target field",
    );

    // Immediate scripted Patch Action behaves identically.
    let scripted_source = scripted_immediate_source();
    let scripted_assets = vec![
        rhai_plan_asset(b"fn plan(ctx) { #{effects: []} }"),
        evidence_contract_asset(),
    ];
    let before_scripted = compile_with_assets(&scripted_source, &scripted_assets);
    let mut after_scripted_source = scripted_source;
    after_scripted_source["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "extra",
            "type": "string",
            "maximumLength": 80,
            "classification": "internal"
        }));
    let after_scripted = compile_with_assets(&after_scripted_source, &scripted_assets);
    assert_optional_field_needs_no_action_review(
        &before_scripted,
        &after_scripted,
        "rename-item",
        "item",
        "extra",
        true,
        "immediate scripted Patch Action with unrelated plain optional target field",
    );

    // Immediate Create-only Action: full target schema enters definition_revision,
    // while migration_review_revision stays unchanged.
    let mut create_immediate_source = source_without_actions();
    create_immediate_source["actions"] = json!({
        "create-item": {
            "execution": {"mode": "immediate"},
            "inputs": [{
                "id": "label",
                "apiName": "label",
                "type": "string",
                "maximumLength": 40,
                "required": true,
                "classification": "internal"
            }],
            "plan": {
                "type": "fixed",
                "effects": [{
                    "id": "created",
                    "target": {"recordType": "item"},
                    "operation": "create",
                    "set": {"label": {"fromInput": "label"}}
                }]
            }
        }
    });
    create_immediate_source["accessProfiles"] = json!({
        "operator": {
            "default": true,
            "principalClaim": "principal",
            "requiredScopes": ["item.create"],
            "permissions": {
                "actions": [{
                    "action": "create-item",
                    "operations": ["invoke"],
                    "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}],
                    "results": ["created"]
                }]
            }
        }
    });
    let before_create = compile(&create_immediate_source);
    let mut after_create_source = create_immediate_source.clone();
    after_create_source["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(optional_note.clone());
    let after_create = compile(&after_create_source);
    assert_optional_field_needs_no_action_review(
        &before_create,
        &after_create,
        "create-item",
        "item",
        "note",
        true,
        "immediate Create-only Action with unrelated plain optional target field",
    );

    // Automatic Proposal Create-only Action: definition_revision and
    // system_apply_grant hashes advance strictly while migration review remains additive.
    let mut create_auto_proposal_source = create_immediate_source;
    create_auto_proposal_source["recordTypes"]["item"]["mutationPolicy"] =
        json!({"create": "proposal-required"});
    create_auto_proposal_source["actions"]["create-item"]["execution"] = json!({
        "mode": "proposal",
        "proposal": {
            "review": {"type": "none"},
            "application": {"mode": "automatic"},
            "retention": {"mode": "retain"}
        }
    });
    create_auto_proposal_source["accessProfiles"]["operator"]["permissions"]["actions"][0]
        ["operations"] = json!(["start"]);
    create_auto_proposal_source["accessProfiles"]["operator"]["permissions"]["actions"][0]
        .as_object_mut()
        .unwrap()
        .remove("results");
    create_auto_proposal_source["accessProfiles"]["operator"]["permissions"]["proposals"] = json!([{
        "action": "create-item",
        "operations": ["get", "edit", "submit", "cancel"],
        "readableInputs": ["label"],
        "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]
    }]);
    let before_auto = compile(&create_auto_proposal_source);
    let mut after_auto_source = create_auto_proposal_source;
    after_auto_source["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(optional_note.clone());
    let after_auto = compile(&after_auto_source);
    let before_auto_action = find_action(&before_auto, "create-item");
    let after_auto_action = find_action(&after_auto, "create-item");
    let (
        crate::model::CompiledActionExecution::Proposal {
            proposal: before_proposal,
        },
        crate::model::CompiledActionExecution::Proposal {
            proposal: after_proposal,
        },
    ) = (&before_auto_action.execution, &after_auto_action.execution)
    else {
        panic!("expected automatic Proposal execution");
    };
    let before_grant = before_proposal
        .system_apply_grant
        .as_ref()
        .expect("automatic Proposal compiles a system apply grant");
    let after_grant = after_proposal
        .system_apply_grant
        .as_ref()
        .expect("automatic Proposal compiles a system apply grant");
    assert_eq!(
        before_grant.action_revision,
        before_auto_action.definition_revision
    );
    assert_eq!(
        after_grant.action_revision,
        after_auto_action.definition_revision
    );
    assert_ne!(before_grant.revision, after_grant.revision);
    assert_eq!(before_grant.targets, after_grant.targets);
    assert_optional_field_needs_no_action_review(
        &before_auto,
        &after_auto,
        "create-item",
        "item",
        "note",
        true,
        "automatic Proposal Create-only Action with unrelated plain optional target field",
    );

    // Read-only link reference target: an unrelated plain optional field changes
    // neither definition_revision nor migration_review_revision.
    let mut link_only_source = source();
    link_only_source["recordTypes"]
        .as_object_mut()
        .unwrap()
        .insert(
            "group".to_owned(),
            json!({
                "primaryDataset": "test-dataset",
                "route": "groups",
                "mutationMode": "mutable",
                "fields": [{
                    "id": "label",
                    "type": "string",
                    "maximumLength": 40,
                    "required": true,
                    "classification": "internal"
                }]
            }),
        );
    link_only_source["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "group",
            "type": "reference",
            "target": "group",
            "classification": "internal"
        }));
    link_only_source["actions"]["rename-item"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "group",
            "apiName": "groupId",
            "type": "reference",
            "target": "group",
            "required": true,
            "classification": "internal"
        }));
    link_only_source["actions"]["rename-item"]["plan"]["effects"][0]["set"]["group"] =
        json!({"fromInput": "group"});
    link_only_source["accessProfiles"]["operator"]["permissions"]["actions"][0]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "recordType": "group",
            "rowBoundaries": "unrestricted"
        }));
    let before_link = compile(&link_only_source);
    let mut after_link_source = link_only_source;
    after_link_source["recordTypes"]["group"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(optional_note);
    let after_link = compile(&after_link_source);
    assert_optional_field_needs_no_action_review(
        &before_link,
        &after_link,
        "rename-item",
        "group",
        "note",
        false,
        "read-only link target with unrelated plain optional target field",
    );
}

type SourceMutationCase = (&'static str, fn(&mut Value));

#[test]
fn commit_guard_target_changes_require_migration_review_while_guard_labels_do_not() {
    let field_guard = json!({
        "input": "item",
        "when": {"field": "label", "equals": "draft"},
        "reason": "item-not-draft",
        "label": "Only draft items can be renamed."
    });
    let revision_guard = json!({"input": "item", "revision": "unchanged"});

    let unguarded = compile(&source());
    let mut guarded_source = source();
    guarded_source["actions"]["rename-item"]["commitGuards"] =
        json!({"targets": [field_guard.clone()]});
    let guarded = compile(&guarded_source);
    assert_action_changed_requires_review(
        &unguarded,
        &guarded,
        "rename-item",
        "adding commitGuards.targets on immediate Action",
    );
    assert_action_changed_requires_review(
        &guarded,
        &unguarded,
        "rename-item",
        "removing commitGuards.targets on immediate Action",
    );

    let target_condition_cases: &[SourceMutationCase] = &[
        ("changing commitGuards.targets equals literal", |s| {
            s["actions"]["rename-item"]["commitGuards"]["targets"][0]["when"]["equals"] =
                json!("open");
        }),
        ("switching commitGuards.targets to equals input", |s| {
            s["actions"]["rename-item"]["commitGuards"]["targets"][0]["when"]["equals"] =
                json!({"input": "label"});
        }),
        ("changing commitGuards.targets reason code", |s| {
            s["actions"]["rename-item"]["commitGuards"]["targets"][0]["reason"] =
                json!("item-locked");
        }),
        (
            "switching commitGuards.targets field guard to revision unchanged",
            |s| {
                s["actions"]["rename-item"]["commitGuards"]["targets"] =
                    json!([{"input": "item", "revision": "unchanged"}]);
            },
        ),
        ("adding a second commitGuards.targets condition", |s| {
            s["actions"]["rename-item"]["commitGuards"]["targets"]
                .as_array_mut()
                .unwrap()
                .push(json!({"input": "item", "revision": "unchanged"}));
        }),
    ];
    for &(context, mutate) in target_condition_cases {
        let mut variant = guarded_source.clone();
        mutate(&mut variant);
        assert_action_changed_requires_review(&guarded, &compile(&variant), "rename-item", context);
    }

    // Rewording or removing a target guard label keeps both revisions and skips ActionChanged.
    let mut reworded_label_source = guarded_source.clone();
    reworded_label_source["actions"]["rename-item"]["commitGuards"]["targets"][0]["label"] =
        json!("The item must still be in draft.");
    let reworded_label = compile(&reworded_label_source);
    assert_eq!(
        find_action(&reworded_label, "rename-item").requires[0]
            .label
            .as_deref(),
        Some("The item must still be in draft.")
    );
    assert_display_change_needs_no_review(
        &guarded,
        &reworded_label,
        "rename-item",
        "rewording commitGuards.targets label",
    );

    let mut unlabelled_source = guarded_source;
    unlabelled_source["actions"]["rename-item"]["commitGuards"]["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("label");
    let unlabelled = compile(&unlabelled_source);
    assert_eq!(
        find_action(&unlabelled, "rename-item").requires[0].label,
        None
    );
    assert_display_change_needs_no_review(
        &guarded,
        &unlabelled,
        "rename-item",
        "removing commitGuards.targets label while keeping reason",
    );
    assert_display_change_needs_no_review(
        &unlabelled,
        &guarded,
        "rename-item",
        "adding commitGuards.targets label to an existing reason-only guard",
    );

    // Proposal Actions classify commitGuards.targets add/remove/change and label controls identically.
    let proposal_base_source = proposal_source(
        &["get", "edit", "submit", "cancel", "apply"],
        &["item", "label"],
    );
    let proposal_unguarded = compile(&proposal_base_source);
    let mut proposal_rev_source = proposal_base_source.clone();
    proposal_rev_source["actions"]["rename-item"]["commitGuards"] =
        json!({"targets": [revision_guard]});
    let proposal_rev = compile(&proposal_rev_source);
    assert_action_changed_requires_review(
        &proposal_unguarded,
        &proposal_rev,
        "rename-item",
        "adding commitGuards.targets revision guard on Proposal Action",
    );
    assert_action_changed_requires_review(
        &proposal_rev,
        &proposal_unguarded,
        "rename-item",
        "removing commitGuards.targets revision guard on Proposal Action",
    );

    let mut proposal_field_source = proposal_base_source;
    proposal_field_source["actions"]["rename-item"]["commitGuards"] =
        json!({"targets": [field_guard]});
    let proposal_field = compile(&proposal_field_source);
    assert_action_changed_requires_review(
        &proposal_rev,
        &proposal_field,
        "rename-item",
        "changing Proposal commitGuards.targets from revision to field guard",
    );
    let mut proposal_reworded_source = proposal_field_source;
    proposal_reworded_source["actions"]["rename-item"]["commitGuards"]["targets"][0]["label"] =
        json!("Draft status is required at Apply.");
    assert_display_change_needs_no_review(
        &proposal_field,
        &compile(&proposal_reworded_source),
        "rename-item",
        "rewording Proposal commitGuards.targets label",
    );
}

#[test]
fn commit_guard_evidence_changes_require_migration_review() {
    let assets = [evidence_contract_asset()];
    let guarded_source = commit_evidence_source();
    let mut unguarded_source = guarded_source.clone();
    unguarded_source["actions"]["rename-item"]
        .as_object_mut()
        .unwrap()
        .remove("commitGuards");

    let unguarded = compile_with_assets(&unguarded_source, &assets);
    let guarded = compile_with_assets(&guarded_source, &assets);
    assert_action_changed_requires_review(
        &unguarded,
        &guarded,
        "rename-item",
        "adding commitGuards.evidence on immediate Action",
    );
    assert_action_changed_requires_review(
        &guarded,
        &unguarded,
        "rename-item",
        "removing commitGuards.evidence on immediate Action",
    );

    let evidence_cases: &[SourceMutationCase] = &[
        ("changing commitGuards.evidence id", |s| {
            s["actions"]["rename-item"]["commitGuards"]["evidence"][0]["id"] =
                json!("commit-farmer-active");
        }),
        (
            "changing commitGuards.evidence predicate expected value",
            |s| {
                s["actions"]["rename-item"]["commitGuards"]["evidence"][0]["when"]["equals"] =
                    json!(false);
            },
        ),
        ("changing commitGuards.evidence observation age", |s| {
            s["actions"]["rename-item"]["commitGuards"]["evidence"][0]
                ["maximumObservationAgeSeconds"] = json!(120);
        }),
        (
            "changing commitGuards.evidence selector from input to target-field",
            |s| {
                s["actions"]["rename-item"]["commitGuards"]["evidence"][0]["subjects"]["farmer"]
                    ["selectors"]["farmer-number"] =
                    json!({"type": "target-field", "input": "item", "field": "label"});
            },
        ),
        (
            "changing commitGuards.evidence requirement and predicate",
            |s| {
                let guard = &mut s["actions"]["rename-item"]["commitGuards"]["evidence"][0];
                guard["requirement"] = json!("urn:example:farmer:category-v1");
                guard["when"] = json!({"output": "category", "equals": "smallholder"});
            },
        ),
        ("adding a second commitGuards.evidence condition", |s| {
            s["actions"]["rename-item"]["commitGuards"]["evidence"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "id": "commit-category",
                    "provider": "provider",
                    "requirement": "urn:example:farmer:category-v1",
                    "subjects": {"farmer": {
                        "profile": "farmer-number-v1",
                        "selectors": {"farmer-number": {"type": "input", "input": "label"}}
                    }},
                    "when": {"output": "category", "equals": "smallholder"},
                    "maximumObservationAgeSeconds": 60
                }));
        }),
    ];
    for &(context, mutate) in evidence_cases {
        let mut variant = guarded_source.clone();
        mutate(&mut variant);
        assert_action_changed_requires_review(
            &guarded,
            &compile_with_assets(&variant, &assets),
            "rename-item",
            context,
        );
    }

    let mut revised_contracts: Value =
        serde_json::from_slice(&evidence_contract_asset().bytes).unwrap();
    revised_contracts["definitions"][0]["configurationRevision"] =
        json!(format!("sha256:{}", "2".repeat(64)));
    let contract_changed = compile_with_assets(
        &guarded_source,
        &[ModuleAssetSource {
            module: None,
            path: "evidence/contracts.json".into(),
            bytes: serde_json::to_vec(&revised_contracts).unwrap(),
        }],
    );
    assert_ne!(
        find_action(&guarded, "rename-item").commit_evidence[0]
            .capability
            .contract_fingerprint,
        find_action(&contract_changed, "rename-item").commit_evidence[0]
            .capability
            .contract_fingerprint
    );
    assert_action_changed_requires_review(
        &guarded,
        &contract_changed,
        "rename-item",
        "changing commitGuards.evidence contract revision",
    );

    // Proposal Actions apply commitGuards.evidence at Apply and require migration review on change.
    let proposal_assets = [
        rhai_plan_asset(b"fn plan(ctx) { #{effects: []} }"),
        evidence_contract_asset(),
    ];
    let proposal_guarded_source = proposal_handler_evidence_source();
    let mut proposal_unguarded_source = proposal_guarded_source.clone();
    proposal_unguarded_source["actions"]["rename-item"]
        .as_object_mut()
        .unwrap()
        .remove("commitGuards");
    let proposal_unguarded = compile_with_assets(&proposal_unguarded_source, &proposal_assets);
    let proposal_guarded = compile_with_assets(&proposal_guarded_source, &proposal_assets);
    assert_action_changed_requires_review(
        &proposal_unguarded,
        &proposal_guarded,
        "rename-item",
        "adding commitGuards.evidence on Proposal Action",
    );
    assert_action_changed_requires_review(
        &proposal_guarded,
        &proposal_unguarded,
        "rename-item",
        "removing commitGuards.evidence on Proposal Action",
    );

    let proposal_cases: &[SourceMutationCase] = &[
        ("changing Proposal commitGuards.evidence predicate", |s| {
            s["actions"]["rename-item"]["commitGuards"]["evidence"][0]["when"]["equals"] =
                json!(false);
        }),
        ("changing Proposal commitGuards.evidence selector", |s| {
            s["actions"]["rename-item"]["commitGuards"]["evidence"][0]["subjects"]["farmer"]
                ["selectors"]["farmer-number"] =
                json!({"type": "target-field", "input": "item", "field": "label"});
        }),
    ];
    for &(context, mutate) in proposal_cases {
        let mut variant = proposal_guarded_source.clone();
        mutate(&mut variant);
        assert_action_changed_requires_review(
            &proposal_guarded,
            &compile_with_assets(&variant, &proposal_assets),
            "rename-item",
            context,
        );
    }
}

fn proposal_grant_matrix_source() -> Value {
    let mut value = proposal_source(
        &[
            "get",
            "edit",
            "submit",
            "cancel",
            "apply",
            "add",
            "get-review-status",
        ],
        &["item", "label"],
    );
    value["reviewAuthorities"] =
        json!({"casework": {"protocol": "id.registrystack.org/protocols/review/v1"}});
    value["actions"]["rename-item"]["execution"]["proposal"]["review"] = json!({
        "type": "required",
        "authority": "casework",
        "source": "registry-proposals",
        "policy": {"id": "rename-review"}
    });
    value["actions"]["rename-item"]["execution"]["proposal"]["reviewContext"] = json!({
        "id": "rename-context",
        "fields": {
            "applicationId": {"type": "input", "input": "label"},
            "itemRef": {"type": "input", "input": "item"}
        }
    });
    value["actions"]["rename-item"]["execution"]["proposal"]["attachments"] = json!([{
        "id": "supporting",
        "required": false,
        "maximumBytes": 4096,
        "contentTypes": ["application/pdf"],
        "classification": "internal"
    }]);
    value["actions"]["rename-item"]["execution"]["proposal"]["additionalForms"] = json!({
        "notes": {
            "maximumCount": 2,
            "inputs": [{
                "id": "comment",
                "type": "string",
                "maximumLength": 40,
                "required": true,
                "classification": "internal"
            }]
        }
    });
    value["actions"]["rename-item"]["execution"]["proposal"]["subject"] = json!({"input": "label"});
    value["accessProfiles"]["operator"]["actorKind"] = json!("human");
    value["accessProfiles"]["operator"]["requesterClients"] = json!(["portal-client"]);
    value["accessProfiles"]["operator"]["permissions"]["proposals"][0]["party"] = json!("owner");
    value["accessProfiles"]["observer"] = json!({
        "default": false,
        "actorKind": "service",
        "requesterClients": ["casework-service"],
        "principalClaim": "principal",
        "requiredScopes": ["item.observe"],
        "permissions": {
            "proposals": [{
                "action": "rename-item",
                "operations": ["get", "list", "get-task-grant-context"],
                "readableContextFields": ["applicationId"],
                "readableInputs": ["label"],
                "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]
            }]
        }
    });
    value
}

#[test]
fn meaningful_proposal_grant_changes_require_review_without_changing_frozen_definition() {
    let base_source = proposal_grant_matrix_source();
    let base = compile(&base_source);

    let grant_cases: &[SourceMutationCase] = &[
        ("adding a Proposal access profile grant", |s| {
            s["accessProfiles"]["auditor"] = json!({
                "default": false,
                "principalClaim": "principal",
                "requiredScopes": ["item.audit"],
                "permissions": {
                    "proposals": [{
                        "action": "rename-item",
                        "operations": ["list"],
                        "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]
                    }]
                }
            });
        }),
        ("removing a Proposal access profile grant", |s| {
            s["accessProfiles"]
                .as_object_mut()
                .unwrap()
                .remove("observer");
        }),
        ("changing Proposal profile default flag", |s| {
            s["accessProfiles"]["operator"]["default"] = json!(false);
        }),
        ("changing Proposal grant operations", |s| {
            s["accessProfiles"]["observer"]["permissions"]["proposals"][0]["operations"] =
                json!(["get", "list", "cancel", "get-task-grant-context"]);
        }),
        ("adding Action start grant on a Proposal profile", |s| {
            s["accessProfiles"]["observer"]["permissions"]["actions"] = json!([{
                "action": "rename-item",
                "operations": ["start"],
                "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]
            }]);
        }),
        ("changing Proposal grant party scope", |s| {
            s["accessProfiles"]["operator"]["permissions"]["proposals"][0]
                .as_object_mut()
                .unwrap()
                .remove("party");
        }),
        ("changing Proposal grant submitsFor authority", |s| {
            s["accessProfiles"]["operator"]["permissions"]["proposals"][0]["submitsFor"] =
                json!("anyone");
        }),
        ("restricting Proposal grant writableInputs", |s| {
            s["accessProfiles"]["operator"]["permissions"]["proposals"][0]["writableInputs"] =
                json!(["label"]);
        }),
        ("narrowing Proposal grant readableInputs", |s| {
            s["accessProfiles"]["observer"]["permissions"]["proposals"][0]["readableInputs"] =
                json!([]);
        }),
        ("changing Proposal grant target rowBoundaries", |s| {
            s["accessProfiles"]["operator"]["permissions"]["proposals"][0]["targets"][0]
                ["rowBoundaries"] =
                json!([{"field": "label", "claim": "itemLabel", "operator": "equals"}]);
        }),
        ("widening Proposal grant readableContextFields", |s| {
            s["accessProfiles"]["observer"]["permissions"]["proposals"][0]
                ["readableContextFields"] = json!(["applicationId", "itemRef"]);
        }),
        (
            "granting Proposal readableAttachments and writableAttachments",
            |s| {
                let grant = &mut s["accessProfiles"]["operator"]["permissions"]["proposals"][0];
                grant["readableAttachments"] = json!(["supporting"]);
                grant["writableAttachments"] = json!(["supporting"]);
            },
        ),
        ("granting Proposal readableForms and writableForms", |s| {
            let grant = &mut s["accessProfiles"]["operator"]["permissions"]["proposals"][0];
            grant["readableForms"] = json!(["notes"]);
            grant["writableForms"] = json!(["notes"]);
        }),
        ("enabling Proposal grant readableReviewProgress", |s| {
            s["accessProfiles"]["operator"]["permissions"]["proposals"][0]
                ["readableReviewProgress"] = json!(true);
        }),
        (
            "adding a named reviewAuthority Proposal status grant",
            |s| {
                s["accessProfiles"]["review-status"] = json!({
                    "default": false,
                    "actorKind": "service",
                    "requesterClients": ["casework-service"],
                    "principalClaim": "principal",
                    "requiredScopes": ["review.status"],
                    "permissions": {
                        "proposals": [{
                            "action": "rename-item",
                            "reviewAuthority": "casework",
                            "operations": ["get-review-status"]
                        }]
                    }
                });
            },
        ),
        ("changing Proposal profile requiredScopes", |s| {
            s["accessProfiles"]["observer"]["requiredScopes"] = json!(["item.observe.strict"]);
        }),
        ("changing Proposal profile requiredPurposes", |s| {
            s["accessProfiles"]["observer"]["requiredPurposes"] = json!(["case-review"]);
        }),
        ("changing Proposal profile requesterClients", |s| {
            s["accessProfiles"]["observer"]["requesterClients"] = json!(["casework-v2"]);
        }),
        (
            "changing Proposal profile principalClaim and actorKind",
            |s| {
                s["accessProfiles"]["operator"]["principalClaim"] = json!("subject");
                s["accessProfiles"]["operator"]["actorKind"] = json!("service");
            },
        ),
    ];
    for &(context, mutate) in grant_cases {
        let mut variant = base_source.clone();
        mutate(&mut variant);
        assert_action_diff_requires_review(
            &base,
            &compile(&variant),
            "rename-item",
            false,
            context,
        );
    }

    // Grant order control 1: reversing authored profile order reverses compiled
    // proposal.permissions without triggering ActionChanged or changing definition_revision.
    let mut reordered_project =
        parse_project_json(&serde_json::to_vec(&base_source).unwrap()).unwrap();
    reordered_project.access_profiles.reverse();
    let reordered = compile_project(&reordered_project, &[], CompileProfile::Authoring).unwrap();
    let base_action = find_action(&base, "rename-item");
    let reordered_action = find_action(&reordered, "rename-item");
    let (
        crate::model::CompiledActionExecution::Proposal {
            proposal: base_proposal,
        },
        crate::model::CompiledActionExecution::Proposal {
            proposal: reordered_proposal,
        },
    ) = (&base_action.execution, &reordered_action.execution)
    else {
        panic!("expected Proposal execution");
    };
    let base_ids = base_proposal
        .permissions
        .iter()
        .map(|grant| grant.profile_id.as_str())
        .collect::<Vec<_>>();
    let reordered_ids = reordered_proposal
        .permissions
        .iter()
        .map(|grant| grant.profile_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(base_ids.len(), 2);
    assert_ne!(
        base_ids, reordered_ids,
        "authored profile reorder must flip compiled proposal.permissions order"
    );
    assert_eq!(
        base_action.definition_revision,
        reordered_action.definition_revision
    );
    assert_eq!(
        crate::immediate_actions::migration_review_revision(base_action),
        crate::immediate_actions::migration_review_revision(reordered_action),
    );
    let order_changes = compiled_registry_change_set(&base, &reordered, "prior-package");
    assert!(
        order_changes.changes.is_empty(),
        "reordering Proposal grants must emit no migration changes, got {:?}",
        order_changes.changes
    );
    change_set_to_applicable_migration_plan(&order_changes)
        .expect("grant reorder applies without migration review");

    // Grant order control 2: a predecessor baseline whose action.permissions and
    // proposal.permissions were serialized in reverse order emits no ActionChanged.
    let mut both_start_source = base_source;
    both_start_source["accessProfiles"]["observer"]["permissions"]["actions"] = json!([{
        "action": "rename-item",
        "operations": ["start"],
        "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]
    }]);
    let both_start = compile(&both_start_source);
    let mut baseline =
        CompiledRegistryMigrationBaseline::from_compiled("prior-package", &both_start);
    let baseline_action = baseline
        .actions
        .actions
        .iter_mut()
        .find(|action| action.id == "rename-item")
        .expect("baseline includes rename-item");
    baseline_action.permissions.reverse();
    if let crate::model::CompiledActionExecution::Proposal { proposal } =
        &mut baseline_action.execution
    {
        proposal.permissions.reverse();
    }
    let current_action = find_action(&both_start, "rename-item");
    assert_eq!(current_action.permissions.len(), 2);
    assert_ne!(
        baseline_action.permissions[0].profile_id,
        current_action.permissions[0].profile_id
    );
    let baseline_changes =
        compiled_registry_change_set_from_baseline(&baseline, &both_start, "prior-package");
    assert!(
        baseline_changes.changes.is_empty(),
        "reordered predecessor baseline grants must emit no migration changes, got {:?}",
        baseline_changes.changes
    );
    change_set_to_applicable_migration_plan(&baseline_changes)
        .expect("reordered predecessor baseline grants apply without migration review");
}

fn proposal_policy_matrix_source() -> Value {
    let mut value = proposal_source(
        &["get", "edit", "submit", "cancel", "apply"],
        &["item", "label"],
    );
    value["recordTypes"]["item"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "note",
            "type": "string",
            "maximumLength": 40,
            "classification": "internal"
        }));
    value["reviewAuthorities"] = json!({
        "casework": {"protocol": "id.registrystack.org/protocols/review/v1"},
        "secondary-casework": {"protocol": "id.registrystack.org/protocols/review/v1"}
    });
    value["actions"]["rename-item"]["execution"]["proposal"] = json!({
        "review": {
            "type": "required",
            "authority": "casework",
            "source": "registry-proposals",
            "policy": {"id": "rename-review"}
        },
        "application": {"mode": "automatic", "maximumAttempts": 3},
        "retention": {"mode": "retain"},
        "reviewContext": {
            "id": "rename-context",
            "fields": {
                "newLabel": {"type": "input", "input": "label"}
            }
        },
        "subject": {"input": "label"}
    });
    value["accessProfiles"]["operator"]["actorKind"] = json!("human");
    value
}

#[test]
fn proposal_policy_changes_require_migration_review() {
    let base_source = proposal_policy_matrix_source();
    let base = compile(&base_source);
    let pin_digest_v1 = format!("sha256:{}", "1".repeat(64));
    let pin_digest_v2 = format!("sha256:{}", "2".repeat(64));

    let policy_cases: &[SourceMutationCase] = &[
        ("switching Proposal review from required to none", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["review"] =
                json!({"type": "none"});
        }),
        ("changing Proposal review authority", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["review"]["authority"] =
                json!("secondary-casework");
        }),
        ("changing Proposal review source", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["review"]["source"] =
                json!("registry-proposals-v2");
        }),
        ("changing Proposal review policy id", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["review"]["policy"]["id"] =
                json!("rename-review-v2");
        }),
        ("pinning Proposal review policy version and digest", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["review"]["policy"] = json!({
                "id": "rename-review",
                "version": "1",
                "digest": format!("sha256:{}", "1".repeat(64))
            });
        }),
        (
            "switching Proposal application from automatic to manual",
            |s| {
                s["actions"]["rename-item"]["execution"]["proposal"]["application"] =
                    json!({"mode": "manual"});
            },
        ),
        (
            "changing Proposal automatic application maximumAttempts",
            |s| {
                s["actions"]["rename-item"]["execution"]["proposal"]["application"]
                    ["maximumAttempts"] = json!(5);
            },
        ),
        (
            "switching Proposal retention from retain to operator-erase",
            |s| {
                s["actions"]["rename-item"]["execution"]["proposal"]["retention"]["mode"] =
                    json!("operator-erase");
            },
        ),
        ("removing Proposal reviewContext", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]
                .as_object_mut()
                .unwrap()
                .remove("reviewContext");
        }),
        ("changing Proposal reviewContext id", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["reviewContext"]["id"] =
                json!("rename-review-context");
        }),
        ("adding a Proposal reviewContext record field", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["reviewContext"]["fields"]
                ["currentLabel"] = json!({"type": "record", "input": "item", "field": "label"});
        }),
        ("adding a Proposal reviewContext changes field", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["reviewContext"]["fields"]
                ["itemChanges"] = json!({
                "type": "changes",
                "recordType": "item",
                "fields": ["label"]
            });
        }),
        (
            "switching a Proposal reviewContext field from input to record",
            |s| {
                s["actions"]["rename-item"]["execution"]["proposal"]["reviewContext"]["fields"]
                    ["newLabel"] = json!({"type": "record", "input": "item", "field": "label"});
            },
        ),
        ("removing Proposal subject", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]
                .as_object_mut()
                .unwrap()
                .remove("subject");
        }),
        (
            "switching Proposal subject from direct input to referenced record field",
            |s| {
                s["actions"]["rename-item"]["execution"]["proposal"]["subject"] =
                    json!({"input": "item", "field": "label"});
            },
        ),
        ("adding Proposal additions slot", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["additions"] = json!({
                "id": "extra-docs",
                "maximumBytes": 4096,
                "maximumCount": 4,
                "contentTypes": ["application/pdf"],
                "classification": "internal"
            });
        }),
    ];
    for &(context, mutate) in policy_cases {
        let mut variant = base_source.clone();
        mutate(&mut variant);
        assert_action_changed_requires_review(&base, &compile(&variant), "rename-item", context);
    }

    // Reverse toggles and second-step transitions for policy fields.
    let mut no_review_source = base_source.clone();
    no_review_source["actions"]["rename-item"]["execution"]["proposal"]["review"] =
        json!({"type": "none"});
    assert_action_changed_requires_review(
        &compile(&no_review_source),
        &base,
        "rename-item",
        "switching Proposal review from none to required",
    );

    let mut pinned_v1_source = base_source.clone();
    pinned_v1_source["actions"]["rename-item"]["execution"]["proposal"]["review"]["policy"] =
        json!({"id": "rename-review", "version": "1", "digest": pin_digest_v1});
    let mut pinned_v2_source = base_source.clone();
    pinned_v2_source["actions"]["rename-item"]["execution"]["proposal"]["review"]["policy"] =
        json!({"id": "rename-review", "version": "2", "digest": pin_digest_v2});
    assert_action_changed_requires_review(
        &compile(&pinned_v1_source),
        &compile(&pinned_v2_source),
        "rename-item",
        "changing pinned Proposal review policy version and digest",
    );

    let mut manual_source = base_source.clone();
    manual_source["actions"]["rename-item"]["execution"]["proposal"]["application"] =
        json!({"mode": "manual"});
    let manual = compile(&manual_source);
    let (
        crate::model::CompiledActionExecution::Proposal {
            proposal: manual_proposal,
        },
        crate::model::CompiledActionExecution::Proposal {
            proposal: auto_proposal,
        },
    ) = (
        &find_action(&manual, "rename-item").execution,
        &find_action(&base, "rename-item").execution,
    )
    else {
        panic!("expected Proposal execution");
    };
    assert!(manual_proposal.system_apply_grant.is_none());
    assert!(auto_proposal.system_apply_grant.is_some());
    assert_action_changed_requires_review(
        &manual,
        &base,
        "rename-item",
        "switching Proposal application from manual to automatic",
    );

    let mut erase_source = base_source.clone();
    erase_source["actions"]["rename-item"]["execution"]["proposal"]["retention"]["mode"] =
        json!("operator-erase");
    assert_action_changed_requires_review(
        &compile(&erase_source),
        &base,
        "rename-item",
        "switching Proposal retention from operator-erase to retain",
    );

    let mut no_context_source = base_source.clone();
    no_context_source["actions"]["rename-item"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("reviewContext");
    assert_action_changed_requires_review(
        &compile(&no_context_source),
        &base,
        "rename-item",
        "adding Proposal reviewContext",
    );

    let mut no_subject_source = base_source.clone();
    no_subject_source["actions"]["rename-item"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("subject");
    assert_action_changed_requires_review(
        &compile(&no_subject_source),
        &base,
        "rename-item",
        "adding Proposal subject",
    );

    let mut ref_label_subject = base_source.clone();
    ref_label_subject["actions"]["rename-item"]["execution"]["proposal"]["subject"] =
        json!({"input": "item", "field": "label"});
    let mut ref_note_subject = base_source.clone();
    ref_note_subject["actions"]["rename-item"]["execution"]["proposal"]["subject"] =
        json!({"input": "item", "field": "note"});
    assert_action_changed_requires_review(
        &compile(&ref_label_subject),
        &compile(&ref_note_subject),
        "rename-item",
        "changing referenced Proposal subject field",
    );

    let mut additions_v1 = base_source.clone();
    additions_v1["actions"]["rename-item"]["execution"]["proposal"]["additions"] = json!({
        "id": "extra-docs",
        "maximumBytes": 4096,
        "maximumCount": 4,
        "contentTypes": ["application/pdf"],
        "classification": "internal"
    });
    let mut additions_v2 = additions_v1.clone();
    additions_v2["actions"]["rename-item"]["execution"]["proposal"]["additions"]["maximumCount"] =
        json!(8);
    assert_action_changed_requires_review(
        &compile(&additions_v1),
        &compile(&additions_v2),
        "rename-item",
        "changing Proposal additions maximumCount",
    );

    // Default equivalence control: omitting application compiles identically to automatic(3).
    let mut omitted_application_source = base_source.clone();
    omitted_application_source["actions"]["rename-item"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("application");
    let omitted_application = compile(&omitted_application_source);
    assert_eq!(
        find_action(&base, "rename-item").definition_revision,
        find_action(&omitted_application, "rename-item").definition_revision,
    );
    assert_eq!(
        crate::immediate_actions::migration_review_revision(find_action(&base, "rename-item")),
        crate::immediate_actions::migration_review_revision(find_action(
            &omitted_application,
            "rename-item"
        )),
    );
    let default_changes =
        compiled_registry_change_set(&base, &omitted_application, "prior-package");
    assert!(
        default_changes.changes.is_empty(),
        "omitted application default must emit no migration changes, got {:?}",
        default_changes.changes
    );
    change_set_to_applicable_migration_plan(&default_changes)
        .expect("omitted application default applies without migration review");

    // Permission-only contrast: granting reviewContext disclosure requires migration review
    // without changing the frozen Action definition_revision.
    let mut with_observer_source = base_source;
    with_observer_source["accessProfiles"]["observer"] = json!({
        "default": false,
        "actorKind": "service",
        "requesterClients": ["casework-service"],
        "principalClaim": "principal",
        "requiredScopes": ["item.observe"],
        "permissions": {
            "proposals": [{
                "action": "rename-item",
                "operations": ["get-task-grant-context"],
                "readableContextFields": ["newLabel"],
                "targets": [{"recordType": "item", "rowBoundaries": "unrestricted"}]
            }]
        }
    });
    assert_action_diff_requires_review(
        &base,
        &compile(&with_observer_source),
        "rename-item",
        false,
        "granting Proposal reviewContext disclosure without changing policy definition",
    );
}

#[test]
fn action_attachment_and_promotion_changes_require_migration_review() {
    let record_slots = json!([
        {
            "id": "evidence",
            "maximumBytes": 8192,
            "contentTypes": ["application/pdf", "image/png"],
            "classification": "restricted",
            "writeOnce": true
        },
        {
            "id": "certificate",
            "maximumBytes": 8192,
            "contentTypes": ["application/pdf", "image/png"],
            "classification": "restricted",
            "writeOnce": true
        }
    ]);

    // Part 1: Proposal attachment slots and effect promotions (patch and create).
    let mut proposal_base_source = proposal_source(
        &["get", "edit", "submit", "cancel", "apply"],
        &["item", "label"],
    );
    proposal_base_source["recordTypes"]["item"]["attachments"] = record_slots.clone();
    proposal_base_source["actions"]["rename-item"]["execution"]["proposal"]["attachments"] = json!([
        {
            "id": "supporting",
            "required": false,
            "maximumBytes": 4096,
            "contentTypes": ["application/pdf"],
            "classification": "internal"
        },
        {
            "id": "secondary",
            "required": false,
            "maximumBytes": 4096,
            "contentTypes": ["application/pdf"],
            "classification": "internal"
        }
    ]);
    proposal_base_source["actions"]["rename-item"]["plan"]["effects"][0]["attachments"] =
        json!({"evidence": {"fromAttachment": "supporting"}});
    let proposal_base = compile(&proposal_base_source);
    let crate::model::CompiledActionExecution::Proposal {
        proposal: compiled_proposal,
    } = &find_action(&proposal_base, "rename-item").execution
    else {
        panic!("expected Proposal execution");
    };
    assert_eq!(compiled_proposal.promotions.len(), 1);
    assert_eq!(compiled_proposal.promotions[0].effect_id, "renamed");
    assert_eq!(compiled_proposal.promotions[0].slot_id, "evidence");
    assert_eq!(
        compiled_proposal.promotions[0].from_attachment,
        "supporting"
    );

    let proposal_attachment_cases: &[SourceMutationCase] = &[
        ("removing a Proposal patch effect promotion", |s| {
            s["actions"]["rename-item"]["plan"]["effects"][0]
                .as_object_mut()
                .unwrap()
                .remove("attachments");
        }),
        (
            "changing a Proposal promotion source attachment slot",
            |s| {
                s["actions"]["rename-item"]["plan"]["effects"][0]["attachments"]["evidence"]
                    ["fromAttachment"] = json!("secondary");
            },
        ),
        ("changing a Proposal promotion target record slot", |s| {
            s["actions"]["rename-item"]["plan"]["effects"][0]["attachments"] =
                json!({"certificate": {"fromAttachment": "supporting"}});
        }),
        ("adding a second Proposal patch effect promotion", |s| {
            s["actions"]["rename-item"]["plan"]["effects"][0]["attachments"]["certificate"] =
                json!({"fromAttachment": "secondary"});
        }),
        ("adding a Proposal attachment slot", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["attachments"]
                .as_array_mut()
                .unwrap()
                .push(json!({
                    "id": "appendix",
                    "required": false,
                    "maximumBytes": 4096,
                    "contentTypes": ["application/pdf"],
                    "classification": "internal"
                }));
        }),
        ("removing an unpromoted Proposal attachment slot", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["attachments"]
                .as_array_mut()
                .unwrap()
                .pop();
        }),
        ("changing Proposal attachment slot required flag", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["attachments"][0]["required"] =
                json!(true);
        }),
        ("changing Proposal attachment slot maximumBytes", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["attachments"][0]
                ["maximumBytes"] = json!(8192);
        }),
        ("changing Proposal attachment slot contentTypes", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["attachments"][0]
                ["contentTypes"] = json!(["application/pdf", "image/png"]);
        }),
        ("changing Proposal attachment slot classification", |s| {
            s["actions"]["rename-item"]["execution"]["proposal"]["attachments"][0]
                ["classification"] = json!("restricted");
        }),
    ];
    for &(context, mutate) in proposal_attachment_cases {
        let mut variant = proposal_base_source.clone();
        mutate(&mut variant);
        assert_action_changed_requires_review(
            &proposal_base,
            &compile(&variant),
            "rename-item",
            context,
        );
    }

    let mut no_promotion_source = proposal_base_source.clone();
    no_promotion_source["actions"]["rename-item"]["plan"]["effects"][0]
        .as_object_mut()
        .unwrap()
        .remove("attachments");
    assert_action_changed_requires_review(
        &compile(&no_promotion_source),
        &proposal_base,
        "rename-item",
        "adding a Proposal patch effect promotion",
    );

    // Isolate a Proposal create-effect promotion without mixing in an effect addition.
    let mut create_without_promotion_source = proposal_base_source.clone();
    create_without_promotion_source["actions"]["rename-item"]["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "duplicate",
            "target": {"recordType": "item"},
            "operation": "create",
            "set": {"label": {"fromInput": "label"}}
        }));
    let mut create_with_promotion_source = create_without_promotion_source.clone();
    create_with_promotion_source["actions"]["rename-item"]["plan"]["effects"][1]["attachments"] =
        json!({"evidence": {"fromAttachment": "secondary"}});
    let create_without_promotion = compile(&create_without_promotion_source);
    let create_with_promotion = compile(&create_with_promotion_source);
    let crate::model::CompiledActionExecution::Proposal {
        proposal: promoted_create,
    } = &find_action(&create_with_promotion, "rename-item").execution
    else {
        panic!("expected Proposal execution");
    };
    assert_eq!(promoted_create.promotions.len(), 2);
    assert_eq!(promoted_create.promotions[1].effect_id, "duplicate");
    assert_action_changed_requires_review(
        &create_without_promotion,
        &create_with_promotion,
        "rename-item",
        "adding a Proposal create effect promotion",
    );
    assert_action_changed_requires_review(
        &create_with_promotion,
        &create_without_promotion,
        "rename-item",
        "removing a Proposal create effect promotion",
    );

    // Permission-only contrast: granting Proposal attachment access keeps definition_revision stable.
    let mut attachment_grant_source = proposal_base_source;
    attachment_grant_source["accessProfiles"]["operator"]["permissions"]["proposals"][0]
        ["readableAttachments"] = json!(["supporting"]);
    attachment_grant_source["accessProfiles"]["operator"]["permissions"]["proposals"][0]
        ["writableAttachments"] = json!(["supporting"]);
    assert_action_diff_requires_review(
        &proposal_base,
        &compile(&attachment_grant_source),
        "rename-item",
        false,
        "granting Proposal attachment read/write without changing slot or promotion definition",
    );

    // Part 2: Immediate Action create-effect attachment bindings.
    let mut immediate_base_source = source_with_record_attachment();
    immediate_base_source["recordTypes"]["item"]["attachments"] = record_slots;
    immediate_base_source["actions"]["rename-item"]["plan"]["effects"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "duplicate",
            "target": {"recordType": "item"},
            "operation": "create",
            "set": {"label": {"fromInput": "label"}},
            "attachments": {"evidence": {"fromAttachment": "proof"}}
        }));
    let immediate_base = compile(&immediate_base_source);
    assert_eq!(
        find_action(&immediate_base, "rename-item").attachments["proof"].slot_id,
        "evidence"
    );

    let immediate_attachment_cases: &[SourceMutationCase] = &[
        (
            "removing an immediate create effect attachment binding",
            |s| {
                s["actions"]["rename-item"]["plan"]["effects"][1]
                    .as_object_mut()
                    .unwrap()
                    .remove("attachments");
            },
        ),
        (
            "changing an immediate create attachment request name",
            |s| {
                s["actions"]["rename-item"]["plan"]["effects"][1]["attachments"]["evidence"]
                    ["fromAttachment"] = json!("upload");
            },
        ),
        (
            "changing an immediate create attachment target record slot",
            |s| {
                s["actions"]["rename-item"]["plan"]["effects"][1]["attachments"] =
                    json!({"certificate": {"fromAttachment": "proof"}});
            },
        ),
        ("adding a second immediate create attachment binding", |s| {
            s["actions"]["rename-item"]["plan"]["effects"][1]["attachments"]["certificate"] =
                json!({"fromAttachment": "cert-file"});
        }),
    ];
    for &(context, mutate) in immediate_attachment_cases {
        let mut variant = immediate_base_source.clone();
        mutate(&mut variant);
        assert_action_changed_requires_review(
            &immediate_base,
            &compile(&variant),
            "rename-item",
            context,
        );
    }
}

#[test]
fn owner_binding_checks_every_submitter_and_the_selected_reference() {
    let mut value = proposal_source(&["get", "edit", "submit", "cancel"], &["item", "label"]);
    value["actions"]["rename-item"]["execution"]["proposal"]["subject"] =
        json!({"input":"item","field":"label"});
    value["accessProfiles"]["operator"]["actorKind"] = json!("human");
    value["accessProfiles"]["operator"]["permissions"]["proposals"][0]["party"] = json!("owner");
    value["accessProfiles"]["observer"] = json!({
        "actorKind":"service","requesterClients":["observer"],"principalClaim":"sub",
        "requiredScopes":["observe"],
        "permissions":{"records":[{"recordType":"item","operations":["get"],
            "readableFields":["label"],"rowBoundaries":"unrestricted"}],
            "proposals":[{"action":"rename-item","operations":["get"],
            "readableInputs":["item"],"verifyOwner":{"issuer":"https://identity.example.test","principalClaim":"principal"},
            "targets":[{"recordType":"item","rowBoundaries":"unrestricted"}]}]}
    });
    let checked = compile(&value);
    let mut previous = value.clone();
    previous["accessProfiles"]["observer"]["permissions"]["proposals"][0]
        .as_object_mut()
        .unwrap()
        .remove("verifyOwner");
    let previous = compile(&previous);
    assert_action_changed_requires_review(
        &previous,
        &checked,
        "rename-item",
        "the old submission carries no owner attestation",
    );
    let mut changed_issuer = value.clone();
    changed_issuer["accessProfiles"]["observer"]["permissions"]["proposals"][0]["verifyOwner"]
        ["issuer"] = json!("https://other.example.test");
    assert_ne!(
        find_action(&checked, "rename-item").definition_revision,
        find_action(&compile(&changed_issuer), "rename-item").definition_revision,
    );
    for (profile, key, bad) in [
        ("observer", "readableInputs", json!([])),
        ("observer", "party", json!("owner")),
        ("operator", "submitsFor", json!("anyone")),
        ("operator", "party", json!("subject")),
    ] {
        let mut invalid = value.clone();
        invalid["accessProfiles"][profile]["permissions"]["proposals"][0][key] = bad;
        assert!(compile_diagnostics(&invalid).contains("breg.proposal.owner-binding-invalid"));
    }
    value["accessProfiles"]["operator"]["principalClaim"] = json!("another");
    assert!(compile_diagnostics(&value).contains("breg.proposal.owner-binding-invalid"));
}

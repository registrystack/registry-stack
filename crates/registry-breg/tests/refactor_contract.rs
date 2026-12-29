// SPDX-License-Identifier: Apache-2.0
#[cfg(feature = "runtime")]
use registry_breg::package::{compiled_registry_change_set, CompiledRegistryChangeCode};
use registry_breg::{
    compiler::{compile_project_with_assets, CompileProfile},
    contract::{parse_project_yaml, ModuleAssetSource, RegistryProject},
    model::{CompiledActionExecution, CompiledPlanValue, CompiledProposalReview},
};
use std::collections::BTreeSet;
const MINIMAL: &[u8] = include_bytes!("../../../products/breg/examples/minimal/registry.yaml");
const PROJECT: &[u8] = include_bytes!("../../../products/breg/examples/facility/registry.yaml");
const FUNCTION: &[u8] =
    include_bytes!("../../../products/breg/examples/facility/plans/correct-address.rhai");
fn project_source() -> serde_json::Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(PROJECT)
        .expect("canonical fixture uses the supported YAML subset")
        .expect("canonical fixture is nonempty")
        .to_json_value()
}
fn compile(
    project: &RegistryProject,
) -> Result<registry_breg::model::CompiledRegistry, registry_breg::diagnostics::CompileFailure> {
    compile_project_with_assets(
        project,
        &[],
        &[
            ModuleAssetSource {
                module: None,
                path: "plans/correct-address.rhai".into(),
                bytes: FUNCTION.to_vec(),
            },
            ModuleAssetSource {
                module: None,
                path: "derived/directory-entry.sql".into(),
                bytes: b"SELECT d.id AS id, d.name AS display_name FROM registry_source.directory_entry d\n".to_vec(),
            },
        ],
        CompileProfile::Authoring,
    )
}

fn parse_project(value: serde_json::Value) -> RegistryProject {
    parse_project_yaml(&serde_json::to_vec(&value).expect("project serializes"))
        .expect("project parses")
}

fn unfillable_paths(project: &RegistryProject) -> Vec<String> {
    compile(project)
        .expect("project compiles")
        .findings()
        .iter()
        .filter(|finding| finding.code == "breg.record-type.stored-field-unfillable")
        .map(|finding| finding.path.clone())
        .collect()
}

#[test]
fn optional_stored_fields_warn_only_when_no_supported_writer_can_fill_them() {
    let mut value = project_source();
    value["recordTypes"]["facility-assignment"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "note",
            "type": "string",
            "maximumLength": 500,
            "classification": "internal"
        }));
    let project = parse_project(value.clone());
    assert_eq!(
        unfillable_paths(&project),
        ["recordTypes[id=facility-assignment].fields[id=note]"]
    );

    value["actions"]["register-facility"]["plan"]["effects"][1]["set"]["note"] =
        serde_json::json!({"value": "created by action"});
    assert!(unfillable_paths(&parse_project(value.clone())).is_empty());

    value["actions"]["register-facility"]["plan"]["effects"][1]["set"]
        .as_object_mut()
        .unwrap()
        .remove("note");
    value["accessProfiles"]["facility-reader"]["permissions"]["records"][2]["operations"] =
        serde_json::json!(["get", "list", "import"]);
    value["accessProfiles"]["facility-reader"]["permissions"]["records"][2]["writableFields"] =
        serde_json::json!(["facility", "operator", "jurisdiction", "note"]);
    value["recordTypes"]["facility-assignment"]["batch"] =
        serde_json::json!({"maximumItems": 100, "maximumBytes": 1048576});
    assert!(unfillable_paths(&parse_project(value.clone())).is_empty());

    value["accessProfiles"]["facility-reader"]["permissions"]["records"][2]["operations"] =
        serde_json::json!(["get", "list"]);
    value["accessProfiles"]["facility-reader"]["permissions"]["records"][2]
        .as_object_mut()
        .unwrap()
        .remove("writableFields");
    value["recordTypes"]["directory-entry"]["derived"] = serde_json::json!([{
        "id": "display",
        "sql": "derived/directory-entry.sql",
        "key": "id",
        "fields": [{
            "id": "display-name",
            "type": "string",
            "maximumLength": 200,
            "classification": "internal"
        }]
    }]);
    assert_eq!(
        unfillable_paths(&parse_project(value.clone())),
        ["recordTypes[id=facility-assignment].fields[id=note]"]
    );

    value["actions"]["correct-address"]["plan"]["writes"][0]["fields"] =
        serde_json::json!(["address-line", "city", "postal-code", "note"]);
    value["recordTypes"]["facility"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "note",
            "type": "string",
            "maximumLength": 500,
            "classification": "internal"
        }));
    assert_eq!(
        unfillable_paths(&parse_project(value)),
        ["recordTypes[id=facility-assignment].fields[id=note]"]
    );
}
#[test]
fn standalone_native_records_need_no_manifest_or_external_products() {
    let project = parse_project_yaml(MINIMAL).expect("minimal project reads");
    let model = compile(&project).expect("minimal standalone project compiles");
    assert!(model.manifest_projection().is_none());
    let actions = &model.actions().actions;
    assert_eq!(
        actions
            .iter()
            .map(|action| action.id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["register-contact", "update-contact-email"])
    );
    for action in actions {
        match (&action.id[..], &action.execution) {
            ("update-contact-email", CompiledActionExecution::Immediate) => {}
            ("register-contact", CompiledActionExecution::Proposal { proposal }) => {
                assert!(matches!(proposal.review, CompiledProposalReview::None));
            }
            (id, _) => panic!("unexpected execution mode for {id}"),
        }
    }
    assert!(!model.ddl().script().contains("registry_request_"));
    assert_eq!(model.entities()["contact"].api_name, "Contact");
    assert_eq!(
        model.entities()["contact"].display.label.as_deref(),
        Some("Contact")
    );
}
#[test]
fn one_action_family_compiles_both_modes_and_a_neutral_dag() {
    let project = parse_project_yaml(PROJECT).expect("canonical project reads");
    let model = compile(&project).expect("canonical project compiles");
    assert!(!serde_json::to_value(model.entities())
        .unwrap()
        .to_string()
        .contains("changeRequest"));
    assert!(!model.ddl().script().contains("registry_request_"));
    let actions = &model.actions().actions;
    let register = actions
        .iter()
        .find(|action| action.id == "register-facility")
        .unwrap();
    assert!(matches!(
        register.execution,
        CompiledActionExecution::Immediate
    ));
    assert_eq!(
        register
            .effects
            .iter()
            .map(|effect| effect.id.as_str())
            .collect::<Vec<_>>(),
        vec!["facility", "assignment"]
    );
    assert!(register.effects[1].depends_on.contains("facility"));
    assert!(register.effects[0]
        .mutations
        .iter()
        .any(|mutation| matches!(
            mutation,
            registry_breg::model::CompiledPlanMutation::Set {
                value: CompiledPlanValue::Literal { .. },
                ..
            }
        )));
    let correction = actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    let function = correction.handler.as_ref().unwrap();
    assert_eq!(function.entrypoint, "plan");
    assert_eq!(function.abi, "registry.action-plan/v1");
    assert_eq!(function.id, "correct-address-plan");
    let CompiledActionExecution::Proposal { proposal } = &correction.execution else {
        panic!("proposal execution")
    };
    assert!(matches!(
        proposal.review,
        CompiledProposalReview::Required { .. }
    ));
    let deactivate = actions
        .iter()
        .find(|action| action.id == "deactivate-facility")
        .unwrap();
    let CompiledActionExecution::Proposal { proposal } = &deactivate.execution else {
        panic!("proposal execution")
    };
    assert!(matches!(proposal.review, CompiledProposalReview::None));
    assert!(deactivate
        .requires
        .iter()
        .any(|guard| guard.revision_unchanged));
}

#[test]
fn canonical_address_function_evaluates_valid_inputs_and_declared_refusal() {
    use registry_breg::action_handler::{evaluate_action, ActionHandlerOutcome};
    use serde_json::json;
    let registry = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    let mut inputs=json!({"facility":"00000000-0000-4000-8000-000000000001","address-line":"1 Main Road","city":"Bangkok","postal-code":"10200"}).as_object().unwrap().clone();
    let outcome = evaluate_action(
        action,
        &inputs,
        std::time::Instant::now() + std::time::Duration::from_secs(2),
    )
    .unwrap();
    let ActionHandlerOutcome::Effects(effects) = outcome else {
        panic!("valid address plan")
    };
    assert_eq!(effects.len(), 1);
    assert_eq!(effects[0].id, "facility-address");
    assert_eq!(effects[0].mutations.len(), 3);
    inputs.insert("postal-code".into(), json!("   "));
    let outcome = evaluate_action(
        action,
        &inputs,
        std::time::Instant::now() + std::time::Duration::from_secs(2),
    )
    .unwrap();
    let ActionHandlerOutcome::Refusal(refusal) = outcome else {
        panic!("blank postal code refusal")
    };
    assert_eq!(refusal.code, "invalid-postal-code");
    assert_eq!(refusal.field.as_deref(), Some("postal-code"));
}

#[test]
fn automatic_recovery_grants_reject_known_nonhuman_profiles() {
    use registry_breg::contract::parse_project_json;
    use serde_json::json;

    for (actor_kind, admitted) in [
        (None, true),
        (Some("human"), true),
        (Some("service"), false),
        (Some("agent"), false),
    ] {
        for operation in ["apply", "retry"] {
            let mut source = project_source();
            let profile = &mut source["accessProfiles"]["facility-correction-applier"];
            if let Some(kind) = actor_kind {
                profile["actorKind"] = json!(kind);
                profile["requesterClients"] = json!(["registry-client"]);
            }
            let grant = profile["permissions"]["proposals"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|grant| grant["action"] == "correct-address")
                .unwrap();
            grant["operations"] = json!(["get", operation]);
            let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
            let result = compile(&project);
            if admitted {
                assert!(result.is_ok(), "{actor_kind:?}/{operation}: {result:?}");
            } else {
                assert!(
                    result.unwrap_err().diagnostics().iter().any(|diagnostic| {
                        diagnostic.code == "breg.proposal.automatic-recovery-requires-human"
                    }),
                    "{actor_kind:?}/{operation}"
                );
            }
        }
    }

    let mut source = project_source();
    let profile = &mut source["accessProfiles"]["facility-correction-applier"];
    profile["actorKind"] = json!("service");
    profile["requesterClients"] = json!(["registry-client"]);
    profile["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .retain(|grant| grant["action"] == "deactivate-facility");
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    assert!(
        compile(&project).is_ok(),
        "manual Apply keeps its own grant policy"
    );
}
#[test]
fn authored_after_is_not_a_plan_surface() {
    let original = std::str::from_utf8(PROJECT).unwrap();
    for dependency in ["assignment", "missing"] {
        let source = original.replace(
            "- id: facility\n          target:",
            &format!("- id: facility\n          after: [{dependency}]\n          target:"),
        );
        assert!(parse_project_yaml(source.as_bytes()).is_err());
    }
}

#[test]
fn proposal_attachments_require_explicit_bounded_slot_grants() {
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    let mut value: serde_json::Value = project_source();
    let action_index = "correct-address";
    value["actions"][action_index]["execution"]["proposal"]["attachments"] = json!([{"id":"supporting-file","required":false,"maximumBytes":1024,"contentTypes":["application/pdf"],"classification":"restricted"}]);
    value["actions"][action_index]["execution"]["proposal"]["reviewContext"]["fields"]
        ["supportingDocument"]["slot"] = json!("supporting-file");
    let profile_index = "facility-correction-author";
    let grant = &mut value["accessProfiles"][profile_index]["permissions"]["proposals"][0];
    grant["readableAttachments"] = json!(["supporting-file"]);
    grant["writableAttachments"] = json!(["supporting-file"]);
    let model =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    let action = model
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    assert!(action.condition_route.is_none());
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        panic!("Proposal")
    };
    assert_eq!(proposal.attachments["supporting-file"].maximum_bytes, 1024);
    assert!(proposal
        .permissions
        .iter()
        .find(|permission| permission.profile_id == "facility-correction-author")
        .unwrap()
        .writable_attachments
        .contains("supporting-file"));
    let mut missing_operation = value.clone();
    missing_operation["accessProfiles"][profile_index]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .retain(|operation| operation != "edit");
    assert!(compile(
        &parse_project_json(&serde_json::to_vec(&missing_operation).unwrap()).unwrap()
    )
    .is_err());
    value["actions"][action_index]["execution"]["proposal"]["attachments"][0]["maximumBytes"] =
        json!(16777217);
    assert!(parse_project_json(&serde_json::to_vec(&value).unwrap()).is_err());
}

/// The download answers with the stored content type, so its declaration
/// is `*/*` as the Document Store's content download declares it: a generated
/// client then finds a matching response for any stored type.
#[test]
fn proposal_attachment_download_declares_any_media_type_for_its_content() {
    let model = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let openapi: serde_json::Value = serde_json::from_slice(
        &model
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let content = openapi["paths"]["/v1/proposals/{proposal_id}/attachments/supporting-document"]
        ["get"]["responses"]["200"]["content"]
        .as_object()
        .unwrap();
    assert_eq!(content.keys().collect::<Vec<_>>(), ["*/*"]);
    assert_eq!(content["*/*"]["schema"]["type"], "string");
    assert_eq!(
        content["*/*"]["schema"]["contentMediaType"],
        "application/octet-stream"
    );
}

#[test]
fn proposal_attachment_download_schema_requires_a_positive_u32_submission_version() {
    use serde_json::json;
    let model = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let openapi: serde_json::Value = serde_json::from_slice(
        &model
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let attachment =
        &openapi["paths"]["/v1/proposals/{proposal_id}/attachments/supporting-document"];
    let parameter = attachment["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|parameter| parameter["name"] == "submissionVersion")
        .expect("attachment downloads bind an exact submitted version");
    assert_eq!(parameter["in"], "query");
    assert_eq!(parameter["required"], true);
    let validator = jsonschema::JSONSchema::compile(&parameter["schema"]).unwrap();
    for version in [json!(1), json!(u32::MAX)] {
        assert!(validator.is_valid(&version), "{version}");
    }
    for version in [
        json!(-1),
        json!(0),
        json!(u64::from(u32::MAX) + 1),
        json!(1.5),
        json!("1"),
    ] {
        assert!(!validator.is_valid(&version), "{version}");
    }

    // An unsubmitted draft remains version zero, with unversioned slot edits.
    let proposal_version_schema = &openapi["paths"]["/v1/proposals/{proposal_id}"]["get"]
        ["responses"]["200"]["content"]["application/json"]["schema"]["properties"]
        ["submissionVersion"];
    assert!(jsonschema::JSONSchema::compile(proposal_version_schema)
        .unwrap()
        .is_valid(&json!(0)));
    for method in ["patch", "delete"] {
        assert!(!attachment[method]["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|parameter| parameter["name"] == "submissionVersion"));
    }
}

#[test]
fn proposal_commands_declare_the_rejected_conflict_and_documents_require_turn() {
    let model = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let openapi: serde_json::Value = serde_json::from_slice(
        &model
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let mut commands = 0;
    let mut attachment_writes = 0;
    for (path, item) in openapi["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            if method == "get" {
                continue;
            }
            let Some(command) = operation["operationId"]
                .as_str()
                .and_then(|id| id.strip_prefix("proposals."))
            else {
                continue;
            };
            assert!(
                operation["responses"]["409"]["description"].is_string(),
                "{path} {method} {command} declares 409"
            );
            if command.starts_with("attachments.") {
                attachment_writes += 1;
                continue;
            }
            commands += 1;
            let required = operation["responses"]["200"]["content"]["application/json"]["schema"]
                ["required"]
                .as_array()
                .unwrap();
            assert!(
                required.iter().any(|name| name == "turn"),
                "{path} {command} requires turn"
            );
        }
    }
    assert!(
        commands >= 7,
        "every Proposal command is checked: {commands}"
    );
    assert_eq!(
        attachment_writes, 2,
        "attachment upload and removal are checked"
    );
    let list = &openapi["paths"]["/v1/proposals"]["get"];
    let limit = list["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|parameter| parameter["name"] == "limit")
        .unwrap();
    let limit_description = limit["description"].as_str().unwrap();
    for guidance in [
        "Defaults to 50",
        "submitted ID count for an ID lookup",
        "short page may have a continuation at the authorization or byte ceiling",
    ] {
        assert!(limit_description.contains(guidance), "{limit_description}");
    }
    let page = &list["responses"]["200"]["content"]["application/json"]["schema"];
    let cursor = &page["properties"]["nextCursor"];
    assert_eq!(cursor["format"], "uuid");
    let cursor_description = cursor["description"].as_str().unwrap();
    assert!(cursor_description.contains("authorized Proposal ID after which to continue"));
    assert!(!page["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|property| property == "nextCursor"));
}

#[test]
fn explicit_automatic_application_has_a_bounded_revision_bound_system_grant() {
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    let mut value: serde_json::Value = project_source();
    let index = "deactivate-facility";
    value["actions"][index]["execution"]["proposal"]["application"] =
        json!({"mode":"automatic","maximumAttempts":3});
    let model =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    let mut obsolete = value.clone();
    obsolete["actions"][index]["execution"]["proposal"]["application"]["executor"] =
        json!("self-http-executor");
    assert!(
        parse_project_json(&serde_json::to_vec(&obsolete).unwrap()).is_err(),
        "authored executor bindings are retired"
    );
    let action = model
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "deactivate-facility")
        .unwrap();
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        panic!("Proposal")
    };
    let grant = proposal.system_apply_grant.as_ref().unwrap();
    assert_eq!(grant.action_id, action.id);
    assert_eq!(grant.action_revision, action.definition_revision);
    assert_eq!(
        grant
            .targets
            .iter()
            .filter(|target| target.operation == registry_breg::contract::Operation::Patch)
            .count(),
        1
    );
    assert!(grant
        .targets
        .iter()
        .all(|target| target.entity_id == "facility"));
    assert_eq!(
        grant
            .targets
            .iter()
            .find(|target| target.operation == registry_breg::contract::Operation::Patch)
            .unwrap()
            .fields,
        std::collections::BTreeSet::from(["status".to_owned()])
    );
    for action in value["actions"].as_object_mut().unwrap().values_mut() {
        if action["execution"]["mode"] == "proposal" {
            action["execution"]["proposal"]["application"] = json!({"mode":"manual"});
        }
    }
    let manual =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    assert!(manual
        .actions()
        .actions
        .iter()
        .all(|action| match &action.execution {
            CompiledActionExecution::Immediate => true,
            CompiledActionExecution::Proposal { proposal } => proposal.system_apply_grant.is_none(),
        }));
}

#[test]
fn generated_policy_names_fit_postgres_without_truncation_or_collisions() {
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    for automatic in [false, true] {
        let mut source: serde_json::Value = project_source();
        if automatic {
            for action in source["actions"].as_object_mut().unwrap().values_mut() {
                if action["execution"]["mode"] == "proposal" {
                    action["execution"]["proposal"]["application"] =
                        json!({"mode":"automatic","maximumAttempts":3});
                }
            }
        }
        let model =
            compile(&parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap()).unwrap();
        for table in &model.ddl().tables {
            let mut names = std::collections::BTreeSet::new();
            for policy in &table.policies {
                assert!(
                    policy.name.len() <= 63,
                    "policy identifier exceeds PostgreSQL bytes: {}",
                    policy.name
                );
                assert!(
                    names.insert(&policy.name),
                    "duplicate policy identifier: {}",
                    policy.name
                );
            }
        }
    }
}

#[test]
fn system_executor_profile_cannot_inherit_authored_record_grants() {
    use registry_breg::contract::parse_project_json;
    let mut value: serde_json::Value = project_source();
    let operator = value["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("operator-editor")
        .unwrap();
    value["accessProfiles"]["system-proposal-apply"] = operator;
    let failure =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap_err();
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.access-profile.system-id-reserved"));
}

#[test]
fn unused_reference_inputs_require_bounded_current_target_admission() {
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    let mut value: serde_json::Value = project_source();
    value["actions"]["register-facility"]["inputs"].as_array_mut().unwrap().push(json!({"id":"audit-entry","type":"reference","target":"directory-entry","classification":"internal"}));
    assert!(compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).is_err());
    let profile = &mut value["accessProfiles"]["facility-registrar"];
    profile["permissions"]["actions"][0]["targets"].as_array_mut().unwrap().push(json!({"recordType":"directory-entry","rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]}));
    let model =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    let action = model
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-facility")
        .unwrap();
    assert!(action.target_uses.iter().any(|use_| use_.operation == registry_breg::contract::Operation::Get && matches!(&use_.source, registry_breg::model::CompiledActionTargetUseSource::Input {input} if input == "audit-entry")));
}

#[test]
fn guard_only_revision_reads_share_one_condition_bound_reference_scope() {
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    let mut value: serde_json::Value = project_source();
    value["actions"]["register-facility"]["commitGuards"]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"input":"operator","revision":"unchanged"}));
    let model =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    let action = model
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "register-facility")
        .unwrap();
    let reads = action.target_uses.iter().filter(|use_| matches!(&use_.source, registry_breg::model::CompiledActionTargetUseSource::Input {input} if input == "operator") && matches!(use_.operation, registry_breg::contract::Operation::Get | registry_breg::contract::Operation::Invoke)).collect::<Vec<_>>();
    assert_eq!(reads.len(), 1);
    assert!(reads[0].condition_required);
    assert_eq!(
        reads[0].fields,
        std::collections::BTreeSet::from(["status".to_owned(), "jurisdiction".to_owned()])
    );
    assert!(action.condition_route.is_some());
    assert!(model
        .actions()
        .actions
        .iter()
        .filter(|action| action.execution.is_proposal())
        .all(|action| action.condition_route.is_none()));
}

#[test]
fn relationships_use_enforced_cardinality_and_reject_cross_type_name_collisions() {
    use registry_breg::contract::parse_project_json;
    use registry_breg::model::RelationshipCardinality;
    use serde_json::json;
    let mut value: serde_json::Value = project_source();
    let model =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    assert_eq!(
        model.entities()["facility-assignment"].relationships["facility"].cardinality,
        RelationshipCardinality::One
    );
    assert_eq!(
        model.entities()["facility"].relationships["assignments"].cardinality,
        RelationshipCardinality::Many
    );
    let assignment = &mut value["recordTypes"]["facility-assignment"];
    assignment["constraints"] = json!([{"type":"unique","fields":["facility"]}]);
    let model =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    assert_eq!(
        model.entities()["facility"].relationships["assignments"].cardinality,
        RelationshipCardinality::OptionalOne
    );
    let assignment = &mut value["recordTypes"]["facility-assignment"];
    assignment["fields"][0]["relationship"]["inverseName"] = json!("name");
    assert!(compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).is_err());
}

#[test]
fn review_context_schema_has_exact_bytes_and_no_policy_digest_cycle() {
    use registry_breg::compiler::review_context::compile_schema;
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    let mut value: serde_json::Value = project_source();
    let baseline =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    let action = baseline
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    let schema = compile_schema(&baseline, action).unwrap().unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&schema.bytes).unwrap(),
        schema.schema
    );
    assert_eq!(
        schema.schema["properties"]["changes"]["items"]["properties"]["after"]["properties"]
            ["city"]["maxLength"],
        json!(120)
    );
    // Submit stores this revision, and activation blocks a Review in progress
    // when it moves. A change to how the schema is generated therefore blocks
    // every one of them on upgrade: say so in the changelog before updating it.
    assert_eq!(
        schema.revision,
        "sha256:d66f9fa80d136e3f8a9e8c30bf03e5922e7ecfe980854282413f6e4f07694b47"
    );
    let action_index = "correct-address";
    value["actions"][action_index]["execution"]["proposal"]["review"]["policy"]["version"] =
        json!("1");
    value["actions"][action_index]["execution"]["proposal"]["review"]["policy"]["digest"] =
        json!(format!("sha256:{}", "f".repeat(64)));
    let changed_policy =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    let changed_action = changed_policy
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    assert_ne!(
        action.definition_revision,
        changed_action.definition_revision
    );
    let same_schema = compile_schema(&changed_policy, changed_action)
        .unwrap()
        .unwrap();
    assert_eq!(schema.revision, same_schema.revision);
    assert_eq!(schema.digest, same_schema.digest);
    assert_eq!(schema.bytes, same_schema.bytes);
    let mut changed_disclosure = value.clone();
    let record = &mut changed_disclosure["recordTypes"]["facility"];
    let address = record["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|field| field["id"] == "address-line")
        .unwrap();
    address["classification"] = json!("restricted");
    let changed_disclosure =
        compile(&parse_project_json(&serde_json::to_vec(&changed_disclosure).unwrap()).unwrap())
            .unwrap();
    let changed_action = changed_disclosure
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    let changed_schema = compile_schema(&changed_disclosure, changed_action)
        .unwrap()
        .unwrap();
    assert_ne!(schema.revision, changed_schema.revision);
    assert_ne!(schema.digest, changed_schema.digest);
    assert_eq!(
        changed_schema.schema["x-registry-review-context"]["classifications"]["currentAddressLine"],
        "restricted"
    );
    value["valueTypes"]["city"]["maximumLength"] = json!(121);
    let changed_type =
        compile(&parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap()).unwrap();
    let changed_action = changed_type
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    assert_ne!(
        schema.revision,
        compile_schema(&changed_type, changed_action)
            .unwrap()
            .unwrap()
            .revision
    );
}

/// The schema publishes one classification for a `record` field: the higher of
/// the Record field's and that of the reference input that reaches it. Its
/// revision follows that published value alone.
#[test]
fn review_context_revision_follows_the_published_classification() {
    use registry_breg::compiler::review_context::compile_schema;
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    let published = |input: &str, name: &str| {
        let mut source: serde_json::Value = project_source();
        let set = |fields: &mut serde_json::Value, id: &str, class: &str| {
            let field = fields
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|field| field["id"] == id)
                .unwrap();
            field["classification"] = json!(class);
        };
        let action = &mut source["actions"]["correct-address"];
        set(&mut action["inputs"], "facility", input);
        action["execution"]["proposal"]["reviewContext"]["fields"]["currentName"] =
            json!({"type":"record","input":"facility","field":"name"});
        let fields = &mut source["recordTypes"]["facility"]["fields"];
        set(fields, "name", name);
        // What the Action writes may be no less classified than its inputs.
        for written in ["address-line", "city", "postal-code"] {
            set(fields, written, "restricted");
        }
        let registry =
            compile(&parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap()).unwrap();
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == "correct-address")
            .unwrap();
        let schema = compile_schema(&registry, action).unwrap().unwrap();
        (
            schema.schema["x-registry-review-context"]["classifications"]["currentName"].clone(),
            schema.revision,
        )
    };
    let (class, masked) = published("restricted", "internal");
    assert_eq!(class, "restricted");
    assert_eq!(
        published("restricted", "restricted"),
        (json!("restricted"), masked.clone()),
        "internal to restricted under a restricted reference input"
    );
    assert_eq!(
        published("restricted", "public"),
        (json!("restricted"), masked),
        "restricted to public under a restricted reference input"
    );
    let (class, lower) = published("internal", "internal");
    assert_eq!(class, "internal");
    let (class, raised) = published("internal", "restricted");
    assert_eq!(class, "restricted");
    assert_ne!(lower, raised, "the published classification moved");
}

#[test]
fn review_context_document_schema_binds_slot_meaning_and_closed_retained_values() {
    use registry_breg::{compiler::review_context::compile_schema, contract::parse_project_json};
    use serde_json::{json, Value};
    let mut source = project_source();
    let index = "correct-address";
    source["actions"][index]["execution"]["proposal"]["reviewContext"]["fields"]["document"] =
        json!({"type":"document","slot":"supporting-document"});
    let schema_for = |source: &Value| {
        let registry =
            compile(&parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap()).unwrap();
        compile_schema(
            &registry,
            registry
                .actions()
                .actions
                .iter()
                .find(|action| action.id == "correct-address")
                .unwrap(),
        )
        .unwrap()
        .unwrap()
    };
    let baseline = schema_for(&source);
    let schema = &baseline.schema["properties"]["document"];
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(schema)
        .unwrap();
    assert!(
        validator.is_valid(&Value::Null),
        "absent optional frozen slot"
    );
    let value = json!({"type":"document","slotId":"supporting-document","sha256":"a".repeat(64),
        "contentType":"text/plain","byteSize":2_000_000,
        "download":{"method":"GET","operation":"get-review-context","accessProfile":"reviewer_one",
            "path":format!("/v1/proposals/00000000-0000-4000-8000-000000000001/attachments/supporting-document?submissionVersion=1&reviewContextField=document&effectDigest=sha256%3A{}&contextSchemaDigest=sha256%3A{}", "b".repeat(64), "c".repeat(64))}});
    assert!(
        validator.is_valid(&value),
        "retained content need not match today's upload policy"
    );
    for (pointer, invalid) in [
        ("/slotId", json!("other")),
        ("/sha256", json!("A".repeat(64))),
        ("/byteSize", json!(0)),
        ("/byteSize", json!(16 * 1024 * 1024 + 1)),
        ("/contentType", json!("text/plain; charset=utf-8")),
        ("/download/operation", json!("get")),
        ("/download/path", json!("https://other.example/file")),
    ] {
        let mut invalid_value = value.clone();
        *invalid_value.pointer_mut(pointer).unwrap() = invalid;
        assert!(
            !validator.is_valid(&invalid_value),
            "{pointer}: {invalid_value}"
        );
    }
    for pointer in ["", "/download"] {
        let mut invalid = value.clone();
        invalid
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(true));
        assert!(!validator.is_valid(&invalid));
    }
    for (key, changed) in [
        ("classification", json!("internal")),
        ("maximumBytes", json!(512)),
        ("contentTypes", json!(["text/plain"])),
        ("required", json!(true)),
    ] {
        let mut changed_source = source.clone();
        changed_source["actions"][index]["execution"]["proposal"]["attachments"][0][key] = changed;
        let changed = schema_for(&changed_source);
        assert_ne!(baseline.revision, changed.revision, "{key}");
        assert_ne!(baseline.digest, changed.digest, "{key}");
    }
    let mut remapped = source.clone();
    let mut second = remapped["actions"][index]["execution"]["proposal"]["attachments"][0].clone();
    second["id"] = json!("alternate");
    remapped["actions"][index]["execution"]["proposal"]["attachments"]
        .as_array_mut()
        .unwrap()
        .push(second);
    remapped["actions"][index]["execution"]["proposal"]["reviewContext"]["fields"]["document"]
        ["slot"] = json!("alternate");
    assert_ne!(baseline.digest, schema_for(&remapped).digest);
    let mut pinned = source.clone();
    pinned["actions"][index]["execution"]["proposal"]["review"]["policy"]["version"] = json!("1");
    pinned["actions"][index]["execution"]["proposal"]["review"]["policy"]["digest"] =
        json!(format!("sha256:{}", "d".repeat(64)));
    assert_eq!(baseline.bytes, schema_for(&pinned).bytes);
    source["actions"][index]["execution"]["proposal"]["reviewContext"]["fields"]["document"]
        ["slot"] = json!("unknown");
    assert!(
        compile(&parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap())
            .unwrap_err()
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.proposal.context-mapping-invalid")
    );
    source["actions"][index]["execution"]["proposal"]["reviewContext"]["fields"]["document"]
        ["extra"] = json!(true);
    assert!(parse_project_json(&serde_json::to_vec(&source).unwrap()).is_err());
}
#[test]
fn immediate_mode_cannot_bypass_target_proposal_policy() {
    let mut project = parse_project_yaml(PROJECT).unwrap();
    project
        .actions
        .iter_mut()
        .find(|action| action.id == "deactivate-facility")
        .unwrap()
        .execution = registry_breg::contract::ActionExecutionSource::Immediate {
        concurrency: Default::default(),
    };
    for profile in &mut project.access_profiles {
        profile
            .permissions
            .proposals
            .retain(|grant| grant.action != "deactivate-facility");
        for grant in &mut profile.permissions.actions {
            if grant.action == "deactivate-facility" {
                grant.operations = [registry_breg::contract::Operation::Invoke].into();
            }
        }
    }
    let failure = compile(&project).expect_err("immediate policy bypass refuses");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.action.effect-controlled-target"));
}
#[test]
fn presentation_and_unrelated_record_changes_preserve_action_revision() {
    let source = std::str::from_utf8(PROJECT).unwrap();
    let before = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let changed = source
        .replace("label: Register facility", "label: Add facility")
        .replace("maximumLength: 254", "maximumLength: 253");
    let after = compile(&parse_project_yaml(changed.as_bytes()).unwrap()).unwrap();
    for action in &before.actions().actions {
        let successor = after
            .actions()
            .actions
            .iter()
            .find(|other| other.id == action.id)
            .unwrap();
        assert_eq!(action.definition_revision, successor.definition_revision);
    }
}
#[test]
fn local_type_and_function_changes_change_dependent_revision() {
    let source = std::str::from_utf8(PROJECT).unwrap();
    let before = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let changed = source.replace("maximumLength: 240", "maximumLength: 239");
    let after = compile(&parse_project_yaml(changed.as_bytes()).unwrap()).unwrap();
    let revision = |model: &registry_breg::model::CompiledRegistry| {
        model
            .actions()
            .actions
            .iter()
            .find(|action| action.id == "correct-address")
            .unwrap()
            .definition_revision
            .clone()
    };
    assert_ne!(revision(&before), revision(&after));
    let project = parse_project_yaml(PROJECT).unwrap();
    let changed = compile_project_with_assets(
        &project,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "plans/correct-address.rhai".into(),
            bytes: [FUNCTION, b"\n// reviewed source change\n"].concat(),
        }],
        CompileProfile::Authoring,
    )
    .unwrap();
    assert_ne!(revision(&before), revision(&changed));
}

#[test]
fn exact_permission_changes_do_not_change_the_action_behavior_revision() {
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    let before = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let mut source: serde_json::Value = project_source();
    for (id, profile) in source["accessProfiles"].as_object_mut().unwrap() {
        if id == "facility-registrar" {
            profile["requiredScopes"] = json!(["registry:facility:register:v2"]);
            profile["permissions"]["actions"][0]["results"] = json!(["facility"]);
        }
        if id == "facility-correction-author" {
            profile["requiredScopes"] = json!(["registry:facility:correction:submit:v2"]);
        }
    }
    let after =
        compile(&parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap()).unwrap();
    for action in &before.actions().actions {
        let successor = after
            .actions()
            .actions
            .iter()
            .find(|other| other.id == action.id)
            .unwrap();
        assert_eq!(action.definition_revision, successor.definition_revision);
        if action.id == "register-facility" || action.id == "correct-address" {
            assert_ne!(
                registry_breg::artifacts::inspect_action(action)["migrationReviewRevision"],
                registry_breg::artifacts::inspect_action(successor)["migrationReviewRevision"],
                "inspection exposes the same permission-sensitive identity migration review compares"
            );
            assert_ne!(
                action.permissions, successor.permissions,
                "current admission retains exact changed grants"
            );
        }
    }
}

#[test]
fn untouched_target_schema_is_part_of_a_patch_snapshot_revision() {
    use registry_breg::contract::parse_project_json;
    use serde_json::json;
    let before = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let mut source: serde_json::Value = project_source();
    let facility = &mut source["recordTypes"]["facility"];
    facility["fields"].as_array_mut().unwrap().push(json!({"id":"retained-note","type":"string","maximumLength":50,"classification":"internal"}));
    let after =
        compile(&parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap()).unwrap();
    for id in ["correct-address", "deactivate-facility"] {
        let revision = |model: &registry_breg::CompiledRegistry| {
            model
                .actions()
                .actions
                .iter()
                .find(|action| action.id == id)
                .unwrap()
                .definition_revision
                .clone()
        };
        assert_ne!(
            revision(&before),
            revision(&after),
            "whole stored rows participate in Patch preparation and packet bounds"
        );
        let inspection = |model: &registry_breg::CompiledRegistry| {
            registry_breg::artifacts::inspect_action(
                model
                    .actions()
                    .actions
                    .iter()
                    .find(|action| action.id == id)
                    .unwrap(),
            )["migrationReviewRevision"]
                .clone()
        };
        assert!(inspection(&before)
            .as_str()
            .is_some_and(|value| value.starts_with("sha256:")));
        assert_eq!(inspection(&before), inspection(&after));
    }
    #[cfg(feature = "runtime")]
    {
        let changes = compiled_registry_change_set(&before, &after, "sha256:before");
        assert!(
            changes
                .changes
                .iter()
                .all(|change| change.code != CompiledRegistryChangeCode::ActionChanged),
            "an unrelated optional field must not require Action migration review: {:?}",
            changes.changes
        );
        registry_breg::package::change_set_to_applicable_migration_plan(&changes)
            .expect("an unrelated optional field can be migrated without review");
    }
}
#[test]
fn local_types_cannot_be_overridden_at_use_sites() {
    let source = std::str::from_utf8(PROJECT).unwrap().replace(
        "        typeRef: postal-code\n        required:",
        "        typeRef: postal-code\n        maximumLength: 8\n        required:",
    );
    assert!(parse_project_yaml(source.as_bytes()).is_err());
}
#[test]
fn retired_project_shapes_are_not_read() {
    let minimal = std::str::from_utf8(MINIMAL).unwrap();
    let current_header = format!(
        "apiVersion: {}",
        registry_breg::compiler::AUTHORING_API_VERSION
    );
    for version in ["v1alpha1", "v2alpha1"] {
        let retired_header =
            format!("apiVersion: id.registrystack.org/formats/breg/project/{version}");
        let source = minimal.replacen(&current_header, &retired_header, 1);
        assert_ne!(
            source, minimal,
            "the current project header must be replaced"
        );
        assert!(parse_project_yaml(source.as_bytes()).is_err(), "{version}");
    }
    let source = minimal.replacen("recordTypes:", "entities:", 1);
    assert_ne!(
        source, minimal,
        "the current record types key must be replaced"
    );
    assert!(parse_project_yaml(source.as_bytes()).is_err());
}

#[test]
fn retired_request_authority_keys_are_rejected_in_record_and_module_profiles() {
    use registry_breg::contract::{parse_module_json, parse_project_json};
    use serde_json::json;
    for (key, retired) in [
        ("submitterTargets", json!(["facility"])),
        (
            "requestPresence",
            json!([{"requestType":"legacy","rowBoundaries":"unrestricted"}]),
        ),
        (
            "applyTargets",
            json!([{"entity":"facility","rowBoundaries":"unrestricted"}]),
        ),
        ("requestVisibility", json!("owner")),
        ("readableRequestFields", json!(["reason"])),
    ] {
        let mut project: serde_json::Value = project_source();
        project["accessProfiles"]["operator-editor"]["permissions"]["records"][0][key] =
            retired.clone();
        assert!(
            parse_project_json(&serde_json::to_vec(&project).unwrap()).is_err(),
            "retired record permission {key}"
        );
        let mut module = json!({"apiVersion":"id.registrystack.org/formats/breg/module/v1","kind":"BRegModule","id":"records","version":"1","recordTypes":{"record": {"primaryDataset":"records","route":"records","mutationMode":"mutable","fields":[{"id":"name","type":"string","maximumLength":32,"classification":"internal"}],"accessProfiles":{"reader": {"principalClaim":"sub","requiredScopes":"unrestricted","operations":["get"],"readableFields":["name"],"rowBoundaries":"unrestricted"}}}}});
        module["recordTypes"]["record"]["accessProfiles"]["reader"][key] = retired;
        assert!(
            parse_module_json(&serde_json::to_vec(&module).unwrap()).is_err(),
            "retired module profile {key}"
        );
    }
}

#[cfg(feature = "schema")]
#[test]
fn canonical_projects_match_generated_authoring_schema() {
    let documents = registry_breg::schema::documents().unwrap();
    let schema: serde_json::Value =
        serde_json::from_str(&documents[registry_breg::schema::REGISTRY_PROJECT_SCHEMA_FILE])
            .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .expect("authoring schema compiles");
    for source in [MINIMAL, PROJECT] {
        let decoded = registry_platform_yaml::Reader::new("registry.yaml")
            .decode::<serde_json::Value>(
                source,
                &registry_platform_yaml::Expect::one(&registry_breg::contract::PROJECT_FORMAT),
            )
            .unwrap();
        if let Err(errors) = validator.validate(&decoded.value) {
            panic!(
                "canonical project schema errors: {:?}",
                errors.map(|error| error.to_string()).collect::<Vec<_>>()
            );
        };
    }
}

#[test]
fn local_type_resolution_preserves_field_addressed_diagnostics() {
    let source = std::str::from_utf8(PROJECT).unwrap().replace(
        "        typeRef: postal-code\n        required: true",
        "        typeRef: postal-code\n        required: 'true'",
    );
    let report =
        registry_breg::contract::read_project_yaml("registry.yaml", source.as_bytes()).unwrap_err();
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.path.ends_with("/required"))
        .expect("required field diagnostic");
    assert!(diagnostic
        .source
        .as_ref()
        .and_then(|source| source.line)
        .is_some());
}

fn ordered_effect(
    id: &str,
    dependencies: &[&str],
    operation: registry_breg::contract::Operation,
) -> registry_breg::model::CompiledPlanEffect {
    registry_breg::model::CompiledPlanEffect {
        id: id.into(),
        target: registry_breg::model::CompiledPlanTarget {
            entity_id: "record".into(),
            binding: registry_breg::model::CompiledPlanTargetBinding::Create,
        },
        operation,
        mutations: Vec::new(),
        depends_on: dependencies.iter().map(|id| (*id).into()).collect(),
    }
}
#[test]
fn ordered_plan_validator_preserves_authored_order() {
    use registry_breg::contract::Operation::Create;
    let effects = vec![
        ordered_effect("z", &[], Create),
        ordered_effect("a", &["z"], Create),
    ];
    let validated = registry_breg::plan::order_plan_effects(effects.clone()).unwrap();
    assert_eq!(validated, effects);
}
#[test]
fn ordered_plan_validator_refuses_forward_unknown_cycle_and_noncreate_refs() {
    use registry_breg::contract::Operation::{Create, Patch};
    let cases = vec![
        vec![
            ordered_effect("a", &["z"], Create),
            ordered_effect("z", &[], Create),
        ],
        vec![ordered_effect("a", &["missing"], Create)],
        vec![
            ordered_effect("a", &["z"], Create),
            ordered_effect("z", &["a"], Create),
        ],
        vec![
            ordered_effect("a", &[], Patch),
            ordered_effect("z", &["a"], Create),
        ],
        vec![
            ordered_effect("a", &[], Create),
            ordered_effect("a", &[], Create),
        ],
    ];
    for effects in cases {
        assert!(registry_breg::plan::order_plan_effects(effects).is_err());
    }
}

#[test]
fn authored_action_input_display_survives_source_and_compilation() {
    let mut project = parse_project_yaml(PROJECT).unwrap();
    let input = &mut project.actions[0].inputs[0];
    input.label = Some("Facility identifier".into());
    input.description = Some("The institution's stable facility code.".into());
    let model = compile(&project).unwrap();
    let input = &model
        .actions()
        .actions
        .iter()
        .find(|action| action.id == project.actions[0].id)
        .unwrap()
        .inputs[0];
    assert_eq!(input.display.label.as_deref(), Some("Facility identifier"));
    assert_eq!(
        input.display.description.as_deref(),
        Some("The institution's stable facility code.")
    );
}

#[cfg(feature = "runtime")]
#[test]
fn input_and_refusal_labels_are_presentation_not_frozen_meaning() {
    use serde_json::json;
    let mut value: serde_json::Value = project_source();
    // Keep the planner's returned code declared while independently changing
    // presentation and the operational identity of another declared refusal.
    value["actions"]["correct-address"]["plan"]["refusals"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "code":"invalid-address", "label":"Old label" }));
    let source =
        registry_breg::contract::parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    let before = compile(&source).unwrap();
    value["actions"]["register-facility"]["inputs"][0]["label"] = json!("A clearer label");
    value["actions"]["register-facility"]["inputs"][0]["description"] = json!("Presentation only");
    value["actions"]["correct-address"]["plan"]["refusals"][1]["label"] =
        json!("Use a distinct address");
    let project =
        registry_breg::contract::parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    let after = compile(&project).unwrap();
    for action in &before.actions().actions {
        let successor = after
            .actions()
            .actions
            .iter()
            .find(|entry| entry.id == action.id)
            .unwrap();
        assert_eq!(action.definition_revision, successor.definition_revision);
    }
    assert_ne!(before.revision(), after.revision());
    assert!(
        compiled_registry_change_set(&before, &after, "sha256:before")
            .changes
            .iter()
            .all(|change| change.code != CompiledRegistryChangeCode::ActionChanged),
        "input display and refusal labels are retained presentation, not Action authority"
    );

    let mut changed_refusal_source = value.clone();
    changed_refusal_source["actions"]["correct-address"]["plan"]["refusals"][1]["code"] =
        json!("invalid-location");
    let changed_refusal = registry_breg::contract::parse_project_json(
        &serde_json::to_vec(&changed_refusal_source).unwrap(),
    )
    .unwrap();
    let changed_refusal = compile(&changed_refusal).unwrap();
    assert!(
        compiled_registry_change_set(&after, &changed_refusal, "sha256:before")
            .changes
            .iter()
            .any(|change| change.code == CompiledRegistryChangeCode::ActionChanged),
        "an Action refusal code change remains operational"
    );

    let facility = &mut value["recordTypes"]["facility"];
    facility["fields"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|field| field["id"] == "facility-code")
        .unwrap()["required"] = json!(false);
    value["actions"]["register-facility"]["inputs"][0]["required"] = json!(false);
    let changed_input =
        registry_breg::contract::parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    let changed_input = compile(&changed_input).unwrap();
    assert!(
        compiled_registry_change_set(&after, &changed_input, "sha256:before")
            .changes
            .iter()
            .any(|change| change.code == CompiledRegistryChangeCode::ActionChanged),
        "an Action input requiredness change remains operational"
    );
}

#[cfg(feature = "runtime")]
#[test]
fn access_profile_display_is_not_an_authority_change() {
    use serde_json::json;
    let source = project_source();
    let project =
        registry_breg::contract::parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let baseline = compile(&project).unwrap();

    let mut presented_source = source.clone();
    presented_source["accessProfiles"]["facility-reader"]["label"] = json!("Facility reader");
    presented_source["accessProfiles"]["facility-reader"]["description"] =
        json!("Presentation only");
    let project = registry_breg::contract::parse_project_json(
        &serde_json::to_vec(&presented_source).unwrap(),
    )
    .unwrap();
    let presented = compile(&project).unwrap();
    assert_ne!(baseline.revision(), presented.revision());
    assert!(
        compiled_registry_change_set(&baseline, &presented, "sha256:before")
            .changes
            .iter()
            .all(|change| change.code != CompiledRegistryChangeCode::AccessProfileChanged),
        "profile display is retained without changing authority"
    );

    presented_source["accessProfiles"]["facility-reader"]["requiredScopes"] =
        json!(["registry:facility:read", "registry:facility:review"]);
    let project = registry_breg::contract::parse_project_json(
        &serde_json::to_vec(&presented_source).unwrap(),
    )
    .unwrap();
    let changed_grant = compile(&project).unwrap();
    assert!(
        compiled_registry_change_set(&presented, &changed_grant, "sha256:before")
            .changes
            .iter()
            .any(|change| change.code == CompiledRegistryChangeCode::AccessProfileChanged),
        "verified-scope authority changes remain reported"
    );
}

#[test]
fn named_review_authority_status_is_a_service_only_target_free_interface() {
    use serde_json::json;
    let source = parse_project_yaml(PROJECT).unwrap();
    let model = compile(&source).unwrap();
    let action = model
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        panic!("proposal")
    };
    let grant = proposal
        .permissions
        .iter()
        .find(|grant| grant.profile_id == "casework-review-status")
        .unwrap();
    assert_eq!(grant.review_authority.as_deref(), Some("casework"));
    assert!(grant.targets.is_empty());
    for (field, value) in [
        ("reviewAuthority", json!("other")),
        ("operations", json!(["get-review-context"])),
        ("writableInputs", json!(["city"])),
        ("readableReviewProgress", json!(true)),
    ] {
        let mut value_source: serde_json::Value = project_source();
        let profile = &mut value_source["accessProfiles"]["casework-review-status"];
        profile["permissions"]["proposals"][0][field] = value;
        let project = registry_breg::contract::parse_project_json(
            &serde_json::to_vec(&value_source).unwrap(),
        )
        .unwrap();
        let error = compile(&project).unwrap_err();
        if matches!(field, "writableInputs" | "readableReviewProgress") {
            assert!(format!("{error:?}").contains("breg.proposal.review-status-authority-invalid"));
        }
    }
}

#[test]
fn applicant_review_progress_is_explicit_caller_owned_status_authority() {
    use registry_breg::contract::parse_project_json;
    use serde_json::{json, Value};

    let before = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let mut source = project_source();
    let author = &mut source["accessProfiles"]["facility-correction-author"];
    author["permissions"]["proposals"][0]["readableReviewProgress"] = json!(true);
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let compiled = compile(&project).unwrap();
    let action = compiled
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        panic!("proposal")
    };
    let permission = proposal
        .permissions
        .iter()
        .find(|permission| permission.profile_id == "facility-correction-author")
        .unwrap();
    assert!(permission.readable_review_progress);
    assert_eq!(
        serde_json::to_value(permission).unwrap()["readableReviewProgress"],
        true
    );
    let original = before
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    assert_eq!(original.definition_revision, action.definition_revision);

    for (field, value) in [("party", Value::Null), ("operations", json!(["get"]))] {
        let mut invalid = source.clone();
        let grant = &mut &mut invalid["accessProfiles"]["facility-correction-author"]
            ["permissions"]["proposals"][0];
        if value.is_null() {
            grant.as_object_mut().unwrap().remove(field);
        } else {
            grant[field] = value;
        }
        let invalid = parse_project_json(&serde_json::to_vec(&invalid).unwrap()).unwrap();
        let failure = compile(&invalid).expect_err("meaningless progress grant must fail");
        assert!(failure.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "breg.proposal.review-progress-grant-invalid"
        }));
    }

    let mut no_review = source;
    no_review["actions"]["correct-address"]["execution"]["proposal"]["review"] =
        json!({"type":"none"});
    let no_review = parse_project_json(&serde_json::to_vec(&no_review).unwrap()).unwrap();
    let failure = compile(&no_review).expect_err("progress requires external review");
    assert!(failure
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "breg.proposal.review-progress-grant-invalid"));
}

#[test]
fn omitted_proposal_application_uses_the_bounded_builtin_executor() {
    use serde_json::json;
    let mut value: serde_json::Value = project_source();
    value["actions"]["deactivate-facility"]["execution"]["proposal"]
        .as_object_mut()
        .unwrap()
        .remove("application");
    let source =
        registry_breg::contract::parse_project_json(&serde_json::to_vec(&value).unwrap()).unwrap();
    let model = compile(&source).unwrap();
    for action in model
        .actions()
        .actions
        .iter()
        .filter(|action| action.id != "register-facility")
    {
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            panic!("proposal")
        };
        assert!(matches!(
            proposal.application,
            registry_breg::model::CompiledProposalApplication::Automatic {
                maximum_attempts: 3
            }
        ));
        let grant = proposal.system_apply_grant.as_ref().unwrap();
        assert_eq!(grant.action_revision, action.definition_revision);
        assert!(!grant.targets.is_empty());
    }
    assert_eq!(
        json!(registry_breg::contract::ProposalApplicationSource::default()),
        json!({"mode":"automatic","maximumAttempts":3})
    );
}

#[test]
fn public_action_export_comes_from_the_compiled_owner_contract() {
    let model = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let artifact = model
        .artifacts()
        .get("generated/action-contracts.json")
        .unwrap();
    let exported: serde_json::Value = serde_json::from_slice(&artifact.bytes).unwrap();
    assert_eq!(
        exported["apiVersion"],
        registry_breg::artifacts::ACTION_CONTRACTS_API_VERSION
    );
    assert_eq!(
        exported["kind"],
        registry_breg::artifacts::ACTION_CONTRACTS_KIND
    );
    let format_schema: serde_json::Value = serde_json::from_slice(
        &model
            .artifacts()
            .get("generated/action-contracts.schema.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&format_schema)
        .unwrap();
    if let Err(errors) = validator.validate(&exported) {
        panic!(
            "action export does not satisfy its schema: {:?}",
            errors.map(|error| error.to_string()).collect::<Vec<_>>()
        );
    }
    let reviewed_index = exported["actions"]
        .as_array()
        .unwrap()
        .iter()
        .position(|action| action["review"]["type"] == "required")
        .unwrap();
    for selection in [
        serde_json::json!({"id":"policy"}),
        serde_json::json!({"id":"policy","version":"1","digest":format!("sha256:{}", "a".repeat(64))}),
        serde_json::json!({"id":"policy","version":"1"}),
        serde_json::json!({"id":"policy","digest":format!("sha256:{}", "a".repeat(64))}),
        serde_json::json!({"id":"policy","version":null,"digest":null}),
    ] {
        let protocol_accepts =
            serde_json::from_value::<registry_review_protocol::PolicySelection>(selection.clone())
                .is_ok_and(|selection| selection.check().is_ok());
        let mut variant = exported.clone();
        variant["actions"][reviewed_index]["review"]["policy"] = selection.clone();
        assert_eq!(
            validator.is_valid(&variant),
            protocol_accepts,
            "selection schema differs from shared protocol: {selection}"
        );
    }
    let mut unversioned = exported.clone();
    unversioned.as_object_mut().unwrap().remove("apiVersion");
    assert!(!validator.is_valid(&unversioned));
    let mut unknown = exported.clone();
    unknown["actions"][0]["handler"] = serde_json::json!({"source":"private-code"});
    assert!(!validator.is_valid(&unknown));
    let openapi: serde_json::Value = serde_json::from_slice(
        &model
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let actions = exported["actions"].as_array().unwrap();
    assert_eq!(actions.len(), model.actions().actions.len());
    for action in &model.actions().actions {
        let entry = actions
            .iter()
            .find(|entry| entry["id"] == action.id)
            .unwrap();
        assert_eq!(entry["revision"], action.definition_revision);
        assert_eq!(
            entry["input"],
            openapi["components"]["schemas"][format!("action-{}-invoke-input", action.id)]
        );
        assert_eq!(
            entry["output"],
            openapi["components"]["schemas"][format!("action-{}-invoke-response", action.id)]
        );
        assert!(entry.get("systemApplyProfile").is_none());
        let keys = entry
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        assert!(keys.is_subset(
            &[
                "id",
                "revision",
                "display",
                "mode",
                "input",
                "output",
                "review",
                "application",
                "declaredRefusal"
            ]
            .into_iter()
            .collect()
        ));
        assert!(!entry.to_string().contains("correct-address.rhai"));
    }
    let correction = actions
        .iter()
        .find(|entry| entry["id"] == "correct-address")
        .unwrap();
    assert_eq!(correction["mode"], "proposal");
    assert!(correction.get("review").is_some());
    assert!(correction.get("application").is_some());
    assert!(
        correction.get("declaredRefusal").is_none(),
        "draft creation does not evaluate the Proposal plan"
    );
}

#[test]
fn review_policy_omits_both_pins_or_requires_one_complete_exact_binding() {
    use registry_breg::contract::parse_project_json;
    use registry_review_protocol::{ContentDigest, PolicyBinding};
    use serde_json::json;
    let mut source = project_source();
    let action = "correct-address";
    let exact = PolicyBinding {
        id: "facility-address-review".into(),
        version: "1".into(),
        digest: ContentDigest::for_bytes(b"independently accepted policy"),
    };
    for selection in [json!({"id": exact.id}), json!(exact)] {
        source["actions"][action]["execution"]["proposal"]["review"]["policy"] = selection.clone();
        let registry =
            compile(&parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap()).unwrap();
        let action = registry
            .actions()
            .actions
            .iter()
            .find(|action| action.id == "correct-address")
            .unwrap();
        let CompiledActionExecution::Proposal { proposal } = &action.execution else {
            panic!("Proposal")
        };
        let CompiledProposalReview::Required { policy, .. } = &proposal.review else {
            panic!("Review")
        };
        assert!(policy.matches(&exact));
        assert_eq!(serde_json::to_value(policy).unwrap(), selection);
        assert!(!policy.matches(&PolicyBinding {
            id: "another-policy".into(),
            ..exact.clone()
        }));
    }
    for invalid in [
        json!({"id": exact.id, "version": exact.version}),
        json!({"id": exact.id, "digest": exact.digest}),
        json!({"id": exact.id, "version": null, "digest": null}),
    ] {
        source["actions"][action]["execution"]["proposal"]["review"]["policy"] = invalid;
        let result = parse_project_json(&serde_json::to_vec(&source).unwrap());
        assert!(result.is_err() || compile(&result.unwrap()).is_err());
    }
}

#[test]
fn proposal_start_route_uses_the_same_operation_id_as_metadata_and_openapi() {
    let model = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let routes = &model.actions().routes;
    assert!(routes
        .iter()
        .any(|route| route.id == "actions.correct-address.start"));
    assert!(routes
        .iter()
        .any(|route| route.id == "actions.register-facility.invoke"));
    assert!(!routes
        .iter()
        .any(|route| route.id == "actions.correct-address.invoke"));
}

#[test]
fn review_context_meaning_binds_resolved_record_type_and_source_without_global_pin() {
    use registry_breg::compiler::review_context::{compile_schema, compile_schema_from_parts};
    use registry_breg::contract::FieldTypeSource;
    let registry = compile(&parse_project_yaml(PROJECT).unwrap()).unwrap();
    let action = registry
        .actions()
        .actions
        .iter()
        .find(|action| action.id == "correct-address")
        .unwrap();
    let original = compile_schema(&registry, action).unwrap().unwrap();
    let mut records = registry.entities().clone();
    let mut alternative = records["facility"].clone();
    alternative.id = "other-facility".into();
    records.insert(alternative.id.clone(), alternative);
    // Adding an unrelated Record type does not change the interface.
    assert_eq!(
        compile_schema_from_parts(registry.registry_id(), &records, action)
            .unwrap()
            .unwrap()
            .revision,
        original.revision
    );
    let mut rebound = action.clone();
    let input = rebound
        .inputs
        .iter_mut()
        .find(|input| input.id == "facility")
        .unwrap();
    let FieldTypeSource::Reference { target, .. } = &mut input.field_type else {
        panic!("reference input")
    };
    *target = "other-facility".into();
    let changed = compile_schema_from_parts(registry.registry_id(), &records, &rebound)
        .unwrap()
        .unwrap();
    assert_eq!(
        changed.schema["properties"], original.schema["properties"],
        "same JSON shape can describe a different Record source"
    );
    assert_ne!(changed.revision, original.revision);
    let mut new_source = action.clone();
    let registry_breg::model::CompiledActionExecution::Proposal { proposal } =
        &mut new_source.execution
    else {
        panic!("proposal")
    };
    let registry_breg::model::CompiledProposalReview::Required { source, .. } =
        &mut proposal.review
    else {
        panic!("review")
    };
    *source = "other-source".into();
    let changed = compile_schema_from_parts(registry.registry_id(), &records, &new_source)
        .unwrap()
        .unwrap();
    assert_ne!(changed.revision, original.revision);
    assert_eq!(
        changed.schema["x-registry-review-context"]["sourceNamespace"],
        "other-source"
    );
}

#[test]
fn frozen_change_projection_requires_explicit_unique_existing_fields() {
    for fields in [
        serde_json::json!([]),
        serde_json::json!(["missing"]),
        serde_json::json!(["city", "city"]),
    ] {
        let mut source = project_source();
        let action = &mut source["actions"]["correct-address"];
        action["execution"]["proposal"]["reviewContext"]["fields"]["changes"]["fields"] = fields;
        let project =
            registry_breg::contract::parse_project_json(&serde_json::to_vec(&source).unwrap())
                .unwrap();
        assert!(compile(&project).is_err());
    }
    let mut source = project_source();
    let action = &mut source["actions"]["correct-address"];
    action["execution"]["proposal"]["reviewContext"]["fields"]["changes"]["input"] =
        serde_json::json!("city");
    assert!(
        registry_breg::contract::parse_project_json(&serde_json::to_vec(&source).unwrap()).is_err(),
        "one context field has one source"
    );
}

#[test]
fn retired_authoring_keys_point_to_governed_replacements() {
    use registry_breg::contract::{read_module_yaml, read_project_yaml};
    use serde_json::json;

    let retired = json!({
        "changeControl": {"requiredFor": ["patch"]},
        "changeRequest": {},
        "accessProfiles": {"reader": {"requestVisibility": "owner", "readableRequestFields": ["reason"]}}
    });
    let actions = json!({"update-reason": {
        "commitGuards": {"targets": [{"equalsInput": "reason"}]},
        "plan": {"type": "fixed", "effects": [{"set": {"reason": {"fromField": "reason"}}}]}
    }});
    let mut project = project_source();
    project["recordTypes"]["directory-entry"] = retired.clone();
    project["actions"] = actions.clone();
    let report =
        read_project_yaml("registry.json", &serde_json::to_vec(&project).unwrap()).unwrap_err();
    for (path, replacement) in [
        (
            "/recordTypes/directory-entry/changeControl",
            "mutationPolicy",
        ),
        (
            "/recordTypes/directory-entry/changeRequest",
            "execution.proposal",
        ),
        (
            "/recordTypes/directory-entry/accessProfiles/reader/requestVisibility",
            "party: owner",
        ),
        (
            "/recordTypes/directory-entry/accessProfiles/reader/readableRequestFields",
            "readableInputs",
        ),
        (
            "/actions/update-reason/commitGuards/targets/0/equalsInput",
            "when: {field: <field>, equals: {input: <input>}}",
        ),
        (
            "/actions/update-reason/plan/effects/0/set/reason/fromField",
            "fromInput",
        ),
    ] {
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|d| d.path == path)
            .unwrap();
        assert_eq!(diagnostic.code, "config.removed-key");
        assert!(
            diagnostic.suggested_action.contains(replacement),
            "{}",
            report.render_human()
        );
    }
    let module = json!({"apiVersion": "id.registrystack.org/formats/breg/module/v1",
        "kind": "BRegModule", "recordTypes": {"record": retired.clone()}, "extendRecordTypes": {"record": retired}, "actions": actions});
    let report =
        read_module_yaml("module.json", &serde_json::to_vec(&module).unwrap()).unwrap_err();
    // The module is a fragment, so the reader also names the members it lacks.
    assert!(
        report
            .diagnostics()
            .iter()
            .all(|d| ["config.removed-key", "config.missing-key"].contains(&d.code.as_str())),
        "{}",
        report.render_human()
    );
    assert!(report
        .diagnostics()
        .iter()
        .any(|d| d.path == "/extendRecordTypes/record/changeControl"
            && d.suggested_action.contains("mutationPolicy")));
}

#[test]
fn retired_request_hook_points_to_proposal_observers() {
    use registry_breg::contract::read_project_yaml;
    use serde_json::json;
    let mut project = project_source();
    project["recordTypes"]["directory-entry"]["hooks"] = json!([{
        "id": "observe-lifecycle", "phase": "after", "trigger": "request-lifecycle", "projection": []
    }]);
    let report =
        read_project_yaml("registry.json", &serde_json::to_vec(&project).unwrap()).unwrap_err();
    let diagnostic = report
        .diagnostics()
        .iter()
        .find(|d| d.path == "/recordTypes/directory-entry/hooks/0/trigger")
        .unwrap();
    assert!(
        diagnostic
            .suggested_action
            .contains("execution.proposal.hooks"),
        "{}",
        report.render_human()
    );
    assert!(diagnostic.suggested_action.contains("transitions"));
    // The same authored hook still accepts its committed Record trigger.
    project["recordTypes"]["directory-entry"]["hooks"][0]["trigger"] = json!("created");
    read_project_yaml("registry.json", &serde_json::to_vec(&project).unwrap()).unwrap();
}

/// The message of the one kind of refusal a changed facility project meets.
fn refusal_message(change: impl FnOnce(&mut serde_json::Value), code: &str) -> String {
    let mut source = project_source();
    change(&mut source);
    let failure = compile(&parse_project(source)).expect_err("the changed project is refused");
    let diagnostics = failure.diagnostics();
    diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == code)
        .unwrap_or_else(|| panic!("expected {code}, got {diagnostics:?}"))
        .message
        .clone()
}

#[test]
fn an_action_operation_refusal_names_the_operation_the_action_needs() {
    for (profile, wrong, needed) in [
        ("facility-correction-author", "invoke", "`start`"),
        ("facility-registrar", "start", "`invoke`"),
    ] {
        let message = refusal_message(
            |source| {
                source["accessProfiles"][profile]["permissions"]["actions"][0]["operations"] =
                    serde_json::json!([wrong]);
            },
            "breg.action.permission-operation-invalid",
        );
        assert!(message.contains(needed), "{profile}: {message}");
        assert!(!message.contains(&format!("`{wrong}`")), "{message}");
    }
}

/// Authors write `recordType` and `fromInput`, so a refusal must not send them
/// looking for `entity` or `fromField`.
#[test]
fn action_refusals_use_the_words_an_author_writes() {
    type Change = fn(&mut serde_json::Value);
    fn effect(source: &mut serde_json::Value) -> &mut serde_json::Value {
        &mut source["actions"]["register-facility"]["plan"]["effects"][0]
    }
    fn targets(source: &mut serde_json::Value) -> &mut Vec<serde_json::Value> {
        source["accessProfiles"]["facility-registrar"]["permissions"]["actions"][0]["targets"]
            .as_array_mut()
            .expect("the registrar's targets")
    }
    let cases: [(&str, &str, Change); 10] = [
        (
            "breg.action.effect-value-input-unknown",
            "`fromInput`",
            |source| {
                effect(source)["set"]["name"] = serde_json::json!({"fromInput": "missing"});
            },
        ),
        (
            "breg.action.effect-value-type-mismatch",
            "`fromInput`",
            |source| {
                effect(source)["set"]["name"] = serde_json::json!({"fromInput": "operator"});
            },
        ),
        (
            "breg.action.effect-value-invalid",
            "`fromInput`, `fromEffect` and `value`",
            |source| {
                effect(source)["set"]["name"] = serde_json::json!({});
            },
        ),
        (
            "breg.action.effect-target-unknown",
            "Record type",
            |source| {
                effect(source)["target"] = serde_json::json!({"recordType": "missing"});
            },
        ),
        (
            "breg.action.effect-target-invalid",
            "`recordType`",
            |source| {
                effect(source)["operation"] = "patch".into();
            },
        ),
        (
            "breg.action.effect-operation-unavailable",
            "Record type",
            |source| {
                source["recordTypes"]["facility"]["mutationMode"] = "create-only".into();
            },
        ),
        (
            "breg.action.permission-target-duplicate",
            "Record type",
            |source| {
                let first = targets(source)[0].clone();
                targets(source).push(first);
            },
        ),
        (
            "breg.action.permission-target-unknown",
            "Record type",
            |source| {
                targets(source)[0]["recordType"] = "missing".into();
            },
        ),
        (
            "breg.action.permission-targets-unused",
            "Record type",
            |source| {
                targets(source).push(serde_json::json!({
                    "recordType": "directory-entry", "rowBoundaries": "unrestricted"
                }));
            },
        ),
        (
            "breg.action.permission-targets-incomplete",
            "Record type",
            |source| {
                targets(source).pop();
            },
        ),
    ];
    for (code, expected, change) in cases {
        let message = refusal_message(change, code);
        assert!(message.contains(expected), "{code}: {message}");
        for word in ["entity", "entities", "fromField"] {
            assert!(!message.contains(word), "{code}: {message}");
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
#[path = "support/proposal_hooks_model.rs"]
#[allow(dead_code)]
mod model;

#[test]
fn applicant_can_hold_answer_authority() {
    let mut source = model::source(serde_json::json!([]));
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("answer"));
    let source = registry_breg::contract::parse_project_json(&serde_json::to_vec(&source).unwrap());
    assert!(
        source.is_ok(),
        "answer is a Proposal operation: {:?}",
        source.err()
    );
    let registry = registry_breg::compiler::compile_project(
        &source.unwrap(),
        &[],
        registry_breg::compiler::CompileProfile::Authoring,
    );
    assert!(
        registry.is_ok(),
        "answer authority compiles: {:?}",
        registry.err()
    );
}

#[test]
fn asks_are_bounded_in_single_documents_and_absent_from_batch_context_schema() {
    let mut source = model::source(serde_json::json!([]));
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("get-review-context"));
    grant["readableContextFields"] = serde_json::json!(["value"]);
    let registry = registry_breg::compiler::compile_project(
        &registry_breg::contract::parse_project_json(&serde_json::to_vec(&source).unwrap())
            .unwrap(),
        &[],
        registry_breg::compiler::CompileProfile::Authoring,
    )
    .unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    let single = &api["paths"]["/v1/proposals/{proposal_id}/review-context"]["get"]["responses"]
        ["200"]["content"]["application/json"]["schema"];
    assert_eq!(
        single["properties"]["context"]["properties"]["asks"]["maxItems"],
        50
    );
    let batch = &api["paths"]["/v1/proposals/review-context"]["get"]["responses"]["200"]["content"]
        ["application/json"]["schema"]["properties"]["items"]["items"]["oneOf"][0]["properties"]
        ["context"];
    assert!(batch["properties"]["context"]["properties"]
        .get("asks")
        .is_none());
}

#[test]
fn ask_hooks_and_event_schema_share_the_transition_vocabulary() {
    for name in ["asked", "answered"] {
        let hook = model::local_hook("ask-observer", serde_json::json!([name]));
        let project = registry_breg::contract::parse_project_json(
            &serde_json::to_vec(&model::source(serde_json::json!([hook]))).unwrap(),
        );
        assert!(project.is_ok(), "ask lifecycle hooks parse: {name}");
        let schema = registry_breg::proposal_hooks::proposal_event_schema();
        assert!(schema["properties"]["transition"]["enum"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(name)));
    }
}

#[test]
fn answer_openapi_declares_the_exact_problem_set_and_closed_ask_documents() {
    use registry_breg::problem::ProblemCode as Code;
    use std::collections::BTreeSet;
    let mut source = model::source(serde_json::json!([]));
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!("answer"));
    let registry = registry_breg::compiler::compile_project(
        &registry_breg::contract::parse_project_json(&serde_json::to_vec(&source).unwrap())
            .unwrap(),
        &[],
        registry_breg::compiler::CompileProfile::Authoring,
    )
    .unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    let operation = &api["paths"]["/v1/proposals/{proposal_id}/asks/{ask_id}/answer"]["post"];
    let request_schema = &operation["requestBody"]["content"]["application/json"]["schema"];
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(request_schema)
        .unwrap();
    assert!(!validator.is_valid(&serde_json::json!({})));
    assert!(!validator.is_valid(&serde_json::json!({"additions":[]})));
    assert!(validator.is_valid(&serde_json::json!({"text":"Explanation"})));
    assert!(validator
        .is_valid(&serde_json::json!({"additions":["00000000-0000-4000-8000-000000000001"]})));
    assert_eq!(operation["operationId"], "proposals.answer");
    let expected = BTreeSet::from([
        Code::AccessProfileAmbiguous,
        Code::AuthenticationRefused,
        Code::CallContextInvalid,
        Code::ProfileNotAuthorized,
        Code::RequestActingForInvalid,
        Code::RequestActingForNotApplicable,
        Code::RequestActingForStatementNotAccepted,
        Code::ResourceNotFound,
        Code::ServiceUnavailable,
        Code::SourceUnavailable,
        Code::RequestTimeout,
        Code::RequestInvalid,
        Code::PreconditionFailed,
        Code::MutationConflict,
        Code::IdempotencyConflict,
        Code::IdempotencyExpired,
        Code::IdempotencyKeyInvalid,
        Code::ProposalRejected,
        Code::PreconditionRequired,
        Code::UnsupportedMediaType,
    ])
    .into_iter()
    .map(|code| code.code().to_owned())
    .collect::<BTreeSet<_>>();
    let actual = operation["responses"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|response| {
            response["content"]["application/problem+json"]["examples"].as_object()
        })
        .flat_map(|examples| examples.keys().cloned())
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
    let schema = &operation["responses"]["200"]["content"]["application/json"]["schema"];
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["asks"]["items"]["additionalProperties"],
        false
    );
    let body = &operation["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(body["additionalProperties"], false);
    assert_eq!(body["properties"]["additions"]["maxItems"], 32);
}

#[test]
fn a_messaged_event_is_selected_by_unfiltered_hooks_and_requires_a_side() {
    use registry_breg::contract::ProposalEventTransition;
    use registry_breg::proposal_hooks::{matching_transitions, proposal_event_schema};
    use serde_json::json;
    use std::collections::BTreeSet;

    assert!(matching_transitions(&BTreeSet::new())
        .any(|transition| transition == ProposalEventTransition::Messaged));
    assert!(
        !matching_transitions(&BTreeSet::from([ProposalEventTransition::Added]))
            .any(|transition| transition == ProposalEventTransition::Messaged)
    );
    let event = json!({
        "actionId":"correct-name","actionRevision":format!("sha256:{}","a".repeat(64)),
        "proposalId":"00000000-0000-4000-8000-000000000001","submissionVersion":1,"revision":3,
        "fromState":"submitted","state":"submitted","transition":"messaged","effectDigest":null,
        "authorityKind":"caller","systemApplyGrantRevision":null,"turn":"party"
    });
    let schema = proposal_event_schema();
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    assert!(!validator.is_valid(&event));
    let mut event = event;
    event["messageFrom"] = json!("official");
    assert!(validator.is_valid(&event));
    event["transition"] = json!("added");
    assert!(!validator.is_valid(&event));
}

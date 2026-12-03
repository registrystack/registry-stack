// SPDX-License-Identifier: Apache-2.0

//! An Action opens a message thread on its Proposals by declaring
//! `execution.proposal.messages`. The thread needs no review, and the
//! declaration changes the registry package but not the Action revision.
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
const CLERK_GRANT: &str = "/accessProfiles/clerk/permissions/proposals/0";

fn compile(source: &Value) -> Result<CompiledRegistry, CompileFailure> {
    let project = parse_project_json(&serde_json::to_vec(source).unwrap())?;
    compile_project(&project, &[], CompileProfile::Authoring)
}

fn compiled(source: &Value) -> CompiledRegistry {
    compile(source).unwrap_or_else(|failure| panic!("{:?}", failure.diagnostics()))
}

fn with_messages(mut source: Value, messages: Value) -> Value {
    source.pointer_mut(PROPOSAL).unwrap()["messages"] = messages;
    source
}

fn required_review(mut source: Value) -> Value {
    source["reviewAuthorities"] =
        json!({"local-review":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    source.pointer_mut(PROPOSAL).unwrap()["review"] = json!({
        "type":"required", "authority":"local-review", "source":"proposal-test",
        "policy":{"id":"name-correction"}
    });
    source
}

fn execution(registry: &CompiledRegistry) -> Value {
    serde_json::to_value(&registry.actions().actions[0].execution).unwrap()
}

fn refusals(source: &Value) -> Vec<(String, String)> {
    match compile(source) {
        Ok(_) => panic!("project compiled; expected a refusal"),
        Err(failure) => failure
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect(),
    }
}

/// Presence opens the thread, with or without review (D6), and leaves the
/// Action revision alone: requests already in flight get the thread at
/// activation.
#[test]
fn messages_open_a_thread_with_or_without_review_without_changing_the_action_revision() {
    for base in [
        model::source(json!([])),
        required_review(model::source(json!([]))),
    ] {
        let omitted = compiled(&base);
        let enabled = compiled(&with_messages(base.clone(), json!({"maximumCount": 50})));
        assert_ne!(enabled.revision(), omitted.revision());
        let before = &omitted.actions().actions[0];
        let after = &enabled.actions().actions[0];
        assert!(execution(&omitted)["proposal"].get("messages").is_none());
        assert_eq!(
            execution(&enabled)["proposal"]["messages"],
            json!({"maximumCount": 50})
        );
        assert_eq!(
            execution(&enabled)["proposal"]["permissions"],
            execution(&omitted)["proposal"]["permissions"]
        );
        assert_eq!(before.definition_revision, after.definition_revision);
        assert_eq!(
            migration_review_revision(before),
            migration_review_revision(after)
        );
        assert_eq!(omitted.actions().routes, enabled.actions().routes);
    }
}

#[test]
fn the_message_count_defaults_to_two_hundred_and_stays_within_one_to_one_thousand() {
    let defaulted = compiled(&with_messages(model::source(json!([])), json!({})));
    assert_eq!(
        execution(&defaulted)["proposal"]["messages"]["maximumCount"],
        200
    );
    for accepted in [1, 1000] {
        let registry = compiled(&with_messages(
            model::source(json!([])),
            json!({ "maximumCount": accepted }),
        ));
        assert_eq!(
            execution(&registry)["proposal"]["messages"]["maximumCount"],
            accepted
        );
    }
    for refused in [json!(0), json!(1001), json!(-1), json!("200")] {
        let source = with_messages(
            model::source(json!([])),
            json!({ "maximumCount": refused.clone() }),
        );
        assert!(
            refusals(&source)
                .iter()
                .any(|(_, path)| path.contains("messages")),
            "maximumCount {refused} was not refused at the messages key"
        );
    }
    let unknown = with_messages(model::source(json!([])), json!({"maximumBytes": 10}));
    assert!(refusals(&unknown)
        .iter()
        .any(|(_, path)| path.contains("messages")));
}

/// The archived boolean is not the key: one concept has one word.
#[test]
fn applicant_correspondence_is_not_a_proposal_key() {
    let mut source = model::source(json!([]));
    source.pointer_mut(PROPOSAL).unwrap()["applicantCorrespondence"] = json!(true);
    assert!(compile(&source).is_err());
}

#[test]
fn the_message_operation_needs_a_thread_and_a_human_profile() {
    // Owner and staff grants may hold `message` on an Action with a thread.
    let mut source = with_messages(model::source(json!([])), json!({"maximumCount": 20}));
    source.pointer_mut(CLERK_GRANT).unwrap()["operations"] =
        json!(["get", "edit", "submit", "cancel", "apply", "message"]);
    let mut staff = source["accessProfiles"]["clerk"].clone();
    staff["default"] = json!(false);
    staff["permissions"]["actions"] = json!([]);
    staff["permissions"]["records"] = json!([]);
    let grant = &mut staff["permissions"]["proposals"][0];
    grant.as_object_mut().unwrap().remove("party");
    grant["operations"] = json!(["get-review-context", "message"]);
    grant["readableInputs"] = json!([]);
    grant["readableAttachments"] = json!([]);
    grant["writableAttachments"] = json!([]);
    grant["readableContextFields"] = json!(["value"]);
    source["accessProfiles"]["reviewer"] = staff.clone();
    let registry = compiled(&source);
    let permissions = execution(&registry)["proposal"]["permissions"].to_string();
    assert!(permissions.contains("\"message\""), "{permissions}");

    // The same grant on an Action without a thread is refused.
    let mut without = source.clone();
    without
        .pointer_mut(PROPOSAL)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("messages");
    assert!(
        refusals(&without)
            .iter()
            .any(|(code, _)| code == "breg.proposal.message-grant-invalid"),
        "{:?}",
        refusals(&without)
    );

    // Agents and services neither read nor write messages.
    for kind in ["agent", "service"] {
        let mut machine = source.clone();
        machine["accessProfiles"]["reviewer"]["actorKind"] = json!(kind);
        // A standing agent reads review context only for a named client.
        machine["accessProfiles"]["reviewer"]["requesterClients"] = json!(["assistant-client"]);
        assert!(
            refusals(&machine)
                .iter()
                .any(|(code, path)| code == "breg.proposal.message-grant-invalid"
                    && path.contains("reviewer")),
            "{kind}: {:?}",
            refusals(&machine)
        );
    }
}

fn message_openapi_project() -> Value {
    let mut source = with_messages(model::source(json!([])), json!({}));
    source.pointer_mut(CLERK_GRANT).unwrap()["operations"] =
        json!(["get", "edit", "submit", "cancel", "apply", "message"]);
    let mut reviewer = source["accessProfiles"]["clerk"].clone();
    reviewer["default"] = json!(false);
    reviewer["permissions"]["actions"] = json!([]);
    reviewer["permissions"]["records"] = json!([]);
    reviewer["permissions"]["proposals"] = json!([{
        "operations": ["get-review-context", "message"],
        "readableContextFields": ["value"]
    }]);
    // Keep the Action and its target grants from the compiler fixture.
    let grant = source.pointer(CLERK_GRANT).unwrap();
    reviewer["permissions"]["proposals"][0]["action"] = grant["action"].clone();
    if let Some(targets) = grant.get("targets") {
        reviewer["permissions"]["proposals"][0]["targets"] = targets.clone();
    }
    source["accessProfiles"]["reviewer"] = reviewer;
    source
}

#[test]
fn message_openapi_describes_the_three_routes_and_their_preconditions() {
    let source = message_openapi_project();
    let registry = compiled(&source);
    let api: Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    let paths = &api["paths"];
    let batch = &paths["/v1/proposals/review-context"]["get"]["responses"]["200"]["content"]
        ["application/json"]["schema"]["properties"]["items"]["items"]["oneOf"][0]["properties"]
        ["context"]["properties"]["context"]["properties"]["messages"];
    assert_eq!(
        batch["properties"]["readerSide"]["enum"],
        json!(["party", "official"])
    );
    assert_eq!(batch["required"], json!(["count", "unread"]));
    assert!(batch["properties"].get("items").is_none());
    assert!(batch["properties"].get("links").is_none());
    let thread = &api["paths"]["/v1/proposals/{proposal_id}/messages"];
    let send = &thread["post"];
    assert_eq!(thread["get"]["operationId"], "proposals.list-messages");
    let parameters = thread["get"]["parameters"].as_array().unwrap();
    assert!(parameters.iter().any(|entry| entry["name"] == "cursor"));
    assert!(parameters.iter().all(|entry| entry["name"] != "after"));
    assert!(thread["get"]
        .pointer("/responses/400/content/application~1problem+json/examples/query.invalid")
        .is_some());
    assert_eq!(send["operationId"], "proposals.message");
    for header in ["If-Match", "Idempotency-Key"] {
        assert!(send["parameters"].as_array().unwrap().iter().any(|entry| {
            entry["in"] == "header" && entry["name"] == header && entry["required"] == true
        }));
    }
    assert!(send
        .pointer("/responses/409/content/application~1problem+json/examples/proposal.message-limit-reached")
        .is_some());
    let read = &api["paths"]["/v1/proposals/{proposal_id}/messages/read"]["post"];
    assert_eq!(read["operationId"], "proposals.mark-messages-read");
    assert!(read["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .all(|entry| entry["name"] != "If-Match" && entry["name"] != "Idempotency-Key"));
    let response_schema = "/responses/200/content/application~1json/schema";
    let send_schema = send.pointer(response_schema).unwrap();
    for path in [
        "/oneOf/0/properties/messages",
        "/oneOf/1/properties/context/properties/messages",
        "/oneOf/2",
    ] {
        let messages = send_schema.pointer(path).unwrap();
        assert_eq!(messages["properties"]["count"]["maximum"], 2000, "{path}");
        assert_eq!(messages["properties"]["unread"]["maximum"], 1000, "{path}");
        assert_eq!(messages["properties"]["items"]["maxItems"], 20, "{path}");
    }
    let list = thread["get"].pointer(response_schema).unwrap();
    assert_eq!(list["properties"]["items"]["maxItems"], 50);
}

#[test]
fn review_response_openapi_distinguishes_policy_selections_from_task_pins() {
    use registry_review_protocol::{ContentDigest, PolicyBinding, PolicySelection};

    let mut source = required_review(message_openapi_project());
    source.pointer_mut(CLERK_GRANT).unwrap()["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("get-review-status"));
    let mut service = source["accessProfiles"]["clerk"].clone();
    service["default"] = json!(false);
    service["actorKind"] = json!("service");
    service["requesterClients"] = json!(["review-provider"]);
    let grant = &mut service["permissions"]["proposals"][0];
    grant["operations"] = json!(["get", "get-task-grant-context"]);
    grant["readableContextFields"] = json!(["value"]);
    grant["writableAttachments"] = json!([]);
    source["accessProfiles"]["review-service"] = service;

    let registry = compiled(&source);
    let api: Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    let paths = &api["paths"];
    let success = |path: &str, method: &str| {
        &paths[path][method]["responses"]["200"]["content"]["application/json"]["schema"]
    };
    let status = success("/v1/proposals/{proposal_id}/review-status", "get");
    let context = success("/v1/proposals/{proposal_id}/review-context", "get");
    let batch = &success("/v1/proposals/review-context", "get")["properties"]["items"]["items"]
        ["oneOf"][0]["properties"]["context"];
    let sent = &success("/v1/proposals/{proposal_id}/messages", "post")["oneOf"][1];
    let marked = &success("/v1/proposals/{proposal_id}/messages/read", "post")["oneOf"][1];
    let task_path = "/v1/proposals/{proposal_id}/task-grant-context";
    let task = &success(task_path, "post")["properties"];

    let current = serde_json::to_value(PolicySelection::current("name-correction")).unwrap();
    let pin = PolicyBinding {
        id: "name-correction".to_owned(),
        version: "1".to_owned(),
        digest: ContentDigest::for_bytes(b"synthetic review policy"),
    };
    let exact = serde_json::to_value(PolicySelection::from(pin.clone())).unwrap();
    assert_eq!(exact, serde_json::to_value(pin).unwrap());
    let refused = [
        json!({"id": current["id"], "version": exact["version"]}),
        json!({"id": current["id"], "digest": exact["digest"]}),
        json!({"id": current["id"], "version": null, "digest": null}),
        json!({"id": current["id"], "extra": true}),
        json!({
            "id": current["id"], "version": exact["version"], "digest": exact["digest"],
            "extra": true,
        }),
    ];
    let validate = |label: &str, schema: &Value, accepts_current: bool| {
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(schema)
            .unwrap_or_else(|error| panic!("{label}: {error}"));
        assert!(validator.is_valid(&exact), "{label}: concrete pin");
        for value in &refused {
            assert!(
                !validator.is_valid(value),
                "{label}: invalid selection {value}"
            );
        }
        assert_eq!(
            validator.is_valid(&current),
            accepts_current,
            "{label}: ID-only selection"
        );
    };
    for (label, document) in [
        ("Review status", status),
        ("Review context", context),
        ("Review batch context", batch),
        ("Send Message Review alternative", sent),
        ("Mark Read Review alternative", marked),
    ] {
        validate(label, &document["properties"]["policy"], true);
    }
    validate(
        "Task response",
        &task["proposal"]["properties"]["policy"],
        false,
    );
    let request = &paths[task_path]["post"]["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(&task["request"], request, "the concrete request echo");
    validate("Task request", &request["properties"]["policy"], false);
    for compact in [batch, &task["proposal"]] {
        assert!(compact["properties"]["context"]["properties"]
            .get("asks")
            .is_none());
    }
}

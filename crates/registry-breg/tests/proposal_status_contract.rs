// SPDX-License-Identifier: Apache-2.0

#[path = "support/proposal_hooks_model.rs"]
#[allow(dead_code)]
mod model;
#[path = "support/proposal_openapi.rs"]
mod proposal_openapi;

#[test]
fn shipped_required_attachment_example_reproduces_its_openapi() {
    let source =
        include_bytes!("../../../products/breg/examples/required-attachment/registry.yaml");
    let registry = registry_breg::compiler::compile_project(
        &registry_breg::contract::parse_project_yaml(source).unwrap(),
        &[],
        registry_breg::compiler::CompileProfile::Authoring,
    )
    .unwrap();
    let generated = &registry.artifacts().entries()["generated/openapi.json"].bytes;
    let committed =
        include_bytes!("../../../products/breg/examples/required-attachment/openapi.json");
    assert!(
        generated.as_slice() == committed,
        "regenerate the required-attachment example's OpenAPI with example-artifacts"
    );
    let api: serde_json::Value = serde_json::from_slice(generated).unwrap();
    assert_eq!(
        api["paths"]["/v1/proposals/{proposal_id}/submit"]["post"]["responses"]["422"]["content"]
            ["application/problem+json"]["examples"]["attachment.required"]["value"]["fieldPath"],
        "/attachments/support"
    );
}

/// The household-head example bounds its Proposal entry by a membership
/// source, so its OpenAPI is the committed fixture for acting for a party on
/// Proposal routes.
#[test]
fn shipped_household_head_example_reproduces_its_openapi() {
    let source = include_bytes!("../../../products/breg/examples/household-head/registry.yaml");
    let registry = registry_breg::compiler::compile_project(
        &registry_breg::contract::parse_project_yaml(source).unwrap(),
        &[],
        registry_breg::compiler::CompileProfile::Authoring,
    )
    .unwrap();
    let generated = &registry.artifacts().entries()["generated/openapi.json"].bytes;
    let api: serde_json::Value = serde_json::from_slice(generated).unwrap();
    let paths = &api["paths"];
    let parties = &paths["/v1/acting-for/parties"]["get"]["responses"]["200"]["content"]
        ["application/json"]["schema"];
    assert_eq!(
        parties["$ref"],
        "#/components/schemas/BRegActingForPartiesPageV1"
    );
    let page = &api["components"]["schemas"]["BRegActingForPartiesPageV1"];
    assert_eq!(page["additionalProperties"], false);
    assert_eq!(page["properties"]["register"]["type"], "string");
    assert_eq!(
        page["required"],
        serde_json::json!(["register", "parties", "pageInfo"])
    );
    let party = &page["properties"]["parties"]["items"];
    assert_eq!(party["additionalProperties"], false);
    assert!(party["properties"].get("register").is_none());

    for (path, method, status) in [
        ("/v1/actions/propose-application/proposals", "post", "201"),
        ("/v1/proposals", "get", "200"),
        ("/v1/proposals/{proposal_id}", "get", "200"),
        ("/v1/proposals/{proposal_id}/edit", "post", "200"),
        ("/v1/proposals/{proposal_id}/submit", "post", "200"),
        ("/v1/proposals/{proposal_id}/apply", "post", "200"),
        ("/v1/proposals/{proposal_id}/cancel", "post", "200"),
        (
            "/v1/proposals/{proposal_id}/submissions/{submission_version}",
            "get",
            "200",
        ),
    ] {
        let operation = &paths[path][method];
        let headers = operation["parameters"]
            .as_array()
            .unwrap_or_else(|| panic!("{method} {path} has parameters"))
            .iter()
            .filter(|parameter| parameter["name"] == "Registry-Acting-For")
            .collect::<Vec<_>>();
        assert_eq!(headers.len(), 1, "{method} {path}");
        assert_eq!(headers[0]["in"], "header", "{method} {path}");
        assert_eq!(headers[0]["required"], false, "{method} {path}");
        assert_eq!(
            operation["responses"][status]["headers"]["Registry-Acting-For"]["schema"]["format"],
            "uuid",
            "{method} {path}"
        );
    }
    let uuid = serde_json::json!({"type":"string","format":"uuid"});
    let get = &paths["/v1/proposals/{proposal_id}"]["get"]["responses"]["200"]["content"]
        ["application/json"]["schema"];
    assert_eq!(get["additionalProperties"], false);
    assert_eq!(get["properties"]["actingFor"], uuid);
    let item = &paths["/v1/proposals"]["get"]["responses"]["200"]["content"]["application/json"]
        ["schema"]["properties"]["items"]["items"];
    assert_eq!(item["properties"]["actingFor"], uuid);
    let submitted = &paths["/v1/proposals/{proposal_id}/submit"]["post"]["responses"]["200"]
        ["content"]["application/json"]["schema"];
    assert_eq!(submitted["properties"]["actingFor"], uuid);

    let committed = include_bytes!("../../../products/breg/examples/household-head/openapi.json");
    assert!(
        generated.as_slice() == committed,
        "regenerate the household-head example's OpenAPI with example-artifacts"
    );
}

#[test]
fn shipped_submit_examples_use_problem_code_keys() {
    let api: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../../products/breg/generated/facility/generated/openapi.json"
    ))
    .unwrap();
    let examples = api["paths"]["/v1/proposals/{proposal_id}/submit"]["post"]["responses"]["422"]
        ["content"]["application/problem+json"]["examples"]
        .as_object()
        .unwrap();
    let mut refusals = 0;
    for (key, example) in examples {
        let code = example["value"]["code"].as_str().unwrap();
        if code == "action.refused" {
            refusals += 1;
        }
        assert!(
            key == code
                || key
                    .strip_prefix(code)
                    .is_some_and(|suffix| suffix.starts_with('/')),
            "example {key} must be keyed by problem code {code}"
        );
    }
    assert!(
        refusals > 0,
        "the example must exercise declared planner refusals"
    );
}

#[test]
fn encrypted_proposal_write_is_refused_and_plaintext_writes_keep_apply_and_submit_openapi() {
    let mut encrypted_write = model::source(serde_json::json!([]));
    encrypted_write["recordTypes"]["target"]["fields"][0]["encrypted"] = serde_json::json!(true);
    let failure = registry_breg::compiler::compile_project(
        &registry_breg::contract::parse_project_json(
            &serde_json::to_vec(&encrypted_write).unwrap(),
        )
        .unwrap(),
        &[],
        registry_breg::compiler::CompileProfile::Authoring,
    )
    .expect_err("Proposal writing encrypted target.name must be refused at check time");
    let diagnostic = failure
        .diagnostics()
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.proposal.effect-field-encrypted")
        .expect("encrypted Proposal effect diagnostic is present");
    assert_eq!(
        diagnostic.path,
        "actions[id=correct-name].plan.effects[id=name].set.name"
    );
    assert!(
        diagnostic.message.contains("correct-name")
            && diagnostic.message.contains("name")
            && diagnostic.message.contains("immediate Action"),
        "expected Action, field, and repair in message: {}",
        diagnostic.message
    );
    assert!(
        diagnostic
            .related
            .iter()
            .any(|related| related.path == "recordTypes[id=target].fields[id=name].encrypted"),
        "{:?}",
        diagnostic.related
    );

    // A Proposal writing plaintext `name` beside an untouched encrypted field
    // compiles cleanly and publishes Apply and Submit OpenAPI without the
    // obsolete encrypted-target-write 503 example.
    let mut plaintext_write = model::source(serde_json::json!([]));
    plaintext_write["recordTypes"]["target"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "secret",
            "type": "string",
            "maximumLength": 64,
            "classification": "restricted",
            "encrypted": true
        }));
    let registry = registry_breg::compiler::compile_project(
        &registry_breg::contract::parse_project_json(
            &serde_json::to_vec(&plaintext_write).unwrap(),
        )
        .unwrap(),
        &[],
        registry_breg::compiler::CompileProfile::Authoring,
    )
    .expect("plaintext Proposal write coexists with an untouched encrypted sibling field");
    let api: serde_json::Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    for route in [
        "/v1/proposals/{proposal_id}/apply",
        "/v1/proposals/{proposal_id}/submit",
    ] {
        assert!(
            api["paths"][route]["post"]["responses"]["200"].is_object(),
            "{route} publishes its 200 response"
        );
        assert!(
            api["paths"][route]["post"]["responses"]["503"]["content"]["application/problem+json"]
                ["examples"]
                .get("runtime.field-encryption.unavailable")
                .is_none(),
            "{route} does not declare the obsolete encrypted-write 503 example"
        );
    }
}

#[test]
fn proposal_availability_objects_use_a_typed_constructor() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/mutation");
    let mut files = vec![root.join("proposal.rs")];
    let mut directories = vec![root.join("proposal")];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
    }
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        assert!(
            !source.contains("[\"availability\"]"),
            "{}: availability must not be assembled by mutating JSON",
            path.display()
        );
        for line in source
            .lines()
            .filter(|line| line.contains("\"availability\":"))
        {
            assert!(
                line.contains("ProposalAvailability::"),
                "{}: untyped availability: {line}",
                path.display()
            );
        }
    }
}

fn reviewed_proposal_surface_source() -> serde_json::Value {
    use serde_json::json;
    let mut source = model::source(json!([]));
    source["reviewAuthorities"] =
        json!({"local-review":{"protocol":"id.registrystack.org/protocols/review/v1"}});
    let policy = &mut source["actions"]["correct-name"]["execution"]["proposal"];
    policy["attachments"][0]["required"] = json!(true);
    policy["review"] = json!({"type":"required","authority":"local-review","source":"proposal-test",
        "policy":{"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))}});
    policy["additions"] = json!({"id":"other","maximumBytes":32,"maximumCount":2,"contentTypes":["text/plain"],"classification":"restricted"});
    policy["reviewContext"]["fields"]["document"] = json!({"type":"document","slot":"support"});
    policy["reviewContext"]["fields"]["other"] = json!({"type":"additions","slot":"other"});
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"] = json!([
        "get",
        "list",
        "edit",
        "submit",
        "revise",
        "rebase",
        "cancel",
        "apply",
        "retry",
        "add",
        "answer",
        "get-review-status",
        "get-review-context"
    ]);
    grant["readableAttachments"] = json!(["support", "other"]);
    grant["writableAttachments"] = json!(["support", "other"]);
    grant["readableContextFields"] = json!(["value", "document", "other"]);
    let mut service = source["accessProfiles"]["clerk"].clone();
    service["default"] = json!(false);
    service["actorKind"] = json!("service");
    service["requesterClients"] = json!(["review-provider"]);
    service["permissions"]["proposals"][0]["operations"] = json!(["get", "get-task-grant-context"]);
    service["permissions"]["proposals"][0]["writableAttachments"] = json!([]);
    source["accessProfiles"]["review-service"] = service;
    source
}

#[test]
fn every_proposal_error_response_declares_its_problem_body() {
    use registry_breg::{
        compiler::{compile_project, CompileProfile},
        contract::parse_project_json,
    };
    use serde_json::{json, Value};
    let mut source = reviewed_proposal_surface_source();
    let policy = &mut source["actions"]["correct-name"]["execution"]["proposal"];
    let mut optional = policy["attachments"][0].clone();
    optional["id"] = json!("supplement");
    optional["required"] = json!(false);
    policy["attachments"].as_array_mut().unwrap().push(optional);
    let registry = compile_project(
        &parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap();
    let api: Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();
    let mut routes = Vec::new();
    let mut omissions = Vec::new();
    let problem_schema = &api["components"]["schemas"]["Problem"];
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(problem_schema)
        .unwrap();
    for (path, item) in api["paths"].as_object().unwrap() {
        for (method, operation) in item.as_object().unwrap() {
            let Some(id) = operation["operationId"].as_str() else {
                continue;
            };
            if !path.starts_with("/v1/proposals") && !id.ends_with(".start") {
                continue;
            }
            routes.push(format!("{method} {path}"));
            // Pin handler-level codes, independently of the schema generator:
            // read handlers conceal malformed inputs and failed preconditions;
            // raw slot bodies have their own media/size problems. Bearer
            // admission refuses an unverifiable call context, and the
            // acting-for layer wrapping every route refuses malformed,
            // unbound, or unaccepted Registry-Acting-For headers.
            use registry_breg::problem::ProblemCode as Code;
            let mut expected = std::collections::BTreeSet::from([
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
            ]);
            if id == "proposals.list" {
                expected.insert(Code::QueryInvalid);
            } else if id == "proposals.get-task-grant-context" {
                expected.extend([Code::RequestInvalid, Code::UnsupportedMediaType]);
            } else if method != "get" {
                expected.extend([
                    Code::RequestInvalid,
                    Code::PreconditionFailed,
                    Code::MutationConflict,
                    Code::IdempotencyConflict,
                    Code::IdempotencyExpired,
                    Code::IdempotencyKeyInvalid,
                ]);
                if !id.ends_with(".start") {
                    expected.extend([Code::PreconditionRequired, Code::ProposalRejected]);
                }
                if method == "patch" || id.starts_with("proposals.additions.") {
                    expected.extend([
                        Code::AttachmentContentType,
                        Code::AttachmentDocumentType,
                        Code::AttachmentTooLarge,
                    ]);
                    if method == "post" {
                        expected.insert(Code::AttachmentLimitReached);
                    }
                } else if method == "delete" {
                    // Removing a file refuses a Registry-Document-Type header.
                    expected.insert(Code::AttachmentDocumentType);
                } else {
                    expected.insert(Code::UnsupportedMediaType);
                }
                if id == "proposals.submit" {
                    expected.extend([
                        Code::AttachmentDocumentType,
                        Code::AttachmentRequired,
                        Code::AttachmentVerificationPending,
                        Code::AttachmentVerificationRejected,
                    ]);
                }
                if id == "proposals.apply" {
                    expected.extend([
                        Code::ProposalEvaluationContractRetired,
                        Code::ProposalReviewResultMismatch,
                    ]);
                }
            }
            if id == "proposals.get-submission" {
                expected.insert(Code::ProposalSubmissionExpired);
            }
            if id == "proposals.submit" {
                expected.extend([
                    Code::ProposalSubjectNotCaller,
                    Code::ProposalSubjectChanged,
                    Code::ProposalStartAuthorityRefused,
                ]);
            }
            if id.ends_with(".start")
                || matches!(
                    id,
                    "proposals.edit"
                        | "proposals.revise"
                        | "proposals.rebase"
                        | "proposals.submit"
                        | "proposals.apply"
                )
            {
                expected.insert(Code::ActingForTargetOutsideParty);
            }
            if matches!(id, "proposals.submit" | "proposals.apply") {
                expected.insert(Code::ActingForTransferRefused);
            }
            let actual = operation["responses"]
                .as_object()
                .unwrap()
                .values()
                .filter_map(|response| {
                    response["content"]["application/problem+json"]["examples"].as_object()
                })
                .flat_map(|examples| {
                    examples
                        .values()
                        .map(|example| example["value"]["code"].as_str().unwrap().to_owned())
                })
                .collect::<std::collections::BTreeSet<_>>();
            let expected = expected
                .iter()
                .map(|code| code.code().to_owned())
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                actual, expected,
                "problem code set for {id} ({method} {path})"
            );
            for (status, response) in operation["responses"].as_object().unwrap() {
                if !status.starts_with('2') {
                    let problem = &response["content"]["application/problem+json"];
                    let examples = problem["examples"]
                        .as_object()
                        .unwrap()
                        .values()
                        .map(|example| example["value"]["code"].as_str().unwrap().to_owned())
                        .collect::<std::collections::BTreeSet<_>>();
                    let declared = problem["schema"]["allOf"][1]["properties"]["code"]["enum"]
                        .as_array()
                        .map(|codes| {
                            codes
                                .iter()
                                .map(|code| code.as_str().unwrap().to_owned())
                                .collect::<std::collections::BTreeSet<_>>()
                        })
                        .unwrap_or_default();
                    assert_eq!(
                        declared, examples,
                        "{id} {status} must constrain its own problem codes"
                    );
                }
                if !status.starts_with('2')
                    && response["content"]["application/problem+json"]["schema"].is_null()
                {
                    omissions.push(format!("{method} {path}: {status}"));
                }
                if !status.starts_with('2') {
                    if let Some(examples) =
                        response["content"]["application/problem+json"]["examples"].as_object()
                    {
                        for (code, example) in examples {
                            assert!(
                                validator.is_valid(&example["value"]),
                                "{method} {path}: {status} {code}"
                            );
                        }
                    }
                }
            }
        }
    }
    for required in [
        "/submissions/",
        "/review-status",
        "/review-context",
        "/task-grant-context",
        "/attachments/",
        "/additions/",
    ] {
        assert!(
            routes.iter().any(|route| route.contains(required)),
            "fixture misses {required}"
        );
    }
    assert!(
        routes.len() >= 18,
        "fixture must cover the full Proposal surface: {routes:?}"
    );
    assert!(
        omissions.is_empty(),
        "Proposal errors lack problem schemas: {omissions:?}"
    );
    assert_eq!(
        proposal_openapi::assert_proposal_openapi_security(&api).len(),
        routes.len()
    );
    assert_eq!(
        api["paths"]["/v1/proposals/{proposal_id}/submit"]["post"]["responses"]["422"]["content"]
            ["application/problem+json"]["examples"]["attachment.required"]["value"]["code"],
        "attachment.required"
    );
}

#[test]
fn every_emitted_proposal_operation_declares_bearer_security() {
    use registry_breg::{
        compiler::{compile_project, CompileProfile},
        contract::parse_project_json,
    };
    use serde_json::{json, Value};

    let mut source = reviewed_proposal_surface_source();
    let policy = &mut source["actions"]["correct-name"]["execution"]["proposal"];
    policy["additionalForms"] = json!({
        "clarification": {
            "inputs": [{
                "id": "explanation",
                "type": "string",
                "maximumLength": 240,
                "required": true,
                "classification": "restricted"
            }]
        }
    });
    policy["messages"] = json!({"maximumCount": 20});
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("message"));
    grant["writableForms"] = json!(["clarification"]);

    let registry = compile_project(
        &parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap();
    let api: Value =
        serde_json::from_slice(&registry.artifacts().entries()["generated/openapi.json"].bytes)
            .unwrap();

    let emitted = proposal_openapi::assert_proposal_openapi_security(&api);
    let expected = [
        ("post", "/v1/actions/correct-name/proposals"),
        ("get", "/v1/proposals"),
        ("get", "/v1/proposals/review-context"),
        ("get", "/v1/proposals/{proposal_id}"),
        (
            "get",
            "/v1/proposals/{proposal_id}/submissions/{submission_version}",
        ),
        ("get", "/v1/proposals/{proposal_id}/review-context"),
        ("get", "/v1/proposals/{proposal_id}/review-status"),
        ("post", "/v1/proposals/{proposal_id}/task-grant-context"),
        ("post", "/v1/proposals/{proposal_id}/edit"),
        ("post", "/v1/proposals/{proposal_id}/submit"),
        ("post", "/v1/proposals/{proposal_id}/revise"),
        ("post", "/v1/proposals/{proposal_id}/rebase"),
        ("post", "/v1/proposals/{proposal_id}/cancel"),
        ("post", "/v1/proposals/{proposal_id}/apply"),
        ("post", "/v1/proposals/{proposal_id}/retry"),
        (
            "post",
            "/v1/proposals/{proposal_id}/additional-forms/{form_id}",
        ),
        ("post", "/v1/proposals/{proposal_id}/asks/{ask_id}/answer"),
        ("get", "/v1/proposals/{proposal_id}/messages"),
        ("post", "/v1/proposals/{proposal_id}/messages"),
        ("post", "/v1/proposals/{proposal_id}/messages/read"),
        ("get", "/v1/proposals/{proposal_id}/attachments/support"),
        ("patch", "/v1/proposals/{proposal_id}/attachments/support"),
        ("delete", "/v1/proposals/{proposal_id}/attachments/support"),
        ("post", "/v1/proposals/{proposal_id}/additions/other"),
        ("get", "/v1/proposals/{proposal_id}/additions/{addition_id}"),
    ]
    .into_iter()
    .map(|(method, path)| (method.to_owned(), path.to_owned()))
    .collect();
    assert_eq!(emitted, expected);
    assert_eq!(
        api["paths"]["/v1/review-completions"]["post"]["security"],
        json!([{"reviewCompletion": []}])
    );
}

#[test]
fn every_proposal_availability_reason_is_in_the_served_schema() {
    let served = registry_breg::artifacts::availability_schema();
    let registry = registry_breg::compiler::compile_project(
        &registry_breg::contract::parse_project_json(
            &serde_json::to_vec(&model::source(serde_json::json!([]))).unwrap(),
        )
        .unwrap(),
        &[],
        registry_breg::compiler::CompileProfile::Authoring,
    )
    .unwrap();
    for path in ["generated/sdk/project.ts", "generated/sdk/project.py"] {
        let source = std::str::from_utf8(&registry.artifacts().entries()[path].bytes).unwrap();
        for (name, expected) in [
            (
                "EngineReason",
                registry_breg::lifecycle::ProposalAvailabilityReason::ALL
                    .iter()
                    .map(|value| value.as_str())
                    .collect::<std::collections::BTreeSet<_>>(),
            ),
            (
                "RecoveryHint",
                registry_breg::lifecycle::ProposalLinkRecovery::ALL
                    .iter()
                    .map(|value| value.as_str())
                    .collect::<std::collections::BTreeSet<_>>(),
            ),
        ] {
            let declaration = source
                .lines()
                .find(|line| {
                    line.starts_with(&format!("export type {name} ="))
                        || line.starts_with(&format!("{name} ="))
                })
                .unwrap();
            let actual = declaration
                .split('\'')
                .enumerate()
                .filter_map(|(index, value)| (index % 2 == 1).then_some(value))
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                actual, expected,
                "{path} {name} must use the served vocabulary"
            );
        }
    }
    for reason in registry_breg::lifecycle::ProposalAvailabilityReason::ALL {
        let wire = serde_json::to_value(reason).unwrap();
        assert!(
            served["properties"]["reason"]["enum"]
                .as_array()
                .unwrap()
                .contains(&wire),
            "served availability schema omits {wire}"
        );
        serde_json::from_value::<registry_breg_client::BRegAvailabilityReason>(wire).unwrap();
    }
    for recovery in registry_breg::lifecycle::ProposalLinkRecovery::ALL {
        let wire = serde_json::to_value(recovery).unwrap();
        assert!(
            served["properties"]["recovery"]["enum"]
                .as_array()
                .unwrap()
                .contains(&wire),
            "served availability schema omits {wire}"
        );
        serde_json::from_value::<registry_breg_client::BRegRecoveryHint>(wire).unwrap();
    }
}

#[test]
fn proposal_availability_pairs_match_the_client_contract() {
    use registry_breg::lifecycle::{
        ProposalAvailability, ProposalAvailabilityReason, ProposalLinkRecovery, ProposalLinkRefusal,
    };
    use registry_breg_client::BRegProposal;
    use serde_json::json;
    let accepts = |reason, recovery| {
        ["draft", "submitted", "applied", "rejected", "cancelled"].iter().any(|state| {
            let id = "705cd4a4-526e-41ca-b88b-6ca8f82a87af";
            let digest = format!("sha256:{}", "a".repeat(64));
            let mut value = json!({"id":id,"actionId":"correct","actionRevision":digest,
                "state":state,"submissionVersion":1,"revision":2,"links":{
                    "self":{"method":"GET","path":format!("/v1/proposals/{id}"),"accessProfile":"writer","operation":"get",
                        "availability":{"available":false,"observedRevision":2,"reason":reason,"recovery":recovery}}
                }});
            if *state == "submitted" { value["effectDigest"] = json!(digest); }
            BRegProposal::from_slice(&serde_json::to_vec(&value).unwrap()).is_ok()
        })
    };
    for reason in ProposalAvailabilityReason::ALL {
        for recovery in ProposalLinkRecovery::ALL {
            let declared = ProposalLinkRefusal::ALL
                .iter()
                .any(|refusal| refusal.pair() == (*reason, *recovery));
            assert_eq!(
                accepts(reason, recovery),
                declared,
                "{reason:?}/{recovery:?}"
            );
        }
    }
    for refusal in ProposalLinkRefusal::ALL {
        let value = serde_json::to_value(ProposalAvailability::new(2, Some(*refusal))).unwrap();
        assert_eq!(value["available"], false);
        assert_eq!(
            value["reason"],
            serde_json::to_value(refusal.pair().0).unwrap()
        );
        assert_eq!(
            value["recovery"],
            serde_json::to_value(refusal.pair().1).unwrap()
        );
    }
}

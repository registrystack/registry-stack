// SPDX-License-Identifier: Apache-2.0
//! The register's answers over HTTP, one script per attempt. A refusal is a
//! result only when settlement on the same command proves nothing was saved.
use super::*;
use registry_breg_client::BRegProblemCode;
use registry_platform_httputil::{client::StaticToken, PeerPolicy};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const ITEM: &str = "0b0e1c5e-0d5c-4c5e-8f0e-1a2b3c4d5e6f";
const APPLICATION: &str = "1b0e1c5e-0d5c-4c5e-8f0e-1a2b3c4d5e6f";

/// How the register answers one exchange.
#[derive(Clone, Copy)]
enum Answer {
    Problem(BRegProblemCode),
    /// A problem code under a status that is not its own.
    Mismatched(BRegProblemCode, u16),
    Receipt,
    Prevented,
    /// A complete answer that states neither result.
    Unclear,
    /// The request arrives and the connection then closes without a reply.
    Lost,
}

struct Server {
    script: Arc<Mutex<Vec<Answer>>>,
    /// The key and the body of each action call.
    calls: Arc<Mutex<Vec<(String, String)>>>,
    /// What the register says about itself.
    metadata: Arc<Mutex<Value>>,
}

fn metadata() -> Value {
    json!({
        "id":"records","version":"1","revision":ContentDigest::for_bytes(b"registry"),
        "metadataVersion":"2","recordTypes":[],"operations":[],
        "actions":[{
            "id":"add-item","apiName":"addItem","revision":ContentDigest::for_bytes(b"action"),
            "display":{},"execution":{"mode":"immediate"},"route":"/v1/actions/add-item",
            "inputMode":"fixed","maximumInputStringBytes":null,
            "inputs":[{"id":"label","apiName":"label","required":true,"nullable":false,
                "classification":"internal","schema":{"type":"string","minLength":1,"maxLength":16},
                "fieldType":{"type":"string","minimumLength":1,"maximumLength":16}}],
            "referenceInputs":[],"requiredConditionKeys":[],
            "resultEffects":[{"effect":"item","recordType":"item","operation":"create"}],
            "access":{"selectedProfile":"writer"},
            "immediateBinding":{"version":1,"receiptLookup":true,"targets":{},"approvalDigest":null},
            "routes":{"invoke":{"method":"POST","path":"/v1/actions/add-item",
                "operationId":"actions.add-item.invoke","requiresIdempotencyKey":true,
                "inputSchema":"action-add-item-invoke-input",
                "responseSchema":"action-add-item-invoke-response"}},
            "bounds":{"maximumTargets":16,"maximumFieldMutations":128,"maximumSnapshotBytes":2097152}
        }]
    })
}

fn reply(answer: Answer) -> Option<(u16, &'static str, Value)> {
    let problem = |code: BRegProblemCode, status: u16| {
        let title = match status {
            403 => "Forbidden",
            409 => "Conflict",
            412 => "Precondition Failed",
            422 => "Unprocessable Entity",
            503 => "Service Unavailable",
            _ => panic!("unscripted status"),
        };
        let mut body = json!({
            "type":format!("https://id.registrystack.org/problems/registry-breg/{}", code.code().replace('.', "/")),
            "title":title,"status":status,"detail":code.detail(),"code":code.code(),"traceId":TRACE
        });
        if code == BRegProblemCode::ActionRefused {
            body["refusalCode"] = json!("declared-refusal");
        }
        Some((status, "application/problem+json", body))
    };
    match answer {
        Answer::Problem(code) => problem(code, code.status()),
        Answer::Mismatched(code, status) => problem(code, status),
        Answer::Receipt => Some((
            200,
            "application/json",
            json!({"action":"add-item","applicationId":APPLICATION,
                "results":{"item":{"recordType":"item","recordId":ITEM,"revision":1}}}),
        )),
        Answer::Prevented => Some((200, "application/json", json!({"settlement":"prevented"}))),
        Answer::Unclear => Some((200, "application/json", json!({"settlement":"absent"}))),
        Answer::Lost => None,
    }
}

async fn serve() -> (BaseRegistryClient, Server) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    let script = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let described = Arc::new(Mutex::new(metadata()));
    let (answers, seen, metadata) = (script.clone(), calls.clone(), described.clone());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let header = |name: &str| {
                head.lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value.trim().to_owned())
            };
            let length = header("content-length").map_or(0, |n| n.parse().unwrap());
            let mut body = vec![0; length];
            stream.read_exact(&mut body).await.unwrap();
            let answer = if head.starts_with("GET /v1/registry") {
                Some((200, "application/json", metadata.lock().unwrap().clone()))
            } else {
                assert!(head.starts_with("POST /v1/actions/add-item"), "{head}");
                seen.lock().unwrap().push((
                    header("idempotency-key").unwrap(),
                    String::from_utf8(body).unwrap(),
                ));
                reply(answers.lock().unwrap().remove(0))
            };
            if let Some((status, content, body)) = answer {
                let body = body.to_string();
                let reply = format!(
                    "HTTP/1.1 {status} Answer\r\ncontent-type: {content}\r\ncontent-length: {}\r\n\
                     cache-control: no-store\r\nvary: authorization, accept\r\n\
                     registry-action-settlement: by-key-v1\r\n\
                     traceparent: 00-{TRACE}-00f067aa0ba902b7-01\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        }
    });
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new(origin.parse().unwrap(), PeerPolicy::AcceptDevelopmentPeer)
            .with_token_provider(Arc::new(StaticToken::new("disposable").unwrap()))
            .with_maximum_mutation_retries(0),
    )
    .unwrap();
    let server = Server {
        script,
        calls,
        metadata: described,
    };
    (client, server)
}

fn register(client: BaseRegistryClient, codes: &[&str]) -> Register {
    let config: Config = serde_json::from_value(json!({
        "source":"records","registryRevision":ContentDigest::for_bytes(b"registry"),
        "action":{"name":"add-item","definitionRevision":ContentDigest::for_bytes(b"action"),
            "inputs":{"label":"label"},"targets":{},
            "effects":{"item":{"recordType":"item","recordId":"item","revision":"version"}}}
    }))
    .unwrap();
    let result = |kind: Value| {
        let mut field = kind;
        field["basis"] = json!("confirmed");
        field["on"] = json!(["committed"]);
        field
    };
    let export: Operation = serde_json::from_value(json!({
        "activity":"run-registry-action","recipient":"records","purpose":"intake",
        "settings":{"action":"add-item"},
        "inputs":{"label":{"type":"string","maximumLength":16}},"origins":{},
        "exclusiveKey":"label",
        "outputs":{"status":{"type":"code","basis":"confirmed","codes":codes},
            "item":result(json!({"type":"reference"})),
            "version":result(json!({"type":"integer","minimum":1,"maximum":9007199254740991_i64}))},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"business-key",
            "maximumAttempts":3,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400}
    }))
    .unwrap();
    check_contract(&config, &export, "breg.records").unwrap();
    Register {
        config,
        process: "intake".into(),
        step: "register".into(),
        operation: "breg.records.add".into(),
        export,
        binding: Binding {
            destination: "breg.records".into(),
            audience: "urn:example:records".into(),
            role: "worker".into(),
            kind: registry_flow::Kind::Exclusive,
            owner_expiry: false,
            maximum_attempts: 3,
            retry_delay_seconds: 5,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 3600,
            receipt_seconds: 3600,
            business_uniqueness: true,
        },
        profile: "writer".into(),
        client,
        group: None,
        proofs: BTreeMap::new(),
        readers: BTreeMap::new(),
    }
}

#[tokio::test]
async fn an_action_without_a_business_key_can_be_installed() {
    let (client, _) = serve().await;
    let mut owner = register(client, ALL);
    owner.export.exclusive_key = None;
    check_contract(&owner.config, &owner.export, "breg.records").unwrap();
}

async fn prepared(owner: &Register) -> Invocation {
    let mut request = Invocation {
        run: Uuid::new_v4(),
        step: owner.step.clone(),
        operation: owner.operation.clone(),
        operation_key: Uuid::new_v4().to_string(),
        destination: owner.binding.destination.clone(),
        audience: owner.binding.audience.clone(),
        service_role: owner.binding.role.clone(),
        binding_revision: ContentDigest::for_bytes(b"binding").as_str().to_owned(),
        deadline_seconds: None,
        call: json!({"action":"add-item","operation":owner.operation,"step":owner.step,
            "values":{"label":"first"}}),
        protected: json!({"process":owner.process}),
    };
    request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
    request
}

const ALL: &[&str] = &["committed", "refused", "conflict"];

/// One attempt against the scripted answers, and the action calls it made.
async fn attempt(
    codes: &[&str],
    mode: Mode,
    script: &[Answer],
) -> (Observation, Vec<(String, String)>, String) {
    let (client, server) = serve().await;
    let owner = register(client, codes);
    let request = prepared(&owner).await;
    assert!(server.calls.lock().unwrap().is_empty());
    server.script.lock().unwrap().extend_from_slice(script);
    let observed = owner.observe(&request, mode, None).await;
    assert!(server.script.lock().unwrap().is_empty(), "an unused answer");
    let calls = server.calls.lock().unwrap().clone();
    (observed, calls, request.operation_key)
}

#[tokio::test]
async fn a_mapped_refusal_is_a_result_after_the_register_prevents_any_commit() {
    use BRegProblemCode::*;
    for (code, status) in [
        (ActionRefused, "refused"),
        (ActionGuardFailed, "refused"),
        (FieldRuleFailed, "refused"),
        (MutationConflict, "conflict"),
        (PreconditionFailed, "conflict"),
    ] {
        let script = [Answer::Problem(code), Answer::Prevented];
        let (observed, calls, key) = attempt(ALL, Mode::Dispatch, &script).await;
        let Observation::Confirmed {
            output, evidence, ..
        } = observed
        else {
            panic!("{code:?} must be a result")
        };
        // The answer names neither the rule nor a stored value.
        assert_eq!(output, json!({ "status": status }));
        assert_eq!(evidence, json!({"prevented":true,"key":key}));
        // Settlement repeats the original command under the original key.
        let [(sent, command), (settled, settlement)] = calls.as_slice() else {
            panic!("one send and one settlement")
        };
        assert_eq!((sent, settled), (&key, &key));
        assert_eq!(settlement, &format!("{{\"settleReceipt\":{command}}}"));
    }
}

/// Another definition of the whole register, with or without the word of the
/// register that a prepared call still means the same.
fn edited(continues: bool) -> Value {
    let mut register = metadata();
    register["revision"] = json!(ContentDigest::for_bytes(b"edited"));
    register["actions"][0]["display"] = json!({"label":"Add one item"});
    if continues {
        register["actions"][0]["continuesFrom"] = json!([{
            "registryRevision":ContentDigest::for_bytes(b"registry"),
            "revision":ContentDigest::for_bytes(b"action")}]);
    }
    register
}

#[tokio::test]
async fn a_changed_label_does_not_stop_an_action() {
    let (client, server) = serve().await;
    *server.metadata.lock().unwrap() = edited(false);
    let owner = register(client, ALL);
    let request = prepared(&owner).await;
    server.script.lock().unwrap().push(Answer::Receipt);
    let observed = owner.observe(&request, Mode::Dispatch, None).await;
    assert!(matches!(observed, Observation::Confirmed { .. }));
    assert_eq!(server.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_prepared_action_goes_on_only_if_the_register_says_it_means_the_same() {
    for continues in [true, false] {
        let (client, server) = serve().await;
        let owner = register(client, ALL);
        let request = prepared(&owner).await;
        *server.metadata.lock().unwrap() = edited(continues);
        server.script.lock().unwrap().push(Answer::Receipt);
        let observed = owner.observe(&request, Mode::Dispatch, None).await;
        let sent = server.calls.lock().unwrap().len();
        if continues {
            assert!(matches!(observed, Observation::Confirmed { .. }));
            assert_eq!(sent, 1);
        } else {
            assert!(matches!(observed, Observation::Invalid));
            assert_eq!(sent, 0);
        }
    }
}

#[tokio::test]
async fn an_added_field_is_no_obstacle_when_the_register_continues_the_action() {
    let (client, server) = serve().await;
    let owner = register(client, ALL);
    let mut described = edited(true);
    described["actions"][0]["revision"] = json!(ContentDigest::for_bytes(b"added field"));
    *server.metadata.lock().unwrap() = described;
    owner.preflight().await.unwrap();
}

#[tokio::test]
async fn an_added_question_is_left_open_when_the_register_continues_the_action() {
    for (continues, required) in [(true, false), (true, true), (false, false)] {
        let (client, server) = serve().await;
        let owner = register(client, ALL);
        let request = prepared(&owner).await;
        let mut described = edited(continues);
        let action = &mut described["actions"][0];
        action["revision"] = json!(ContentDigest::for_bytes(b"added question"));
        let mut question = action["inputs"][0].clone();
        question["id"] = json!("remark");
        question["apiName"] = json!("remark");
        question["required"] = json!(required);
        action["inputs"].as_array_mut().unwrap().push(question);
        *server.metadata.lock().unwrap() = described;
        server.script.lock().unwrap().push(Answer::Receipt);
        let observed = owner.observe(&request, Mode::Dispatch, None).await;
        let sent = server.calls.lock().unwrap().len();
        if continues && !required {
            owner.preflight().await.unwrap();
            assert!(matches!(observed, Observation::Confirmed { .. }));
            assert_eq!(sent, 1);
            let command = &server.calls.lock().unwrap()[0].1;
            assert!(!command.contains("remark"), "{command}");
        } else {
            assert!(owner.preflight().await.is_err());
            assert!(matches!(observed, Observation::Invalid));
            assert_eq!(sent, 0);
        }
    }
}

#[tokio::test]
async fn a_changed_action_stops_the_step_and_names_what_changed() {
    let mut other_rule = edited(false);
    other_rule["actions"][0]["revision"] = json!(ContentDigest::for_bytes(b"other rule"));
    let mut other_type = other_rule.clone();
    let input = &mut other_type["actions"][0]["inputs"][0];
    input["schema"] = json!({"type":"integer","minimum":1,"maximum":9});
    input["fieldType"] = json!({"type":"integer","minimum":1,"maximum":9});
    for (described, named) in [
        (other_rule, "the action add-item "),
        (other_type, "the field label "),
    ] {
        registry_breg_client::BRegMetadata::from_slice(described.to_string().as_bytes()).unwrap();
        let (client, server) = serve().await;
        *server.metadata.lock().unwrap() = described;
        let owner = register(client, ALL);
        let error = owner.preflight().await.unwrap_err();
        assert!(matches!(error, Error::Invalid));
        let problem = owner
            .config
            .preflight_problem("register.add", &error)
            .unwrap();
        assert!(problem.message.contains(named), "{named}");
    }
}

#[tokio::test]
async fn an_earlier_commit_wins_over_the_refusal() {
    let script = [
        Answer::Problem(BRegProblemCode::MutationConflict),
        Answer::Receipt,
    ];
    let (observed, ..) = attempt(ALL, Mode::Dispatch, &script).await;
    let Observation::Confirmed {
        output, evidence, ..
    } = observed
    else {
        panic!("the commit is the result")
    };
    assert_eq!(
        output,
        json!({"status":"committed","item":ITEM,"version":1})
    );
    assert_eq!(evidence["applicationId"], APPLICATION);
}

#[tokio::test]
async fn an_unclear_settlement_is_never_a_refusal() {
    for unclear in [
        Answer::Lost,
        Answer::Unclear,
        Answer::Problem(BRegProblemCode::ServiceUnavailable),
        Answer::Problem(BRegProblemCode::IdempotencyConflict),
    ] {
        let script = [Answer::Problem(BRegProblemCode::ActionRefused), unclear];
        let (observed, ..) = attempt(ALL, Mode::Dispatch, &script).await;
        assert!(matches!(observed, Observation::Unknown));
    }
    let script = [
        Answer::Problem(BRegProblemCode::ActionRefused),
        Answer::Problem(BRegProblemCode::ProfileNotAuthorized),
    ];
    let (observed, ..) = attempt(ALL, Mode::Dispatch, &script).await;
    assert!(matches!(observed, Observation::Denied));
}

#[tokio::test]
async fn an_unclear_send_is_neither_settled_nor_a_refusal() {
    use BRegProblemCode::*;
    for (answer, unknown) in [
        (Answer::Lost, true),
        (Answer::Unclear, true),
        (Answer::Problem(ServiceUnavailable), true),
        (Answer::Problem(IdempotencyConflict), false),
        (Answer::Mismatched(ActionRefused, 503), true),
        (Answer::Mismatched(ActionRefused, 409), true),
    ] {
        let (observed, calls, _) = attempt(ALL, Mode::Dispatch, &[answer]).await;
        if unknown {
            assert!(matches!(observed, Observation::Unknown));
        } else {
            assert!(matches!(observed, Observation::Invalid));
        }
        assert_eq!(calls.len(), 1, "a send that is unclear is not settled");
    }
    let denied = [Answer::Problem(ProfileNotAuthorized)];
    let (observed, calls, _) = attempt(ALL, Mode::Dispatch, &denied).await;
    assert!(matches!(observed, Observation::Denied));
    assert_eq!(calls.len(), 1);
}

#[tokio::test]
async fn a_refusal_without_a_path_stops_the_run() {
    use BRegProblemCode::*;
    for (codes, code) in [
        (&["committed"][..], ActionRefused),
        (&["committed"][..], MutationConflict),
        (&["committed", "conflict"][..], ActionRefused),
        (&["committed", "refused"][..], MutationConflict),
    ] {
        let (observed, calls, _) = attempt(codes, Mode::Dispatch, &[Answer::Problem(code)]).await;
        assert!(matches!(observed, Observation::Invalid));
        assert_eq!(calls.len(), 1, "nothing settles a refusal without a path");
    }
    let refused = [Answer::Problem(PreconditionFailed)];
    let (observed, ..) = attempt(&["committed", "refused"], Mode::Dispatch, &refused).await;
    assert!(matches!(observed, Observation::ConditionRefused));
}

#[tokio::test]
async fn recovery_never_turns_a_refused_lookup_into_a_result() {
    // A worker that stops between settlement and its own record finds only a
    // spent key. The reason is gone, so an operator has to look.
    use BRegProblemCode::*;
    for code in [IdempotencyConflict, ActionRefused, PreconditionFailed] {
        for mode in [Mode::Lookup, Mode::Close] {
            let (observed, calls, _) = attempt(ALL, mode, &[Answer::Problem(code)]).await;
            assert!(matches!(observed, Observation::Invalid), "{code:?}");
            assert_eq!(calls.len(), 1);
        }
    }
    let (observed, ..) = attempt(ALL, Mode::Close, &[Answer::Prevented]).await;
    assert!(matches!(observed, Observation::Closed { .. }));
}

// SPDX-License-Identifier: Apache-2.0
//! A search for one record against a register that answers over HTTP.
use super::*;
use registry_breg_client::{BRegProblemCode, REGISTRY_RECORD_PROFILE_IDENTIFIER};
use registry_platform_httputil::{client::StaticToken, PeerPolicy};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
const FOUND: &str = "0b0e1c5e-0d5c-4c5e-8f0e-1a2b3c4d5e6f";
const OTHER: &str = "1b0e1c5e-0d5c-4c5e-8f0e-1a2b3c4d5e6f";
const HOLDER: &str = "Invented Holder";

fn metadata() -> Value {
    let field = |id: &str, schema: Value| {
        json!({"id":id,"apiName":id,"label":id,"schema":schema,"required":true,
            "nullable":false,"readOnly":false,"removable":false})
    };
    json!({
        "id":"records","version":"1","revision":ContentDigest::for_bytes(b"registry"),
        "metadataVersion":"2","actions":[],
        "recordTypes":[{"id":"licence","datasetIdentifier":"data","route":"licences",
            "operations":[{"operation":"list","accessProfile":"reader"}],
            "readableFields":["number","holder"],"schema":"/v1/schemas/licence"}],
        "operations":[{
            "id":"records.licence.list","method":"GET","path":"/v1/records/licences",
            "operation":"list","sourceRecordType":"licence","responseRecordType":"licence",
            "accessProfile":"reader","requiredCapabilities":[],"recordTypeLabel":"Licences",
            "identifier":{"apiName":"id","location":"envelope"},"titleFields":[],
            "fields":[field("number",json!({"type":"string","minLength":4,"maxLength":20})),
                field("holder",json!({"type":"string","minLength":1,"maxLength":80}))],
            "readableFields":["number","holder"],"readableRequestFields":[],
            "createWritableFields":[],"patchWritableFields":[],"selectors":[],
            "request":{"fieldNames":"api","queryParameters":["$select"]},
            "query":{"kind":"list",
                "selectableFields":[{"id":"holder","apiName":"holder"}],
                "filterableFields":[{"id":"number","apiName":"number","operators":["equals"]}],
                "sortableFields":[],"allowCount":false,"defaultPageSize":25,
                "maximumPageSize":100,"maximumFilterClauses":8,"maximumInValues":16,
                "pagination":{"parameter":"cursor","responsePath":"pageInfo.nextCursor",
                    "exclusive":true},
                "temporal":null}
        }]
    })
}

fn rows(ids: &[&str], cursor: Value) -> (u16, Value) {
    let items: Vec<_> = ids
        .iter()
        .map(|id| json!({"recordId":id,"revisionId":"4","domainData":{"holder":HOLDER}}))
        .collect();
    (
        200,
        json!({"items":items,"pageInfo":{"nextCursor":cursor},
            "meta":{"registryId":"records","datasetId":"data","recordTypeId":"licence"}}),
    )
}

fn problem_type(code: BRegProblemCode) -> String {
    format!(
        "https://id.registrystack.org/problems/registry-breg/{}",
        code.code().replace('.', "/")
    )
}

/// A register with one answer to every list, or none, and what it was asked.
async fn serve(
    metadata: Value,
    answer: Option<(u16, Value)>,
) -> (BaseRegistryClient, Arc<Mutex<Vec<Url>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base: Url = format!("http://{}/", listener.local_addr().unwrap())
        .parse()
        .unwrap();
    let lists = Arc::new(Mutex::new(Vec::new()));
    let (seen, origin) = (lists.clone(), base.clone());
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let target = head.split(' ').nth(1).unwrap();
            let list = !target.starts_with("/v1/registry");
            let reply = if list {
                seen.lock().unwrap().push(origin.join(target).unwrap());
                answer.clone()
            } else {
                Some((200, metadata.clone()))
            };
            let Some((status, body)) = reply else {
                continue;
            };
            let link = if list && status == 200 {
                format!(
                    "link: <{REGISTRY_RECORD_PROFILE_IDENTIFIER}>; rel=\"profile\", \
                     </v1/schemas/licence>; rel=\"describedby\"\r\n"
                )
            } else {
                String::new()
            };
            let media = if status == 200 {
                "json"
            } else {
                "problem+json"
            };
            let body = body.to_string();
            let reply = format!(
                "HTTP/1.1 {status} Answer\r\ncontent-type: application/{media}\r\n\
                 content-length: {}\r\ncache-control: no-store\r\n\
                 vary: authorization, accept\r\n{link}\
                 traceparent: 00-{TRACE}-00f067aa0ba902b7-01\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let client = BaseRegistryClient::new(
        BaseRegistryClientConfig::new(base, PeerPolicy::AcceptDevelopmentPeer)
            .with_token_provider(Arc::new(StaticToken::new("disposable").unwrap())),
    )
    .unwrap();
    (client, lists)
}

fn configuration() -> Value {
    json!({"source":"records","registryRevision":ContentDigest::for_bytes(b"registry"),
        "lookup":{"recordType":"licence","route":"licences","dataset":"data",
            "equals":{"number":"typed"},"identity":"recordId","version":"revision",
            "fields":{"holder":"holder"}}})
}

fn contract() -> Value {
    json!({
        "activity":"read-record","recipient":"records","purpose":"intake",
        "settings":{"projection":"by-number"},
        "inputs":{"typed":{"type":"string","maximumLength":40,"allowEmpty":true,
            "basis":"proposed"}},
        "origins":{},
        "outputs":{
            "status":{"type":"code","basis":"confirmed","codes":["one","none","several"]},
            "recordId":{"type":"reference","basis":"confirmed","on":["one"]},
            "revision":{"type":"integer","minimum":1,"maximum":9007199254740991_i64,
                "basis":"confirmed","on":["one"]},
            "holder":{"type":"string","maximumLength":80,"basis":"confirmed","on":["one"]}},
        "recovery":{"method":"read","protection":"none","maximumAttempts":3,
            "retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400},
        "native":{"project":"records","revision":ContentDigest::for_bytes(b"registry"),
            "recordType":"licence","inputs":{"typed":"number"},
            "outputs":{"holder":"holder"},"effects":[]}
    })
}

fn register(client: BaseRegistryClient) -> Register {
    let config: Config = serde_json::from_value(configuration()).unwrap();
    let export: Operation = serde_json::from_value(contract()).unwrap();
    check_contract(&config, &export, "breg.records").unwrap();
    Register {
        config,
        process: "intake".into(),
        step: "find".into(),
        operation: "register.find".into(),
        export,
        binding: Binding {
            destination: "breg.records".into(),
            audience: "urn:example:records".into(),
            role: "worker".into(),
            kind: registry_flow::Kind::Read,
            owner_expiry: false,
            maximum_attempts: 3,
            retry_delay_seconds: 5,
            attempt_timeout_milliseconds: 3000,
            recovery_seconds: 3600,
            receipt_seconds: 3600,
            business_uniqueness: false,
        },
        profile: "reader".into(),
        client,
        group: None,
        proofs: BTreeMap::new(),
        readers: BTreeMap::new(),
    }
}

/// Search for one typed number and return what the register was asked.
async fn search(
    metadata: Value,
    answer: Option<(u16, Value)>,
    typed: &str,
) -> (Observation, Vec<Url>) {
    let (client, lists) = serve(metadata, answer).await;
    let owner = register(client);
    let request = Invocation {
        run: Uuid::new_v4(),
        step: owner.step.clone(),
        operation: owner.operation.clone(),
        operation_key: Uuid::new_v4().to_string(),
        destination: owner.binding.destination.clone(),
        audience: owner.binding.audience.clone(),
        service_role: owner.binding.role.clone(),
        binding_revision: ContentDigest::for_bytes(b"binding").as_str().to_owned(),
        deadline_seconds: None,
        call: json!({"projection":"by-number","operation":owner.operation,"step":owner.step,
            "values":{"typed":typed}}),
        protected: json!({"process":owner.process}),
    };
    let observed = owner.observe(&request, Mode::Dispatch, None).await;
    let lists = lists.lock().unwrap().clone();
    (observed, lists)
}

#[tokio::test]
async fn one_record_is_the_same_evidence_as_a_read_by_its_id() {
    let answer = Some(rows(&[FOUND], Value::Null));
    let (observed, lists) = search(metadata(), answer, "L-1' or true").await;
    let Observation::Confirmed {
        output, evidence, ..
    } = observed
    else {
        panic!("one record is a result")
    };
    assert_eq!(
        output,
        json!({"status":"one","recordId":FOUND,"revision":4,"holder":HOLDER})
    );
    assert_eq!(lists.len(), 1);
    let asked: BTreeMap<_, _> = lists[0].query_pairs().into_owned().collect();
    // The typed text stays one value and never becomes a condition.
    assert_eq!(asked["$filter"], "number eq 'L-1'' or true'");
    assert_eq!(asked["$select"], "holder");
    assert_eq!(asked["limit"], "2");

    // A later step changes this record at the revision that the search saw.
    let target: Target = serde_json::from_value(json!({
        "route":"licences","dataset":"data","recordType":"licence","field":"holder"
    }))
    .unwrap();
    let source = json!({"operation":"register.find","output":output,"evidence":evidence});
    let (revision, field) = target
        .established("records", &source, "recordId", FOUND)
        .unwrap();
    assert_eq!((revision, field), (4, Some(json!(HOLDER))));
    assert!(target
        .established("records", &source, "recordId", OTHER)
        .is_err());
}

#[tokio::test]
async fn none_and_several_leave_nothing_of_a_record_in_the_run() {
    for (ids, cursor, status) in [
        (&[][..], Value::Null, "none"),
        (&[FOUND, OTHER][..], Value::Null, "several"),
        (&[FOUND, OTHER][..], json!("more"), "several"),
    ] {
        let (observed, _) = search(metadata(), Some(rows(ids, cursor)), "L-100").await;
        let Observation::Confirmed {
            output, evidence, ..
        } = observed
        else {
            panic!("{status} is a result")
        };
        assert_eq!(output, json!({ "status": status }));
        let kept = evidence.to_string();
        for private in [FOUND, OTHER, HOLDER, "L-100"] {
            assert!(!kept.contains(private), "{kept}");
        }
    }
    // One row and a promise of more is not an answer that a run can rest on.
    let answer = Some(rows(&[FOUND], json!("more")));
    let (observed, _) = search(metadata(), answer, "L-100").await;
    assert!(!matches!(observed, Observation::Confirmed { .. }));
}

#[tokio::test]
async fn a_value_that_the_register_cannot_look_for_finds_nothing() {
    // A control character, and a text below or above the field's own length.
    for typed in ["L-1\t00", "L-10\n", "", "L-1", "L-0000000000000000000000"] {
        let answer = Some(rows(&[FOUND], Value::Null));
        let (observed, lists) = search(metadata(), answer, typed).await;
        assert!(matches!(observed, Observation::Confirmed { output, .. }
            if output == json!({"status":"none"})));
        assert!(lists.is_empty(), "a question that the register refuses");
    }
    // A register can demand a least number of characters.
    let mut demanding = metadata();
    demanding["operations"][0]["query"]["requiredFilters"] =
        json!([{"fields":["number"],"minimumLength":6}]);
    for (typed, status, asked) in [("L-100", "none", 0), ("L-1000", "one", 1)] {
        let answer = Some(rows(&[FOUND], Value::Null));
        let (observed, lists) = search(demanding.clone(), answer, typed).await;
        let Observation::Confirmed { output, .. } = observed else {
            panic!("{typed} has a result")
        };
        assert_eq!((&output["status"], lists.len()), (&json!(status), asked));
    }
}

#[tokio::test]
async fn a_refused_question_is_never_the_result_none() {
    use BRegProblemCode::*;
    for (code, title, denied) in [
        // The register does not know the condition or cannot search the field.
        (QueryInvalid, "Bad Request", false),
        (QueryFilterRequired, "Bad Request", false),
        (ProfileNotAuthorized, "Forbidden", true),
    ] {
        let refusal = json!({
            "type":problem_type(code),"title":title,"status":code.status(),
            "detail":code.detail(),"code":code.code(),"traceId":TRACE});
        let (observed, lists) = search(metadata(), Some((code.status(), refusal)), "L-100").await;
        assert!(!lists.is_empty());
        assert!(
            if denied {
                matches!(observed, Observation::Denied)
            } else {
                matches!(observed, Observation::Invalid)
            },
            "{code:?}"
        );
    }
}

#[tokio::test]
async fn a_register_that_is_away_gives_no_result() {
    let (observed, lists) = search(metadata(), None, "L-100").await;
    assert!(matches!(observed, Observation::Unknown));
    assert!(!lists.is_empty());
}

#[tokio::test]
async fn a_missing_grant_stops_the_step_and_asks_nothing() {
    for (path, value, denied) in [
        // The field is not searchable, or not searchable by equality.
        ("/operations/0/query/filterableFields", json!([]), false),
        (
            "/operations/0/query/filterableFields/0/operators",
            json!(["in"]),
            false,
        ),
        ("/operations/0/query/selectableFields", json!([]), false),
        ("/operations/0/query/maximumPageSize", json!(1), false),
        ("/operations/0/query/kind", json!("snapshot"), false),
        // The register demands a condition that the search does not have.
        (
            "/operations/0/query/requiredFilters",
            json!([{"fields":["holder"]}]),
            false,
        ),
        // The service may not read the field, or not list the records.
        ("/operations/0/readableFields", json!(["number"]), true),
        ("/operations", json!([]), true),
    ] {
        let mut limited = metadata();
        if path == "/operations" {
            limited["recordTypes"][0]["operations"] = json!([]);
        }
        let (parent, name) = path.rsplit_once('/').unwrap();
        limited.pointer_mut(parent).unwrap()[name] = value;
        // The register still describes itself. Only the grant is too small.
        registry_breg_client::BRegMetadata::from_slice(limited.to_string().as_bytes()).unwrap();
        let answer = Some(rows(&[FOUND], Value::Null));
        let (observed, lists) = search(limited, answer, "L-100").await;
        assert!(
            if denied {
                matches!(observed, Observation::Denied)
            } else {
                matches!(observed, Observation::Invalid)
            },
            "{path}"
        );
        assert!(lists.is_empty(), "{path}");
    }
}

/// The register as somebody edited it after the contract was approved.
fn edited(edit: impl FnOnce(&mut Value)) -> Value {
    let mut register = metadata();
    register["revision"] = json!(ContentDigest::for_bytes(b"edited"));
    edit(&mut register);
    // The register still describes itself completely.
    registry_breg_client::BRegMetadata::from_slice(register.to_string().as_bytes()).unwrap();
    register
}

fn with_note(schema: Value) -> Value {
    edited(|register| {
        let push = |register: &mut Value, list: &str, item: Value| {
            let list = register.pointer_mut(list).unwrap();
            list.as_array_mut().unwrap().push(item);
        };
        let field = json!({"id":"note","apiName":"note","label":"Note","schema":schema,
            "required":false,"nullable":false,"readOnly":false,"removable":false});
        push(register, "/operations/0/fields", field);
        push(register, "/operations/0/readableFields", json!("note"));
        push(register, "/recordTypes/0/readableFields", json!("note"));
    })
}

#[tokio::test]
async fn an_edit_that_the_step_does_not_use_changes_nothing() {
    for register in [
        edited(|_| {}),
        edited(|r| {
            r.pointer_mut("/operations/0").unwrap()["recordTypeLabel"] = json!("Permits to fish");
            r.pointer_mut("/operations/0/fields/1").unwrap()["label"] = json!("Name");
        }),
        // A field that no step reads appears, and later has another type.
        with_note(json!({"type":"string","maxLength":80})),
        with_note(json!({"type":"integer"})),
    ] {
        let answer = Some(rows(&[FOUND], Value::Null));
        let (observed, lists) = search(register, answer, "L-100").await;
        let Observation::Confirmed { output, .. } = observed else {
            panic!("the search still works")
        };
        assert_eq!(output["status"], "one");
        assert_eq!(lists.len(), 1);
    }
}

#[tokio::test]
async fn a_used_field_with_another_type_stops_the_step_and_is_named() {
    for (place, name) in [(0, "number"), (1, "holder")] {
        let changed = edited(|r| {
            r.pointer_mut("/operations/0/fields").unwrap()[place]["schema"] =
                json!({"type":"integer"});
        });
        let answer = Some(rows(&[FOUND], Value::Null));
        let (observed, lists) = search(changed.clone(), answer, "L-100").await;
        assert!(matches!(observed, Observation::Invalid), "{name}");
        assert!(lists.is_empty(), "{name}");

        let (client, _) = serve(changed, None).await;
        let owner = register(client);
        let error = owner.preflight().await.unwrap_err();
        let problem = owner
            .config
            .preflight_problem("register.find", &error)
            .unwrap();
        assert_eq!(problem.code, "flow.register.contract-changed");
        assert!(
            problem.message.contains(&format!("the field {name} ")),
            "{name}"
        );
    }
}

#[test]
fn an_installation_names_exactly_what_the_contract_states() {
    let check = |config: Value, contract: Value| {
        check_contract(
            &serde_json::from_value(config).unwrap(),
            &serde_json::from_value(contract).unwrap(),
            "breg.records",
        )
    };
    let with = |mut document: Value, path: &str, value: Value| {
        let (parent, name) = path.rsplit_once('/').unwrap();
        document.pointer_mut(parent).unwrap()[name] = value;
        document
    };
    check(configuration(), contract()).unwrap();
    for (path, value) in [
        ("/lookup/equals", json!({})),
        ("/lookup/equals", json!({"number":"other"})),
        ("/lookup/equals", json!({"number":"typed","holder":"typed"})),
        ("/lookup/identity", json!("record")),
        ("/lookup/version", json!("recordId")),
        ("/lookup/fields", json!({})),
        ("/lookup/fields", json!({"holder":"holder","name":"holder"})),
        ("/lookup/proposed", json!(["holder"])),
    ] {
        let config = with(configuration(), path, value);
        assert!(check(config, contract()).is_err(), "{path}");
    }
    for (path, value) in [
        ("/outputs/status/codes", json!(["one"])),
        (
            "/outputs/status/codes",
            json!(["one", "none", "several", "other"]),
        ),
        ("/outputs/holder/on", json!([])),
        ("/outputs/recordId/on", json!(["one", "several"])),
        ("/outputs/revision/basis", json!("proposed")),
        ("/inputs/typed/optional", json!(true)),
        ("/native/inputs", json!({})),
    ] {
        let contract = with(contract(), path, value);
        assert!(check(configuration(), contract).is_err(), "{path}");
    }
}

#[test]
fn an_installation_searches_by_the_approved_field_and_no_other() {
    let accepts = |config: Value| {
        let variant: crate::components::Variant =
            serde_json::from_value(json!({"settings":{},"register":config})).unwrap();
        let export: Operation = serde_json::from_value(contract()).unwrap();
        variant.accepts(&export)
    };
    assert!(accepts(configuration()));
    for (path, value) in [
        ("/lookup/equals", json!({"holder":"typed"})),
        ("/lookup/fields/holder", json!("number")),
        ("/lookup/recordType", json!("permit")),
        (
            "/registryRevision",
            json!(ContentDigest::for_bytes(b"other")),
        ),
    ] {
        let mut config = configuration();
        *config.pointer_mut(path).unwrap() = value;
        assert!(!accepts(config), "{path}");
    }
}

#[test]
fn a_refused_step_names_the_grants_that_it_needs() {
    let config: Config = serde_json::from_value(configuration()).unwrap();
    let problem = config
        .preflight_problem("register.find", &Error::Denied)
        .unwrap();
    assert_eq!(problem.path, "/providers/register/operations/find");
    for words in [
        "list on licence",
        "number under filterableFields",
        "holder readable",
    ] {
        assert!(problem.suggested_action.contains(words), "{words}");
    }
    assert!(config
        .preflight_problem("register.find", &Error::Unavailable)
        .is_none());

    let change: Config = serde_json::from_value(json!({
        "source":"records","registryRevision":ContentDigest::for_bytes(b"registry"),
        "action":{"name":"relabel","definitionRevision":ContentDigest::for_bytes(b"action"),
            "inputs":{"licence":"licence"},
            "targets":{"licence":{"route":"licences","dataset":"data","recordType":"licence",
                "field":"holder"}},
            "effects":{"changed":{"recordType":"licence","target":"licence"}}}
    }))
    .unwrap();
    let problem = change
        .preflight_problem("register.change", &Error::Denied)
        .unwrap();
    assert!(problem
        .suggested_action
        .contains("get on licence with the field holder readable"));
}

// SPDX-License-Identifier: Apache-2.0
//! The record of an action as the register has it just before the action is
//! prepared. The register runs on this machine and answers over HTTP.
use super::*;
use crate::caller::tokens::FLOW;
use registry_breg_client::REGISTRY_RECORD_PROFILE_IDENTIFIER;
use registry_platform_httputil::{client::StaticToken, PeerPolicy};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ITEM: &str = "0b0e1c5e-0d5c-4c5e-8f0e-1a2b3c4d5e6f";
const OTHER: &str = "1b0e1c5e-0d5c-4c5e-8f0e-1a2b3c4d5e6f";
const DECIDED: u64 = 4;
const ACTION: &str = "/v1/actions/update-item";

fn metadata() -> Value {
    let text = json!({"type":"string","minLength":1,"maxLength":16});
    let route = |suffix: &str, id: &str, keyed: bool| {
        json!({"method":"POST","path":format!("{ACTION}{suffix}"),
            "operationId":format!("actions.update-item.{id}"),"requiresIdempotencyKey":keyed,
            "inputSchema":format!("action-update-item-{id}-input"),
            "responseSchema":format!("action-update-item-{id}-response")})
    };
    json!({
        "id":"records","version":"1","revision":ContentDigest::for_bytes(b"registry"),
        "metadataVersion":"2",
        "recordTypes":[{"id":"item","datasetIdentifier":"data","route":"items",
            "operations":[{"operation":"get","accessProfile":"reader"}],
            "readableFields":["label"],"schema":"/v1/schemas/item"}],
        "operations":[{"id":"records.item.get","method":"GET","path":"/v1/records/items/{record_id}",
            "operation":"get","sourceRecordType":"item","responseRecordType":"item",
            "accessProfile":"reader","requiredCapabilities":[],"recordTypeLabel":"Items",
            "identifier":{"apiName":"id","location":"envelope"},"titleFields":[],
            "fields":[{"id":"label","apiName":"label","label":"Label","schema":text,
                "required":true,"nullable":false,"readOnly":true,"removable":false}],
            "readableFields":["label"],"readableRequestFields":[],"createWritableFields":[],
            "patchWritableFields":[],"selectors":[],"query":null,
            "request":{"queryParameters":["accessProfile","$select"]}}],
        "actions":[{
            "id":"update-item","apiName":"updateItem","revision":ContentDigest::for_bytes(b"action"),
            "display":{},"execution":{"mode":"immediate"},"route":ACTION,
            "conditionRoute":format!("{ACTION}/target-conditions"),
            "inputMode":"fixed","maximumInputStringBytes":null,
            "inputs":[
                {"id":"target","apiName":"targetId","required":true,"nullable":false,
                    "classification":"internal","schema":{"type":"string","format":"uuid"},
                    "fieldType":{"type":"reference","target":"item","onDelete":"restrict"}},
                {"id":"label","apiName":"label","required":true,"nullable":false,
                    "classification":"internal","schema":text,
                    "fieldType":{"type":"string","minimumLength":1,"maximumLength":16}}],
            "referenceInputs":[{"input":"target","apiName":"targetId","targetRecordType":"item"}],
            "requiredConditionKeys":["targetId"],
            "resultEffects":[{"effect":"item","recordType":"item","operation":"patch"}],
            "access":{"selectedProfile":"writer"},
            "immediateBinding":{"version":1,"receiptLookup":true,"targets":{"item":"targetId"},
                "approvalDigest":null},
            "routes":{"invoke":route("", "invoke", true),
                "targetConditions":route("/target-conditions", "target-conditions", false)},
            "bounds":{"maximumTargets":16,"maximumFieldMutations":128,"maximumSnapshotBytes":2097152}
        }]
    })
}

/// The answer to a read of the record.
fn record(id: &str, revision: &str, label: &str) -> Value {
    json!({"data":{"recordId":id,"revisionId":revision,"domainData":{"label":label}},
        "meta":{"registryId":"records","datasetId":"data","recordTypeId":"item"}})
}

/// Every request that is not a read of the register's own description.
type Calls = Arc<Mutex<Vec<String>>>;

async fn serve(record: Value) -> (BaseRegistryClient, BaseRegistryClient, Calls) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}/", listener.local_addr().unwrap());
    let calls = Calls::default();
    let seen = calls.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(stream.read_u8().await.unwrap());
            }
            let head = String::from_utf8(head).unwrap();
            let length = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map_or(0, |(_, n)| n.trim().parse().unwrap());
            stream.read_exact(&mut vec![0; length]).await.unwrap();
            let target = head.split(' ').nth(1).unwrap();
            let path = target.split('?').next().unwrap();
            if path != "/v1/registry" {
                seen.lock().unwrap().push(path.to_owned());
            }
            let mut headers = String::new();
            let body = if path == "/v1/registry" {
                metadata()
            } else if path.starts_with("/v1/records/items/") {
                let revision = record["data"]["revisionId"].as_str().unwrap();
                headers = format!(
                    "etag: \"breg-record-{revision}\"\r\nlink: \
                     <{REGISTRY_RECORD_PROFILE_IDENTIFIER}>; rel=\"profile\", \
                     </v1/schemas/item>; rel=\"describedby\"\r\n"
                );
                record.clone()
            } else {
                assert!(path.ends_with("/target-conditions"), "{path}");
                json!({"preconditions":{"targetId":{"ifMatch":"\"opaque\""}}})
            }
            .to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 cache-control: no-store\r\nvary: authorization, accept\r\n\
                 registry-action-settlement: by-key-v1\r\n\
                 traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\
                 connection: close\r\n{headers}\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let client = || {
        BaseRegistryClient::new(
            BaseRegistryClientConfig::new(
                origin.parse().unwrap(),
                PeerPolicy::AcceptDevelopmentPeer,
            )
            .with_token_provider(Arc::new(StaticToken::new(FLOW).unwrap()))
            .with_maximum_mutation_retries(0),
        )
        .unwrap()
    };
    (client(), client(), calls)
}

/// One change of a record that an earlier step of the run had read.
fn register(writer: BaseRegistryClient, reader: BaseRegistryClient) -> Register {
    let config: Config = serde_json::from_value(json!({
        "source":"records","registryRevision":ContentDigest::for_bytes(b"registry"),
        "action":{"name":"update-item","definitionRevision":ContentDigest::for_bytes(b"action"),
            "inputs":{"targetId":"item","label":"label"},
            "targets":{"targetId":{"route":"items","recordType":"item","dataset":"data","field":"label"}},
            "effects":{"item":{"recordType":"item","target":"targetId","revision":"version"}}}
    }))
    .unwrap();
    let export: Operation = serde_json::from_value(json!({
        "activity":"run-registry-action","recipient":"records","purpose":"correct",
        "settings":{"action":"update-item"},"exclusiveKey":"item","origins":{},
        "inputs":{"item":{"type":"reference"},"label":{"type":"string","maximumLength":16}},
        "outputs":{"status":{"type":"code","basis":"confirmed","codes":["committed","conflict"]},
            "version":{"type":"integer","basis":"confirmed","on":["committed"],
                "minimum":1,"maximum":9007199254740991_i64}},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"business-key",
            "maximumAttempts":3,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400}
    }))
    .unwrap();
    check_contract(&config, &export, "breg.records").unwrap();
    Register {
        config,
        process: "correct".into(),
        step: "write".into(),
        operation: "breg.records.update".into(),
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
        client: writer,
        token: Arc::new(StaticToken::new(FLOW).unwrap()),
        group: None,
        proofs: BTreeMap::from([(
            "item".into(),
            Proof {
                step: "read".into(),
                operation: "breg.records.read".into(),
                group: "record".into(),
                field: "item".into(),
            },
        )]),
        readers: BTreeMap::from([(
            "targetId".into(),
            Reader {
                client: reader,
                profile: "reader".into(),
            },
        )]),
    }
}

/// Prepare the action after the register has this record, and name the calls.
async fn prepare(record: Value) -> (Result<Option<Value>>, Vec<String>) {
    let (writer, reader, calls) = serve(record).await;
    let owner = register(writer, reader);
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
        call: json!({"action":"update-item","operation":owner.operation,"step":owner.step,
            "values":{"item":ITEM,"label":"second"}}),
        protected: json!({"process":owner.process,"roles":{"record":"read.item"},"steps":{"read":{
            "operation":"breg.records.read","output":{"item":ITEM,"shown":"first"},
            "evidence":{"recordId":ITEM,"recordType":"item","source":"records","revision":DECIDED,
                "dataset":"data","route":"items","selection":{"shown":"label"},"identity":"item",
                "historical":false}}}}),
    };
    let prepared = owner.prepare(&request).await;
    let calls = calls.lock().unwrap().clone();
    (prepared, calls)
}

fn conditions_then_record() -> [String; 2] {
    [
        format!("{ACTION}/target-conditions"),
        format!("/v1/records/items/{ITEM}"),
    ]
}

#[tokio::test]
async fn an_action_on_the_decided_revision_is_prepared() {
    let (prepared, calls) = prepare(record(ITEM, "4", "first")).await;
    let command = prepared.unwrap().unwrap()["command"].clone();
    assert!(command.as_str().unwrap().contains("second"));
    assert_eq!(calls, conditions_then_record());
}

#[tokio::test]
async fn a_later_revision_is_a_conflict_and_the_action_never_leaves() {
    // The value that the decision used may have changed with it or not.
    for label in ["first", "changed"] {
        for revision in ["5", "9"] {
            let (prepared, calls) = prepare(record(ITEM, revision, label)).await;
            assert_eq!(prepared, Err(Error::Conflict), "{revision} {label}");
            assert_eq!(calls, conditions_then_record());
        }
    }
}

#[tokio::test]
async fn any_other_difference_is_no_change_of_the_record() {
    let mut other_type = record(ITEM, "5", "first");
    other_type["meta"]["datasetId"] = json!("other");
    for answer in [
        // The same revision cannot have another value.
        record(ITEM, "4", "changed"),
        record(ITEM, "3", "first"),
        record(OTHER, "5", "first"),
        other_type,
    ] {
        let (prepared, calls) = prepare(answer.clone()).await;
        assert_eq!(prepared, Err(Error::Invalid), "{answer}");
        assert!(!calls.contains(&ACTION.to_owned()));
    }
}

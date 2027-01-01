// SPDX-License-Identifier: Apache-2.0
use super::{answer, direct::Config, unread};
use crate::proxy_tests::{pages, received};
use registry_flow::Error;
use registry_flow_core::{external::HttpRequest, Operation};
use registry_platform_httputil::PeerPolicy;
use serde_json::{json, Value};

fn policy() -> Value {
    json!({"enabled":true,"effect":"read","recipient":"district","purpose":"check","methods":["GET"],
        "destination":"unrestricted","authentication":"none","network":"private",
        "transport":"private-network-plaintext","allowedPrivateCidrs":["10.20.30.0/24"],
        "connectTimeoutMilliseconds":500,"attemptTimeoutMilliseconds":2000,
        "maximumRequestBytes":8192,"maximumResponseBytes":256,"maximumRequestsPerMinute":60})
}
fn dynamic() -> Value {
    json!({"connection":"directory","destination":"unrestricted","method":"GET","effect":"read",
        "url":{"from":"link"},"inputs":{"link":{"type":"string","maximumLength":1024}},
        "headers":{"Accept":{"value":"application/json"}},
        "recovery":{"method":"read","protection":"none","maximumAttempts":2,"retryDelaySeconds":1,"windowSeconds":15,"evidenceSeconds":60},
        "responses":{"200":{"status":"ok","fields":{"name":{"type":"string","pointer":"/name","maximumLength":32}}},
            "202":{"status":"received"}},"afterBudget":"not-checked"})
}

#[test]
fn explicit_network_and_limits_are_required() {
    let request: HttpRequest = serde_json::from_value(dynamic()).unwrap();
    let check = |v: Value| {
        serde_json::from_value::<Config>(v).is_ok_and(|config| {
            config
                .check(&request.mapping(), &request.inputs, &request.recovery, None)
                .is_ok()
        })
    };
    assert!(check(policy()));
    for (field, bad) in [
        ("enabled", json!(false)),
        ("network", json!(null)),
        ("methods", json!(["POST"])),
        ("authentication", json!("bearer")),
        ("allowedPrivateCidrs", json!([])),
        ("allowedPrivateCidrs", json!(["127.0.0.1/32"])),
        ("maximumResponseBytes", json!(0)),
        ("maximumRequestsPerMinute", json!(0)),
        ("endpoint", json!("https://example.test/")),
        ("connectTimeoutMilliseconds", json!(4000)),
        ("destination", json!("fixed")),
    ] {
        let mut v = policy();
        v[field] = bad;
        assert!(!check(v), "{field}");
    }
}

fn booking() -> Value {
    json!({"connection":"inspection","method":"POST","effect":"write","path":"/visits",
        "inputs":{"applicationRef":{"type":"string","maximumLength":48}},
        "body":{"json":{"/application":{"from":"applicationRef"},"/requestKey":{"from":"operationKey"}}},
        "mediaType":"application/json","responses":{"201":{"status":"booked",
        "fields":{"visit":{"type":"string","maximumLength":64,"pointer":"/id"}}},
        "409":{"status":"unavailable","when":{"pointer":"/code","equals":"slot_taken"}}},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"business-key",
        "maximumAttempts":2,"retryDelaySeconds":1,"windowSeconds":15,"evidenceSeconds":60}})
}

fn booking_grant() -> Value {
    let mut v = policy();
    v["destination"] = json!("fixed");
    v["effect"] = json!("write");
    v["path"] = json!("/visits");
    v["methods"] = json!(["POST"]);
    v["authentication"] = json!("bearer");
    v["transport"] = json!("verified-tls");
    v["protocol"] = json!({"lookupPath":"/visits/by-request/{operationKey}",
        "settlementPath":"/visits/by-request/{operationKey}/settle",
        "committedStatus":201,"idPointer":"/id","retired":{"pointer":"/code","equals":"key_retired"},
        "nonCommit":{"pointer":"/code","equals":"slot_taken"}});
    v
}

#[test]
fn no_recovery_without_an_independent_owner_binding() {
    let request: HttpRequest = serde_json::from_value(booking()).unwrap();
    let origin = url::Url::parse("https://10.20.30.5").unwrap();
    let check = |v: Value| {
        serde_json::from_value::<Config>(v).is_ok_and(|config| {
            config
                .check(
                    &request.mapping(),
                    &request.inputs,
                    &request.recovery,
                    Some(&origin),
                )
                .is_ok()
        })
    };
    assert!(check(booking_grant()));
    for (path, bad) in [
        ("/protocol", json!(null)),
        ("/protocol/lookupPath", json!("/visits/latest")),
        ("/protocol/settlementPath", json!("/visits")),
        ("/protocol/committedStatus", json!(202)),
        ("/protocol/nonCommit/equals", json!("different")),
        ("/protocol/idPointer", json!("/bad~2")),
        ("/path", json!("/other")),
        ("/methods", json!(["PATCH"])),
        ("/effect", json!("read")),
        ("/authentication", json!("none")),
        ("/transport", json!("private-network-plaintext")),
    ] {
        let mut v = booking_grant();
        *v.pointer_mut(path).unwrap() = bad;
        assert!(!check(v), "{path}");
    }
}

/// A partner has no mark in a plain read, so only an answer in the approved
/// form counts. A direct refusal of the credential still stops the run.
#[tokio::test]
async fn a_page_of_something_in_front_is_no_answer_to_a_plain_read() {
    let spec: Value = serde_json::from_str(include_str!(
        "../../../../products/flow/examples/district-hours/contracts/providers/partner.hours.json"
    ))
    .unwrap();
    let operation: Operation =
        serde_json::from_value(spec["operations"]["hours"][0].clone()).unwrap();
    let mapping = operation.fixed_read().unwrap();
    for (name, status, page) in pages() {
        let page = received(status, page).await;
        let peer = PeerPolicy::RefuseDevelopmentPeer;
        let error = answer(
            "partner.hours",
            mapping,
            &operation.outputs,
            1024,
            peer,
            page,
        )
        .await
        .map_err(|e| unread(e, status))
        .unwrap_err();
        let expected = match status {
            401 => Error::Unauthenticated,
            403 => Error::Denied,
            _ => Error::Unavailable,
        };
        assert_eq!(error, expected, "{name}");
    }
}

pub(super) mod network;

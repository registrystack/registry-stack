// SPDX-License-Identifier: Apache-2.0
use super::direct::Config;
use registry_flow_core::external::HttpRequest;
use serde_json::{json, Value};

fn policy() -> Value {
    json!({"enabled":true,"recipient":"district","purpose":"check","methods":["GET"],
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

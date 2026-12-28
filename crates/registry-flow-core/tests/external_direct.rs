// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{
    external::{HttpMapping, HttpRequest, Payload},
    Basis, Type,
};
use serde_json::{json, Value};

fn read() -> Value {
    json!({
        "connection":"links","destination":"unrestricted","url":{"from":"link"},
        "inputs":{"link":{"type":"string","maximumLength":1024}},
        "method":"GET","effect":"read","headers":{"Accept":{"value":"application/json"}},
        "recovery":{"method":"read","protection":"none","maximumAttempts":2,"retryDelaySeconds":1,"windowSeconds":15,"evidenceSeconds":60},
        "responses":{"200":{"status":"found","fields":{
            "title":{"type":"string","maximumLength":24,"pointer":"/name"},
            "httpStatus":{"type":"integer","minimum":100,"maximum":599}}},
            "202":{"status":"received"},"default":{"status":"other"}},
        "afterBudget":"not-checked"
    })
}

fn write() -> Value {
    json!({
        "connection":"inspection","path":"/visits","inputs":{"applicationRef":{"type":"string","maximumLength":96}},
        "method":"POST","effect":"write","body":{"json":{
            "/application":{"from":"applicationRef"},"/requestKey":{"from":"operationKey"}}},
        "mediaType":"application/json",
        "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
             "maximumAttempts":3,"retryDelaySeconds":1,"windowSeconds":15,"evidenceSeconds":60},
        "responses":{"201":{"status":"booked","fields":{"id":{"type":"string","maximumLength":64,"pointer":"/id"}}},
            "409":{"status":"unavailable","when":{"pointer":"/code","equals":"slot_taken"}}}
    })
}

fn refused(v: Value) -> bool {
    !serde_json::from_value::<HttpRequest>(v).is_ok_and(|r| r.validate().is_ok())
}

#[test]
fn one_mapping_for_generic_and_named_projects() {
    let v = write();
    let request: HttpRequest = serde_json::from_value(v.clone()).unwrap();
    let outputs = request.validate().unwrap();
    assert!(outputs.values().all(|f| f.basis == Basis::Proposed));
    assert_eq!(outputs["id"].on[0].as_str(), "booked");
    assert_eq!(outputs["id"].kind, Type::String);
    let mapping = request.mapping();
    mapping
        .validate(&request.inputs, &outputs, &request.recovery)
        .unwrap();
    assert!(serde_json::from_value::<HttpMapping>(v).is_err());
    let rendered = mapping
        .render(&request.inputs, &json!({"applicationRef":"x"}), "key")
        .unwrap();
    assert!(
        matches!(rendered.body,Some(Payload::Json(v)) if v==json!({"application":"x","requestKey":"key"}))
    );
    let request: HttpRequest = serde_json::from_value(read()).unwrap();
    let fields = request.validate().unwrap();
    assert_eq!(fields["httpStatus"].on[0].as_str(), "found");
    assert!(fields["status"]
        .codes
        .iter()
        .any(|c| c.as_str() == "not-checked"));
    assert_eq!(
        request.mapping().response(202).unwrap().status.as_str(),
        "received"
    );
    assert_eq!(
        request.mapping().response(204).unwrap().status.as_str(),
        "other"
    );
    assert!(request.mapping().response(403).is_none());
}

#[test]
fn reject_ambiguous_mappings_and_untrusted_controls() {
    for (field, bad) in [
        ("url", json!({"from":"link","value":"override"})),
        ("url", json!({"from":"missing"})),
        ("destination", json!("fixed")),
        ("path", json!("/also")),
        ("method", json!("CONNECT")),
        ("method", json!("TRACE")),
        ("method", json!("get\n")),
        ("recovery", json!(null)),
        ("headers", json!({"Authorization":{"value":"invalid"}})),
        ("headers", json!({"Accept":{"value":"a\rb"}})),
        ("headers", json!({"Upgrade":{"value":"websocket"}})),
        ("headers", json!({"Cookie":{"from":"link"}})),
        ("credentials", json!({})),
        ("redirects", json!(true)),
        (
            "responses",
            json!({"200":{"status":"ok","fields":{"id":{"type":"reference","pointer":"/id"}}}}),
        ),
        (
            "responses",
            json!({"200":{"status":"ok","fields":{"token":{"type":"string","maximumLength":5,"header":"Set-Cookie"}}}}),
        ),
        (
            "responses",
            json!({"200":{"status":"ok","fields":{"a":{"type":"boolean","pointer":"/bad~2"}}}}),
        ),
        (
            "responses",
            json!({"200":{"status":"ok","fields":{"a":{"type":"boolean","pointer":"/a","basis":"confirmed"}}}}),
        ),
        (
            "responses",
            json!({"200":{"status":"ok","fields":{"a":{"type":"string","pointer":"/a"}}}}),
        ),
        (
            "responses",
            json!({"200":{"status":"ok","fields":{"a":{"type":"boolean","pointer":"/a","header":"ETag"}}}}),
        ),
        ("responses", json!({"200":{"status":"not-checked"}})),
        ("responses", json!({"503":{"status":"ok"}})),
        (
            "responses",
            json!({"200":{"when":{"pointer":"/a","equals":1}}}),
        ),
        ("afterBudget", json!("received")),
        ("limits", json!({"maximumResponseBytes":0})),
    ] {
        let mut v = read();
        v[field] = bad;
        assert!(refused(v), "{field}");
    }
    for (field, bad) in [
        ("afterBudget", json!("not-checked")),
        ("effect", json!("read")),
        ("path", json!("//escape")),
        ("path", json!("/a/../b")),
        ("path", json!("/%2e")),
        ("path", json!("/{missing}")),
        (
            "body",
            json!({"json":{"/a":{"value":true},"/a/b":{"from":"operationKey"}}}),
        ),
        ("body", json!({"json":{"/x":{"from":"missing"}}})),
        ("mediaType", json!("text/plain")),
        (
            "body",
            json!({"json":{"/k":{"from":"operationKey","value":"x"}}}),
        ),
        ("body", json!({"json":{"/a":{"value":{"from":"x"}}}})),
        ("body", json!({"json":{"/op":{"from":"applicationRef"}}})),
    ] {
        let mut v = write();
        v[field] = bad;
        assert!(refused(v), "{field}");
    }
}

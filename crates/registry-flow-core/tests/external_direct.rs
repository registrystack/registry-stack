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
fn a_path_value_is_one_segment() {
    let mut definition = write();
    definition["path"] = json!("/visits/{applicationRef}");
    let request: HttpRequest = serde_json::from_value(definition).unwrap();
    request.validate().unwrap();
    let mapping = request.mapping();
    let render =
        |value: &str| mapping.render(&request.inputs, &json!({"applicationRef":value}), "key");
    for value in [
        "..;", "..;x=1", "../admin", "a/../b", r"..\x", ".;", "./a", "a/..", "a/..;x/b", r"a\..\b",
    ] {
        assert!(render(value).is_err());
    }
    for value in [
        "2026/12",
        "a..b",
        "report.pdf",
        "North / 南",
        "...",
        "..a",
        "a;..",
        ".hidden",
        "a;x=1",
    ] {
        assert!(render(value).unwrap().path == ["visits", value]);
    }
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
        ("headers", json!({"X-Flow-Request-Digest":{"from":"link"}})),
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

#[test]
fn the_platform_reader_and_json_roundtrip_ordered_sources() {
    use registry_platform_yaml::{Expect, Reader};
    let mut v = write();
    v["inputs"]["verb"] = json!({"type":"string","maximumLength":16});
    v["method"] = json!({"from":"verb"});
    v["query"] = json!([{"name":"tag","value":{"from":"applicationRef"}},{"name":"tag","value":{"value":true}}]);
    v["headers"] = json!({"Accept":[{"value":"text/plain"},{"value":"application/json"}]});
    v["body"]["json"]["/meta/a~1b/~0c"] = json!({"value":23});
    let source = json!({"apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2","kind":"FlowProject","httpRequests":{"visit":v}});
    let doc = Reader::new("flow.yaml")
        .read(
            &serde_json::to_vec(&source).unwrap(),
            &Expect::one(&registry_flow_core::PROJECT_V2_FORMAT),
        )
        .unwrap();
    let request: HttpRequest = doc.decode_at("/httpRequests/visit").unwrap();
    request.validate().unwrap();
    let roundtrip: HttpRequest = serde_json::from_value(json!(request)).unwrap();
    let input = json!({"verb":"SURVEY","applicationRef":"x/y%"});
    let render = roundtrip
        .mapping()
        .render(&request.inputs, &input, "key")
        .unwrap();
    assert!(matches!(render.body,Some(Payload::Json(v)) if v["meta"]["a/b"]["~c"]==23));
    assert_eq!(render.method, "SURVEY");
    assert_eq!(
        render.query,
        [
            ("tag".to_string(), "x/y%".to_string()),
            ("tag".to_string(), "true".to_string())
        ]
    );
    assert_eq!(render.headers.len(), 2);
    for method in ["CONNECT", "trace", "PRI", "get\r", "UPGRADE", "PATCH X"] {
        let mut bad = input.clone();
        bad["verb"] = json!(method);
        assert!(request
            .mapping()
            .render(&request.inputs, &bad, "key")
            .is_err());
    }
}

#[test]
fn bounded_fields_and_key_protection_are_checked_per_outcome() {
    let v = write();
    for field in ["connection", "inputs", "recovery"] {
        let mut value = v.clone();
        value.as_object_mut().unwrap().remove(field);
        assert!(refused(value));
    }
    let mut v = v;
    v["recovery"]["protection"] = json!("none");
    assert!(refused(v.clone()));
    v["recovery"]["maximumAttempts"] = json!(1);
    assert!(!refused(v.clone()));
    v["recovery"]["method"] = json!("reconcile");
    assert!(refused(v.clone()));
    v["recovery"]["settlement"] = json!("manual");
    assert!(!refused(v.clone()));
    v["responses"]["200"] = json!({"status":"booked"});
    assert!(refused(v.clone()));
    v["responses"]["201"]["fields"]["id"]["optional"] = json!(true);
    assert!(!refused(v.clone()));
    v["responses"]["200"]["fields"] =
        json!({"id":{"type":"string","pointer":"/id","maximumLength":100,"optional":true}});
    assert!(refused(v));
}

#[test]
fn only_confirmed_private_references_can_supply_file_bytes() {
    let mut v = write();
    v["inputs"]["file"] = json!({"type":"reference","basis":"confirmed","resource":{"kind":"file","name":"content","source":"store.archive"}});
    v["mediaType"] = json!("multipart/form-data");
    v["body"] = json!({"multipart":[{"name":"key","mediaType":"text/plain","source":{"from":"operationKey"}},
        {"name":"attachment","mediaType":"application/pdf","source":{"from":"file"}}]});
    let request: HttpRequest = serde_json::from_value(v.clone()).unwrap();
    request.validate().unwrap();
    assert_eq!(
        request
            .mapping()
            .file_inputs(&request.inputs)
            .collect::<Vec<_>>(),
        ["file"]
    );
    v["query"] = json!([{"name":"private","value":{"from":"file"}}]);
    assert!(refused(v.clone()));
    v.as_object_mut().unwrap().remove("query");
    v["inputs"]["file"]["basis"] = json!("proposed");
    assert!(refused(v.clone()));
    v["mediaType"] = json!("application/pdf");
    v["headers"] = json!({"Idempotency-Key":{"from":"operationKey"}});
    v["body"] = json!({"file":{"from":"file"}});
    assert!(refused(v.clone()));
    v["inputs"]["file"]["basis"] = json!("confirmed");
    assert!(!refused(v));
}

#[cfg(feature = "schema")]
#[test]
fn schema_keeps_closed_boundaries_between_scopes() {
    let project = json!(schemars::schema_for!(HttpRequest));
    let named = json!(schemars::schema_for!(HttpMapping));
    for field in ["connection", "inputs", "recovery"] {
        assert!(project["properties"].get(field).is_some());
        assert!(named["properties"].get(field).is_none());
    }
    for schema in [project, named] {
        assert_eq!(schema["additionalProperties"], false);
        for ty in [
            "HttpField",
            "HttpPart",
            "HttpResponse",
            "HttpLimits",
            "HttpWhen",
        ] {
            assert_eq!(schema["$defs"][ty]["additionalProperties"], false);
        }
    }
}

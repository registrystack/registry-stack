// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{external::HttpRead, Fields};
use serde_json::{json, Value};

fn example() -> (Value, Fields, Fields) {
    let read = json!({
        "method":"GET","path":"/availability/{district}",
        "query":[{"name":"period","value":{"from":"period"}}],
        "headers":{"Accept":{"value":"application/json"}},
        "responses":{"200":{"status":"found","fields":{
            "open":{"pointer":"/available","type":"boolean"}}},"404":{"status":"absent"}},
        "afterBudget":"not-checked"
    });
    let inputs = json!({"district":{"type":"string","maximumLength":48},
                        "period":{"type":"integer","minimum":1,"maximum":12}});
    let outputs = json!({"status":{"type":"code","codes":["found","absent","not-checked"]},
                         "open":{"type":"boolean","on":["found"]}});
    (
        read,
        serde_json::from_value(inputs).unwrap(),
        serde_json::from_value(outputs).unwrap(),
    )
}

#[test]
fn availability_is_a_typed_projection_with_a_separate_budget_outcome() {
    let (mapping, inputs, outputs) = example();
    let read: HttpRead = serde_json::from_value(mapping.clone()).unwrap();
    read.validate(&inputs, &outputs).unwrap();
    assert_eq!(read.response(200).unwrap().status.as_str(), "found");
    assert_eq!(read.response(404).unwrap().status.as_str(), "absent");
    assert!(read.response(403).is_none());
    assert_eq!(read.after_budget.as_str(), "not-checked");
    assert_eq!(read.mapped_fields().collect::<Vec<_>>(), ["open"]);
    assert!(serde_json::from_value::<HttpRead>(serde_json::to_value(&read).unwrap()).is_ok());
}

fn refused(config: Value, inputs: &Fields, outputs: &Fields) -> bool {
    match serde_json::from_value::<HttpRead>(config) {
        Err(_) => true,
        Ok(r) => r.validate(inputs, outputs).is_err(),
    }
}

#[test]
fn no_unreviewed_request_or_business_outcome() {
    let (mapping, inputs, outputs) = example();
    for (path, value) in [
        ("/method", json!("POST")),
        ("/path", json!("https://peer.example/data")),
        ("/path", json!("//peer/anything")),
        ("/path", json!("/../x")),
        ("/path", json!("/%2e%2e")),
        ("/path", json!("/a/{missing}")),
        ("/path", json!("/a/{district}.json")),
        ("/path", json!("/x?query=escape")),
        ("/query/0/value", json!({"value":"literal","from":"period"})),
        ("/query/0/value", json!({"from":"unapproved"})),
        ("/query/0/name", json!("")),
        ("/headers/Accept", json!({"value":"bad\r\nInjected: 1"})),
        ("/responses/200/status", json!("unlisted")),
        ("/responses/404/status", json!("not-checked")),
        ("/afterBudget", json!("absent")),
        ("/responses/200/fields/open/type", json!("string")),
        ("/responses/200/fields/open/pointer", json!("/bad~2token")),
        (
            "/responses/200/fields/open",
            json!({"type":"boolean","pointer":"/a","header":"ETag"}),
        ),
        (
            "/responses/200/fields/open",
            json!({"type":"boolean","body":"text"}),
        ),
        ("/responses/200/fields", json!({})),
        (
            "/responses/404",
            json!({"status":"absent","fields":{"open":{"type":"boolean","pointer":"/available"}}}),
        ),
    ] {
        let mut changed = mapping.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert!(refused(changed, &inputs, &outputs), "{}", path);
    }
    for header in [
        "Authorization",
        "Cookie",
        "Host",
        "Connection",
        "Content-Type",
        "Transfer-Encoding",
        "X-Forwarded-For",
        "X-HTTP-Method-Override",
        "Proxy-Authorization",
    ] {
        let mut changed = mapping.clone();
        changed["headers"][header] = json!({"value":"forbidden"});
        assert!(refused(changed, &inputs, &outputs));
    }
    for code in [
        "0200", "2xx", "101", "301", "401", "403", "407", "408", "429", "503", "600",
    ] {
        let mut changed = mapping.clone();
        changed["responses"][code] = json!({"status":"absent"});
        assert!(refused(changed, &inputs, &outputs));
    }
    for path in [
        "",
        "/query/0",
        "/responses/200",
        "/responses/200/fields/open",
    ] {
        let mut changed = mapping.clone();
        changed.pointer_mut(path).unwrap()["unknown"] = json!(true);
        assert!(serde_json::from_value::<HttpRead>(changed).is_err());
    }
}

#[test]
fn exact_before_default_and_only_declared_code_subsets() {
    let (mut mapping, inputs, mut outputs) = example();
    outputs.insert(
        "open".into(),
        serde_json::from_value(json!({
            "type":"code","codes":["free","closed","pending"],"on":["found"]
        }))
        .unwrap(),
    );
    mapping["responses"]["200"]["fields"]["open"] = json!({
        "type":"code","codes":["free","closed"],"pointer":"/slots/0/label"
    });
    mapping["responses"]["default"] = json!({"status":"absent"});
    let read: HttpRead = serde_json::from_value(mapping.clone()).unwrap();
    read.validate(&inputs, &outputs).unwrap();
    assert_eq!(read.response(200).unwrap().status.as_str(), "found");
    assert_eq!(read.response(203).unwrap().status.as_str(), "absent");
    for code in [301, 403, 408, 429, 500] {
        assert!(read.response(code).is_none());
    }
    mapping["responses"]["200"]["fields"]["open"]["codes"] = json!(["free", "foreign"]);
    assert!(refused(mapping, &inputs, &outputs));
}

#[test]
fn invalid_bounds_and_unavailable_results_fail_before_install() {
    let (mapping, mut inputs, mut outputs) = example();
    inputs.get_mut("period").unwrap().maximum = Some(0);
    assert!(refused(mapping.clone(), &inputs, &outputs));
    inputs.get_mut("period").unwrap().maximum = Some(12);
    inputs.get_mut("district").unwrap().optional = true;
    assert!(refused(mapping.clone(), &inputs, &outputs));
    inputs.get_mut("district").unwrap().optional = false;
    outputs.get_mut("open").unwrap().on = serde_json::from_value(json!(["missing"])).unwrap();
    assert!(refused(mapping, &inputs, &outputs));
}

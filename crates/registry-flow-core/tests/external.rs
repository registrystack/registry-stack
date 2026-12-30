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
    assert_eq!(read.after_budget.as_ref().unwrap().as_str(), "not-checked");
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
            json!({"status":"absent","when":{"pointer":"code","equals":"unknown"}}),
        ),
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

#[test]
fn exhaustion_requires_an_explicit_failure_route() {
    let (mut value, inputs, mut outputs) = example();
    value.as_object_mut().unwrap().remove("afterBudget");
    outputs.get_mut("status").unwrap().codes =
        serde_json::from_value(json!(["found", "absent"])).unwrap();
    let read: HttpRead = serde_json::from_value(value.clone()).unwrap();
    read.validate(&inputs, &outputs).unwrap();
    assert!(!read.statuses().any(|c| c == "not-checked"));
    value["afterBudget"] = json!("absent");
    assert!(refused(value, &inputs, &outputs));
}

#[test]
fn only_checked_versioned_named_reads_can_supply_an_http_mapping() {
    let p = registry_flow_core::load("../../products/flow/examples/district-hours").unwrap();
    let report = p.test();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    assert_eq!(report.examples.len(), 3);
    let name = "contracts/providers/partner.hours.json";
    let original: Value = serde_json::from_slice(&p.sources()[name]).unwrap();
    let mut valid = original.clone();
    for edit in [
        "v1",
        "alias",
        "missing-version",
        "wrong-method",
        "unmapped",
        "unreachable-code",
        "wrong-branch",
    ] {
        let op = &mut valid["operations"]["hours"][0];
        match edit {
            "v1" => {
                valid["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha1")
            }
            "alias" => op["activity"] = json!("read-record"),
            "missing-version" => op["settings"] = json!({}),
            "wrong-method" => op["recovery"]["method"] = json!("lookup"),
            "unmapped" => {
                op.as_object_mut().unwrap().remove("http");
            }
            "unreachable-code" => op["outputs"]["status"]["codes"]
                .as_array_mut()
                .unwrap()
                .push(json!("fiction")),
            _ => op["http"]["afterBudget"] = json!("absent"),
        }
        let mut sources = p.sources().clone();
        sources.insert(name.to_owned(), serde_json::to_vec(&valid).unwrap());
        assert!(registry_flow_core::load_sources(sources).is_err(), "{edit}");
        valid = original.clone();
    }
}

#[test]
fn named_http_requires_an_explicit_type_and_rejects_cross_variant_fields() {
    use registry_flow_core::external::Http;
    let mut fixed = example().0;
    assert!(serde_json::from_value::<Http>(fixed.clone()).is_err());
    fixed["type"] = json!("fixed-read");
    let read = serde_json::from_value::<Http>(fixed.clone()).unwrap();
    assert_eq!(json!(read)["type"], "fixed-read");
    for (key, value) in [
        ("type", json!("direct")),
        ("type", json!("other")),
        ("method", json!("POST")),
        ("effect", json!("read")),
        ("destination", json!("fixed")),
    ] {
        let mut invalid = fixed.clone();
        invalid[key] = value;
        assert!(serde_json::from_value::<Http>(invalid).is_err(), "{key}");
    }
    let direct = json!({"type":"direct","effect":"write","method":"POST","path":"/visits","responses":{"201":{"status":"booked"}}});
    let value: Http = serde_json::from_value(direct).unwrap();
    assert_eq!(json!(value)["type"], "direct");
    assert_eq!(json!(value)["effect"], "write");
    assert!(matches!(value, Http::Direct(_)));
}

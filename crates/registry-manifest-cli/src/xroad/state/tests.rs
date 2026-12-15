// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::xroad::Route;
use serde_json::json;

fn example() -> (Plan, Value) {
    let plan = Plan {
        document_url: String::new(),
        catalog_digest: String::new(),
        service_id: String::new(),
        contract_url: String::new(),
        openapi_digest: String::new(),
        subsystem: "DEV:GOV:1:Demo".into(),
        service_code: "status".into(),
        backend: "https://example.org/api".into(),
        routes: vec![Route {
            operation_id: "lookup".into(),
            method: "POST".into(),
            path: "/status".into(),
        }],
    };
    let description = json!({"id":"1","type":"REST","client_id":plan.subsystem,"disabled":true,"url":plan.backend,
        "services":[{"id":plan.asset(),"service_code":"status","full_service_code":"status","client_id":plan.subsystem,
        "service_description_id":"1","url":plan.backend,"ssl_auth":true,"timeout":60,
        "endpoints":[{"id":"2","service_code":"status","client_id":plan.subsystem,"generated":true,"method":"*","path":"**"},
        {"id":"3","service_code":"status","client_id":plan.subsystem,"generated":false,"method":"POST","path":"/status"}]}]});
    (plan, description)
}

#[test]
fn only_exact_disabled_unambiguous_registrations_are_reusable() {
    let (plan, desc) = example();
    let state =
        inspect(&plan, std::slice::from_ref(&desc)).unwrap_or_else(|_| panic!("valid service"));
    assert!(plan.changes(&state).is_empty());
    assert!(inspect(&plan, &[desc.clone(), desc.clone()]).is_err());
    for (pointer, value) in [
        ("/disabled", json!(false)),
        ("/client_id", json!("foreign")),
        ("/type", json!("OPENAPI3")),
        ("/url", json!("https://other.example.org")),
        ("/services/0/id", json!("other")),
        ("/services/0/service_code", json!("STATUS")),
        ("/services/0/timeout", json!(3)),
        ("/services/0/ssl_auth", json!(false)),
        ("/services/0/endpoints/0/generated", json!(false)),
        ("/services/0/endpoints/1/path", json!("**")),
        ("/services/0/endpoints/1/id", json!("2")),
        ("/services/0/endpoints/1/id", json!("../keys")),
        ("/services/0/endpoints", json!([])),
    ] {
        let mut bad = desc.clone();
        *bad.pointer_mut(pointer).unwrap() = value;
        assert!(inspect(&plan, &[bad]).is_err(), "{pointer}");
    }
}

#[test]
fn a_post_may_not_replace_an_existing_registration() {
    let (plan, mut desc) = example();
    let full = inspect(&plan, &[desc.clone()]).unwrap_or_else(|_| panic!("valid service"));
    desc["services"][0]["endpoints"]
        .as_array_mut()
        .unwrap()
        .pop();
    let partial = inspect(&plan, &[desc]).unwrap_or_else(|_| panic!("valid partial"));
    let change = &plan.changes(&partial)[0];
    assert!(partial.advanced_by(change, &full));
    assert!(!State::default().advanced_by(&plan.changes(&State::default())[0], &full));
    let replacement = State {
        description: Some("7".into()),
        ..full
    };
    assert!(!partial.advanced_by(change, &replacement));
}

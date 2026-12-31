// SPDX-License-Identifier: Apache-2.0
#[path = "support/serial.rs"]
mod serial;
use registry_flow_core::{load, load_sources, Index};
use serde_json::{json, Value};
use std::path::Path;

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/flow/examples")
        .join(name)
}

fn files(name: &str) -> Index<Vec<u8>> {
    load(fixture(name)).unwrap().sources().clone()
}

#[test]
fn reuse_without_unrelated_grants() {
    for (name, calls) in [
        ("loan", 1),
        ("enquiry", 2),
        ("assessment", 3),
        ("renewal", 3),
        ("renewal-class", 3),
        ("renewal-findings", 5),
    ] {
        let project = load(fixture(name)).unwrap_or_else(|d| panic!("{name} {d:?}"));
        let test = project.test();
        assert!(test.diagnostics.is_empty(), "{name} {:?}", test.diagnostics);
        assert!(
            test.examples.values().any(|e| e.calls.len() == calls),
            "{name}"
        );
    }
}

#[test]
fn mismatches_name_the_route_and_call_field_without_disclosing_values() {
    let mut project = load(fixture("renewal")).unwrap();
    let file = "examples/declined.json";
    let original = project.examples[file].clone();
    for field in ["step", "policy", "initiator", "deadlineSeconds"] {
        let mut example = original.clone();
        example.expect.route = Some(vec!["wrong".into()]);
        let index = usize::from(field != "step");
        let call = &mut example.expect.calls[index];
        match field {
            "step" => {
                call.step = "review".into();
                call.values = json!({"foreign":"hidden"});
            }
            "policy" => call.policy = None,
            "initiator" => call.initiator = Some("hidden".into()),
            _ => call.deadline_seconds = Some(12),
        }
        project.examples.insert(file.into(), example);
        let diagnostics = project.test().diagnostics;
        assert_eq!(diagnostics.len(), 2);
        assert_eq!(diagnostics[0].field, "route");
        assert!(diagnostics[0].message.contains("route"));
        let expected = if field == "deadlineSeconds" {
            format!("/expect/calls/{index}")
        } else {
            format!("/expect/calls/{index}/{field}")
        };
        assert_eq!(diagnostics[1].path, expected);
        assert!(diagnostics[1].message.contains(field));
        let text = serde_json::to_string(&diagnostics).unwrap();
        assert!(!text.contains("hidden") && !text.contains("fixture:clerk"));
    }
}

#[test]
fn approval_requires_the_reviewed_filing_even_when_the_values_match() {
    let source = files("renewal");
    let path = "contracts/providers/breg.licensing.json";
    for mode in ["basis", "proof", "claim", "origin"] {
        let mut files = source.clone();
        let mut p: Value = serde_json::from_slice(&files[path]).unwrap();
        let action = &mut p["operations"]["action"][0];
        match mode {
            "basis" => action["inputs"]["newExpiry"]["basis"] = json!("confirmed"),
            "proof" => action["requires"] = json!([]),
            "claim" => action["origins"]["newExpiry"]
                .as_object_mut()
                .unwrap()
                .remove("basis")
                .map(|_| ())
                .unwrap(),
            _ => action["origins"]["newExpiry"]["group"] = json!("other"),
        }
        files.insert(path.into(), serde_json::to_vec(&p).unwrap());
        assert!(load_sources(files).is_err(), "{mode}");
    }
}

#[test]
fn a_private_source_disambiguates_only_available_proof() {
    let mut source = files("assessment");
    let path = "processes/service.bpmn";
    let xml = String::from_utf8(source[path].clone()).unwrap();
    let role = r#"<flow:source role="support" step="related"/>"#;
    assert!(xml.contains(role));
    for replacement in [
        "".to_owned(),
        role.repeat(2),
        role.replace("related", "review"),
        role.replace("support", "undeclared"),
    ] {
        source.insert(path.into(), xml.replace(role, &replacement).into_bytes());
        assert!(load_sources(source.clone()).is_err());
    }
}

#[test]
fn local_work_is_bounded_and_atomic() {
    let project = load(fixture("classify")).unwrap();
    let plan = &project.plan;
    let input = json!({"visits":[{"id":"a","finding":"clear"},{"id":"b","finding":"blocked"},{"id":"c","finding":"clear"}]});
    let p = serial::run(plan, "classify", &input, &Index::new()).unwrap();
    assert!(p.calls.is_empty());
    assert_eq!(p.values["summary.blockedCount"], json!(1));
    assert_eq!(p.values["summary.anyBlocked"], true);
    assert_eq!(
        p.values["classes.items"],
        json!([{"route":"allow"},{"route":"hold"},{"route":"allow"}])
    );
    let p = serial::run(plan, "classify", &json!({"visits":[]}), &Index::new()).unwrap();
    assert_eq!(p.values["summary.anyBlocked"], false);
    assert_eq!(p.values["summary.blockedCount"], 0);
    for visits in [
        json!([{"id":"a","finding":"clear"},{"id":"a","finding":"clear"}]),
        json!([{"id":"a","finding":"blocked"},{"id":"b"}]),
        json!([{"id":"a","finding":"invalid"}]),
    ] {
        assert!(serial::run(plan, "classify", &json!({"visits":visits}), &Index::new()).is_err());
    }
}

#[test]
fn action_identity_is_a_required_verified_input() {
    let source = files("renewal");
    let path = "contracts/providers/breg.licensing.json";
    for which in ["optional", "literal", "proposed", "missing"] {
        let mut files = source.clone();
        let mut p: Value = serde_json::from_slice(&files[path]).unwrap();
        let op = &mut p["operations"]["action"][0];
        match which {
            "optional" => op["inputs"]["subject"]["optional"] = json!(true),
            "literal" => op["inputs"]["subject"]["constant"] = json!(true),
            "proposed" => op["exclusiveKey"] = json!("newExpiry"),
            _ => op
                .as_object_mut()
                .unwrap()
                .remove("exclusiveKey")
                .map(|_| ())
                .unwrap(),
        }
        files.insert(path.into(), serde_json::to_vec(&p).unwrap());
        assert!(load_sources(files).is_err(), "{which}");
    }
}

#[test]
fn reject_unsupported_local_forms_and_excessive_declared_output() {
    let source = files("classify");
    let path = "processes/service.bpmn";
    let xml = String::from_utf8(source[path].clone()).unwrap();
    for changed in [
        xml.replace("<flow:each ", r#"<flow:each implicit="yes" "#),
        xml.replace("flow:decision", "flow:call"),
        xml.replace("flow:decision", "flow:each"),
        xml.replace(r#"maxItems="100""#, r#"maxItems="99""#),
        xml.replace("visit.finding", "outer.finding"),
    ] {
        let mut files = source.clone();
        files.insert(path.into(), changed.into_bytes());
        assert!(load_sources(files).is_err());
    }
    let mut files = source;
    let provider = "contracts/providers/breg.inventory.json";
    let mut p: Value = serde_json::from_slice(&files[provider]).unwrap();
    p["events"]["list_ready"]["fields"]["visits"]["maximumBytes"] = json!(1600);
    files.insert(provider.into(), serde_json::to_vec(&p).unwrap());
    files.insert(path.into(), xml.replace("65536", "1600").into_bytes());
    assert!(load_sources(files).is_err(), "Output can occupy 1801 bytes");
}

#[test]
fn string_minimum_counts_scalars_and_cannot_be_weakened_by_a_mapping() {
    let source = files("enquiry");
    let field: registry_flow_core::Field = serde_json::from_value(json!({
        "type":"string","minimumLength":3,"maximumLength":5,"maximumUtf8Bytes":12
    }))
    .unwrap();
    assert!(!field.accepts(&json!("🍀🍀")));
    assert!(field.accepts(&json!("🍀🍀🍀")));
    assert!(!field.accepts(&json!("🍀🍀🍀🍀")));
    for (from, to, ok) in [(2, 3, false), (3, 3, true), (4, 3, true), (3, 65, false)] {
        let mut service = source.clone();
        for (alias, operation, side, min) in [
            ("breg", "read", "outputs", from),
            ("casework", "ask", "inputs", to),
        ] {
            let path = format!("contracts/providers/{alias}.licensing.json");
            let mut def: Value = serde_json::from_slice(&service[&path]).unwrap();
            let name = &mut def["operations"][operation][0][side]["registrationNumber"];
            assert!(name.is_object());
            name["minimumLength"] = json!(min);
            service.insert(path, serde_json::to_vec(&def).unwrap());
        }
        assert_eq!(load_sources(service).is_ok(), ok, "{from} -> {to}");
    }
}

#[test]
fn versioned_decision_can_project_the_approval_code_independently_of_the_receipt_name() {
    let mut renamed = files("decision");
    for bytes in renamed.values_mut() {
        *bytes = String::from_utf8(bytes.clone())
            .unwrap()
            .replace("\"approved\"", "\"permitted\"")
            .into_bytes();
    }
    let project = load_sources(renamed).unwrap();
    let result = project.test();
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
}

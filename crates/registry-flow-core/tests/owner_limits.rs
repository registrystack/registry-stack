// SPDX-License-Identifier: Apache-2.0
//! One run may need several slots from the same named operation.
use registry_flow_core::{load, load_sources, Index, Plan};
use serde_json::{json, Value};

const RENEWAL: &str = "../../products/flow/examples/renewal-sites";

fn bounds(plan: &Plan) -> registry_flow_core::Bounds {
    plan.composition.as_ref().unwrap().bounds["renewal"]
}

#[test]
fn time_allows_serial_service_even_when_two_sites_can_be_live() {
    let project = load(RENEWAL).unwrap();
    let mut files = project.sources().clone();
    // The supplied examples intentionally answer both sites out of order.
    files.retain(|file, _| !file.starts_with("examples/"));
    let xml = files.get_mut("processes/service.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(" concurrency=\"2\"", "")
        .replace("isSequential=\"false\"", "isSequential=\"true\"")
        .into_bytes();
    let serial = load_sources(files).unwrap();
    let both = bounds(&project.plan);
    let one = bounds(&serial.plan);
    // Two reads, two sites with up to three visits and two 2-day delays
    // apiece, then a review and a write. The file check can run alongside.
    assert_eq!(both.duration_seconds, 4 * 3600 + 2 * (3 * 3600 + 4 * 86400));
    assert_eq!(both.duration_seconds, one.duration_seconds);
    assert_eq!((both.waits, one.waits), (3, 2));
    assert_eq!(
        serial.plan.operation_peaks("renewal").unwrap()["offices.ask"],
        2
    );
    assert_eq!((both.requests, one.requests), (11, 11));
}

#[test]
fn shared_operation_adds_arms_but_not_passes_or_sequential_selections() {
    let plan = load(RENEWAL).unwrap().plan;
    let peaks = plan.operation_peaks("renewal").unwrap();
    assert_eq!(
        json!(peaks),
        json!({
            "offices.ask": 3, "offices.review": 1, "register.read": 1, "register.action": 1
        })
    );
    for child in ["check_file", "inspect_site", "visit"] {
        assert_eq!(
            json!(plan.operation_peaks(child).unwrap()),
            json!({"offices.ask": 1})
        );
    }
    // Recomputed on check, absent from both the package and scalar limits.
    let compiled = json!(&plan.composition);
    assert!(compiled.get("operationPeaks").is_none());
    assert_eq!(compiled["bounds"]["renewal"].as_object().unwrap().len(), 10);
}

#[test]
fn capacity_is_specific_to_each_operation_not_the_owner_or_other_grants() {
    let mut files = load(RENEWAL).unwrap().sources().clone();
    files.retain(|file, _| !file.starts_with("examples/"));
    let export = files
        .get_mut("contracts/providers/casework.licensing.json")
        .unwrap();
    let mut data: Value = serde_json::from_slice(export).unwrap();
    let ops = &mut data["operations"];
    let file = ops["ask"].as_array_mut().unwrap().remove(0);
    ops["file"] = json!([file]);
    *export = serde_json::to_vec_pretty(&data).unwrap();
    let xml = files.get_mut("processes/check_file.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace("offices.ask", "offices.file")
        .into_bytes();
    let plan = load_sources(files).unwrap().plan;
    let peaks = plan.operation_peaks("renewal").unwrap();
    let granted = Index::from([
        ("offices.ask".to_owned(), 1u64),
        ("offices.file".to_owned(), 8),
        ("offices.unused".to_owned(), 1),
    ]);
    assert_eq!(peaks["offices.ask"], 2);
    assert!(peaks["offices.ask"] > granted["offices.ask"]);
    assert_eq!(peaks["offices.file"], 1);
    assert!(peaks["offices.file"] < granted["offices.file"]);
    assert!(!peaks.contains_key("offices.unused"));
    assert_eq!(bounds(&plan).waits, 3);
}

#[test]
fn roots_count_sequential_uses_of_the_same_import_independently() {
    let plan = load("../../products/flow/examples/lending-desk")
        .unwrap()
        .plan;
    for process in ["counter", "locker", "pair", "stock_check"] {
        assert_eq!(
            json!(plan.operation_peaks(process).unwrap()),
            json!({"stock.inspect": 1})
        );
    }
    assert!(plan.operation_peaks("absent").is_none());
    let no_calls = load("../../products/flow/examples/waiting-room")
        .unwrap()
        .plan;
    assert!(no_calls.operation_peaks("accept").unwrap().is_empty());
    let permit = load("../../products/flow/examples/permit").unwrap().plan;
    assert_eq!(
        json!(permit.operation_peaks("permit_issue").unwrap()),
        json!({"register.read":1,"offices.review":1,"register.action":1})
    );
}

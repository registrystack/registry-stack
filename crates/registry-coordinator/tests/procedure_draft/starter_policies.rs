// SPDX-License-Identifier: Apache-2.0
//! The officer starters pin Casework policies that this repository holds as
//! sample projects. Coordinator sends the pin with each request, and Casework
//! refuses a digest that it does not compute itself.
use super::run;
use registry_casework_client::ReviewPolicy;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path};

fn read(path: &str) -> Value {
    let bytes = fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap();
    let scanned = registry_platform_yaml::Reader::new(path).scan(&bytes);
    scanned.unwrap().unwrap().to_json_value()
}

/// What `caseworkctl check` reports as `policyBindings`, by policy.
fn computed(project: &Value) -> BTreeMap<String, Value> {
    let policies = project["reviewPolicies"].as_object().unwrap().iter();
    let bindings = policies.map(|(id, policy)| {
        let mut policy = policy.clone();
        policy["id"] = json!(id);
        let policy: ReviewPolicy = serde_json::from_value(policy).unwrap();
        let project = serde_json::from_value(project.clone()).unwrap();
        let closure = policy.compile(&project).unwrap();
        (id.clone(), json!(closure.identity))
    });
    bindings.collect()
}

#[test]
fn the_officer_starters_pin_the_digests_that_casework_computes() {
    for (starter, offices, project) in [
        (
            "officer-answer/packs/district/service.yaml",
            "/offers/opinion/question/offices",
            "casework.yaml",
        ),
        (
            "officer-decision/packs/permits/service.yaml",
            "/offers/decision/review/offices",
            "decision/casework.yaml",
        ),
    ] {
        let service = read(&format!("../../products/coordinator/starters/{starter}"));
        let offices = service.pointer(offices).unwrap().as_object().unwrap();
        let pinned = offices.values().map(|office| {
            let policy = &office["policy"];
            (policy["id"].as_str().unwrap().to_owned(), policy.clone())
        });
        assert_eq!(
            pinned.collect::<BTreeMap<_, _>>(),
            computed(&read(&format!("tests/support/office_answer/{project}"))),
            "{starter} pins another policy digest (left) than Casework computes (right). Copy the digest into the starter and run `coordinatorctl project lock` on it."
        );
    }
}

/// The event starter brings one Casework project for all its offices. The
/// decision of the service names a policy in it, and each question has its own.
#[test]
fn the_event_starter_and_its_casework_project_agree() {
    let starter = "../../products/coordinator/starters/event-permission";
    let mut project = read(&format!("{starter}/casework/casework.yaml"));
    for policy in project["reviewPolicies"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        if let Some(file) = policy["displaySchema"]["$ref"].as_str() {
            policy["displaySchema"] = read(&format!("{starter}/casework/{file}"));
        }
    }
    let computed = computed(&project);
    let policies = computed.keys().map(String::as_str).collect::<Vec<_>>();
    let expected = ["event-decision", "fire-safety-question", "office-question"];
    assert_eq!(policies, expected);
    let service = read(&format!("{starter}/packs/events/service.yaml"));
    let review = &service["offers"]["decision"]["review"];
    assert_eq!(
        review["offices"]["permits"]["policy"], computed["event-decision"],
        "the service pins another policy digest (left) than Casework computes (right). Copy the digest into service.yaml and run `coordinatorctl project lock` on the starter."
    );

    // The office can read every field that the service sends. The answer of
    // another office is not required.
    let display = &project["reviewPolicies"]["event-decision"]["displaySchema"];
    let names = |value: &Value| {
        value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut sent = names(&review["show"]);
    let mut required = serde_json::from_value::<Vec<String>>(display["required"].clone()).unwrap();
    sent.sort();
    required.sort();
    assert_eq!(required, sent);
    sent.extend(names(&review["resultsOf"]));
    sent.sort();
    let mut known = names(&display["properties"]);
    known.sort();
    assert_eq!(known, sent);

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(starter);
    let casework = root.join("casework");
    let args = [
        "--office-policies",
        "--casework",
        casework.to_str().unwrap(),
    ];
    let report = run(&root, "author", &args, true);
    assert_eq!(report["diagnostics"], json!([]), "{report}");
    for policy in report["policies"].as_array().unwrap() {
        assert_eq!(policy["state"], "fits", "{report}");
    }
    assert_eq!(report["decisions"][0]["state"], "fits", "{report}");
}

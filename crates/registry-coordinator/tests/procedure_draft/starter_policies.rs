// SPDX-License-Identifier: Apache-2.0
//! The officer starters pin Casework policies that this repository holds as
//! sample projects. Coordinator sends the pin with each request, and Casework
//! refuses a digest that it does not compute itself.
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

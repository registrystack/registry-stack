// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::load;

#[test]
fn capability_requirements_are_expanded_per_root() {
    let path = "../../products/flow/examples/waiting-room";
    let p = load(path).unwrap().plan;
    let c = p.composition.as_ref().unwrap();
    let root = &c.requirements["accept"];
    assert_eq!(
        root.features.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        ["call", "wait"]
    );
    assert_eq!(
        root.processes
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>(),
        ["accept", "classify"]
    );
    assert_eq!(c.bounds["accept"].steps, 8);
    assert_eq!(c.bounds["accept"].waits, 1);
    assert_eq!(c.bounds["accept"].duration_seconds, 1_209_600);
    assert_eq!(c.bounds["accept"].requests, 0);
    assert!(c.requirements["classify"].features.is_empty());
    assert!(c.requirements["classify"].operations.is_empty());
    assert!(load("../../products/flow/examples/quote")
        .unwrap()
        .plan
        .composition
        .unwrap()
        .requirements["quote"]
        .operations
        .is_empty());
}

// SPDX-License-Identifier: Apache-2.0
//! A previously valid, short-deadline project with one absolute wait.
pub fn project() -> registry_flow_core::Project {
    let office = registry_flow_core::load("../../products/flow/examples/waiting-room").unwrap();
    let mut files = office.sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let manifest = std::str::from_utf8(&files["flow.yaml"])
        .unwrap()
        .replace("  accept:", "  accept:\n    runDeadlineDays: 2");
    files.insert("flow.yaml".into(), manifest.into_bytes());
    let xml = "processes/accept.bpmn";
    let process = std::str::from_utf8(&files[xml]).unwrap().replace(
        "<timeDuration>P14D</timeDuration>",
        "<timeDate>1970-01-01T00:01:00Z</timeDate>",
    );
    files.insert(xml.into(), process.into_bytes());
    let mut project = registry_flow_core::load_sources(files).unwrap();
    // The old plan charged the full ten-year limit even on a two-day root.
    project
        .plan
        .composition
        .as_mut()
        .unwrap()
        .bounds
        .get_mut("accept")
        .unwrap()
        .duration_seconds = 315_360_000;
    project
}

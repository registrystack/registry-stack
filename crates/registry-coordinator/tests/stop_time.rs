// SPDX-License-Identifier: Apache-2.0
//! Whatever stops the process waits long enough for the calls that are out.
//! One number holds that together: the stop time of the runtime file. The chart
//! and every Compose file in this repository allow ten seconds more.

use registry_coordinator::runtime::RuntimeConfig;
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

/// What a supervisor waits beyond the stop time before it kills the process.
const MARGIN: Duration = Duration::from_secs(10);

/// Files that are added to another Compose file, which has the stop time.
const OVERLAYS: [(&str, &str); 4] = [
    (
        "deploy/examples/business-registration/coordinator/compose.local.yaml",
        "deploy/examples/business-registration/coordinator/compose.yaml",
    ),
    (
        "deploy/examples/business-registration/coordinator/compose.service-runtime.yaml",
        "deploy/examples/business-registration/coordinator/compose.yaml",
    ),
    (
        "deploy/examples/business-registration/reviewed-notice/compose.service-runtime.yaml",
        "deploy/examples/business-registration/reviewed-notice/compose.yaml",
    ),
    (
        "release/scripts/candidate-host-workflow.compose.yaml",
        "deploy/examples/business-registration/reviewed-notice/compose.yaml",
    ),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

#[expect(
    clippy::disallowed_methods,
    reason = "Compose files are the format of another tool; the test reads only files of this repository"
)]
fn yaml(path: &Path) -> serde_norway::Value {
    serde_norway::from_str(&std::fs::read_to_string(path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The stop time of the example with one outside connection, whose call may
/// take `milliseconds`, or the default.
fn stop_time(milliseconds: Option<u64>) -> Duration {
    let example = root().join("products/coordinator/examples/external-directory/runtime.yaml");
    let mut document: Value = serde_json::to_value(yaml(&example)).unwrap();
    if let Some(milliseconds) = milliseconds {
        document["connections"]["directory"]["attemptTimeoutMilliseconds"] = json!(milliseconds);
    }
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().canonicalize().unwrap().join("runtime.yaml");
    std::fs::write(&path, document.to_string()).unwrap();
    RuntimeConfig::load(&path).unwrap().shutdown_grace()
}

fn files(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, found);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "yaml" || extension == "yml")
        {
            found.push(path);
        }
    }
}

/// The service that serves Coordinator in this file, when it has one.
fn coordinator(path: &Path) -> Option<serde_norway::Value> {
    let text = std::fs::read_to_string(path).unwrap();
    if !text.contains("\nservices:") {
        return None;
    }
    yaml(path)
        .get("services")?
        .get("coordinator")
        .filter(|service| service.is_mapping())
        .cloned()
}

fn seconds(service: &serde_norway::Value) -> Option<u64> {
    let period = service.get("stop_grace_period")?.as_str()?;
    Some(period.strip_suffix('s')?.parse().unwrap())
}

#[test]
fn a_stop_waits_for_the_longest_call_and_its_record() {
    for (milliseconds, stop) in [
        (None, 21),
        (Some(500), 15),
        (Some(2_000), 15),
        (Some(4_000), 15),
        (Some(10_000), 21),
        (Some(60_000), 71),
        (Some(120_000), 131),
    ] {
        assert_eq!(
            stop_time(milliseconds),
            Duration::from_secs(stop),
            "{milliseconds:?}"
        );
    }
}

#[test]
fn a_deployment_without_an_outside_service_keeps_its_stop_time() {
    let example = root().join("products/coordinator/examples/delayed-follow-up/runtime.yaml");
    let runtime = RuntimeConfig::load(&example).unwrap();
    assert_eq!(runtime.shutdown_grace(), Duration::from_secs(15));
}

#[test]
fn our_chart_and_compose_files_allow_the_default_stop() {
    let needed = (stop_time(None) + MARGIN).as_secs();
    let chart = root().join("deploy/helm/registry-stack");
    assert_eq!(
        yaml(&chart.join("values.yaml"))["coordinator"]["terminationGracePeriodSeconds"].as_u64(),
        Some(needed)
    );
    let template =
        std::fs::read_to_string(chart.join("templates/coordinator-deployment.yaml")).unwrap();
    assert!(template.contains(
        "terminationGracePeriodSeconds: {{ .Values.coordinator.terminationGracePeriodSeconds }}"
    ));

    let mut found = Vec::new();
    for folder in ["deploy", "release"] {
        files(&root().join(folder), &mut found);
    }
    let mut serving = 0;
    for path in found {
        let Some(service) = coordinator(&path) else {
            continue;
        };
        serving += 1;
        let name = path.strip_prefix(root()).unwrap().to_str().unwrap();
        let allowed = seconds(&service).or_else(|| {
            let (_, base) = OVERLAYS.iter().find(|(overlay, _)| *overlay == name)?;
            seconds(&coordinator(&root().join(base))?)
        });
        assert_eq!(
            allowed,
            Some(needed),
            "{name} starts Coordinator: set stop_grace_period to {needed}s, or name its base file here"
        );
    }
    assert_eq!(serving, OVERLAYS.len() + 2, "the Compose files are found");
}

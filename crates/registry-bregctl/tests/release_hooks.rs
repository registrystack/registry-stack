// SPDX-License-Identifier: Apache-2.0
//! `bregctl` covers statistical release hooks in check, explain, generate and
//! hook sample.

#[path = "../../registry-breg/tests/support/release_hooks_model.rs"]
mod model;
use serde_json::{json, Value};
use std::ffi::OsString;

fn run(arguments: Vec<OsString>) -> Value {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let status = registry_bregctl::run_from(arguments, &mut stdout, &mut stderr);
    assert_eq!(
        status,
        std::process::ExitCode::SUCCESS,
        "{}\n{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    serde_json::from_slice(&stdout).unwrap()
}

fn bregctl(arguments: &[&str], root: &std::path::Path) -> Value {
    let mut all = vec![OsString::from("bregctl"), "--format".into(), "json".into()];
    all.extend(arguments.iter().map(OsString::from));
    all.push(root.as_os_str().into());
    run(all)
}

#[test]
fn release_hooks_check_explain_generate_and_sample_an_identifier_only_release_event() {
    let temporary = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(temporary.path()).unwrap();
    let mut withdrawn_only = model::url_hook();
    withdrawn_only["id"] = json!("withdrawal-notice");
    withdrawn_only["transitions"] = json!(["withdrawn"]);
    std::fs::write(
        root.join("registry.yaml"),
        serde_json::to_vec(&model::source(json!([model::url_hook(), withdrawn_only]))).unwrap(),
    )
    .unwrap();

    assert_eq!(bregctl(&["check"], &root)["ok"], true);

    let explained = bregctl(&["explain", "events"], &root);
    let deliveries = explained["explanation"]["deliveries"]
        .as_array()
        .expect("deliveries are listed");
    assert_eq!(deliveries.len(), 2);
    let notice = deliveries
        .iter()
        .find(|delivery| delivery["eventId"] == "release-notice")
        .expect("the release notice is explained");
    assert_eq!(
        notice["owner"],
        json!({"type":"statistical-dataset","dataset":"births"})
    );
    assert_eq!(notice["transitions"], json!(["published", "withdrawn"]));
    assert_eq!(notice["includesRecordValues"], false);
    let schema = registry_breg::release_hooks::release_event_schema();
    assert_eq!(
        notice["envelopeFields"],
        json!(schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>())
    );
    let withdrawal = deliveries
        .iter()
        .find(|delivery| delivery["eventId"] == "withdrawal-notice")
        .expect("the withdrawal notice is explained");
    assert_eq!(withdrawal["transitions"], json!(["withdrawn"]));

    let output = root.join("generated");
    let mut generate = vec![
        OsString::from("bregctl"),
        "--format".into(),
        "json".into(),
        "generate".into(),
        "schemas".into(),
        root.as_os_str().into(),
        "--output".into(),
    ];
    generate.push(output.as_os_str().into());
    run(generate);
    let generated: Value = serde_json::from_slice(
        &std::fs::read(output.join(registry_breg::release_hooks::RELEASE_EVENT_SCHEMA_PATH))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(generated, schema);

    let mut sample = vec![
        OsString::from("bregctl"),
        "--format".into(),
        "json".into(),
        "hook".into(),
        "sample".into(),
        root.as_os_str().into(),
        "--event".into(),
    ];
    sample.push("withdrawal-notice".into());
    let sampled = run(sample);
    let body = &sampled["request"]["body"];
    assert_eq!(body["type"], "withdrawal-notice");
    assert_eq!(
        body["dataschema"],
        registry_breg::release_hooks::RELEASE_EVENT_SCHEMA
    );
    assert_eq!(
        body["subject"],
        json!({"releaseReference":"births/2025-01","releaseVersion":1})
    );
    assert_eq!(body["data"]["datasetId"], "births");
    assert_eq!(body["data"]["periodCode"], "2025-01");
    assert_eq!(body["data"]["version"], 1);
    assert_eq!(body["data"]["status"], "final");
    assert_eq!(body["data"]["transition"], "withdrawn");
    assert!(body["data"]["definitionDigest"]
        .as_str()
        .expect("definition digest is text")
        .starts_with("sha256:"));
    assert_eq!(body["data"].as_object().unwrap().len(), 6);
}

/// A release hook id is unique within its dataset only.
#[test]
fn a_hook_id_two_datasets_share_is_answered_with_the_delivery_ids_to_select() {
    let temporary = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(temporary.path()).unwrap();
    let mut source = model::source(json!([model::url_hook()]));
    source["statisticalDatasets"]["deaths"] = source["statisticalDatasets"]["births"].clone();
    source["accessProfiles"]["publisher"]["permissions"]["datasets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"dataset":"deaths","operations":["publish","read-releases"]}));
    std::fs::write(
        root.join("registry.yaml"),
        serde_json::to_vec(&source).unwrap(),
    )
    .unwrap();
    let sample = |event: &str| -> Vec<OsString> {
        let mut arguments: Vec<OsString> = ["bregctl", "--format", "json", "hook", "sample"]
            .map(OsString::from)
            .into();
        arguments.extend([root.as_os_str().into(), "--event".into(), event.into()]);
        arguments
    };

    let mut stdout = Vec::new();
    let status = registry_bregctl::run_from(sample("release-notice"), &mut stdout, &mut Vec::new());
    assert_ne!(status, std::process::ExitCode::SUCCESS);
    let report: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"],
        "hook.sample.event-refused"
    );
    let deliveries = [
        "events.statistics.births.release-notice.webhook",
        "events.statistics.deaths.release-notice.webhook",
    ];
    let message = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains(&deliveries.join(", ")), "{message}");

    for (delivery, dataset) in deliveries.into_iter().zip(["births", "deaths"]) {
        let sampled = run(sample(delivery));
        assert_eq!(sampled["request"]["body"]["data"]["datasetId"], dataset);
    }
}

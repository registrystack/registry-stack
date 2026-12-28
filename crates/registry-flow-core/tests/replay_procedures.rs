// SPDX-License-Identifier: Apache-2.0
//! Offline v2 procedure execution and replay. See driver for optional capture.
#[path = "replay_procedures/driver.rs"]
mod driver;
#[path = "replay_procedures/fixture.rs"]
mod fixture;
#[path = "replay_procedures/oracle.rs"]
mod oracle;

use driver::{replay, Capture};
use fixture::{cases, EXAMPLE};
use registry_flow_core::{load_sources, verify};
use std::collections::BTreeSet;

#[test]
fn composed_waits_survive_every_restart() {
    let mut capture =
        std::env::var_os("FLOW_REPLAY_DIR").map(|path| Capture::open(path.into()).unwrap());
    let mut seen = BTreeSet::new();
    for (index, case) in cases().into_iter().enumerate() {
        let project = load_sources(case.sources()).unwrap();
        let report = project.test();
        assert!(
            report.diagnostics.is_empty(),
            "{case:?}: {:?}",
            report.diagnostics
        );
        assert_eq!(report.examples.len(), 1);
        assert_eq!(report.examples[EXAMPLE].end.as_deref(), Some(case.end()));

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("reviewed");
        let digest = project.digest().unwrap();
        assert_eq!(project.build(&dir).unwrap(), digest);
        let checked = verify(&dir, &digest).unwrap();
        assert_eq!(checked.sources(), project.sources());
        let run = format!("press-{index}");
        let state = replay(&case, &checked, &run, capture.as_mut());
        for key in state.completed.keys() {
            assert!(seen.insert(key.clone()), "cross-run completion at {run}");
        }
        if case.stop.is_none() {
            assert_eq!(report.examples[EXAMPLE].route, state.progress.route);
        }
    }
    if let Some(capture) = capture {
        capture.finish().unwrap();
    }
}

#[test]
fn reject_broken_routes_calls_extensions_aliases_and_shapes() {
    let mut sample = cases().remove(0);
    sample.layers = 2;
    let valid = sample.sources();
    load_sources(valid.clone()).unwrap();
    for (file, from, to, code) in [
        (
            "processes/dry.bpmn",
            r#"targetRef="rest""#,
            r#"targetRef="enter""#,
            "flow.route.invalid",
        ),
        (
            "processes/tray1.bpmn",
            r#"calledElement="dry""#,
            r#"calledElement="tray0""#,
            "flow.call.graph",
        ),
        (
            "processes/tray1.bpmn",
            r#"calledElement="dry""#,
            r#"calledElement="unknown""#,
            "flow.call.graph",
        ),
        (
            "processes/tray1.bpmn",
            r#"calledElement="dry""#,
            r#"calledElement="latest:dry""#,
            "flow.call.target",
        ),
        (
            "processes/tray1.bpmn",
            "<extensionElements>",
            "<extensionElements><flow:unexpected/>",
            "flow.xml.unsupported",
        ),
        (
            "processes/tray1.bpmn",
            r#"from="start.shade""#,
            r#"from="start.lot""#,
            "flow.call.contract",
        ),
        (
            "flow.yaml",
            r#""from": "start.lot""#,
            r#""from": "start.shade""#,
            "flow.call.contract",
        ),
        (
            "flow.yaml",
            r#""version": "1""#,
            r#""version": *unbound"#,
            "yaml.alias",
        ),
    ] {
        let mut changed = valid.clone();
        let source = std::str::from_utf8(&valid[file]).unwrap();
        assert!(source.contains(from), "{from}");
        changed.insert(file.to_owned(), source.replacen(from, to, 1).into_bytes());
        let errors = load_sources(changed).unwrap_err();
        assert!(
            errors.iter().any(|e| e.code == code),
            "{file} {to}: {errors:?}"
        );
    }
}

#[test]
fn reject_alias_shadowing_a_local_procedure() {
    let sample = cases().remove(0);
    let mut files = sample.sources();
    let temp = tempfile::tempdir().unwrap();
    let package = temp.path().join("dry.flowpkg");
    let project = load_sources(files.clone()).unwrap();
    let digest = project.export_callable(&package).unwrap();
    let mut manifest: serde_json::Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
    manifest["imports"] = serde_json::json!({"dry":{
        "process":"dry","file":"vendor/dry.flowpkg","digest":digest
    }});
    files.insert("vendor/dry.flowpkg".into(), std::fs::read(package).unwrap());
    files.insert("flow.yaml".into(), serde_json::to_vec(&manifest).unwrap());
    assert_eq!(
        load_sources(files).unwrap_err()[0].code,
        "flow.call.contract"
    );
}

#[test]
fn reject_depth_seventeen_and_another_valid_packages_digest() {
    let mut case = cases().remove(0);
    case.colours = vec!["ink"];
    let other = load_sources(case.sources()).unwrap().digest().unwrap();
    // Root plus 13 nested callers, drying procedure and stamp.
    case.layers = 13;
    let deepest = load_sources(case.sources()).unwrap();
    assert_eq!(
        deepest.plan.composition.as_ref().unwrap().bounds["press"].depth,
        16
    );
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("checked");
    let digest = deepest.build(&dir).unwrap();
    assert_ne!(digest, other);
    verify(&dir, &digest).unwrap();
    assert_eq!(
        verify(&dir, &other).unwrap_err()[0].code,
        "flow.package.invalid"
    );
    case.layers += 1;
    assert_eq!(
        load_sources(case.sources()).unwrap_err()[0].code,
        "flow.call.limit"
    );
}

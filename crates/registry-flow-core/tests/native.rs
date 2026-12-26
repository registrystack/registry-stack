// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, verify};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn starter(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/flow/examples")
        .join(name)
}

fn copy(name: &str) -> tempfile::TempDir {
    let dst = tempfile::tempdir().unwrap();
    load(starter(name))
        .unwrap()
        .save_sources(dst.path())
        .unwrap();
    dst
}

fn edit(file: &Path, before: &str, after: &str) {
    let text = std::fs::read_to_string(file).unwrap();
    assert!(text.contains(before), "{before}");
    std::fs::write(file, text.replacen(before, after, 1)).unwrap();
}

#[test]
fn replay_the_native_refusal_and_stop_for_real_observations() {
    let project = load(starter("permit")).unwrap();
    let example = &project.examples["examples/refused.json"];
    let mut replies = std::collections::BTreeMap::new();
    let replay = |r: &std::collections::BTreeMap<String, Value>| {
        project
            .plan
            .advance("permit_issue", &example.input, r)
            .unwrap()
    };
    assert_eq!(replay(&replies).next.unwrap().step, "read");
    replies.insert("read".to_owned(), example.responses["read"].clone());
    let p = replay(&replies);
    let next = p.next.unwrap();
    assert_eq!(p.rule["fee"], "standard");
    assert_eq!(next.initiator.as_deref(), Some("fixture:clerk-8"));
    assert_eq!(
        next.values,
        json!({"subject":"fixture:application-17-v2","venue":"East Hall","day":"2027-05-04","band":"higher"})
    );
    let p = replay(&example.responses);
    assert_eq!(p.end.as_deref(), Some("refused"));
    assert_eq!(p.output, json!({"reason":"Venue unavailable"}));
    assert!(project.test().diagnostics.is_empty());
}

#[test]
fn exact_outputs_and_disclosures_are_independent_assertions() {
    let dir = copy("permit");
    edit(
        &dir.path().join("decisions/fee_band.dmn"),
        "<outputEntry><text>\"higher\"",
        "<outputEntry><text>\"lower\"",
    );
    let result = load(dir.path()).unwrap().test();
    for field in ["fee.band", "review.band", "issue.band"] {
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.field == field && d.message == "Expected higher, received lower"),
            "{field}"
        );
    }
}

#[test]
fn standalone_quote_distinguishes_absence_and_wire_errors() {
    let p = load(starter("quote")).unwrap();
    let quote = |input: Value| p.plan.advance("quote", &input, &Default::default());
    for (input, band) in [
        (json!({}), "missing"),
        (json!({"level":0}), "unlisted"),
        (json!({"level":2}), "lower"),
        (json!({"level":3}), "higher"),
        (json!({"level":5}), "higher"),
        (json!({"level":6}), "unlisted"),
    ] {
        assert_eq!(quote(input).unwrap().output, json!({"band":band}));
    }
    for input in [
        json!({"level":null}),
        json!({"level":"3"}),
        json!({"level":true}),
        json!({"level":3.0}),
        json!({"level":100}),
        json!({"level":2,"foo":1}),
    ] {
        assert!(quote(input).is_err());
    }
}

#[test]
fn reject_ambiguous_decisions_unsafe_sources_and_extensions() {
    for (file, before, after, expected) in [
        (
            "decisions/fee_band.dmn",
            "[3..5]",
            "[2..5]",
            "flow.decision.overlap",
        ),
        (
            "decisions/fee_band.dmn",
            "[3..5]",
            "[4..5]",
            "flow.decision.gap",
        ),
        (
            "processes/issue.bpmn",
            "from=\"fee.band\"",
            "value=\"higher\"",
            "review.band",
        ),
        (
            "processes/issue.bpmn",
            "from=\"read.socialLevel\"",
            "from=\"start.revision\"",
            "fee.level",
        ),
        (
            "processes/issue.bpmn",
            "from=\"review.receipt\"",
            "from=\"read.application\"",
            "issue.approval",
        ),
        (
            "processes/issue.bpmn",
            "from=\"review.publicReason\"",
            "from=\"review.receipt\"",
            "refused.reason",
        ),
        (
            "processes/issue.bpmn",
            "<flow:event",
            "<flow:secret/><flow:event",
            "flow.xml.unsupported",
        ),
        (
            "processes/issue.bpmn",
            "expressionLanguage=\"urn:registry:flow:condition:1\"",
            "",
            "flow.route.language",
        ),
        (
            "processes/issue.bpmn",
            "<definitions",
            "<!DOCTYPE definitions><definitions",
            "flow.xml.invalid",
        ),
        (
            "processes/issue.bpmn",
            "<flow:input name=\"day\" from=\"read.day\"/>",
            "",
            "review.day",
        ),
    ] {
        let d = copy("permit");
        edit(&d.path().join(file), before, after);
        let errors = load(d.path()).err().expect(expected);
        assert!(
            errors
                .iter()
                .any(|d| d.code == expected || d.field == expected),
            "{expected}: {errors:?}"
        );
    }
    assert!(load(starter("permit-timed"))
        .err()
        .unwrap()
        .iter()
        .any(|d| d.code == "flow.timer.capability"));
}

#[test]
fn verify_approved_bytes_and_exact_file_inventory() {
    let project = load(starter("permit")).unwrap();
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("built");
    let digest = project.build(&out).unwrap();
    assert_eq!(verify(&out, &digest).unwrap().digest().unwrap(), digest);
    assert!(verify(&out, &format!("sha256:{}", "0".repeat(64))).is_err());
    std::fs::write(out.join("extra"), b"extra").unwrap();
    assert!(verify(&out, &digest).is_err());
    let clean = d.path().join("other");
    assert_eq!(project.build(&clean).unwrap(), digest);
    edit(
        &clean.join("processes/issue.bpmn"),
        "Read submitted",
        "Read the submitted",
    );
    assert!(verify(&clean, &digest).is_err());
}

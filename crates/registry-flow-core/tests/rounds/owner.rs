// SPDX-License-Identifier: Apache-2.0
use super::{change, load_sources, messages::notices, optional_read, renewal};
use registry_flow_core::owner_review::proposal;
use serde_json::json;

#[test]
fn owner_counts_questions_and_writes_across_nested_rounds_calls_and_items() {
    let mut files = renewal("members");
    change(&mut files, r#"targetRef="read""#, r#"targetRef="outer""#);
    change(
        &mut files,
        r#"targetRef="not_saved""#,
        r#"targetRef="outer""#,
    );
    change(
        &mut files,
        r#"<endEvent id="not_saved"/>"#,
        r#"
        <exclusiveGateway id="outer" flow:maximumRounds="3" flow:exhausted="finish"/>
        <sequenceFlow id="begin_outer" sourceRef="outer" targetRef="read"/>
        <sequenceFlow id="finish" sourceRef="outer" targetRef="not_saved"/>
        <endEvent id="not_saved"/>"#,
    );
    let project = load_sources(files).unwrap();
    let summary = project.plan.owner_summary(None);
    let report = proposal(&project, None).unwrap();
    // One file question, two sites of three visits each, then one decision.
    for owner in [&summary, &report.summary] {
        let service = &owner.services["renewal"];
        assert_eq!(json!(service)["maximumQuestions"], 3 * 2 * (1 + 2 * 3 + 1));
        assert_eq!(json!(service)["maximumWrites"], 6);
        assert_eq!(json!(service)["maximumMessages"], 0);
        let text = service.statements.join(" ");
        assert!(text.contains("48 office questions"), "{text}");
        assert!(text.contains("6 registry writes"), "{text}");
        assert!(text.contains("3 rounds") && text.contains("2 rounds"));
        assert!(text.contains("not_saved") && text.contains("last round"));
        assert!(json!(owner.procedures["visit"])
            .get("maximumQuestions")
            .is_none());
    }
}

#[test]
fn owner_counts_both_round_notices_and_the_final_message() {
    let summary = notices().owner_summary(None);
    let service = &summary.services["desk"];
    assert_eq!(json!(service)["maximumMessages"], 3);
    assert_eq!(json!(service)["maximumWrites"], 2);
    assert!(service.statements.join(" ").contains("3 messages"));
}

#[test]
fn a_higher_round_limit_is_a_widening_and_a_lower_one_is_reported() {
    let mut files = renewal("members");
    let two = load_sources(files.clone()).unwrap();
    change(&mut files, r#"maximumRounds="2""#, r#"maximumRounds="3""#);
    let three = load_sources(files).unwrap();
    let raised = proposal(&three, Some(&two)).unwrap();
    assert!(raised
        .widenings
        .iter()
        .any(|line| line.contains("renewal.again") && line.contains("round limit from 2 to 3")));
    let lowered = proposal(&two, Some(&three)).unwrap();
    assert!(lowered
        .changes
        .iter()
        .any(|line| line.contains("renewal.again") && line.contains("round limit from 3 to 2")));
}

#[test]
fn both_owner_views_explain_an_absent_answer() {
    let project = load_sources(optional_read()).unwrap();
    let summary = project.plan.owner_summary(None);
    let report = proposal(&project, None).unwrap();
    for owner in [&summary, &report.summary] {
        let text = owner.services["accept"].statements.join(" ");
        assert!(text.contains("question.level is missing"), "{text}");
    }
}

#[test]
fn example_review_follows_a_write_after_parallel_checks_in_a_round() {
    let mut files = renewal("members");
    let example =
        include_str!("../../../../products/flow/examples/renewal-sites/examples/revisit.json")
            .replace(r#""step": ""#, r#""step": "again[1]/"#)
            .replace("again[1]/read", "read")
            .replace(r#""assess"#, r#""again[1]/assess"#);
    files.insert("examples/revisit.json".into(), example.into_bytes());
    let project = load_sources(files).unwrap();
    let report = proposal(&project, None).unwrap();
    let run = &report.examples["examples/revisit.json"];
    assert!(run.matched, "{:?}", project.test().diagnostics);
    assert_eq!(run.record_update_requested, Some(true));
}

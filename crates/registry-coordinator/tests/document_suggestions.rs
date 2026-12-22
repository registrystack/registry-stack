// SPDX-License-Identifier: Apache-2.0
//! The document connector can report status. Its suggestions belong to the
//! person comparing the file with a draft, outside the procedure.
use registry_coordinator::{
    definition::Definition,
    scenarios::{self, Reply, Wait},
};
use serde_json::json;
use std::path::PathBuf;

fn project() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/document-suggestions")
}

#[test]
fn only_a_pending_or_stopped_job_leaves_a_duty_with_intake() {
    let root = project();
    let definition = Definition::load(&root).unwrap();
    let scenarios = scenarios::load(&root.join("fixtures")).unwrap();
    assert_eq!(scenarios.cases.len(), 8);
    for case in scenarios.cases {
        let report = scenarios::run(&definition, &case).unwrap();
        assert!(report.output.is_none_or(|value| value.is_null()));
        if case.name == "still-pending" {
            assert_eq!(report.elapsed_seconds, 7_200);
            assert_eq!(report.follow_up.as_deref(), Some("intake"));
        } else if report.outcome.is_none() {
            assert!(["cannot-check", "different-job-holds"].contains(&case.name.as_str()));
            assert_eq!(report.follow_up.as_deref(), Some("intake"));
        } else {
            assert!(report.follow_up.is_none());
        }
        if case.name == "ready-after-recovery" {
            assert_eq!(report.elapsed_seconds, 300);
            assert_eq!(report.call_attempts["request"], 2);
            assert_eq!(report.frozen_commands, 1);
        }
    }
}

#[test]
fn the_procedure_rejects_another_job_and_unexpected_content() {
    let root = project();
    let definition = Definition::load(&root).unwrap();
    let fixture = root.join("fixtures/ready-after-recovery.yaml");
    let fresh = || scenarios::load(&fixture).unwrap().cases.remove(0);
    for (field, value) in [
        ("jobId", "job-18"),
        ("state", "approved"),
        ("suggestions", "private-content"),
    ] {
        let mut case = fresh();
        let Wait::Observations { responses } = case.waits.get_mut("await-job").unwrap() else {
            panic!("the job has an opening read and a later result");
        };
        responses[1]["body"][field] = json!(value);
        let error = scenarios::run(&definition, &case)
            .err()
            .expect("invalid status");
        assert_eq!(error.code, "scenario.wait-observation");
        assert!(error
            .field
            .unwrap()
            .starts_with("/waits/await-job/responses/1"));
        assert!(!error.message.contains("private-content"));
    }

    let mut case = fresh();
    case.input["downloadUrl"] = json!("private-link");
    let error = scenarios::run(&definition, &case)
        .err()
        .expect("unexpected link");
    assert_eq!(error.code, "definition.input");

    let mut case = fresh();
    let Reply::Response { response } = &mut case.replies.get_mut("request").unwrap()[1] else {
        panic!("the retry receives an acknowledgement");
    };
    response["body"]["text"] = json!("private-content");
    let error = scenarios::run(&definition, &case)
        .err()
        .expect("unexpected content");
    assert_eq!(error.code, "scenario.reply-output");
    assert!(!error.message.contains("private-content"));
}

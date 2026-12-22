// SPDX-License-Identifier: Apache-2.0
//! Exercise the human and JSON explain reports through both offline CLI entry points.
use serde_json::Value;
use std::{path::Path, process::Command};

fn explain(project: &str, command: &str) -> String {
    let mut cli = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"));
    cli.arg(command).arg(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples")
            .join(project),
    );
    if command == "check" {
        cli.arg("--explain");
    }
    let output = cli.output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout).unwrap()
}

fn ctl_json(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .arg("--format")
        .arg("json")
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "coordinatorctl {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn seed_queries_show_each_reports_selectors_and_sources() {
    let report = explain("seed-certification", "explain");
    for name in [
        "inspection",
        "assignment",
        "laboratory",
        "review",
        "decision",
    ] {
        let line = report
            .lines()
            .find(|line| line.starts_with(&format!("  read-{name}:")))
            .unwrap();
        assert!(line.contains("query: {"));
        assert!(line.contains("application: input /application"));
        assert!(line.contains("revision: input /revision"));
        assert!(line.contains(&format!("report: \"{name}\"")));
        if matches!(name, "laboratory" | "review" | "decision") {
            assert!(line.contains("lot: step await-assignment /result/lot"));
        }
    }
    assert!(report.contains("Responsible: Field inspector"));
    assert!(report.contains("Choices: satisfactory, adverse"));
    assert!(report.contains("Pack: example-seed-network/seed-lab@1.0.0 sha256:"));
    assert!(report.contains("Check the local interpretation against the release examples."));
    assert!(report.contains("Expiry requires a final pending observation."));
    assert!(report.contains("Subject: lot from await-assignment"));
    assert!(report.contains("Output: passed-tests on satisfactory"));
    assert!(!report.contains("lot-7"));
}

#[test]
fn membership_shows_the_boolean_test_and_both_routes() {
    let report = explain("household-membership", "explain");
    assert!(report.contains(
        "membership: choose by all(step check /finding equals true): matched -> member, unmatched -> nonmember"
    ));
}

#[test]
fn permit_check_shows_the_review_choices_writes_and_outstanding_work() {
    let report = explain("permit-decision", "check");
    for step in ["approve", "refuse"] {
        let line = report
            .lines()
            .find(|line| line.starts_with(&format!("  {step}:")))
            .unwrap();
        assert!(line.contains("input: {"));
        assert!(line.contains("applicationId: step read-application /data/recordId"));
    }
    assert!(report.contains("review-request(digest: step digest, record: step read-application)"));
    assert!(report.contains(
        "Activity: Review the submitted permit application (permit-review, ask-for-decision)"
    ));
    assert!(report.contains("Steps: request-review, await-review, decide"));
    assert!(report.contains("Output: approval on approved"));
    assert!(report.contains("Requires: approval from permit-review"));
    assert!(report.contains("Decide on the permit"));
    assert!(report.contains("Responsible: Permits officer"));
    assert!(report.contains("Policy: Permit review"));
    assert!(report.contains("Choices: approved, rejected\n"));
    assert!(report.contains("Ask the permits office to check current reviews"));
    assert!(report.contains("Responsible: Messaging"));
    assert!(report.contains("Work list: Permits office (permits)"));
    assert!(report.contains("Check whether the officer task is still open."));
    assert!(report.contains("Deadline work list: Permits office (permits)"));
    assert!(report.contains("Check the review and any outstanding register action"));
    assert!(!report.contains("permits@example.invalid"));
    assert!(!report.contains("reply-on-day-ten"));

    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision");
    let explained = ctl_json(&["check", "--explain", dir.to_str().unwrap()]);
    assert_eq!(explained["deadlineFollowUp"]["office"], "permits");
    assert_eq!(
        explained["deadlineFollowUp"]["officeLabel"],
        "Permits office"
    );
    // Non-authored project with no verified installed dependencies must not
    // guess a receiving office from policy IDs.
    assert!(explained
        .pointer("/presentation/steps/request-review/procedure/group/office")
        .is_none());
}

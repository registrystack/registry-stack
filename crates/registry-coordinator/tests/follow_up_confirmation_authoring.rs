// SPDX-License-Identifier: Apache-2.0
//! A handover's source confirmation is checked when the project is loaded.

use registry_coordinator::{definition::Definition, CoordinatorError};

const DECLARED: &str = "confirmation: {receipt: issue, state: revoked, at: revokedAt}";
const EVIDENCE: &str = "coordinator.definition.follow-up-evidence";

/// Load the fixture with each text of `workflow.yaml` or `procedure.bpmn`
/// replaced once.
fn load(changes: &[(&str, &str)]) -> Result<Definition, CoordinatorError> {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/follow-up-confirmation");
    let project = tempfile::tempdir().unwrap();
    let mut found = 0;
    for name in ["functions.rhai", "procedure.bpmn", "workflow.yaml"] {
        let mut text = std::fs::read_to_string(source.join(name)).unwrap();
        for (from, to) in changes {
            found += text.matches(from).count();
            text = text.replace(from, to);
        }
        std::fs::write(project.path().join(name), text).unwrap();
    }
    assert_eq!(found, changes.len(), "each change applies once");
    Definition::load(project.path())
}

fn refusal(changes: &[(&str, &str)]) -> CoordinatorError {
    let error = load(changes).err().expect("the confirmation is refused");
    assert_eq!(error.code, EVIDENCE, "{error:?}");
    error
}

#[test]
fn a_confirmation_names_a_function_call_a_state_and_its_time() {
    load(&[]).unwrap();
    for refused in [
        "confirmation: {receipt: absent, state: revoked, at: revokedAt}",
        "confirmation: {receipt: issued, state: revoked, at: revokedAt}",
        "confirmation: {receipt: issue, state: 'not a state', at: revokedAt}",
        "confirmation: {receipt: issue, state: revoked, at: observedAt}",
        "confirmation: {receipt: issue, state: revoked, at: 'revoked at'}",
    ] {
        refusal(&[(DECLARED, refused)]);
    }
}

/// An ending with no output, so only its confirmation needs the receipt.
const SILENT: [(&str, &str); 2] = [
    ("      output: {type: step, step: issue}\n", ""),
    (
        "    issued: {typeRef: issued}",
        "    issued: {type: 'null'}",
    ),
];

#[test]
fn an_ending_reached_without_the_receipt_cannot_ask_for_confirmation() {
    load(&SILENT).unwrap();
    let error = refusal(&[
        SILENT[0],
        SILENT[1],
        (
            "          state: {type: string, const: uncertain}\n",
            "          state: {type: string, const: uncertain}\n      - type: object\n        additionalProperties: false\n        required: [state, code]\n        properties:\n          state: {type: string, const: refused}\n          code: {type: string, enum: [grant.refused]}\n",
        ),
        (
            "  <bpmn:process ",
            "  <bpmn:error id=\"Refusal\" name=\"Declared refusal\" errorCode=\"declared-refusal\"/>\n  <bpmn:process ",
        ),
        (
            "    <bpmn:endEvent id=\"issued\" name=\"Grant issued\">\n",
            "    <bpmn:boundaryEvent id=\"Refused\" attachedToRef=\"issue\" cancelActivity=\"true\"><bpmn:outgoing>Flow_3</bpmn:outgoing><bpmn:errorEventDefinition errorRef=\"Refusal\"/></bpmn:boundaryEvent>\n    <bpmn:sequenceFlow id=\"Flow_3\" sourceRef=\"Refused\" targetRef=\"issued\"/>\n    <bpmn:endEvent id=\"issued\" name=\"Grant issued\">\n      <bpmn:incoming>Flow_3</bpmn:incoming>\n",
        ),
    ]);
    assert_eq!(
        error.field.as_deref(),
        Some("/workflow/bindings/issued/followUp/confirmation")
    );
    let action = error.suggested_action.unwrap();
    assert!(
        action.contains("accepted on every route to this ending"),
        "{action}"
    );
}

#[test]
fn a_run_deadline_cannot_ask_for_confirmation() {
    let duty = format!(
        "  deadlineSeconds: 900\n  deadlineFollowUp:\n    office: intake\n    work: Follow up.\n    {DECLARED}\n"
    );
    let error = refusal(&[("  deadlineSeconds: 900\n", &duty)]);
    assert_eq!(
        error.field.as_deref(),
        Some("/workflow/deadlineFollowUp/confirmation")
    );
    let action = error.suggested_action.unwrap();
    assert!(action.contains("Set confirmation on an ending"), "{action}");
}

#[test]
fn an_admitted_run_keeps_the_definition_it_started_with() {
    let admitted = load(&[]).unwrap();
    let mut snapshot: serde_json::Value =
        serde_json::from_str(&admitted.snapshot().unwrap()).unwrap();
    let workflow = &mut snapshot["workflow"];
    workflow["deadlineFollowUp"] = workflow["followUp"]["issued"].clone();
    assert!(workflow["deadlineFollowUp"]["confirmation"].is_object());
    Definition::from_snapshot(&snapshot.to_string()).unwrap();
}

#[test]
fn a_confirmation_needs_the_receipt_members_it_asks_about() {
    let receipt = "    required: [receiptId, recordId, revision]\n";
    for (from, to) in [
        (receipt, "    required: [receiptId, recordId]\n"),
        (receipt, "    required: [recordId, revision]\n"),
        (
            "      receiptId: {type: string, minLength: 1, maxLength: 64}\n",
            "      receiptId: {type: integer}\n",
        ),
        (
            "        type: transform\n        transform: issue-request\n        inputs:\n          request: {type: input}\n",
            "        type: fields\n        fields:\n          recordId: {type: input, path: /recordId}\n",
        ),
    ] {
        let error = refusal(&[(from, to)]);
        let action = error.suggested_action.unwrap();
        assert!(
            action.contains("receiptId, recordId and revision"),
            "{action}"
        );
    }
    load(&[(
        "        type: transform\n        transform: issue-request\n        inputs:\n          request: {type: input}\n",
        "        type: fields\n        fields:\n          recordId: {type: input, path: /recordId}\n          revision: {type: input, path: /revision}\n",
    )])
    .unwrap();
}

/// `check` diagnostics for the fixture, as code and pointer.
fn findings(workflow: &str) -> Vec<(String, String)> {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/follow-up-confirmation");
    let project = tempfile::tempdir().unwrap();
    for name in ["functions.rhai", "procedure.bpmn"] {
        std::fs::copy(source.join(name), project.path().join(name)).unwrap();
    }
    std::fs::write(project.path().join("workflow.yaml"), workflow).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check"])
        .arg(project.path())
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{report}");
    let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
    report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|finding| (text(&finding["code"]), text(&finding["path"])))
        .collect()
}

#[test]
fn check_warns_when_outstanding_work_has_no_office() {
    let unowned = include_str!("fixtures/follow-up-confirmation/workflow.yaml");
    assert_eq!(
        findings(unowned),
        [(
            "coordinator.follow-up.stopped-unowned".to_owned(),
            "/workflow".to_owned()
        )]
    );
    let owned = unowned.replace(
        "  deadlineSeconds: 900\n",
        "  deadlineSeconds: 900\n  deadlineFollowUp: {office: intake, work: Check the case.}\n",
    );
    assert_eq!(findings(&owned), []);
}

#[test]
fn check_accepts_a_read_only_procedure_without_an_office() {
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/record-lookup");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check", "--deny-warnings"])
        .arg(project)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

/// `check` also reads workflows that no planner wrote. A person may close the
/// work of an ending, but the author learns what that would hide.
#[test]
fn check_names_what_a_person_would_hide_by_closing_the_work() {
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples");
    let follow_up = |office: &str| {
        format!("      followUp:\n        office: {office}\n        work: Check it.\n        resolution: recorded-reference\n")
    };
    let changed = "a change was refused or failed at ";
    let open = "a payment or request got no final answer at ";
    for (example, end, office, reasons) in [
        // The wait for the payment ran out. Nobody knows whether money moved.
        (
            "g2p-disbursements",
            "disbursement-unresolved",
            "payments",
            vec![(open, "await-disbursement")],
        ),
        (
            "g2p-disbursements",
            "disbursement-failed",
            "payments",
            vec![],
        ),
        // The request stays open in Casework after the limit.
        (
            "permit-decision",
            "review-timed-out",
            "permits",
            vec![(open, "await-review")],
        ),
        // An accepted withdrawal closes the request.
        (
            "reviewed-notice",
            "review-timeout-withdrawn",
            "review",
            vec![],
        ),
        (
            "seed-production",
            "no-response-in-time",
            "certification-office",
            vec![],
        ),
    ] {
        let project = tempfile::tempdir().unwrap();
        copy_project(&examples.join(example), project.path());
        let path = project.path().join("workflow.yaml");
        let mut workflow = std::fs::read_to_string(&path).unwrap();
        let outcome = format!("      outcome: {end}\n");
        assert_eq!(workflow.matches(&outcome).count(), 1, "{example}");
        let existing = format!("{outcome}      followUp:\n        office: {office}\n");
        workflow = if workflow.contains(&existing) {
            let chosen = format!("{existing}        resolution: recorded-reference\n");
            workflow.replace(&existing, &chosen)
        } else {
            workflow.replace(&outcome, &format!("{outcome}{}", follow_up(office)))
        };
        std::fs::write(&path, workflow).unwrap();
        Definition::load(project.path()).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["--format", "json", "check"])
            .arg(project.path())
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(output.status.success(), "{report}");
        let found: Vec<_> = report["diagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|finding| finding["code"] == "coordinator.follow-up.unsettled-work-hidden")
            .collect();
        assert_eq!(found.len(), usize::from(!reasons.is_empty()), "{report}");
        for finding in found {
            let path = finding["path"].as_str().unwrap();
            assert!(path.ends_with("/followUp/resolution"), "{path}");
            let message = finding["message"].as_str().unwrap();
            for (reason, step) in &reasons {
                assert!(message.contains(&format!("{reason}{step}")), "{message}");
            }
            assert!(!message.contains(changed), "{message}");
        }
    }
}

/// The files that `check` reads, without the fixtures.
fn copy_project(source: &std::path::Path, target: &std::path::Path) {
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let to = target.join(entry.file_name());
        if entry.file_name() == "generated" {
            std::fs::create_dir(&to).unwrap();
            copy_project(&entry.path(), &to);
        } else if entry.file_type().unwrap().is_file() {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

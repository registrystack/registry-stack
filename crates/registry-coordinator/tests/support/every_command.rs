// SPDX-License-Identifier: Apache-2.0
//! One project for each operation whose call can change something.
use registry_coordinator::protocol::Operation;
use serde_json::{json, Value};
use std::path::Path;

pub const ID: &str = "00000000-0000-4000-8000-000000000003";

fn digest(digit: &str) -> String {
    format!("sha256:{}", digit.repeat(64))
}

fn review_subject() -> Value {
    json!({"source": "applications", "type": "application", "id": ID,
        "version": "1", "digest": digest("a")})
}

/// One project for each operation whose call can change something, with an
/// input that its first step accepts. A run cancels only what it opened, so a
/// cancel follows an `open` step.
pub fn project_that_sends(operation: &str) -> (tempfile::TempDir, Value) {
    let grant = json!({"id": ID, "expiresAt": 1_900_000_000});
    let admission = json!({"offering": "counter", "start": "2030-01-01T09:00:00Z",
        "policyRevision": 1, "capabilities": [], "prerequisites": []});
    let review = json!({"subject": review_subject(),
        "policy": {"id": "application-review"}, "requesterReference": ID,
        "context": {"mode": "submitted", "snapshot": {}}});
    let address = json!({"input": {"facilityId": ID, "addressLine": "1 Example Street",
        "city": "Example", "postalCode": "1000"}});
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let root = tempfile::tempdir().expect("project");
    let copy = |directory: &str, name: &str| {
        std::fs::copy(fixtures.join(directory).join(name), root.path().join(name))
            .expect("fixture");
    };
    let call = json!({"uses": operation, "connection": "product"});
    let mut action = None;
    let mut cancels = None;
    let input = match operation {
        "external.command/v1" => {
            copy("external-command", "workflow.yaml");
            copy("external-command", "functions.rhai");
            return (root, json!({"applicationId": ID, "amount": 2500}));
        }
        "service.invoke-function/v1" => {
            copy("service-function", "workflow.yaml");
            copy("service-function", "functions.rhai");
            return (root, json!({"reference": "synthetic"}));
        }
        "messaging.submit-message/v1" => json!({"senderProfile": "reminders",
            "to": {"email": "synthetic@example.invalid"},
            "content": {"text": "Synthetic recovery proof"}}),
        "scheduling.create-hold/v1" => json!({"admission": admission, "grant": grant}),
        "scheduling.release-hold/v1" => json!({"holdId": ID, "grant": grant}),
        "scheduling.confirm-hold/v1" => json!({"appointment": {"hold": ID}, "grant": grant}),
        "scheduling.create-appointment/v1" => {
            json!({"appointment": {"admission": admission}, "grant": grant})
        }
        "scheduling.reschedule-appointment/v1" => json!({"appointmentId": ID, "grant": grant,
            "reschedule": {"admission": admission, "observedRevision": 1}}),
        "scheduling.cancel-appointment/v1" => json!({"appointmentId": ID, "grant": grant,
            "cancellation": {"observedRevision": 1}}),
        "casework.submit-review-request/v1" => review,
        "casework.cancel-review-request/v1" => {
            cancels = Some((
                "casework.submit-review-request/v1",
                json!({"request": {"type": "step", "step": "open"},
                    "reason": {"type": "literal", "value": "Synthetic withdrawal"}}),
            ));
            review
        }
        "payments.request-collection/v1" => json!({"billId": ID, "billVersion": 1}),
        "payments.record-receipt/v1" => json!({"collectionId": ID}),
        "payments.request-disbursement/v1" => {
            json!({"instructionRecordId": ID, "instructionVersion": 1})
        }
        "payments.record-provider-confirmation/v1" => json!({"disbursementId": ID}),
        "evaluation.evaluate/v1" => json!({"state": {}, "questions": {
            "ready": {"type": "predicate", "instructions": "Is it ready?"}}}),
        "breg.invoke-action/v1" => {
            action = Some("register-facility");
            json!({"input": {"facilityCode": "F-1", "name": "Example", "operatorId": ID,
                "addressLine": "1 Example Street", "city": "Example", "postalCode": "1000",
                "jurisdiction": "north"}})
        }
        "breg.start-proposal/v1" | "breg.submit-proposal/v1" => {
            action = Some("correct-address");
            address
        }
        "breg.cancel-proposal/v1" => {
            action = Some("correct-address");
            cancels = Some((
                "breg.start-proposal/v1",
                json!({"proposalId": {"type": "step", "step": "open", "path": "/proposalId"}}),
            ));
            address
        }
        "evidence.request-and-verify/v1" => {
            let example = "../../../../products/coordinator/examples/household-membership";
            copy(example, "workflow.yaml");
            copy(example, "procedure.bpmn");
            return (root, json!({"application": "A-1", "revision": "1"}));
        }
        other => panic!("add an input for {other}, whose call can change something"),
    };
    let mut project = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": "sent-command", "version": "1"},
        "operations": {"send": call},
        "workflow": {"input": {"operationInput": "send"}, "deadlineSeconds": 3600,
            "start": "send",
            "steps": {
                "send": {"type": "call", "operation": "send", "input": {"type": "input"},
                    "next": "done"},
                "done": {"type": "finish", "outcome": "done"}},
            "outcomes": {"done": {"type": "null"}}}
    });
    if let Some((opens, fields)) = cancels {
        project["operations"]["open"] = json!({"uses": opens, "connection": "product"});
        project["workflow"]["input"] = json!({"operationInput": "open"});
        project["workflow"]["start"] = json!("open");
        project["workflow"]["steps"]["open"] = json!({"type": "call", "operation": "open",
            "input": {"type": "input"}, "next": "send"});
        project["workflow"]["steps"]["send"]["input"] = json!({"type": "fields", "fields": fields});
    }
    if let Some(action) = action {
        copy("breg-contracts", "facilities.contract.json");
        project["contracts"] =
            json!({"facilities": {"type": "breg", "source": "facilities.contract.json"}});
        for operation in project["operations"]
            .as_object_mut()
            .expect("operations")
            .values_mut()
        {
            operation["action"] = json!({"contract": "facilities", "id": action});
        }
    }
    std::fs::write(root.path().join("workflow.yaml"), project.to_string()).expect("workflow");
    (root, input)
}

/// What a product answers to a step that opens something to cancel.
pub fn opened(operation: Operation) -> Option<Value> {
    match operation {
        Operation::StartProposal => Some(json!({
            "proposalId": ID,
            "actionId": "correct-address",
            "actionRevision": digest("d"),
            "submissionVersion": 1,
            "state": "draft"
        })),
        Operation::SubmitReviewRequest => Some(json!({
            "requestId": ID,
            "subject": review_subject(),
            "policy": {"id": "application-review", "version": "1", "digest": digest("b")},
            "submissionDigest": digest("c")
        })),
        _ => None,
    }
}

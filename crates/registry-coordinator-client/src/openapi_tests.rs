// SPDX-License-Identifier: Apache-2.0
//! Every answer the published Coordinator contract allows, read by this client.

use registry_platform_testing::{assert_client_decodes_openapi, ClientReads};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use super::decode_answer;
use crate::{
    EffectStatus, FollowUpStatus, ReceiptCheck, RecoveryStatus, ReminderStatus, RetryScheduled,
    RunCounts, RunHistory, RunList, RunStatus, StepStatus, WaitStatus, WorkflowContract,
};

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct InspectionParts {
    run: RunStatus,
    steps: Vec<StepStatus>,
    effects: Vec<EffectStatus>,
    waits: Vec<WaitStatus>,
    #[serde(default)]
    reminders: Vec<ReminderStatus>,
    follow_up: Option<FollowUpStatus>,
    recovery: RecoveryStatus,
    receipt_check: Option<ReceiptCheck>,
}

const fn open<T: DeserializeOwned + Serialize>() -> ClientReads {
    ClientReads::Open(|body| serde_json::to_value(decode_answer::<T>(body).ok()?).ok())
}

#[test]
fn the_client_reads_every_published_answer() {
    let document = serde_json::from_str(include_str!(
        "../../../products/coordinator/generated/openapi/coordinator.openapi.json"
    ))
    .unwrap();
    assert_client_decodes_openapi(
        &document,
        &[
            ("RetryScheduled", open::<RetryScheduled>()),
            ("RunCounts", open::<RunCounts>()),
            ("RunHistory", open::<RunHistory>()),
            // The parts must also agree with each other, which no schema says;
            // tests/http.rs holds that for the whole answer.
            ("RunInspection", open::<InspectionParts>()),
            ("RunList", open::<RunList>()),
            ("RunStatus", open::<RunStatus>()),
            ("WorkflowContract", open::<WorkflowContract>()),
            // Operator and probe operations, which this client has no method for.
            ("AdmissionHold", ClientReads::Never),
            ("CheckNowResult", ClientReads::Never),
            ("CollectionCheckout", ClientReads::Never),
            ("Doctor", ClientReads::Never),
            ("ExecutionReviewed", ClientReads::Never),
            ("GET /health", ClientReads::Never),
            ("GET /ready", ClientReads::Never),
            ("Hold", ClientReads::Never),
            ("RetentionResult", ClientReads::Never),
        ],
    );
}

// SPDX-License-Identifier: Apache-2.0
//! Every answer the published Casework contract allows, read by this client.

use registry_casework_core::*;
use registry_platform_testing::{assert_client_decodes_openapi, ClientReads};
use serde::Serialize;
use serde_json::Value;

use super::decode_client_response;
use crate::wire::ClientResponse;

fn read<T: ClientResponse + Serialize>(body: &[u8]) -> Option<Value> {
    serde_json::to_value(decode_client_response::<T>(body).ok()?).ok()
}

const fn open<T: ClientResponse + Serialize>() -> ClientReads {
    ClientReads::Open(read::<T>)
}

const fn closed<T: ClientResponse + Serialize>() -> ClientReads {
    ClientReads::Closed(read::<T>)
}

#[test]
fn the_client_reads_every_published_answer() {
    let document = serde_json::from_str(include_str!(
        "../../../products/casework/generated/registry-casework.openapi.json"
    ))
    .unwrap();
    assert_client_decodes_openapi(
        &document,
        &[
            ("AbsenceList", open::<AbsenceList>()),
            ("AbsenceRecord", open::<AbsenceRecord>()),
            ("CompletionDelivery", open::<CompletionDelivery>()),
            ("CompletionDeliveryPage", open::<CompletionDeliveryPage>()),
            ("Description", open::<Description>()),
            ("DirectoryResponse", open::<DirectoryResponse>()),
            ("DirectoryTargetPage", open::<DirectoryTargetPage>()),
            ("HolidaySetDocument", open::<HolidaySetDocument>()),
            ("OperatorReviewRequest", open::<OperatorReviewRequest>()),
            (
                "OperatorReviewRequestPage",
                open::<OperatorReviewRequestPage>(),
            ),
            ("OptionalReviewTask", open::<Option<ReviewTask>>()),
            ("OwnReviewDecisionPage", open::<OwnReviewDecisionPage>()),
            (
                "ReviewAccountabilityRecord",
                open::<ReviewAccountabilityRecord>(),
            ),
            ("ReviewCaseloadPreview", open::<ReviewCaseloadPreview>()),
            ("ReviewCaseloadResult", open::<ReviewCaseloadResult>()),
            (
                "ReviewClockOccurrenceList",
                open::<Vec<ReviewClockOccurrence>>(),
            ),
            (
                "ReviewClockRecomputePreview",
                open::<ReviewClockRecomputePreview>(),
            ),
            (
                "ReviewClockRecomputeResult",
                open::<ReviewClockRecomputeResult>(),
            ),
            ("ReviewFollowUp", open::<ReviewFollowUp>()),
            ("ReviewFollowUps", open::<ReviewFollowUps>()),
            ("ReviewHistoryEntry", open::<ReviewHistoryEntry>()),
            ("ReviewHistoryPage", open::<ReviewHistoryPage>()),
            // The policy digest covers the whole closure.
            ("ReviewPolicyClosure", closed::<ReviewPolicyClosure>()),
            (
                "ReviewPolicyClosureList",
                closed::<Vec<ReviewPolicyClosure>>(),
            ),
            ("ReviewSuccessor", open::<ReviewSuccessor>()),
            ("ReviewTask", open::<ReviewTask>()),
            ("ReviewTaskAsked", open::<ReviewTaskAsked>()),
            ("ReviewTaskContext", open::<ReviewTaskContext>()),
            ("ReviewTaskDraft", open::<ReviewTaskDraft>()),
            ("ReviewTaskFile", open::<ReviewTaskFile>()),
            ("ReviewTaskPage", open::<ReviewTaskPage>()),
            (
                "SupervisoryReviewTaskPage",
                open::<SupervisoryReviewTaskPage>(),
            ),
            ("TaskAssertionResponse", open::<TaskAssertionResponse>()),
            ("TaskGrantList", open::<TaskGrantList>()),
            ("TaskGrantRevocation", open::<TaskGrantRevocation>()),
            ("TaskGrantStatus", open::<TaskGrantStatus>()),
            ("TaskGrantView", open::<TaskGrantView>()),
            ("TaskTemplatePreviews", open::<TaskTemplatePreviews>()),
            // Probes and keys, which this client has no method for.
            ("HealthStatus", ClientReads::Never),
            ("ReadyStatus", ClientReads::Never),
            ("TaskAuthorityJwks", ClientReads::Never),
            // The review client reads these, and holds them in its own test.
            ("ReviewAcceptance", ClientReads::Never),
            ("ReviewSubmissionClosure", ClientReads::Never),
            ("ReviewAsk", ClientReads::Never),
            ("ReviewAskFeedPage", ClientReads::Never),
            ("ReviewCancelResponse", ClientReads::Never),
            ("ReviewRequestAccepted", ClientReads::Never),
            ("ReviewRequestView", ClientReads::Never),
            ("ReviewResult", ClientReads::Never),
            ("ReviewResultFeedPage", ClientReads::Never),
            ("TimedReviewRequestAccepted", ClientReads::Never),
        ],
    );
}

// SPDX-License-Identifier: Apache-2.0
//! Every answer the published Casework contract allows, read by this client.

use registry_platform_testing::{assert_client_decodes_openapi, ClientReads};
use registry_review_protocol::*;
use serde::Serialize;
use serde_json::Value;

use super::{decode_body, ClientResponse};

fn read<T: ClientResponse + Serialize>(body: &[u8]) -> Option<Value> {
    serde_json::to_value(decode_body::<T>(body).ok()?).ok()
}

const fn open<T: ClientResponse + Serialize>() -> ClientReads {
    ClientReads::Open(read::<T>)
}

// Results and cancellations share a schema across both request kinds.
// Only a timed request can expire.
fn read_both<Timed: ClientResponse + Serialize, Untimed: ClientResponse + Serialize>(
    body: &[u8],
    status_path: &str,
) -> Option<Value> {
    let sent: Value = serde_json::from_slice(body).ok()?;
    let status = sent.pointer(status_path)?;
    let timed = read::<Timed>(body)?;
    assert_eq!(timed.pointer(status_path), Some(status));
    if status == "expired" {
        assert!(decode_body::<Untimed>(body).is_err());
    } else {
        assert_eq!(read::<Untimed>(body)?, timed);
    }
    Some(timed)
}

#[test]
fn the_client_reads_every_published_answer() {
    let mut document: Value = serde_json::from_str(include_str!(
        "../../../products/casework/generated/registry-casework.openapi.json"
    ))
    .unwrap();
    // Only the producer's side of Casework is the review handoff.
    let handoff = [
        REVIEW_REQUESTS_PATH,
        REVIEW_SUBMISSION_ACCEPTANCE_PATH,
        REVIEW_SUBMISSION_CLOSE_PATH,
        REVIEW_WORK_SUBMISSION_PATH,
        REVIEW_RESULTS_FEED_PATH,
        REVIEW_ASKS_FEED_PATH,
    ];
    let paths = document["paths"].as_object_mut().unwrap();
    paths.retain(|path, _| handoff.iter().any(|prefix| path.starts_with(prefix)));
    assert_client_decodes_openapi(
        &document,
        &[
            ("ReviewAcceptance", open::<ReviewAcceptance>()),
            ("ReviewSubmissionClosure", open::<ReviewSubmissionClosure>()),
            ("ReviewAsk", open::<ReviewAsk>()),
            ("ReviewAskFeedPage", open::<ReviewAskFeedPage>()),
            (
                "ReviewCancelResponse",
                ClientReads::Open(|body| {
                    read_both::<TimedReviewCancelResponse, ReviewCancelResponse>(
                        body,
                        "/result/status",
                    )
                }),
            ),
            ("ReviewRequestAccepted", open::<ReviewRequestAccepted>()),
            ("ReviewRequestView", open::<ReviewRequestView>()),
            (
                "ReviewResult",
                ClientReads::Open(|body| {
                    read_both::<TimedReviewResult, ReviewResult>(body, "/status")
                }),
            ),
            ("ReviewResultFeedPage", open::<ReviewResultFeedPage>()),
            (
                "TimedReviewRequestAccepted",
                open::<TimedReviewRequestAccepted>(),
            ),
            // The Casework client reads these, and holds them in its own test.
            ("ReviewClockOccurrenceList", ClientReads::Never),
            ("ReviewFollowUp", ClientReads::Never),
            ("ReviewFollowUps", ClientReads::Never),
            ("ReviewHistoryEntry", ClientReads::Never),
            ("ReviewHistoryPage", ClientReads::Never),
            ("ReviewSuccessor", ClientReads::Never),
            ("ReviewTaskFile", ClientReads::Never),
        ],
    );
}

// SPDX-License-Identifier: Apache-2.0
//! Every answer the published Casework contract allows, read by this client.

use registry_platform_testing::{assert_client_decodes_openapi, ClientReads};
use registry_review_protocol::*;
use serde::Serialize;

use super::{decode_body, ClientResponse};

const fn open<T: ClientResponse + Serialize>() -> ClientReads {
    ClientReads::Open(|body| serde_json::to_value(decode_body::<T>(body).ok()?).ok())
}

#[test]
fn the_client_reads_every_published_answer() {
    let mut document: serde_json::Value = serde_json::from_str(include_str!(
        "../../../products/casework/generated/registry-casework.openapi.json"
    ))
    .unwrap();
    // Only the producer's side of Casework is the review handoff.
    let handoff = [
        "/v1/review-requests",
        "/v1/review-results",
        "/v1/review-asks",
    ];
    let paths = document["paths"].as_object_mut().unwrap();
    paths.retain(|path, _| handoff.iter().any(|prefix| path.starts_with(prefix)));
    assert_client_decodes_openapi(
        &document,
        &[
            ("ReviewAsk", open::<ReviewAsk>()),
            ("ReviewAskFeedPage", open::<ReviewAskFeedPage>()),
            ("ReviewCancelResponse", open::<ReviewCancelResponse>()),
            ("ReviewRequestAccepted", open::<ReviewRequestAccepted>()),
            ("ReviewRequestView", open::<ReviewRequestView>()),
            ("ReviewResult", open::<ReviewResult>()),
            ("ReviewResultFeedPage", open::<ReviewResultFeedPage>()),
            // The Casework client reads these, and holds them in its own test.
            ("ReviewClockOccurrenceList", ClientReads::Never),
            ("ReviewHistoryEntry", ClientReads::Never),
            ("ReviewHistoryPage", ClientReads::Never),
        ],
    );
}

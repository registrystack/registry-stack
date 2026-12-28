// SPDX-License-Identifier: Apache-2.0

use registry_review_client::{
    BearerToken, ReviewAuth, ReviewCancelRequest, ReviewClient, ReviewClientConfig,
    ReviewClientError, ReviewMutationErrorClass, ReviewRequestAccepted, Uuid,
};
use serde_json::json;
use url::Url;

/// Nothing listens on the address, so no request can have reached a service.
#[tokio::test]
async fn a_mutation_on_a_refused_connection_is_a_known_failure() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("free port");
    let address = listener.local_addr().expect("listener address");
    drop(listener);
    let client = ReviewClient::new(ReviewClientConfig::new_without_peer_policy(
        Url::parse(&format!("http://{address}/")).expect("service URL"),
    ))
    .expect("client");
    let digest = format!("sha256:{}", "0".repeat(64));
    let accepted: ReviewRequestAccepted = serde_json::from_value(json!({
        "requestId": Uuid::from_u128(7),
        "subject": {
            "source": "registry", "type": "change-request", "id": "proposal-7",
            "version": "3", "digest": digest
        },
        "policy": {"id": "registry-correction", "version": "1", "digest": digest},
        "submissionDigest": digest
    }))
    .expect("accepted request");
    let token = BearerToken::new("synthetic-token").expect("token");

    let error = client
        .cancel_request(
            ReviewAuth::new(&token, "producer"),
            &accepted,
            "cancel-7",
            &ReviewCancelRequest {
                subject: accepted.subject.clone(),
                reason: "withdrawn".to_owned(),
            },
        )
        .await
        .expect_err("nothing listens there");

    assert!(
        matches!(error, ReviewClientError::Transport { .. }),
        "{error:?}"
    );
    assert_eq!(
        error.mutation_class(),
        ReviewMutationErrorClass::Deterministic
    );
}

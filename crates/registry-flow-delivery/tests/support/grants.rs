// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_documents_client::{ActorKind, ExternalId, GranteeRef};
use registry_documents_core::MAXIMUM_PERIOD_HOURS;
use registry_flow_delivery::documents::{Ready, Store};
use registry_platform_config::sha256_uri;

pub(super) async fn check_grant_limits_and_revocation(
    docs: &Deployment,
    issuer: &Issuer,
    recovered: &Ready,
) {
    let token = issuer.store();
    let client = docs.documents_client();
    let doc = client
        .document(&token, recovered.document())
        .await
        .unwrap()
        .value;
    let access = |hours| {
        Store::independent(
            docs.documents_client(),
            "documents.municipal",
            "city-office",
            doc.policy.clone(),
            hours,
        )
        .unwrap()
    };
    for hours in [None, Some(1), Some(48)] {
        access(hours).check_policy(&token).await.unwrap();
    }
    for hours in [49, MAXIMUM_PERIOD_HOURS] {
        assert_eq!(
            access(Some(hours)).check_policy(&token).await,
            Err(Failure::Denied)
        );
    }
    assert_eq!(docs.count("documents_grants").await, 0);

    let store = access(Some(48));
    let ready = store
        .ready(
            &token,
            recovered.document(),
            recovered.version(),
            &sha256_uri(b"application"),
            None,
        )
        .await
        .unwrap();
    let request = store
        .prepare_release(
            effect("a", "grant", "documents.municipal"),
            GranteeRef {
                issuer: None,
                sign_in_issuer: None,
                subject: ExternalId::new("reader").unwrap(),
                kind: ActorKind::Human,
            },
            &ready,
        )
        .unwrap();
    let mut excessive = request.request().clone();
    excessive.expiry_hours = Some(49);
    assert!(matches!(
        client
            .issue_grant(&token, "too-long", &doc.id, &excessive)
            .await,
        Err(DocumentsClientError::Problem {
            status: 422,
            code: ProblemCode::DocumentGrantExpiryOutOfRange,
            ..
        })
    ));
    let window = RecoveryWindow::new(Utc::now(), TimeDelta::hours(1), TimeDelta::days(1)).unwrap();
    let stranger = GranteeRef {
        issuer: Some(ExternalId::new("https://elsewhere.example.test").unwrap()),
        ..request.request().grantee.clone()
    };
    let stranger = store
        .prepare_release(
            effect("a", "stranger", "documents.municipal"),
            stranger,
            &ready,
        )
        .unwrap();
    // Nobody signs in there, so the refusal is final and leaves nothing.
    assert_eq!(
        store.grant(&stranger, &token, window).await.err(),
        Some(Failure::Refused)
    );
    assert_eq!(docs.count("documents_grants").await, 0);

    // The target follows ten complete pages of otherwise identical grants.
    for i in 0..1000 {
        client
            .issue_grant(&token, &format!("earlier-{i}"), &doc.id, request.request())
            .await
            .unwrap();
    }
    let window = RecoveryWindow::new(Utc::now(), TimeDelta::hours(1), TimeDelta::days(1)).unwrap();
    let grant = store.grant(&request, &token, window).await.unwrap();
    assert_eq!(store.check_access(&grant, &token).await, Ok(()));
    client.request_erasure(&token, &doc.id).await.unwrap();
    assert_eq!(
        store.check_access(&grant, &token).await,
        Err(Failure::InactiveGrant)
    );
    let mut missing = serde_json::to_value(&grant).unwrap();
    missing["receipt"]["id"] = json!(uuid::Uuid::new_v4());
    let missing = serde_json::from_value(missing).unwrap();
    assert_eq!(
        store.check_access(&missing, &token).await,
        Err(Failure::Unknown)
    );
    let mut concealed = serde_json::to_value(&grant).unwrap();
    let absent = uuid::Uuid::new_v4();
    concealed["ready"]["document"] = json!(absent);
    concealed["receipt"]["documentId"] = json!(absent);
    let concealed = serde_json::from_value(concealed).unwrap();
    assert_eq!(
        store.check_access(&concealed, &token).await,
        Err(Failure::Unavailable)
    );
    assert_eq!(docs.count("documents_grants").await, 1001);
}

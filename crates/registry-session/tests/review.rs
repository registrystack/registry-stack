// SPDX-License-Identifier: Apache-2.0

mod support;

use axum::http::StatusCode;
use support::{audience_of, AuditSink, Harness, Options, CASEWORK_AUDIENCE, PERSON_AUDIENCE};

#[tokio::test]
async fn a_browser_session_binds_a_casework_read_to_its_breg_audience_until_sign_out() {
    let journal = AuditSink::default();
    let harness = Harness::start_with(Options {
        source_reads: true,
        audit_sink: Some(journal.clone()),
        ..Options::default()
    })
    .await;
    let staff = harness.sign_in("/staff/", "reviewer").await;
    assert_eq!(staff.hops, 2);
    let casework = support::page(
        harness
            .http
            .get(format!(
                "{}/check/api/casework/v1/review-tasks",
                harness.check
            ))
            .header("cookie", &staff.cookie)
            .header("registry-client", "page")
            .send()
            .await
            .expect("Casework check"),
    )
    .await;
    assert_eq!(casework.status, StatusCode::OK);
    let casework = casework.header("authorization").expect("Casework bearer");
    assert_eq!(
        audience_of(casework.strip_prefix("Bearer ").expect("bearer")),
        CASEWORK_AUDIENCE
    );
    let send = |path: &str| {
        let review = harness.review.as_ref().expect("review listener");
        harness
            .http
            .get(format!("{review}/review/source/{path}"))
            .header("authorization", casework)
            .send()
    };
    const REGISTRY: &str = "v1/registry?accessProfile=reviewer";
    for path in [
        REGISTRY,
        "v1/proposals/proposal-one/review-context?accessProfile=reviewer&include=answers",
        "v1/proposals/review-context?accessProfile=reviewer&ids=proposal-one,proposal-two",
    ] {
        let source = support::page(send(path).await.expect("review check")).await;
        assert_eq!(source.status, StatusCode::OK, "{path}");
        let authorization = source
            .header("authorization")
            .expect("every review allow must carry a source bearer");
        assert_eq!(
            audience_of(authorization.strip_prefix("Bearer ").expect("bearer")),
            PERSON_AUDIENCE
        );
        assert_eq!(
            source.header("x-envoy-auth-headers-to-remove"),
            Some("cookie")
        );
    }

    let now = support::unix_now();
    let unindexed = harness.issuer.machine_jwt(
        "at+jwt",
        serde_json::json!({
            "iss": harness.issuer.origin(),
            "sub": "reviewer",
            "aud": CASEWORK_AUDIENCE,
            "client_id": support::STAFF_CLIENT,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": "a-bearer-session-never-stored"
        }),
    );
    let review = harness.review.as_ref().expect("review listener");
    let missed = support::page(
        harness
            .http
            .get(format!(
                "{review}/review/source/v1/registry?accessProfile=reviewer"
            ))
            .bearer_auth(unindexed)
            .send()
            .await
            .expect("review check"),
    )
    .await;
    assert_eq!(missed.status, StatusCode::UNAUTHORIZED);
    assert_eq!(missed.header("authorization"), None);
    assert!(missed.body.contains("session.expired"));

    harness
        .sign_out(Some(&staff.cookie), &[("origin", harness.public.as_str())])
        .await;
    let ended = support::page(send(REGISTRY).await.expect("review refusal")).await;
    assert_eq!(ended.status, StatusCode::UNAUTHORIZED);
    assert_eq!(ended.header("authorization"), None);
    assert_eq!(
        journal.text().matches("\"action\":\"source-swap\"").count(),
        6
    );
}

#[tokio::test]
async fn a_service_identity_casework_token_does_not_open_the_review_door() {
    let journal = AuditSink::default();
    let harness = Harness::start_with(Options {
        source_reads: true,
        audit_sink: Some(journal.clone()),
        ..Options::default()
    })
    .await;
    let now = support::unix_now();
    let bearer = harness.issuer.machine_jwt(
        "at+jwt",
        serde_json::json!({
            "iss": harness.issuer.origin(),
            "sub": support::SERVICE_CLIENT,
            "client_id": support::SERVICE_CLIENT,
            "aud": CASEWORK_AUDIENCE,
            "registry_actor_kind": "service",
            "iat": now,
            "nbf": now,
            "exp": now + 300,
        }),
    );
    let review = harness.review.as_deref().expect("review listener");
    let refused = support::page(
        harness
            .http
            .get(format!(
                "{review}/review/source/v1/registry?accessProfile=reviewer"
            ))
            .bearer_auth(bearer)
            .send()
            .await
            .expect("review check"),
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert!(refused.body.contains("session.expired"));
    assert_eq!(refused.header("authorization"), None);
    assert!(!journal.text().contains("source-swap"));
}

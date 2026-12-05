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
    let send = || {
        let review = harness.review.as_ref().expect("review listener");
        harness
            .http
            .get(format!(
                "{review}/review/source/v1/registry?accessProfile=reviewer"
            ))
            .header("authorization", casework)
            .send()
    };
    let source = support::page(send().await.expect("review check")).await;
    assert_eq!(source.status, StatusCode::OK);
    let authorization = source.header("authorization").expect("source bearer");
    assert_eq!(
        audience_of(authorization.strip_prefix("Bearer ").expect("bearer")),
        PERSON_AUDIENCE
    );
    assert_eq!(
        source.header("x-envoy-auth-headers-to-remove"),
        Some("cookie")
    );

    harness
        .sign_out(Some(&staff.cookie), &[("origin", harness.public.as_str())])
        .await;
    let ended = support::page(send().await.expect("review refusal")).await;
    assert_eq!(ended.status, StatusCode::UNAUTHORIZED);
    assert_eq!(ended.header("authorization"), None);
    assert_eq!(
        journal.text().matches("\"action\":\"source-swap\"").count(),
        2
    );
}

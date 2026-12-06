// SPDX-License-Identifier: Apache-2.0

mod support;

use axum::http::StatusCode;
use support::{audience_of, AuditSink, Harness, Options, CASEWORK_AUDIENCE, PERSON_AUDIENCE};

#[tokio::test]
async fn sign_out_while_the_review_audit_is_written_withholds_the_source_credential() {
    let journal = AuditSink::default();
    let harness = Harness::start_with(Options {
        source_reads: true,
        audit_sink: Some(journal.clone()),
        ..Options::default()
    })
    .await;
    let staff = harness.sign_in("/staff/", "reviewer").await;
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
            .unwrap(),
    )
    .await;
    let bearer = casework.header("authorization").expect("Casework bearer");
    let signed_out = harness.sign_out_during_next_audit_write(&journal, &staff.cookie);
    let review = harness.review.as_deref().unwrap();
    let answer = support::page(
        harness
            .http
            .get(format!(
                "{review}/review/source/v1/registry?accessProfile=reviewer"
            ))
            .header("authorization", bearer)
            .send()
            .await
            .unwrap(),
    )
    .await;
    signed_out.await.expect("sign-out completed");
    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert!(answer.body.contains("session.expired"));
    assert_eq!(answer.header("authorization"), None);
    journal.assert_withheld("source-swap", "expired");
}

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
        functions: true,
        service_identity: true,
        audit_sink: Some(journal.clone()),
        edit: Box::new(|text| {
            text.replace(
                "functions:\n",
                "functions:\n  serviceId: permits\n  serviceIdentities:\n    - {role: lookup, clientId: permits-functions-lookup, signingKeyRef: secret:file/lookup-key}\n",
            )
            .replacen(
                "      callers:\n",
                "      asService:\n        role: lookup\n        products: [{product: casework, module: casework}]\n      callers:\n",
                1,
            )
        }),
        ..Options::default()
    })
    .await;
    let staff = harness.sign_in("/staff/", "reviewer").await;
    let person = support::page(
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
    assert_eq!(person.status, StatusCode::OK);
    let call = support::page(
        harness
            .http
            .post(format!("{}/check/api/functions/renew", harness.check))
            .header("cookie", &staff.cookie)
            .header("registry-client", "page")
            .header("origin", &harness.public)
            .send()
            .await
            .expect("function check"),
    )
    .await;
    assert_eq!(call.status, StatusCode::OK);
    let pass = call.header("registry-call-pass").expect("function pass");
    let pass_door = harness.pass.as_deref().expect("pass listener");
    let service = support::page(
        harness
            .http
            .get(format!("{pass_door}/pass/products/casework/tasks"))
            .bearer_auth(pass)
            .header("registry-function-authority", "service")
            .header("registry-declaration-digest", "d".repeat(64))
            .send()
            .await
            .expect("Casework service swap"),
    )
    .await;
    assert_eq!(service.status, StatusCode::OK);
    assert_eq!(harness.issuer.service_calls(), 1);
    let credential = service
        .header("authorization")
        .expect("Casework service bearer");
    assert_eq!(
        audience_of(credential.strip_prefix("Bearer ").unwrap()),
        CASEWORK_AUDIENCE
    );

    let review = harness.review.as_deref().expect("review listener");
    let read_source = |credential: &str| {
        harness
            .http
            .get(format!(
                "{review}/review/source/v1/registry?accessProfile=reviewer"
            ))
            .header("authorization", credential)
            .send()
    };
    let refused = support::page(read_source(credential).await.expect("review check")).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert!(refused.body.contains("session.expired"));
    assert_eq!(refused.header("authorization"), None);
    // Each index hit is audited, including refusals. No entry means no hit.
    assert!(!journal.text().contains("source-swap"));

    let allowed = support::page(
        read_source(
            person
                .header("authorization")
                .expect("person Casework bearer"),
        )
        .await
        .expect("review check"),
    )
    .await;
    assert_eq!(allowed.status, StatusCode::OK);
    let bearer = allowed.header("authorization").expect("person BReg bearer");
    assert_eq!(
        audience_of(bearer.strip_prefix("Bearer ").unwrap()),
        PERSON_AUDIENCE
    );
    assert_eq!(
        journal.text().matches("\"action\":\"source-swap\"").count(),
        2
    );
}

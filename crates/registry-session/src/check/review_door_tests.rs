// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::Map;

use super::review_router;
use super::tests::{AuditLines, Harness, Reply, PERSON};
use crate::grants::Grants;
use crate::store::{random_token, AudienceGrant, Session, SessionKey};

const FIXTURE: &str = include_str!("../../tests/gateway/runtime-review.yaml");
const CASEWORK: &str = "https://casework.example/api";
const REGISTRY: &str = "/review/source/v1/registry?accessProfile=reviewer";

fn indexed(harness: &Harness, key: &SessionKey, authorization: &str) -> (bool, bool) {
    let bearer = authorization.strip_prefix("Bearer ").expect("bearer");
    harness.store.review_index_membership(key, bearer)
}

async fn review(harness: &Harness, method: &str, target: &str, authorization: &str) -> Reply {
    harness
        .send(
            &review_router(harness.checker.clone()),
            method,
            target,
            &[("authorization", authorization)],
        )
        .await
}

#[tokio::test]
async fn the_review_door_swaps_only_the_three_profile_bound_reads() {
    let lines = AuditLines::default();
    let harness = Harness::with_functions(FIXTURE, &lines);
    let staff = harness.sign_in("staff");
    let casework = harness.bearer(&staff, CASEWORK);
    let breg = harness.bearer(&staff, PERSON);
    let authorization = casework.to_str().expect("bearer");
    for method in ["GET", "HEAD"] {
        for path in [
            REGISTRY,
            "/review/source/v1/proposals/proposal-123/review-context?include=answers&accessProfile=reviewer&include=messages",
            "/review/source/v1/proposals/review-context?accessProfile=reviewer&ids=proposal-123%2Cproposal-456",
        ] {
            let answer = review(&harness, method, path, authorization).await;
            assert_eq!(answer.status, StatusCode::OK, "{method} {path}");
            assert!(answer.authorization() == Some(breg.clone()));
            assert_eq!(answer.header("x-envoy-auth-headers-to-remove"), Some("cookie"));
            assert_eq!(check_headers(&answer), ["authorization", "x-envoy-auth-headers-to-remove"]);
        }
    }

    let too_many = format!(
        "/review/source/v1/proposals/review-context?accessProfile=reviewer&ids={}",
        (0..101)
            .map(|id| id.to_string())
            .collect::<Vec<_>>()
            .join("%2C")
    );
    for (method, path) in [
        ("POST", REGISTRY),
        ("GET", "/review/source/v1/records?accessProfile=reviewer"),
        ("GET", "/review/source/v1/registry"),
        ("GET", "/review/source/v1/registry?accessProfile=other"),
        ("GET", "/review/source/v1/registry?accessProfile=reviewer&accessProfile=reviewer"),
        ("GET", "/review/source/v1/registry?accessProfile=reviewer&include=answers"),
        ("GET", "/review/source/v1/proposals/proposal-123/review-context?accessProfile=reviewer&include=progress"),
        ("GET", "/review/source/v1/proposals/proposal-123/review-context?accessProfile=reviewer&ids=something"),
        ("GET", "/review/source/v1/proposals/review-context?accessProfile=reviewer&include=answers"),
        ("GET", "/review/source/v1/proposals/a/b/review-context?accessProfile=reviewer"),
        ("GET", "/review/source/v1/proposals/a%2Fb/review-context?accessProfile=reviewer"),
        ("GET", "/review/source/v1/proposals/../review-context?accessProfile=reviewer"),
        ("GET", "/review/source/v1//registry?accessProfile=reviewer"),
        ("GET", "/review/source/v1/registry/?accessProfile=reviewer"),
        ("GET", "/review/source/v1/registry?accessProfile=reviewer&&unused=value"),
        ("GET", "/review/source/v1/registry?accessProfile=reviewer&"),
        ("GET", "/review/source/v1/registry?AccessProfile=reviewer"),
        ("GET", "/review/v1/registry?accessProfile=reviewer"),
        ("GET", too_many.as_str()),
    ] {
        let answer = review(&harness, method, path, authorization).await;
        assert_eq!(answer.code(), "session.refused", "{method} {path}");
        assert!(answer.authorization().is_none());
    }
    let swaps = lines.responses("source-swap");
    assert_eq!(swaps.len(), 25);
    assert_eq!(swaps[0]["outcome"], "ok");
    assert_eq!(swaps[0]["door"], "review");
    assert_eq!(swaps[0]["module"], "registry");
    assert_eq!(swaps[6]["outcome"], "refused");
    assert_eq!(swaps[6]["reason"], "refused");
    assert!(!lines.text().contains("proposal-123"));
    assert!(!lines.text().contains("accessProfile="));
}

#[tokio::test]
async fn an_index_hit_is_audited_even_if_the_session_ends_before_the_store_read() {
    let lines = AuditLines::default();
    let text = FIXTURE.replace("audit:\n", "session:\n  idleLifetimeSeconds: 300\naudit:\n");
    let harness = Harness::with_functions(&text, &lines);
    let staff = harness.sign_in("staff");
    let authorization = harness.bearer(&staff, CASEWORK);
    harness.clock.advance(Duration::from_secs(299));
    harness
        .clock
        .advance_after_next_read(Duration::from_secs(1));
    let refused = review(
        &harness,
        "GET",
        REGISTRY,
        authorization.to_str().expect("bearer"),
    )
    .await;
    assert_eq!(refused.code(), "session.expired");
    assert!(refused.authorization().is_none());
    let swaps = lines.responses("source-swap");
    assert_eq!(swaps.len(), 1);
    assert_eq!(swaps[0]["outcome"], "refused");
    assert_eq!(swaps[0]["reason"], "expired");
    assert!(swaps[0].get("principalPseudonym").is_none());
}

#[tokio::test]
async fn review_requires_one_indexed_bearer_and_a_working_journal() {
    let lines = AuditLines::default();
    let harness = Harness::with_functions(FIXTURE, &lines);
    let staff = harness.sign_in("staff");
    let casework = harness.bearer(&staff, CASEWORK);
    let casework = casework.to_str().expect("bearer");
    let breg = harness.bearer(&staff, PERSON);
    let breg = breg.to_str().expect("bearer");
    for token in [breg, "Bearer unknown-token"] {
        let answer = review(&harness, "GET", REGISTRY, token).await;
        assert_eq!(answer.code(), "session.expired");
        assert!(answer.authorization().is_none());
    }
    for headers in [
        &[][..],
        &[("authorization", casework), ("authorization", casework)],
        &[("authorization", "Bearer one, Bearer two")],
    ] {
        let answer = harness
            .send(
                &review_router(harness.checker.clone()),
                "GET",
                REGISTRY,
                headers,
            )
            .await;
        assert_eq!(answer.code(), "session.refused");
        assert!(answer.authorization().is_none());
    }
    assert!(lines.responses("source-swap").is_empty());
    lines.fail();
    let answer = review(&harness, "GET", REGISTRY, casework).await;
    assert_eq!(answer.code(), "session.unavailable");
    assert!(answer.authorization().is_none());
}

#[tokio::test]
async fn review_does_not_touch_the_session_and_sign_out_removes_its_bearer() {
    let text = FIXTURE.replace("audit:\n", "session:\n  idleLifetimeSeconds: 300\naudit:\n");
    let harness = Harness::with_functions(&text, &AuditLines::default());
    let staff = harness.sign_in("staff");
    let key = SessionKey::of_cookie(&staff);
    let authorization = harness.bearer(&staff, CASEWORK);
    let authorization = authorization.to_str().expect("bearer");
    assert_eq!(indexed(&harness, &key, authorization), (true, true));
    harness.clock.advance(Duration::from_secs(290));
    assert_eq!(
        review(&harness, "GET", REGISTRY, authorization)
            .await
            .status,
        StatusCode::OK
    );
    harness.clock.advance(Duration::from_secs(16));
    assert_eq!(
        review(&harness, "GET", REGISTRY, authorization)
            .await
            .code(),
        "session.expired"
    );
    assert_eq!(harness.store.session_count(), 0);
    assert_eq!(indexed(&harness, &key, authorization), (false, false));

    let staff = harness.sign_in("staff");
    let key = SessionKey::of_cookie(&staff);
    let authorization = harness.bearer(&staff, CASEWORK);
    let authorization = authorization.to_str().expect("bearer");
    assert!(harness
        .store
        .remove(&SessionKey::of_cookie(&staff))
        .is_some());
    assert_eq!(indexed(&harness, &key, authorization), (false, false));
    assert_eq!(
        review(&harness, "GET", REGISTRY, authorization)
            .await
            .code(),
        "session.expired"
    );
}

#[tokio::test]
async fn a_casework_renewal_keeps_the_previous_bearer_only_until_its_expiry() {
    let harness = Harness::with_functions(FIXTURE, &AuditLines::default());
    let staff = harness.sign_in_short("staff", Duration::from_secs(10));
    let old = harness.bearer(&staff, CASEWORK);
    let old = old.to_str().expect("bearer");
    harness.clock.advance(Duration::from_secs(6));
    let cookie = harness.cookie_header(&staff);
    let primary = harness
        .call(
            "GET",
            "/check/api/casework/v1/review-tasks",
            &[("cookie", &cookie), ("registry-client", "page")],
        )
        .await;
    assert_eq!(primary.status, StatusCode::OK);
    let renewed = primary.authorization().expect("renewed bearer");
    let renewed = renewed.to_str().expect("bearer");
    assert!(renewed != old);
    assert_eq!(
        review(&harness, "GET", REGISTRY, old).await.status,
        StatusCode::OK
    );
    harness.clock.advance(Duration::from_secs(5));
    assert_eq!(
        review(&harness, "GET", REGISTRY, old).await.code(),
        "session.expired"
    );
    assert_eq!(
        review(&harness, "GET", REGISTRY, renewed).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_bearer_held_by_two_live_sessions_is_refused() {
    let harness = Harness::with_functions(FIXTURE, &AuditLines::default());
    let staff = harness.sign_in("staff");
    let key = SessionKey::of_cookie(&staff);
    let access = harness.store.access(&key, CASEWORK).expect("grant");
    let other = SessionKey::of_cookie(&random_token().expect("cookie"));
    let _ = harness
        .store
        .insert(
            &other,
            Session::new(
                "staff".into(),
                "https://id.example".into(),
                "another-reviewer".into(),
                Map::new(),
                vec![AudienceGrant {
                    audience: CASEWORK.into(),
                    access_token: access.token,
                    expires_at: access.expires_at,
                    issued_at: access.issued_at,
                    refresh_token: None,
                }],
                access.expires_at,
            ),
        )
        .expect("room");
    let authorization = harness.bearer(&staff, CASEWORK);
    let authorization = authorization.to_str().expect("bearer");
    assert_eq!(
        review(&harness, "GET", REGISTRY, authorization)
            .await
            .code(),
        "session.refused"
    );
    assert!(harness.store.remove(&other).is_some());
    assert_eq!(
        review(&harness, "GET", REGISTRY, authorization)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn review_index_releases_a_sessions_bearers_on_eviction_and_refused_renewal() {
    let harness = Harness::with_functions(FIXTURE, &AuditLines::default());
    let staff = harness.sign_in("staff");
    let key = SessionKey::of_cookie(&staff);
    let (issuer, subject) = harness.store.person(&key).expect("person");
    let bearer = harness.bearer(&staff, CASEWORK);
    let bearer = bearer.to_str().expect("bearer");
    assert_eq!(indexed(&harness, &key, bearer), (true, true));
    for _ in 0..crate::store::MAXIMUM_SESSIONS_PER_PERSON {
        let _ = harness
            .store
            .insert(
                &SessionKey::of_cookie(&random_token().expect("cookie")),
                Session::new(
                    "staff".into(),
                    issuer.clone(),
                    subject.clone(),
                    Map::new(),
                    vec![],
                    harness.store.now() + Duration::from_secs(300),
                ),
            )
            .expect("room");
    }
    assert_eq!(
        review(&harness, "GET", REGISTRY, bearer).await.code(),
        "session.expired"
    );
    assert_eq!(indexed(&harness, &key, bearer), (false, false));

    let staff = harness.sign_in_short("staff", Duration::from_secs(10));
    let bearer = harness.bearer(&staff, CASEWORK);
    let bearer = bearer.to_str().expect("bearer");
    let refresh = harness
        .store
        .refresh_token(&SessionKey::of_cookie(&staff), PERSON)
        .expect("a source refresh token");
    harness
        .issuer
        .revoke("staff", &refresh)
        .await
        .expect("refused renewal");
    harness.clock.advance(Duration::from_secs(6));
    assert_eq!(
        review(&harness, "GET", REGISTRY, bearer).await.code(),
        "session.expired"
    );
    assert_eq!(
        review(&harness, "GET", REGISTRY, bearer).await.code(),
        "session.expired"
    );
    assert!(harness
        .store
        .still_live(&SessionKey::of_cookie(&staff))
        .is_none());
    assert_eq!(
        indexed(&harness, &SessionKey::of_cookie(&staff), bearer),
        (false, false)
    );
}

#[tokio::test]
async fn a_function_uses_the_casework_token_on_the_same_review_door() {
    let harness = Harness::with_functions(FIXTURE, &AuditLines::default());
    let staff = harness.sign_in("staff");
    let call = harness.function(&staff, "GET").await;
    assert_eq!(call.status, StatusCode::OK);
    assert!(call.authorization().is_none());
    let pass = call.header("registry-call-pass").expect("a pass");
    let swapped = harness
        .send(
            &harness.pass_router(),
            "GET",
            "/pass/products/casework/v1/review-tasks",
            &[
                ("authorization", &format!("Bearer {pass}")),
                ("registry-function-authority", "caller"),
                (
                    "registry-declaration-digest",
                    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                ),
            ],
        )
        .await;
    assert_eq!(swapped.status, StatusCode::OK);
    let bearer = swapped.authorization().expect("Casework bearer");
    let read = review(&harness, "GET", REGISTRY, bearer.to_str().expect("bearer")).await;
    assert_eq!(read.status, StatusCode::OK);
    assert!(read.authorization() == Some(harness.bearer(&staff, PERSON)));
}

#[tokio::test]
async fn the_review_casework_check_applies_page_entry_and_releases_only_its_bearer() {
    let harness = Harness::with_functions(FIXTURE, &AuditLines::default());
    let staff = harness.sign_in("staff");
    let cookie = harness.cookie_header(&staff);
    let path = "/check/api/casework/v1/review-tasks";
    for headers in [
        &[][..],
        &[
            ("registry-client", "page"),
            ("origin", "https://elsewhere.example"),
        ],
        &[
            ("registry-client", "page"),
            ("sec-fetch-site", "cross-site"),
        ],
        &[
            ("registry-client", "page"),
            ("registry-source-profile", "reviewer"),
        ],
    ] {
        let mut supplied = headers.to_vec();
        supplied.push(("cookie", &cookie));
        let reply = harness.call("GET", path, &supplied).await;
        assert_eq!(reply.code(), "session.refused");
        assert!(reply.authorization().is_none());
    }
    let reply = harness
        .call(
            "GET",
            path,
            &[("cookie", &cookie), ("registry-client", "page")],
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.authorization() == Some(harness.bearer(&staff, CASEWORK)));
    assert_eq!(
        check_headers(&reply),
        ["authorization", "x-envoy-auth-headers-to-remove"]
    );
}

fn check_headers(reply: &Reply) -> Vec<&str> {
    let mut names: Vec<_> = reply
        .headers
        .keys()
        .map(|name| name.as_str())
        .filter(|name| *name != "content-length")
        .collect();
    names.sort_unstable();
    names
}

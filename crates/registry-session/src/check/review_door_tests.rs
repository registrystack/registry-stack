// SPDX-License-Identifier: Apache-2.0

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::Map;

use super::review_router;
use super::tests::{
    assert_allow_removes_context_headers, assert_unseen_caller_context_headers_removed,
    captured_logs, AuditLines, Harness, Reply, PERSON,
};
use crate::grants::Grants;
use crate::store::{random_token, AudienceGrant, Session, SessionKey};
use crate::wire::{ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE, CALL_CONTEXT_HEADERS};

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
    let cases: Vec<(String, String, u16)> =
        serde_json::from_str(include_str!("../../tests/fixtures/review-door.json")).unwrap();
    for (method, path, status) in cases {
        let target = if method == "CONNECT" {
            path.clone()
        } else {
            format!("/review{path}")
        };
        let answer = review(&harness, &method, &target, authorization).await;
        assert_eq!(answer.status.as_u16(), status, "{method} {path}");
        if status == 200 {
            assert!(answer.authorization() == Some(breg.clone()));
            assert_allow_removes_context_headers("review door allow", &answer.headers, &["cookie"]);
            assert_eq!(
                check_headers(&answer),
                ["authorization", "x-envoy-auth-headers-to-remove"]
            );
        } else {
            assert_eq!(answer.code(), "session.refused", "{method} {path}");
            assert!(answer.authorization().is_none());
        }
    }
    let swaps = lines.responses("source-swap");
    assert_eq!(swaps.len(), 27);
    assert_eq!(swaps[0]["outcome"], "ok");
    assert_eq!(swaps[0]["door"], "review");
    assert_eq!(swaps[0]["module"], "registry");
    assert_eq!(swaps[6]["outcome"], "refused");
    assert_eq!(swaps[6]["reason"], "refused");
    assert!(!lines.text().contains("proposal-123"));
    assert!(!lines.text().contains("accessProfile="));
}

/// The bearer index and the session are read together, so an index hit whose
/// session is over is no session: expired, with no journal entry.
#[tokio::test]
async fn an_index_hit_whose_session_is_over_is_expired_without_an_entry() {
    let lines = AuditLines::default();
    let text = FIXTURE.replace("audit:\n", "session:\n  idleLifetimeSeconds: 300\naudit:\n");
    let harness = Harness::with_functions(&text, &lines);
    let staff = harness.sign_in("staff");
    let authorization = harness.bearer(&staff, CASEWORK);
    harness.clock.advance(Duration::from_secs(300));
    let refused = review(
        &harness,
        "GET",
        REGISTRY,
        authorization.to_str().expect("bearer"),
    )
    .await;
    assert_eq!(refused.code(), "session.expired");
    assert!(refused.authorization().is_none());
    assert!(lines.responses("source-swap").is_empty());
}

#[tokio::test]
async fn a_review_swap_reads_the_store_before_and_after_its_audit_only() {
    let harness = Harness::with_functions(FIXTURE, &AuditLines::default());
    let staff = harness.sign_in_short("staff", Duration::from_secs(10));
    let authorization = harness.bearer(&staff, CASEWORK);
    let authorization = authorization.to_str().expect("bearer");
    let before = harness.store.reads();
    let allowed = review(&harness, "GET", REGISTRY, authorization).await;
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(harness.store.reads() - before, 2, "a review swap");

    // A due source grant adds the renewal's own read and the review read
    // after it.
    harness.clock.advance(Duration::from_secs(6));
    let before = harness.store.reads();
    let renewed = review(&harness, "GET", REGISTRY, authorization).await;
    assert_eq!(renewed.status, StatusCode::OK);
    assert_eq!(harness.issuer.refresh_calls(), 1);
    assert_eq!(
        harness.store.reads() - before,
        4,
        "a review swap that renews"
    );
}

/// What changes during a renewal that only the bearer index can see: a
/// second session holding the bearer, or the bearer's own expiry.
#[tokio::test]
async fn a_review_renewal_rereads_through_the_bearer_index() {
    for (label, code) in [
        ("second holder", "session.refused"),
        ("bearer expired", "session.expired"),
    ] {
        let lines = AuditLines::default();
        let harness = Harness::with_functions(FIXTURE, &lines);
        let staff = harness.sign_in_short("staff", Duration::from_secs(10));
        let key = SessionKey::of_cookie(&staff);
        let authorization = harness.bearer(&staff, CASEWORK);
        let authorization = authorization.to_str().expect("bearer");
        let access = harness
            .store
            .read(&key, false)
            .and_then(|view| view.access(CASEWORK))
            .expect("grant");
        harness.clock.advance(Duration::from_secs(6));
        harness.issuer.close_gate();
        let (reply, ()) = tokio::join!(review(&harness, "GET", REGISTRY, authorization), async {
            harness.issuer.refresh_started().await;
            if label == "second holder" {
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
                                access_token: access.token.clone(),
                                expires_at: access.expires_at,
                                issued_at: access.issued_at,
                                refresh_token: None,
                            }],
                            access.expires_at,
                        ),
                    )
                    .expect("room");
            } else {
                harness.clock.advance(Duration::from_secs(5));
            }
            harness.issuer.open_gate();
        });
        assert_eq!(harness.issuer.refresh_calls(), 1, "{label}");
        assert_eq!(reply.code(), code, "{label}");
        assert!(reply.authorization().is_none(), "{label}");
        let swaps = lines.responses("source-swap");
        assert_eq!(swaps.len(), 1, "{label}");
        assert_eq!(swaps[0]["outcome"], "refused", "{label}");
    }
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
    let access = harness
        .store
        .read(&key, false)
        .and_then(|view| view.access(CASEWORK))
        .expect("grant");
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
    let (issuer, subject) = harness
        .store
        .read(&key, false)
        .map(|view| (view.issuer, view.subject))
        .expect("person");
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
        .renewal_read(&SessionKey::of_cookie(&staff), PERSON)
        .map(|read| read.refresh_token)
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
        .read(&SessionKey::of_cookie(&staff), false)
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
        &[("registry-client", "page"), ("sec-fetch-site", "same-site")],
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

#[tokio::test]
async fn review_door_refuses_a_caller_context_header() {
    captured_logs();
    let lines = AuditLines::default();
    let harness = Harness::with_functions(FIXTURE, &lines);
    let staff = harness.sign_in_short("staff", Duration::from_secs(10));
    let casework = harness.bearer(&staff, CASEWORK);
    let authorization = casework.to_str().expect("bearer");
    // Move past the renewal threshold so an allowed review read renews the source grant.
    harness.clock.advance(Duration::from_secs(6));

    let canaries: Vec<(&str, String)> = CALL_CONTEXT_HEADERS
        .into_iter()
        .map(|name| {
            (
                name,
                format!("review-context-canary-{}", random_token().expect("canary")),
            )
        })
        .collect();

    for (header_name, canary) in &canaries {
        for (value_kind, header_value) in [("non-empty", canary.as_str()), ("empty", "")] {
            let answer = harness
                .send(
                    &review_router(harness.checker.clone()),
                    "GET",
                    REGISTRY,
                    &[
                        ("authorization", authorization),
                        (*header_name, header_value),
                    ],
                )
                .await;
            assert_eq!(
                answer.status,
                StatusCode::FORBIDDEN,
                "{header_name} ({value_kind})"
            );
            assert_eq!(
                answer.code(),
                "session.refused",
                "{header_name} ({value_kind})"
            );
            assert_eq!(
                answer.header(ANSWER_MARKER_HEADER),
                Some(ANSWER_MARKER_VALUE),
                "{header_name} ({value_kind})"
            );
            assert_eq!(
                answer.header("cache-control"),
                Some("no-store"),
                "{header_name} ({value_kind})"
            );
            assert!(
                answer.authorization().is_none(),
                "{header_name} ({value_kind})"
            );
            if !header_value.is_empty() {
                assert!(
                    !String::from_utf8_lossy(&answer.body).contains(header_value),
                    "response body leaked caller context header {header_name}"
                );
            }
        }
    }

    // Refusals happen before store lookup, source-grant renewal, and audit journaling.
    assert_eq!(harness.issuer.refresh_calls(), 0);
    assert!(lines.responses("source-swap").is_empty());

    let logs = captured_logs();
    let audit_before_control = lines.text();
    for (header_name, canary) in &canaries {
        assert!(
            !logs.contains(canary.as_str()),
            "logs leaked caller context header {header_name}"
        );
        assert!(
            !audit_before_control.contains(canary.as_str()),
            "audit leaked caller context header {header_name}"
        );
    }

    // Valid control read without those headers succeeds, renews the due grant, and audits once.
    let allowed = review(&harness, "GET", REGISTRY, authorization).await;
    assert_eq!(allowed.status, StatusCode::OK);
    assert!(allowed.authorization() == Some(harness.bearer(&staff, PERSON)));
    assert_allow_removes_context_headers(
        "review door control allow",
        &allowed.headers,
        &["cookie"],
    );
    assert_eq!(
        check_headers(&allowed),
        ["authorization", "x-envoy-auth-headers-to-remove"]
    );
    assert_eq!(harness.issuer.refresh_calls(), 1);
    let swaps = lines.responses("source-swap");
    assert_eq!(swaps.len(), 1);
    assert_eq!(swaps[0]["outcome"], "ok");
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

async fn allowed_review_read() -> Reply {
    let lines = AuditLines::default();
    let harness = Harness::with_functions(FIXTURE, &lines);
    let staff = harness.sign_in("staff");
    let casework = harness.bearer(&staff, CASEWORK);
    let allowed = review(
        &harness,
        "GET",
        REGISTRY,
        casework.to_str().expect("bearer"),
    )
    .await;
    assert_eq!(allowed.status, StatusCode::OK);
    assert!(allowed.authorization() == Some(harness.bearer(&staff, PERSON)));
    allowed
}

#[tokio::test]
async fn every_allow_sets_or_removes_each_context_header_never_both() {
    let allowed = allowed_review_read().await;
    assert_allow_removes_context_headers("review door", &allowed.headers, &["cookie"]);
    assert_eq!(
        check_headers(&allowed),
        ["authorization", "x-envoy-auth-headers-to-remove"]
    );
}

#[tokio::test]
async fn caller_sent_context_header_without_refusal_never_reaches_upstream() {
    // Request omits CALL_CONTEXT_HEADERS (modeling a hand-written gateway that
    // failed to forward them to the review check), so the allow must still
    // remove all three upstream.
    let allowed = allowed_review_read().await;
    assert_unseen_caller_context_headers_removed("review door", &allowed.headers, &["cookie"]);
}

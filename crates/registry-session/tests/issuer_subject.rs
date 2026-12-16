// SPDX-License-Identifier: Apache-2.0
//! The person a session is for. At each sign-in hop the access token must name
//! the subject the verified ID token named, and a renewal must stay with the
//! subject the session signed in. A refusal keeps no session and revokes what
//! the issuer issued.
//!
//! These run in their own test binary, apart from `issuer_tokens`, whose
//! stalled-revocation tests hold a short client timeout.

mod support;

use std::time::Duration;

use axum::http::StatusCode;
use support::{captured_logs, Fault, Harness, Options, TestClock, ANOTHER_SUBJECT, SESSION_COOKIE};

#[tokio::test]
async fn an_access_token_for_another_person_logs_a_fixed_reason_never_the_subject() {
    captured_logs();
    let harness = Harness::start().await;
    harness.issuer.set_fault(Some(Fault::OtherAccessSubject));
    let refused = harness.sign_in_attempt("/apply/", "citizen-a").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    harness.issuer.wait_live_families(0).await;
    let text = captured_logs();
    assert!(
        text.contains("the issuer returned an access token for another subject"),
        "{text}"
    );
    assert!(!text.contains(ANOTHER_SUBJECT), "{text}");
}

#[tokio::test]
async fn a_later_hop_whose_access_token_names_another_person_is_refused_and_every_hop_revoked() {
    let harness = Harness::start().await;
    let start = harness.start_sign_in("/staff/").await;
    let flow = start.cookie_pair(support::FLOW_COOKIE).expect("flow");
    let callback = harness.authorize_as(start.location(), "staff-a").await;
    let second = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(second.status, StatusCode::FOUND);
    assert_eq!(harness.issuer.live_families(), 1);

    harness.issuer.set_fault(Some(Fault::OtherAccessSubject));
    let flow = second.cookie_pair(support::FLOW_COOKIE).expect("next flow");
    let callback = harness.authorize_as(second.location(), "staff-a").await;
    let refused = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn a_renewal_for_another_person_ends_the_session_and_revokes_its_tokens() {
    for fault in [
        Fault::OtherAccessSubject,
        Fault::NoAccessSubject,
        Fault::OtherRenewedIdSubject,
    ] {
        let clock = TestClock::new();
        let harness = Harness::start_with(Options {
            clock: Some(clock.clone()),
            ..Options::default()
        })
        .await;
        let citizen = harness.sign_in("/apply/", "citizen-a").await;
        harness.issuer.set_fault(Some(fault));
        clock.advance(Duration::from_secs(570));
        let refused = harness
            .check("GET", "/api/registry/records", Some(&citizen.cookie))
            .await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{fault:?}");
        assert_eq!(refused.header("authorization"), None, "{fault:?}");
        assert_eq!(harness.issuer.refresh_calls(), 1, "{fault:?}");
        assert_eq!(
            harness.store.session_count().await.expect("store"),
            0,
            "{fault:?}"
        );
        harness.issuer.wait_live_families(0).await;
    }
}

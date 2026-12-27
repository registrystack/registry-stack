// SPDX-License-Identifier: Apache-2.0
//! What the service refuses from the issuer: an ID token that fails any one
//! check, a token response missing what a session needs, and an access token
//! for another audience than the hop asked for or another person than the ID
//! token named. A refusal opens no session and revokes what the issuer issued.

mod support;

use std::time::Duration;

use axum::http::StatusCode;
use registry_platform_posture::Posture;
use support::{captured_logs, Fault, Harness, Options, TestClock, SESSION_COOKIE};

const DEVELOPMENT_TOKEN_MARKS: [Fault; 2] =
    [Fault::DevelopmentIdToken, Fault::DevelopmentAccessToken];

#[tokio::test]
async fn production_refuses_each_development_marked_token_at_sign_in() {
    let harness = Harness::start_with(Options {
        posture: Posture::Production,
        ..Options::default()
    })
    .await;
    for fault in DEVELOPMENT_TOKEN_MARKS {
        harness.issuer.set_fault(Some(fault));
        let refused = harness.sign_in_attempt("/apply/", "citizen-a").await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{fault:?}");
        assert!(refused.set_cookie(SESSION_COOKIE).is_none(), "{fault:?}");
        assert_eq!(
            harness.store.session_count().await.expect("store"),
            0,
            "{fault:?}"
        );
        harness.issuer.wait_live_families(0).await;
    }
    harness.issuer.set_fault(None);
    harness.sign_in("/apply/", "citizen-a").await;
}

#[tokio::test]
async fn production_ends_the_session_if_either_renewed_token_is_development_marked() {
    for fault in DEVELOPMENT_TOKEN_MARKS {
        let clock = TestClock::new();
        let harness = Harness::start_with(Options {
            posture: Posture::Production,
            clock: Some(clock.clone()),
            ..Options::default()
        })
        .await;
        let signed_in = harness.sign_in("/apply/", "citizen-a").await;
        clock.advance(Duration::from_secs(570));
        harness.issuer.set_fault(Some(fault));
        let refused = harness
            .check("GET", "/api/registry/records", Some(&signed_in.cookie))
            .await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{fault:?}");
        assert!(refused.header("authorization").is_none(), "{fault:?}");
        assert_eq!(
            harness.store.session_count().await.expect("store"),
            0,
            "{fault:?}"
        );
        harness.issuer.wait_live_families(0).await;
    }
}

#[tokio::test]
async fn development_accepts_each_marked_token_at_sign_in_and_renewal() {
    for fault in DEVELOPMENT_TOKEN_MARKS {
        let clock = TestClock::new();
        let harness = Harness::start_with(Options {
            clock: Some(clock.clone()),
            ..Options::default()
        })
        .await;
        harness.issuer.set_fault(Some(fault));
        let signed_in = harness.sign_in("/apply/", "citizen-a").await;
        clock.advance(Duration::from_secs(570));
        let renewed = harness
            .check("GET", "/api/registry/records", Some(&signed_in.cookie))
            .await;
        assert_eq!(renewed.status, StatusCode::OK, "{fault:?}");
        assert!(renewed.header("authorization").is_some(), "{fault:?}");
        assert_eq!(harness.issuer.refresh_calls(), 1, "{fault:?}");
    }
}

#[tokio::test]
async fn every_bad_id_token_and_incomplete_response_is_refused_and_revoked() {
    let harness = Harness::start().await;
    for fault in [
        Fault::WrongNonce,
        Fault::WrongIssuer,
        Fault::WrongAudience,
        Fault::TwoAudiencesWithoutAuthorizedParty,
        Fault::WrongAuthorizedParty,
        Fault::Expired,
        Fault::UnlistedAlgorithm,
        Fault::BadSignature,
        Fault::AccessTokenType,
        Fault::UnknownKey,
        Fault::NoIdToken,
        Fault::NoExpiresIn,
        Fault::WrongAccessAudience,
        Fault::OpaqueAccessToken,
        Fault::OtherAccessSubject,
        Fault::NoAccessSubject,
    ] {
        harness.issuer.set_fault(Some(fault));
        let refused = harness.sign_in_attempt("/apply/", "citizen-a").await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{fault:?}");
        assert!(refused.set_cookie(SESSION_COOKIE).is_none(), "{fault:?}");
        assert!(refused.marked(), "{fault:?}");
        assert_eq!(
            harness.store.session_count().await.expect("store"),
            0,
            "{fault:?}"
        );
        harness.issuer.wait_live_families(0).await;
    }
    harness.issuer.set_fault(None);
    harness.sign_in("/apply/", "citizen-a").await;
}

#[tokio::test]
async fn a_refused_id_token_logs_a_fixed_reason_never_the_issuer_it_named() {
    captured_logs();
    let harness = Harness::start().await;
    harness.issuer.set_fault(Some(Fault::WrongIssuer));
    let refused = harness.sign_in_attempt("/apply/", "citizen-a").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    harness.issuer.wait_live_families(0).await;
    let text = captured_logs();
    assert!(text.contains("the ID token was refused"), "{text}");
    assert!(text.contains("the issuer does not match"), "{text}");
    assert!(!text.contains("evil.example"), "{text}");
}

#[tokio::test]
async fn a_hop_whose_access_token_names_another_audience_is_refused_and_every_hop_revoked() {
    let harness = Harness::start().await;
    let start = harness.start_sign_in("/staff/").await;
    let flow = start.cookie_pair(support::FLOW_COOKIE).expect("flow");
    let callback = harness.authorize_as(start.location(), "staff-a").await;
    let second = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(second.status, StatusCode::FOUND);
    assert_eq!(harness.issuer.live_families(), 1);

    harness.issuer.set_fault(Some(Fault::WrongAccessAudience));
    let flow = second.cookie_pair(support::FLOW_COOKIE).expect("next flow");
    let callback = harness.authorize_as(second.location(), "staff-a").await;
    let refused = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn sign_in_refuses_a_source_token_with_several_audiences() {
    let harness = Harness::start_with(Options {
        source_reads: true,
        ..Options::default()
    })
    .await;
    harness
        .issuer
        .set_fault(Some(Fault::MultipleAccessAudiences));
    let refused = harness.sign_in_attempt("/staff/", "reviewer").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn source_renewal_refuses_a_token_with_several_audiences() {
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        source_reads: true,
        clock: Some(clock.clone()),
        ..Options::default()
    })
    .await;
    let staff = harness.sign_in("/staff/", "reviewer").await;
    harness
        .issuer
        .set_fault(Some(Fault::MultipleAccessAudiences));
    clock.advance(Duration::from_secs(570));
    let refused = harness
        .check("GET", "/api/registry/records", Some(&staff.cookie))
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.header("authorization"), None);
    assert_eq!(harness.issuer.refresh_calls(), 1);
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn an_ordinary_kind_can_acquire_and_refresh_an_array_audience() {
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        clock: Some(clock.clone()),
        ..Options::default()
    })
    .await;
    harness
        .issuer
        .set_fault(Some(Fault::MultipleAccessAudiences));
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    assert_eq!(citizen.hops, 1);
    clock.advance(Duration::from_secs(570));
    let renewed = harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    assert_eq!(renewed.status, StatusCode::OK);
    assert!(renewed.header("authorization").is_some());
    assert_eq!(harness.issuer.refresh_calls(), 1);
}

#[tokio::test]
async fn a_renewal_that_returns_another_audience_ends_the_session_and_revokes_its_tokens() {
    let harness = Harness::start().await;
    harness.issuer.set_access_lifetime(2);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    assert_eq!(harness.issuer.live_families(), 1);
    // The renewal window opens at half the lifetime.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    harness.issuer.set_fault(Some(Fault::WrongAccessAudience));
    // The renewal's answer ends the session, whichever call asked for it.
    harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    tokio::time::timeout(Duration::from_secs(60), async {
        while harness.store.session_count().await.expect("store") != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the session ended");
    harness.issuer.wait_live_families(0).await;
    let after = harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    assert_eq!(after.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_access_token_with_no_readable_audience_is_refused_at_a_later_hop() {
    let harness = Harness::start().await;
    let start = harness.start_sign_in("/staff/").await;
    let flow = start.cookie_pair(support::FLOW_COOKIE).expect("flow");
    let callback = harness.authorize_as(start.location(), "staff-a").await;
    let second = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(second.status, StatusCode::FOUND);
    harness.issuer.set_fault(Some(Fault::OpaqueAccessToken));
    let flow = second.cookie_pair(support::FLOW_COOKIE).expect("next flow");
    let callback = harness.authorize_as(second.location(), "staff-a").await;
    let refused = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn a_renewal_with_no_readable_audience_ends_the_session_and_revokes_its_tokens() {
    let harness = Harness::start().await;
    harness.issuer.set_access_lifetime(2);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    // The renewal window opens at half the lifetime.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    harness.issuer.set_fault(Some(Fault::OpaqueAccessToken));
    harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    tokio::time::timeout(Duration::from_secs(60), async {
        while harness.store.session_count().await.expect("store") != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the session ended");
    harness.issuer.wait_live_families(0).await;
}

/// A Session that waits up to nine seconds for the issuer. A held revocation
/// then holds whatever waits for it longer than [`impatient`] does.
async fn patient_with_the_issuer() -> Harness {
    Harness::start_with(Options {
        source_reads: true,
        edit: Box::new(support::wait_nine_seconds_for_the_issuer),
        ..Options::default()
    })
    .await
}

/// A client that gives up before Session gives up on the issuer, so a refusal
/// that waits on the issuer shows as a timeout.
fn impatient() -> reqwest::Client {
    registry_platform_httputil::reqwest_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .build()
        .expect("client")
}

async fn until_no_session(harness: &Harness) {
    tokio::time::timeout(Duration::from_secs(60), async {
        while harness.store.session_count().await.expect("store") != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the session ended");
}

#[tokio::test]
async fn a_renewal_without_a_lifetime_ends_the_session_and_queues_the_rotated_token() {
    let harness = Harness::start().await;
    harness.issuer.set_access_lifetime(2);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    // The renewal window opens at half the lifetime.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    harness.issuer.set_fault(Some(Fault::NoExpiresIn));
    harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    until_no_session(&harness).await;
    // The issuer ignores the spent first token: only the rotated one, which
    // the unusable response carried, ends the family.
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn a_sign_in_refusal_answers_and_ends_at_once_while_revocation_stalls() {
    let harness = patient_with_the_issuer().await;
    harness.issuer.set_fault(Some(Fault::WrongAccessAudience));
    harness.issuer.hold_revocations();
    let start = harness.start_sign_in("/apply/").await;
    let flow = start.cookie_pair(support::FLOW_COOKIE).expect("flow");
    let callback = harness.authorize_as(start.location(), "citizen-a").await;
    let refused = impatient()
        .get(&callback)
        .header("cookie", flow)
        .send()
        .await
        .expect("the refusal does not wait for the issuer");
    assert_eq!(refused.status(), reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    harness.issuer.release_revocations();
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn a_renewal_refusal_ends_the_session_at_once_while_revocation_stalls() {
    let harness = patient_with_the_issuer().await;
    harness.issuer.set_access_lifetime(2);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
    // The renewal window opens at half the lifetime.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    harness.issuer.set_fault(Some(Fault::WrongAccessAudience));
    harness.issuer.hold_revocations();
    let answered = impatient()
        .get(format!("{}/check/api/registry/records", harness.check))
        .header("cookie", &citizen.cookie)
        .send()
        .await
        .expect("the check does not wait for the issuer");
    assert_eq!(answered.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert_eq!(harness.store.session_count().await.expect("store"), 0);
    harness.issuer.release_revocations();
    harness.issuer.wait_live_families(0).await;
}

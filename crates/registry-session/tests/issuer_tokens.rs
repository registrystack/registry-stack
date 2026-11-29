// SPDX-License-Identifier: Apache-2.0
//! What the service refuses from the issuer: an ID token that fails any one
//! check, a token response missing what a session needs, and an access token
//! for another audience than the hop asked for. A refusal opens no session and
//! revokes what the issuer issued.

mod support;

use std::time::Duration;

use axum::http::StatusCode;
use registry_platform_posture::Posture;
use support::{Fault, Harness, Options, TestClock, SESSION_COOKIE};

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
        assert_eq!(harness.store.session_count(), 0, "{fault:?}");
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
        assert_eq!(harness.store.session_count(), 0, "{fault:?}");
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

/// The process-wide log buffer. A subscriber installed for the whole process
/// keeps every callsite enabled, so what a test asserts on does not depend on
/// which tests ran beside it. The values a test asserts the logs lack are
/// random per test, so other tests' lines cannot match them.
fn captured_logs() -> String {
    static BUFFER: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<Vec<u8>>>> =
        std::sync::OnceLock::new();
    #[derive(Clone)]
    struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buffer = BUFFER.get_or_init(|| {
        let buffer = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = Sink(buffer.clone());
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one global subscriber");
        buffer
    });
    String::from_utf8(buffer.lock().expect("logs").clone()).expect("utf8")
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
    ] {
        harness.issuer.set_fault(Some(fault));
        let refused = harness.sign_in_attempt("/apply/", "citizen-a").await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{fault:?}");
        assert!(refused.set_cookie(SESSION_COOKIE).is_none(), "{fault:?}");
        assert!(refused.marked(), "{fault:?}");
        assert_eq!(harness.store.session_count(), 0, "{fault:?}");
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
async fn a_paired_sign_in_refuses_a_token_that_adds_another_audience() {
    let harness = Harness::start_with(paired_options()).await;
    harness
        .issuer
        .set_fault(Some(Fault::MultipleAccessAudiences));
    let refused = harness.sign_in_attempt("/staff/", "staff-a").await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    harness.issuer.wait_live_families(0).await;
    harness.issuer.set_fault(None);

    let start = harness.start_sign_in("/staff/").await;
    let flow = start.cookie_pair(support::FLOW_COOKIE).expect("flow");
    let callback = harness.authorize_as(start.location(), "staff-a").await;
    let second = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(second.status, StatusCode::FOUND);
    assert_eq!(harness.issuer.live_families(), 1);
    harness
        .issuer
        .set_fault(Some(Fault::MultipleAccessAudiences));
    let flow = second.cookie_pair(support::FLOW_COOKIE).expect("next flow");
    let callback = harness.authorize_as(second.location(), "staff-a").await;
    let refused = harness.callback(&callback, Some(&flow)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.set_cookie(SESSION_COOKIE).is_none());
    harness.issuer.wait_live_families(0).await;
}

fn paired_options() -> Options {
    Options {
        edit: Box::new(|text| {
            text.replace(
                "product: casework\n",
                "product: casework\n    sourceModule: breg\n",
            )
        }),
        ..Options::default()
    }
}

#[tokio::test]
async fn an_array_audience_on_either_paired_refresh_ends_and_revokes_the_session() {
    for path in ["/api/registry/records", "/api/casework/v1/review-tasks"] {
        let clock = TestClock::new();
        let harness = Harness::start_with(Options {
            clock: Some(clock.clone()),
            ..paired_options()
        })
        .await;
        let staff = harness.sign_in("/staff/", "staff-a").await;
        assert_eq!(harness.issuer.live_families(), 2);
        clock.advance(Duration::from_secs(570));
        harness
            .issuer
            .set_fault(Some(Fault::MultipleAccessAudiences));

        let refused = harness.check("GET", path, Some(&staff.cookie)).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.header("registry-session-answer"), Some("1"));
        assert!(refused.header("authorization").is_none());
        assert!(refused.header("registry-source-authorization").is_none());
        assert_eq!(harness.issuer.refresh_calls(), 1);
        assert_eq!(harness.store.session_count(), 0);
        harness.issuer.wait_live_families(0).await;
    }
}

#[tokio::test]
async fn a_kind_outside_the_pair_can_still_acquire_and_refresh_an_array_audience() {
    let clock = TestClock::new();
    let harness = Harness::start_with(Options {
        clock: Some(clock.clone()),
        ..paired_options()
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
    tokio::time::sleep(Duration::from_millis(1100)).await;
    harness.issuer.set_fault(Some(Fault::WrongAccessAudience));
    // The renewal's answer ends the session, whichever call asked for it.
    harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while harness.store.session_count() != 0 {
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
    tokio::time::sleep(Duration::from_millis(1100)).await;
    harness.issuer.set_fault(Some(Fault::OpaqueAccessToken));
    harness
        .check("GET", "/api/registry/records", Some(&citizen.cookie))
        .await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while harness.store.session_count() != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the session ended");
    harness.issuer.wait_live_families(0).await;
}

/// A client that gives up quickly, so a refusal that waits on the issuer shows
/// as a timeout.
fn impatient() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(2))
        .build()
        .expect("client")
}

async fn until_no_session(harness: &Harness) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while harness.store.session_count() != 0 {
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
    let harness = Harness::start().await;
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
    assert_eq!(harness.store.session_count(), 0);
    harness.issuer.release_revocations();
    harness.issuer.wait_live_families(0).await;
}

#[tokio::test]
async fn a_renewal_refusal_ends_the_session_at_once_while_revocation_stalls() {
    let harness = Harness::start().await;
    harness.issuer.set_access_lifetime(2);
    let citizen = harness.sign_in("/apply/", "citizen-a").await;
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
    assert_eq!(harness.store.session_count(), 0);
    harness.issuer.release_revocations();
    harness.issuer.wait_live_families(0).await;
}

// SPDX-License-Identifier: Apache-2.0
//! The sender listener of a running service, end to end over loopback HTTP:
//! a reviewer signed in through the in-process provider, and a fake Casework
//! that records what it receives.

mod support;

use std::sync::{Arc, Mutex};

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use support::{audience_of, Harness, Options, CASEWORK_AUDIENCE, PERSON_AUDIENCE};

const TASK: &str = "00000000-0000-4000-8000-000000000001";

/// A fake Casework: records each request's headers and answers with the
/// content type the test sets.
#[derive(Clone)]
struct Casework {
    seen: Arc<Mutex<Vec<HeaderMap>>>,
    content_type: Arc<Mutex<&'static str>>,
}

async fn casework(State(casework): State<Casework>, request: Request) -> Response {
    casework
        .seen
        .lock()
        .expect("seen")
        .push(request.headers().clone());
    let content_type = *casework.content_type.lock().expect("content type");
    (
        StatusCode::OK,
        [("content-type", content_type), ("set-cookie", "x=1")],
        "{}",
    )
        .into_response()
}

async fn start_casework() -> (Casework, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    let state = Casework {
        seen: Arc::new(Mutex::new(Vec::new())),
        content_type: Arc::new(Mutex::new("application/json")),
    };
    let router = Router::new().fallback(casework).with_state(state.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.expect("serve") });
    (state, format!("http://{address}/"))
}

async fn harness() -> (Harness, Casework) {
    let (casework, peer) = start_casework().await;
    let harness = Harness::start_with(Options {
        sender_peer: Some(peer),
        ..Options::default()
    })
    .await;
    (harness, casework)
}

/// A same-origin page read through the sender listener.
async fn page_get(harness: &Harness, path: &str, cookie: Option<&str>) -> support::Page {
    let sender = harness.sender.as_ref().expect("a sender listener");
    let mut request = harness
        .http
        .get(format!("{sender}{path}"))
        .header("registry-client", "page");
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    support::page(request.send().await.expect("response")).await
}

fn bearer(value: &str) -> &str {
    value.strip_prefix("Bearer ").expect("a bearer value")
}

/// Every sender answer carries these, its own problems included.
fn assert_sealed(page: &support::Page) {
    assert_eq!(page.header("cache-control"), Some("no-store"));
    assert_eq!(page.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(
        page.header("content-security-policy"),
        Some("default-src 'none'; frame-ancestors 'none'")
    );
    assert!(page.header("set-cookie").is_none());
}

#[tokio::test]
async fn a_signed_in_reviewer_reaches_casework_with_both_tokens_through_the_sender() {
    let (harness, casework) = harness().await;
    let staff = harness.sign_in("/staff/queue", "staff-a").await;
    let page = page_get(
        &harness,
        "/api/casework/v1/review-tasks",
        Some(&staff.cookie),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(!page.marked());
    assert_sealed(&page);
    let seen = casework.seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), 1);
    let header = |name: &str| seen[0][name].to_str().expect("ascii").to_owned();
    assert_eq!(
        audience_of(bearer(&header("authorization"))),
        CASEWORK_AUDIENCE
    );
    assert_eq!(
        audience_of(bearer(&header("registry-source-authorization"))),
        PERSON_AUDIENCE
    );
    assert_eq!(header("registry-source-profile"), "proposal-reviewer");
    assert!(seen[0].get("cookie").is_none());
}

/// Condition 3 at the service: every answer the sender makes itself carries
/// the session's answer marker, and a peer answer never does.
#[tokio::test]
async fn the_senders_own_answers_are_marked_and_the_peers_are_not() {
    let (harness, casework) = harness().await;
    let staff = harness.sign_in("/staff/queue", "staff-a").await;

    let expired = page_get(&harness, "/api/casework/v1/review-tasks", None).await;
    assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
    assert_eq!(expired.json()["code"], "session.expired");

    let near_miss = page_get(
        &harness,
        "/api/casework/v1/review-tasks/00000000-0000-4000-8000-00000000000A",
        Some(&staff.cookie),
    )
    .await;
    assert_eq!(near_miss.status, StatusCode::FORBIDDEN);
    assert_eq!(near_miss.json()["code"], "session.refused");

    *casework.content_type.lock().expect("content type") = "text/html";
    let unusable = page_get(
        &harness,
        &format!("/api/casework/v1/review-tasks/{TASK}"),
        Some(&staff.cookie),
    )
    .await;
    assert_eq!(unusable.status, StatusCode::BAD_GATEWAY);
    assert_eq!(unusable.json()["code"], "session.upstream-unavailable");

    for page in [&expired, &near_miss, &unusable] {
        assert!(page.marked());
        assert_sealed(page);
    }

    *casework.content_type.lock().expect("content type") = "application/json";
    let passed = page_get(
        &harness,
        "/api/casework/v1/review-tasks",
        Some(&staff.cookie),
    )
    .await;
    assert_eq!(passed.status, StatusCode::OK);
    assert!(!passed.marked());
}

#[tokio::test]
async fn the_public_and_check_listeners_do_not_serve_sender_shapes() {
    let (harness, casework) = harness().await;
    let staff = harness.sign_in("/staff/queue", "staff-a").await;
    let public = harness
        .get("/api/casework/v1/review-tasks", Some(&staff.cookie))
        .await;
    assert_eq!(public.status, StatusCode::NOT_FOUND);
    let check = harness
        .check("GET", "/api/casework/v1/review-tasks", Some(&staff.cookie))
        .await;
    assert_eq!(check.status, StatusCode::FORBIDDEN);
    assert!(check.marked());
    assert!(check.header("authorization").is_none());
    // A Casework call outside the shapes is still the check's.
    let ordinary = harness
        .check(
            "GET",
            "/api/casework/v1/review-policies",
            Some(&staff.cookie),
        )
        .await;
    assert_eq!(ordinary.status, StatusCode::OK);
    assert_eq!(
        audience_of(bearer(ordinary.header("authorization").expect("a bearer"))),
        CASEWORK_AUDIENCE
    );
    assert!(casework.seen.lock().expect("seen").is_empty());
}

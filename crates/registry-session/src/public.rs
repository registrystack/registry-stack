// SPDX-License-Identifier: Apache-2.0

//! The public listener: the routes the gateway sends under `/session/` and
//! nothing else. Every answer is `no-store`, `nosniff` and `no-referrer`, and
//! HTML answers carry a content security policy that allows only their exact
//! static style.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put, MethodRouter};
use axum::Router;
use registry_platform_oidc::call_context::ActingForContext;
use registry_platform_ratelimit::token_bucket::{TokenBucketError, TokenBucketLimiter};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::check::single_header;
use crate::config::{ModuleProduct, RuntimeConfig};
use crate::cookies::BrowserCookie;
use crate::grants::{Grants, Redeemer};
use crate::journal::{Action, Journal, Outcome};
use crate::pages;
use crate::signin;
use crate::store::{ChoiceStored, SessionKey, Store, StoreError};
use crate::wire::{problem, ProblemKind};

/// The one key of the global sign-in limit.
const GLOBAL_SIGN_IN_KEY: &str = "global";

/// The longest `PUT /session/acting-for` request body, in bytes.
const MAXIMUM_ACTING_FOR_BODY_BYTES: usize = 4 * 1024;

/// Everything a public handler shares.
pub(crate) struct App<G> {
    pub config: Arc<RuntimeConfig>,
    pub store: Arc<Store>,
    pub grants: G,
    pub journal: Arc<Journal>,
    /// One bucket for sign-in starts.
    pub global_sign_in: Arc<TokenBucketLimiter>,
    /// Keyed by the person a session names.
    pub per_person: Arc<TokenBucketLimiter>,
}

impl<G> App<G> {
    pub(crate) fn redirect_uri(&self) -> String {
        format!("{}/session/callback", self.config.origin())
    }

    /// Admit one request against `limiter`, or the time to wait.
    pub(crate) async fn admit(limiter: &TokenBucketLimiter, key: &str) -> Result<(), Duration> {
        match limiter.check(key, 1).await {
            Ok(()) => Ok(()),
            Err(TokenBucketError::Exceeded { retry_after }) => {
                Err(retry_after.max(Duration::from_secs(1)))
            }
            Err(error) => {
                tracing::warn!(%error, "a rate limit refused a request");
                Err(Duration::from_secs(1))
            }
        }
    }

    pub(crate) async fn admit_sign_in(&self) -> Result<(), Duration> {
        Self::admit(&self.global_sign_in, GLOBAL_SIGN_IN_KEY).await
    }
}

pub(crate) fn rate_limited(retry_after: Duration) -> Response {
    let mut response = problem(ProblemKind::RateLimited, StatusCode::TOO_MANY_REQUESTS);
    let seconds = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(seconds.max(1)));
    response
}

/// The router for the public listener.
pub(crate) fn router<G: Grants + Redeemer>(
    app: Arc<App<G>>,
    has_call_context_signer: bool,
) -> Router {
    Router::new()
        .route("/session/sign-in", guarded(get(signin::start::<G>)))
        .route("/session/callback", guarded(get(signin::callback::<G>)))
        .route("/session/me", guarded(get(me::<G>)))
        .route(
            "/session/acting-for",
            guarded(
                put(move |state, headers, body| {
                    set_acting_for::<G>(state, headers, body, has_call_context_signer)
                })
                .delete(clear_acting_for::<G>),
            ),
        )
        .route("/session/sign-out", guarded(post(sign_out::<G>)))
        .route("/session/signed-out", guarded(get(signed_out)))
        .fallback(not_found)
        .with_state(app)
        .layer(middleware::map_response(harden))
}

fn guarded<S: Clone + Send + Sync + 'static>(route: MethodRouter<S>) -> MethodRouter<S> {
    route.fallback(method_not_allowed)
}

async fn not_found() -> Response {
    problem(ProblemKind::NotFound, StatusCode::NOT_FOUND)
}

async fn method_not_allowed() -> Response {
    problem(
        ProblemKind::MethodNotAllowed,
        StatusCode::METHOD_NOT_ALLOWED,
    )
}

/// The headers every public answer carries.
async fn harden(mut response: Response) -> Response {
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/html"));
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if html {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(pages::CONTENT_SECURITY_POLICY),
        );
    }
    response
}

pub(crate) fn html(status: StatusCode, body: String) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

/// `GET /session/me`: the session behind the cookie, without renewing it.
async fn me<G: Grants + Redeemer>(State(app): State<Arc<App<G>>>, headers: HeaderMap) -> Response {
    let cookie = BrowserCookie::Session.read(&app.config, &headers);
    let live = match cookie.map(SessionKey::of_cookie) {
        Some(key) => match app.store.read(&key, true).await {
            Ok(live) => live,
            Err(StoreError::Unavailable) => return unavailable(),
        },
        None => None,
    };
    let found = live.map(|live| {
        (
            live.kind,
            live.acting_for,
            live.claims,
            (live.issuer, live.subject),
        )
    });
    let Some((kind, acting_for, claims, (issuer, subject))) = found else {
        return problem(ProblemKind::Expired, StatusCode::UNAUTHORIZED);
    };
    if let Ok(person) = app.journal.person_at(&issuer, &subject) {
        if let Err(wait) = App::<G>::admit(&app.per_person, &person).await {
            return rate_limited(wait);
        }
    }
    (
        StatusCode::OK,
        axum::Json(json!({
            "signIn": kind,
            "claims": Value::Object(claims),
            "actingFor": acting_for,
        })),
    )
        .into_response()
}

/// Whether a state-changing request comes from the service's own page: an
/// `Origin` equal to the public origin, or the page header with no `Origin`,
/// and a `Sec-Fetch-Site` of `same-origin` when present.
fn same_origin(headers: &HeaderMap, origin: &str) -> bool {
    let from_origin = match single_header(headers, "origin") {
        Ok(Some(value)) => value == origin,
        Ok(None) => single_header(headers, "registry-client") == Ok(Some("page")),
        Err(()) => false,
    };
    from_origin
        && single_header(headers, "sec-fetch-site")
            .is_ok_and(|value| value.is_none_or(|v| v == "same-origin"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActingForBody {
    register: String,
    party: String,
}

async fn parse_acting_for(body: Body) -> Option<ActingForContext> {
    let bytes = axum::body::to_bytes(body, MAXIMUM_ACTING_FOR_BODY_BYTES)
        .await
        .ok()?;
    // Require a JSON object explicitly: serde's derived struct deserializer
    // otherwise accepts a two-element JSON array.
    let first = bytes
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())?;
    if first != b'{' {
        return None;
    }
    let parsed: ActingForBody = serde_json::from_slice(&bytes).ok()?;
    let choice = ActingForContext {
        register: parsed.register,
        party: parsed.party,
    };
    choice.validate_structure().ok()?;
    Some(choice)
}

fn reaches_breg_register(config: &RuntimeConfig, register: &str) -> bool {
    config.modules.iter().any(|module| {
        module.product == Some(ModuleProduct::Breg)
            && config.module_audience(module) == Some(register)
    })
}

/// Entry and live-session check shared by `PUT` and `DELETE /session/acting-for`.
async fn acting_for_session<G>(
    app: &App<G>,
    headers: &HeaderMap,
) -> Result<SessionKey, (ProblemKind, StatusCode)> {
    if !same_origin(headers, &app.config.origin()) {
        return Err((ProblemKind::Refused, StatusCode::FORBIDDEN));
    }
    let Some(cookie) = BrowserCookie::Session.read(&app.config, headers) else {
        return Err((ProblemKind::Expired, StatusCode::UNAUTHORIZED));
    };
    let key = SessionKey::of_cookie(cookie);
    match app.store.read(&key, true).await {
        Ok(Some(_)) => Ok(key),
        Ok(None) => Err((ProblemKind::Expired, StatusCode::UNAUTHORIZED)),
        Err(StoreError::Unavailable) => {
            Err((ProblemKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE))
        }
    }
}

/// The answer when the session store cannot be reached.
fn unavailable() -> Response {
    problem(ProblemKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE)
}

/// Wait for the per-session choice lock before spawning so a caller that gives
/// up while queued never schedules a delayed change. Once the guard is held,
/// run `work` in a task that owns it so cancellation cannot leave an
/// incomplete operation or an entry without its store step.
async fn run_under_choice_lock<F>(
    store: &Store,
    key: &SessionKey,
    work: F,
    failure_message: &'static str,
) -> Response
where
    F: Future<Output = Response> + Send + 'static,
{
    let guard = store.lock_choice(key).await;
    let handle = tokio::spawn(async move {
        let _guard = guard;
        work.await
    });
    match handle.await {
        Ok(response) => response,
        Err(_) => {
            tracing::error!("{failure_message}");
            problem(ProblemKind::Internal, StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// `PUT /session/acting-for`: choose or switch the party this session acts for.
async fn set_acting_for<G: Grants + Redeemer>(
    State(app): State<Arc<App<G>>>,
    headers: HeaderMap,
    body: Body,
    has_call_context_signer: bool,
) -> Response {
    let key = match acting_for_session(&app, &headers).await {
        Ok(key) => key,
        Err((kind, status)) => return problem(kind, status),
    };
    if !has_call_context_signer {
        return problem(ProblemKind::ActingForUnsupported, StatusCode::FORBIDDEN);
    }
    let Some(choice) = parse_acting_for(body).await else {
        return problem(ProblemKind::ActingForInvalid, StatusCode::BAD_REQUEST);
    };
    if !reaches_breg_register(&app.config, &choice.register) {
        return problem(ProblemKind::ActingForInvalid, StatusCode::BAD_REQUEST);
    }
    let store = app.store.clone();
    run_under_choice_lock(
        &store,
        &key,
        async move { apply_acting_for_set(&app, key, choice).await },
        "an acting-for change task ended without an answer",
    )
    .await
}

async fn apply_acting_for_set<G>(
    app: &App<G>,
    key: SessionKey,
    choice: ActingForContext,
) -> Response {
    let current = match app.store.read(&key, false).await {
        Ok(Some(current)) => current,
        Ok(None) => return problem(ProblemKind::Expired, StatusCode::UNAUTHORIZED),
        Err(StoreError::Unavailable) => return unavailable(),
    };
    if current.acting_for.as_ref() == Some(&choice) {
        return StatusCode::NO_CONTENT.into_response();
    }
    let Ok(person) = app.journal.person_at(&current.issuer, &current.subject) else {
        tracing::error!("a person pseudonym could not be derived");
        return problem(ProblemKind::Internal, StatusCode::INTERNAL_SERVER_ERROR);
    };
    let previous = current.acting_for.as_ref();
    if app
        .journal
        .record_acting_for_set(&current.kind, &person, &choice, previous)
        .await
        .is_err()
    {
        tracing::error!("an acting-for change could not be audited");
        return problem(ProblemKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE);
    }
    // The choice is stored only over the one this change read and journaled
    // as previous.
    let refused = match app
        .store
        .set_acting_for(&key, previous, choice.clone())
        .await
    {
        Ok(ChoiceStored::Stored) => return StatusCode::NO_CONTENT.into_response(),
        Ok(ChoiceStored::Gone) => ProblemKind::Expired,
        // Another change of this session went first.
        Ok(ChoiceStored::Changed) => ProblemKind::Unavailable,
        // The choice may have been stored and its acknowledgement lost: a
        // refusal beside a stored choice would deny a party calls carry, so
        // the entry written stands alone.
        Err(StoreError::Unavailable) => return unavailable(),
    };
    if app
        .journal
        .record_acting_for_set_refused(&current.kind, &person, &choice, previous, refused.suffix())
        .await
        .is_err()
    {
        tracing::error!("a compensating acting-for refusal could not be audited");
    }
    match refused {
        ProblemKind::Expired => problem(refused, StatusCode::UNAUTHORIZED),
        _ => unavailable(),
    }
}

/// `DELETE /session/acting-for`: clear any party this session acts for.
async fn clear_acting_for<G: Grants + Redeemer>(
    State(app): State<Arc<App<G>>>,
    headers: HeaderMap,
) -> Response {
    let key = match acting_for_session(&app, &headers).await {
        Ok(key) => key,
        Err((kind, status)) => return problem(kind, status),
    };
    let store = app.store.clone();
    run_under_choice_lock(
        &store,
        &key,
        async move { apply_acting_for_clear(&app, key).await },
        "an acting-for clear task ended without an answer",
    )
    .await
}

async fn apply_acting_for_clear<G>(app: &App<G>, key: SessionKey) -> Response {
    let current = match app.store.read(&key, false).await {
        Ok(Some(current)) => current,
        Ok(None) => return problem(ProblemKind::Expired, StatusCode::UNAUTHORIZED),
        Err(StoreError::Unavailable) => return unavailable(),
    };
    // A clear the store could not confirm writes no entry: as far as the
    // service knows nothing was cleared, and a repeat is a no-op.
    let removed = match app.store.clear_acting_for(&key).await {
        Ok(Some(removed)) => removed,
        Ok(None) => return problem(ProblemKind::Expired, StatusCode::UNAUTHORIZED),
        Err(StoreError::Unavailable) => return unavailable(),
    };
    if let Some(removed) = removed {
        let person = app
            .journal
            .person_at(&current.issuer, &current.subject)
            .ok();
        match person {
            Some(person) => {
                if app
                    .journal
                    .record_acting_for_cleared(&current.kind, &person, &removed)
                    .await
                    .is_err()
                {
                    tracing::error!("an acting-for clear could not be audited");
                }
            }
            None => {
                tracing::error!("a person pseudonym could not be derived");
            }
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

fn redirect(status: StatusCode, location: &str) -> Response {
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::LOCATION,
        HeaderValue::from_str(location).expect("a validated location is header-safe"),
    );
    response
}

/// `POST /session/sign-out`: end the session here at once and at the issuer.
/// The session is removed, audited and its cookie cleared before any issuer
/// call: the refresh tokens go to the revocation queue, so a slow issuer
/// cannot hold the sign-out or leave the session alive. Sign-out is never
/// rate limited.
async fn sign_out<G: Grants + Redeemer>(
    State(app): State<Arc<App<G>>>,
    headers: HeaderMap,
) -> Response {
    if !same_origin(&headers, &app.config.origin()) {
        return problem(ProblemKind::Refused, StatusCode::FORBIDDEN);
    }
    let ended = match BrowserCookie::Session.read(&app.config, &headers) {
        Some(cookie) => match app.store.remove(&SessionKey::of_cookie(cookie)).await {
            Ok(ended) => ended,
            // The cookie stays and nothing is journaled, so the person can
            // sign out again once the store answers.
            Err(StoreError::Unavailable) => return unavailable(),
        },
        None => None,
    };
    let mut response = match ended {
        Some(session) => {
            let person = app
                .journal
                .person_at(session.issuer(), session.subject())
                .ok();
            let queued = app
                .store
                .revoke_later(session.kind(), session.refresh_tokens());
            let outcome = if queued {
                Outcome::Ok
            } else {
                Outcome::RevocationFailed
            };
            if let Err(error) = app
                .journal
                .record(Action::SignOut, session.kind(), person.as_deref(), outcome)
                .await
            {
                tracing::error!(%error, "a sign-out could not be audited");
            }
            match end_session_location(&app, session.kind()) {
                Some(location) => redirect(StatusCode::SEE_OTHER, &location),
                None => redirect(StatusCode::SEE_OTHER, "/session/signed-out"),
            }
        }
        None => redirect(StatusCode::SEE_OTHER, "/session/signed-out"),
    };
    response.headers_mut().append(
        header::SET_COOKIE,
        BrowserCookie::Session.clear(&app.config),
    );
    response
}

/// The issuer's end-session endpoint with the kind's client and the page to
/// return to. No `id_token_hint`: the service keeps no ID token. A kind the
/// configuration does not know has no client to name, so the person lands on
/// the signed-out page instead.
fn end_session_location<G>(app: &App<G>, kind: &str) -> Option<String> {
    let Some(sign_in) = app.config.sign_in(kind) else {
        tracing::error!("a session names a kind of sign-in the configuration lacks");
        return None;
    };
    if sign_in.identity_provider.is_some() {
        return None;
    }
    let mut location = url::Url::parse(app.config.issuer.end_session.as_str())
        .expect("the configuration validated the end-session endpoint");
    location
        .query_pairs_mut()
        .append_pair("client_id", sign_in.client_id.as_str())
        .append_pair(
            "post_logout_redirect_uri",
            &format!("{}/session/signed-out", app.config.origin()),
        );
    Some(location.to_string())
}

async fn signed_out<G: Grants + Redeemer>(State(app): State<Arc<App<G>>>) -> Response {
    let mut signed_pages = app
        .config
        .pages
        .iter()
        .filter(|page| page.sign_in.is_some());
    let return_to = signed_pages
        .clone()
        .find(|page| page.prefix == "/")
        .or_else(|| signed_pages.next())
        .map(|page| page.prefix.as_str());
    html(StatusCode::OK, pages::signed_out(return_to))
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::mpsc;
    use std::task::Poll;
    use std::time::Instant;

    use axum::body::{to_bytes, Body};
    use axum::http::Request;
    use serde_json::Map;
    use tower::ServiceExt as _;

    use super::*;
    use crate::signin::tests::{production, Fixture};
    use crate::store::{random_token, Session};

    const BREG_REGISTER: &str = "https://api.example/person";
    const PARTY_ONE: &str = "00000000-0000-4000-8000-000000000001";
    const PARTY_TWO: &str = "00000000-0000-4000-8000-000000000002";
    const BOUNDED_WAIT: Duration = Duration::from_secs(60);

    fn signed_in_fixture(has_call_context_signer: bool) -> (Fixture, String, SessionKey) {
        let fixture = production(false, has_call_context_signer);
        let cookie_value = random_token().expect("cookie");
        let key = SessionKey::of_cookie(&cookie_value);
        let session = Session::new(
            "citizen".to_owned(),
            "https://id.example".to_owned(),
            "citizen-cancel-canary".to_owned(),
            Map::new(),
            Vec::new(),
            Instant::now() + Duration::from_secs(3600),
        );
        let _ = crate::store::at_once(fixture.store.insert(&key, session))
            .expect("store")
            .expect("room");
        let cookie = format!("{}={cookie_value}", crate::config::SESSION_COOKIE);
        (fixture, cookie, key)
    }

    fn put_acting_for(cookie: &str, register: &str, party: &str) -> Request<Body> {
        Request::put("/session/acting-for")
            .header(header::COOKIE, cookie)
            .header("origin", "https://app.example")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({ "register": register, "party": party }).to_string(),
            ))
            .expect("request")
    }

    async fn read_me(router: &Router, cookie: &str) -> Value {
        let response = router
            .clone()
            .oneshot(
                Request::get("/session/me")
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("body");
        serde_json::from_slice(&bytes).expect("json")
    }

    #[tokio::test]
    async fn session_me_reads_the_store_once() {
        let (fixture, cookie, _key) = signed_in_fixture(false);
        let before = fixture.store.reads();
        let me = read_me(&fixture.router, &cookie).await;
        assert_eq!(me["signIn"], "citizen");
        assert_eq!(fixture.store.reads() - before, 1);
    }

    /// The `record` of each `response` entry the journal holds.
    fn responses(fixture: &Fixture) -> Vec<Value> {
        fixture
            .sink
            .text()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("journal JSON"))
            .filter(|entry| entry["phase"] == "response")
            .map(|entry| entry["record"].clone())
            .collect()
    }

    fn delete_acting_for(cookie: &str) -> Request<Body> {
        Request::delete("/session/acting-for")
            .header(header::COOKIE, cookie)
            .header("origin", "https://app.example")
            .body(Body::empty())
            .expect("request")
    }

    #[tokio::test]
    async fn sign_out_with_the_store_unavailable_keeps_the_cookie() {
        let (fixture, cookie, _key) = signed_in_fixture(false);
        let sign_out = || {
            Request::post("/session/sign-out")
                .header(header::COOKIE, &cookie)
                .header("origin", "https://app.example")
                .body(Body::empty())
                .expect("request")
        };
        fixture.store.fail_next();
        let refused = fixture
            .router
            .clone()
            .oneshot(sign_out())
            .await
            .expect("response");
        assert!(
            refused.headers().get(header::SET_COOKIE).is_none(),
            "the cookie stays, so the person can try again"
        );
        assert_eq!(
            response_code(refused).await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "session.unavailable".to_owned()
            )
        );
        assert!(fixture.sink.text().is_empty(), "no sign-out entry");

        // Once the store answers, the same cookie signs out.
        assert_eq!(read_me(&fixture.router, &cookie).await["signIn"], "citizen");
        let signed_out = fixture
            .router
            .clone()
            .oneshot(sign_out())
            .await
            .expect("response");
        assert_eq!(signed_out.status(), StatusCode::SEE_OTHER);
        assert!(signed_out.headers().get(header::SET_COOKIE).is_some());
        let entries = responses(&fixture);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0]["action"], "sign-out");
    }

    #[tokio::test]
    async fn acting_for_set_that_lost_to_another_change_is_recorded_as_refused() {
        let (fixture, cookie, key) = signed_in_fixture(true);
        let other = ActingForContext {
            register: BREG_REGISTER.to_owned(),
            party: PARTY_TWO.to_owned(),
        };
        // Another change of this session, through another replica, stores
        // its choice while this one writes its entry.
        let (store, stored) = (fixture.store.clone(), other.clone());
        fixture.sink.on_next_write(move || {
            let outcome =
                crate::store::at_once(store.set_acting_for(&key, None, stored)).expect("store");
            assert_eq!(outcome, crate::store::ChoiceStored::Stored);
            Ok(())
        });
        let response = fixture
            .router
            .clone()
            .oneshot(put_acting_for(&cookie, BREG_REGISTER, PARTY_ONE))
            .await
            .expect("response");
        assert_eq!(
            response_code(response).await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "session.unavailable".to_owned()
            )
        );
        let entries = responses(&fixture);
        let [chosen, refused] = entries.as_slice() else {
            panic!("an ok and a refused entry: {entries:?}");
        };
        assert_eq!(chosen["action"], "acting-for-set");
        assert_eq!(chosen["outcome"], "ok");
        assert_eq!(refused["action"], "acting-for-set");
        assert_eq!(refused["outcome"], "refused");
        assert_eq!(refused["reason"], "unavailable");
        assert_eq!(
            read_me(&fixture.router, &cookie).await["actingFor"],
            json!({ "register": BREG_REGISTER, "party": PARTY_TWO })
        );
    }

    #[tokio::test]
    async fn acting_for_set_keeps_its_entry_when_the_store_fails_after_it() {
        let (fixture, cookie, _key) = signed_in_fixture(true);
        let store = fixture.store.clone();
        fixture.sink.on_next_write(move || {
            store.fail_next();
            Ok(())
        });
        let response = fixture
            .router
            .clone()
            .oneshot(put_acting_for(&cookie, BREG_REGISTER, PARTY_ONE))
            .await
            .expect("response");
        assert_eq!(
            response_code(response).await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "session.unavailable".to_owned()
            )
        );
        let entries = responses(&fixture);
        let [chosen] = entries.as_slice() else {
            panic!("one entry: {entries:?}");
        };
        assert_eq!(chosen["action"], "acting-for-set");
        assert_eq!(chosen["outcome"], "ok");
    }

    #[tokio::test]
    async fn acting_for_clear_is_refused_when_the_store_fails() {
        let (fixture, cookie, _key) = signed_in_fixture(true);
        let chosen = fixture
            .router
            .clone()
            .oneshot(put_acting_for(&cookie, BREG_REGISTER, PARTY_ONE))
            .await
            .expect("response");
        assert_eq!(chosen.status(), StatusCode::NO_CONTENT);
        let before = fixture.sink.text();
        fixture.store.fail_every(true);
        let response = fixture
            .router
            .clone()
            .oneshot(delete_acting_for(&cookie))
            .await
            .expect("response");
        fixture.store.fail_every(false);
        assert_eq!(
            response_code(response).await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "session.unavailable".to_owned()
            )
        );
        assert_eq!(fixture.sink.text(), before, "no entry");
        assert_eq!(
            read_me(&fixture.router, &cookie).await["actingFor"],
            json!({ "register": BREG_REGISTER, "party": PARTY_ONE })
        );
    }

    #[tokio::test]
    async fn acting_for_set_survives_a_caller_that_gives_up() {
        let (fixture, cookie, key) = signed_in_fixture(true);
        let (writing_tx, writing_rx) = tokio::sync::oneshot::channel::<()>();
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        fixture.sink.on_next_write(move || {
            writing_tx.send(()).map_err(|()| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "test stopped waiting for journal write",
                )
            })?;
            release_rx.recv_timeout(BOUNDED_WAIT).map_err(|error| {
                let kind = match error {
                    mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                    mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe,
                };
                io::Error::new(
                    kind,
                    format!("journal write hook did not receive release: {error}"),
                )
            })
        });

        let mut in_flight = Box::pin(fixture.router.clone().oneshot(put_acting_for(
            &cookie,
            BREG_REGISTER,
            PARTY_ONE,
        )));
        tokio::select! {
            response = &mut in_flight => {
                let status = response.expect("response").status();
                drop(release_tx);
                panic!("PUT finished before reaching journal write (status {status})");
            }
            ready = tokio::time::timeout(BOUNDED_WAIT, writing_rx) => {
                ready
                    .expect("PUT timed out before reaching journal write")
                    .expect("journal hook dropped before firing");
            }
        }

        // Caller gives up while the journal write is in flight.
        drop(in_flight);
        release_tx.send(()).expect("release journal write");

        // Waiting for the session choice lock waits for the detached task to
        // finish both journal halves and the store update.
        let held = tokio::time::timeout(BOUNDED_WAIT, fixture.store.lock_choice(&key))
            .await
            .expect("detached task releases choice lock");

        let me = read_me(&fixture.router, &cookie).await;
        assert_eq!(
            me["actingFor"],
            json!({ "register": BREG_REGISTER, "party": PARTY_ONE })
        );

        let raw = fixture.sink.text();
        assert!(
            !raw.contains(PARTY_ONE),
            "journal must not contain raw UUID"
        );
        assert!(
            !raw.contains("\"unfinished\""),
            "cancellation must not leave an unfinished operation"
        );
        let entries: Vec<Value> = raw
            .lines()
            .map(|line| serde_json::from_str(line).expect("journal JSON"))
            .collect();
        assert_eq!(entries.len(), 2, "expected request and response entries");
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
        assert_eq!(entries[1]["record"]["action"], "acting-for-set");
        assert_eq!(entries[1]["record"]["outcome"], "ok");
        assert_eq!(entries[1]["record"]["actingForRegister"], BREG_REGISTER);
        assert!(entries[1]["record"]["actingForReference"]
            .as_str()
            .is_some_and(|v| !v.is_empty()));

        // A second caller that gives up while waiting on the held choice lock
        // must not spawn a delayed switch once the lock is released.
        let mut queued = Box::pin(fixture.router.clone().oneshot(put_acting_for(
            &cookie,
            BREG_REGISTER,
            PARTY_TWO,
        )));
        std::future::poll_fn(|cx| match queued.as_mut().poll(cx) {
            Poll::Ready(response) => panic!(
                "queued PUT finished while choice lock was held (status {})",
                response.expect("response").status()
            ),
            Poll::Pending => Poll::Ready(()),
        })
        .await;
        drop(queued);
        // Yield once while `held` is still owned so any erroneously spawned
        // task would queue on the choice lock ahead of the barrier below.
        tokio::task::yield_now().await;
        let mut barrier = Box::pin(fixture.store.lock_choice(&key));
        std::future::poll_fn(|cx| {
            assert!(
                barrier.as_mut().poll(cx).is_pending(),
                "choice lock barrier acquired lock while held"
            );
            Poll::Ready(())
        })
        .await;
        drop(held);
        let after = tokio::time::timeout(BOUNDED_WAIT, barrier)
            .await
            .expect("choice lock barrier acquires lock after release");
        drop(after);

        let me_after = read_me(&fixture.router, &cookie).await;
        assert_eq!(
            me_after["actingFor"],
            json!({ "register": BREG_REGISTER, "party": PARTY_ONE })
        );
        assert_eq!(
            fixture.sink.text().lines().count(),
            2,
            "cancelled queued waiter must not write to the journal"
        );
    }

    async fn response_code(response: Response) -> (StatusCode, String) {
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("problem body");
        let body: Value = serde_json::from_slice(&bytes).expect("problem json");
        (
            status,
            body["code"].as_str().expect("problem code").to_owned(),
        )
    }

    #[tokio::test]
    async fn acting_for_put_preserves_check_precedence_before_body_errors() {
        let (keyless, cookie, _) = signed_in_fixture(false);

        // 1. Foreign origin wins over missing session, absent key, and malformed body.
        let foreign = keyless
            .router
            .clone()
            .oneshot(
                Request::put("/session/acting-for")
                    .header("origin", "https://evil.example")
                    .body(Body::from("{not json"))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            response_code(foreign).await,
            (StatusCode::FORBIDDEN, "session.refused".to_owned())
        );

        // 2. Missing session wins over absent key and malformed body.
        let no_session = keyless
            .router
            .clone()
            .oneshot(
                Request::put("/session/acting-for")
                    .header("origin", "https://app.example")
                    .body(Body::from("{not json"))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            response_code(no_session).await,
            (StatusCode::UNAUTHORIZED, "session.expired".to_owned())
        );

        // 3. Absent signing key wins over malformed body.
        let no_key = keyless
            .router
            .clone()
            .oneshot(
                Request::put("/session/acting-for")
                    .header(header::COOKIE, &cookie)
                    .header("origin", "https://app.example")
                    .body(Body::from("{not json"))
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(
            response_code(no_key).await,
            (StatusCode::FORBIDDEN, "acting-for.unsupported".to_owned())
        );
        assert!(keyless.sink.text().is_empty());
    }

    #[tokio::test]
    async fn acting_for_put_rejects_non_object_extra_field_duplicate_and_oversized_bodies() {
        let (fixture, cookie, _) = signed_in_fixture(true);
        let oversized = format!(
            r#"{{"register":"https://api.example/{}","party":"{PARTY_ONE}"}}"#,
            "a".repeat(MAXIMUM_ACTING_FOR_BODY_BYTES)
        );
        let cases = [
            ("json array", json!([BREG_REGISTER, PARTY_ONE]).to_string()),
            (
                "unknown field",
                json!({ "register": BREG_REGISTER, "party": PARTY_ONE, "extra": true }).to_string(),
            ),
            (
                "duplicate register key",
                format!(
                    r#"{{"register":"{BREG_REGISTER}","register":"{BREG_REGISTER}","party":"{PARTY_ONE}"}}"#
                ),
            ),
            ("oversized body", oversized),
        ];
        for (label, body) in cases {
            let response = fixture
                .router
                .clone()
                .oneshot(
                    Request::put("/session/acting-for")
                        .header(header::COOKIE, &cookie)
                        .header("origin", "https://app.example")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(body))
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(
                response_code(response).await,
                (
                    StatusCode::BAD_REQUEST,
                    "session.acting-for-invalid".to_owned()
                ),
                "{label}"
            );
        }
        assert!(fixture.sink.text().is_empty());
    }
}

// SPDX-License-Identifier: Apache-2.0

//! Authorization code sign-in with PKCE, state and nonce. A product-issuer
//! kind requests a resource in each browser hop. An external kind makes one
//! hop and then exchanges the verified ID token for all its product audiences.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::check::clean_path;
use crate::config::Route;
use crate::cookies::BrowserCookie;
use crate::grants::{GrantError, Grants, Redeemer, Redemption, RefreshToken};
use crate::journal::{Action, Journal, Outcome};
use crate::pages::{self, Failure};
use crate::public::{html, rate_limited, App};
use crate::store::{
    random_token, tokens_match, AudienceGrant, Exhausted, PendingSignIn, Person, Session,
    SessionKey, Store, StoreError,
};
use crate::wire::{problem, ProblemKind, ANSWER_MARKER_HEADER, ANSWER_MARKER_VALUE};

/// The longest return path, in bytes.
const MAXIMUM_RETURN_BYTES: usize = 2048;

/// The query parameters of `query`, refusing any repeated name.
fn single_valued(query: &str) -> Option<Vec<(String, String)>> {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (name, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if pairs.iter().any(|(seen, _)| *seen == name) {
            return None;
        }
        pairs.push((name.into_owned(), value.into_owned()));
    }
    Some(pairs)
}

fn parameter<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(candidate, _)| candidate == name)
        .map(|(_, value)| value.as_str())
}

/// The return path and the kind of sign-in it needs: the one `return`
/// parameter, a path the configured pages cover, normalized as the check
/// normalizes, with an optional query.
fn return_target<G>(app: &App<G>, query: Option<&str>) -> Option<(String, String)> {
    let pairs = single_valued(query?)?;
    let [(name, value)] = pairs.as_slice() else {
        return None;
    };
    if name != "return"
        || value.len() > MAXIMUM_RETURN_BYTES
        || !value.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return None;
    }
    let path = value
        .split_once('?')
        .map_or(value.as_str(), |(path, _)| path);
    if !clean_path(path) {
        return None;
    }
    match app.config.route(path)? {
        Route::Page(page) => Some((value.clone(), page.sign_in.as_ref()?.as_str().to_owned())),
        Route::Module(_) | Route::Function(_) => None,
    }
}

fn fresh() -> Option<String> {
    random_token()
        .inspect_err(|error| tracing::error!(%error, "the operating system random source failed"))
        .ok()
}

/// The secrets of one hop and the cookie value its pending sign-in lives under.
struct HopSecrets {
    state: String,
    nonce: String,
    verifier: Zeroizing<String>,
    cookie: String,
}

impl HopSecrets {
    fn new() -> Option<Self> {
        Some(Self {
            state: fresh()?,
            nonce: fresh()?,
            verifier: Zeroizing::new(fresh()?),
            cookie: fresh()?,
        })
    }
}

/// The issuer's authorization endpoint with this hop's request.
fn authorization_location<G>(
    app: &App<G>,
    kind: &str,
    audience: &str,
    secrets: &HopSecrets,
) -> Option<String> {
    let sign_in = app.config.sign_in(kind)?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(secrets.verifier.as_bytes()));
    let mut scopes = vec!["openid".to_owned()];
    scopes.extend(
        sign_in
            .scopes
            .as_slice()
            .iter()
            .map(|scope| scope.as_str().to_owned()),
    );
    let endpoint = sign_in
        .identity_provider
        .as_ref()
        .map_or(&app.config.issuer.authorization, |provider| {
            &provider.authorization
        });
    let mut location = endpoint.to_url();
    let mut query = location.query_pairs_mut();
    query
        .append_pair("response_type", "code")
        .append_pair("client_id", sign_in.client_id.as_str())
        .append_pair("redirect_uri", &app.redirect_uri())
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", &secrets.state)
        .append_pair("nonce", &secrets.nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    if sign_in.identity_provider.is_none() && !audience.is_empty() {
        query.append_pair("resource", audience);
    }
    drop(query);
    Some(location.to_string())
}

fn lifetime<G>(app: &App<G>) -> Duration {
    Duration::from_secs(app.config.session.sign_in_lifetime_seconds.get())
}

fn authorize_redirect<G>(app: &App<G>, location: &str, flow_cookie: &str) -> Response {
    let mut response = Response::new(axum::body::Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    let headers = response.headers_mut();
    headers.insert(
        header::LOCATION,
        header::HeaderValue::from_str(location).expect("a built URL is header-safe"),
    );
    headers.append(
        header::SET_COOKIE,
        BrowserCookie::SignIn.set(&app.config, flow_cookie, lifetime(app).as_secs()),
    );
    response
}

/// `GET /session/sign-in?return=<path>`: start a sign-in and send the browser
/// to the issuer.
pub(crate) async fn start<G: Grants + Redeemer>(
    State(app): State<Arc<App<G>>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    // The shared sign-in limit is charged only for a start that names a page
    // the service can send the person back to, so requests that are refused
    // anyway do not drain it. Callbacks are not charged: a callback needs the
    // pending sign-in a charged start created.
    let Some((return_to, kind)) = return_target(&app, query.as_deref()) else {
        return problem(ProblemKind::ReturnRefused, StatusCode::BAD_REQUEST);
    };
    if let Err(wait) = app.admit_sign_in().await {
        return rate_limited(wait);
    }
    // A flow cookie the browser already presents belongs to a sign-in it
    // walked away from: that sign-in ends here, and the refresh tokens of the
    // hops it finished are revoked.
    if let Some(abandoned) = BrowserCookie::SignIn.read(&app.config, &headers) {
        if app.store.abandon_sign_in(abandoned).await.is_err() {
            return problem(ProblemKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    let audiences: Vec<String> = app
        .config
        .audience_set(&kind)
        .into_iter()
        .map(str::to_owned)
        .collect();
    // A page open to every signed-in person may need only an ID token.
    let first = audiences.first().map_or("", String::as_str);
    let Some(secrets) = HopSecrets::new() else {
        return problem(ProblemKind::Internal, StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Some(location) = authorization_location(&app, &kind, first, &secrets) else {
        return problem(ProblemKind::Internal, StatusCode::INTERNAL_SERVER_ERROR);
    };
    let pending = PendingSignIn::new(
        kind,
        return_to,
        audiences,
        secrets.state.clone(),
        secrets.nonce.clone(),
        secrets.verifier.to_string(),
    );
    match app
        .store
        .begin_sign_in(&secrets.cookie, pending, lifetime(&app))
        .await
    {
        Ok(Ok(())) => authorize_redirect(&app, &location, &secrets.cookie),
        Ok(Err(Exhausted)) => problem(ProblemKind::Busy, StatusCode::SERVICE_UNAVAILABLE),
        Err(StoreError::Unavailable) => {
            problem(ProblemKind::Unavailable, StatusCode::SERVICE_UNAVAILABLE)
        }
    }
}

/// A session just opened whose cookie has not reached the browser. It is
/// created as the store takes the session and travels with the answer:
/// dropping it unconsumed, because the request behind the answer is gone or a
/// later step failed, removes the session and queues its refresh tokens. The
/// receiver of the answer disarms it once it has built the response.
struct OpenSession {
    store: Arc<Store>,
    journal: Arc<Journal>,
    cookie: String,
    kind: String,
    tokens: Vec<RefreshToken>,
    armed: bool,
}

impl OpenSession {
    fn new(
        store: Arc<Store>,
        journal: Arc<Journal>,
        cookie: String,
        kind: String,
        tokens: Vec<RefreshToken>,
    ) -> Self {
        Self {
            store,
            journal,
            cookie,
            kind,
            tokens,
            armed: true,
        }
    }

    /// The cookie value, once the answer carrying it is built.
    fn disarm(mut self) -> String {
        self.armed = false;
        std::mem::take(&mut self.cookie)
    }
}

impl Drop for OpenSession {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        tracing::warn!("a sign-in opened a session that was not delivered");
        let store = self.store.clone();
        let journal = self.journal.clone();
        let key = SessionKey::of_cookie(&self.cookie);
        let kind = std::mem::take(&mut self.kind);
        let tokens = std::mem::take(&mut self.tokens);
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            undelivered(&store, &kind, tokens);
            return;
        };
        // One attempt: a session the store could not remove ends at its
        // expiry, and its tokens are revoked from the copy held here.
        runtime.spawn(async move {
            match store.remove(&key).await {
                Ok(Some(session)) => {
                    store.release(&session);
                    journal
                        .session_ended(session.issuer(), session.subject(), session.kind())
                        .await;
                }
                // Whatever removed it already queued its tokens.
                Ok(None) => {}
                Err(StoreError::Unavailable) => undelivered(&store, &kind, tokens),
            }
        });
    }
}

/// Queue the tokens of an undelivered session the store could not remove.
fn undelivered(store: &Store, kind: &str, tokens: Vec<RefreshToken>) {
    store.revoke_later(kind, tokens);
    tracing::error!(
        "an undelivered sign-in could not be removed from the store: its tokens are queued \
         for revocation and its entry ends at its expiry"
    );
}

/// What a callback decided.
enum Step {
    /// More audiences remain: send the browser to the issuer again.
    Next {
        location: String,
        flow_cookie: String,
    },
    /// The session is open.
    Done {
        session: OpenSession,
        return_to: String,
        max_age: u64,
    },
    Failed {
        failure: Failure,
        return_to: Option<String>,
    },
}

/// `GET /session/callback`: redeem the code, verify the ID token, and either
/// ask for the next audience or open the session. The flow cookie is cleared
/// whatever the outcome, unless a further hop refreshes it.
///
/// The work runs in its own task, so a request the gateway or the browser
/// gives up on cannot stop it halfway and drop refresh tokens the issuer
/// already issued. When nobody is left to receive the answer, a session it
/// opened is ended and its tokens revoked.
pub(crate) async fn callback<G: Grants + Redeemer>(
    State(app): State<Arc<App<G>>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let worker = app.clone();
    tokio::spawn(async move {
        let step = complete(&worker, query.as_deref(), &headers).await;
        // A step nobody receives drops with its guard, which ends the session.
        let _ = sender.send(step);
    });
    let Ok(step) = receiver.await else {
        tracing::error!("a sign-in callback task ended without an answer");
        return problem(ProblemKind::Internal, StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut response = match step {
        Step::Next {
            location,
            flow_cookie,
        } => return authorize_redirect(&app, &location, &flow_cookie),
        Step::Done {
            session,
            return_to,
            max_age,
        } => {
            let mut response = html(StatusCode::OK, pages::continue_to(&return_to));
            response.headers_mut().append(
                header::SET_COOKIE,
                BrowserCookie::Session.set(&app.config, &session.disarm(), max_age),
            );
            response
        }
        Step::Failed { failure, return_to } => {
            let status = match failure {
                Failure::Refused => StatusCode::BAD_REQUEST,
                Failure::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                Failure::Unavailable | Failure::AuditUnavailable | Failure::Busy => {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            };
            let mut response = html(status, pages::failed(failure, return_to.as_deref()));
            response.headers_mut().insert(
                header::HeaderName::from_static(ANSWER_MARKER_HEADER),
                header::HeaderValue::from_static(ANSWER_MARKER_VALUE),
            );
            response
        }
    };
    response
        .headers_mut()
        .append(header::SET_COOKIE, BrowserCookie::SignIn.clear(&app.config));
    response
}

/// Queue the refresh tokens of a session that ended without a sign-out and
/// audit its end.
async fn end_audited<G>(app: &App<G>, session: &Session) {
    app.store.release(session);
    app.journal
        .session_ended(session.issuer(), session.subject(), session.kind())
        .await;
}

/// Audit a sign-in the service refused after it had a valid pending sign-in.
async fn audit_refusal<G>(app: &App<G>, kind: &str, subject: Option<&str>) {
    let person = subject.and_then(|subject| {
        let issuer = app.config.sign_in(kind)?.issuer_id(&app.config.issuer);
        app.journal.person_at(issuer, subject).ok()
    });
    if let Err(error) = app
        .journal
        .record(Action::SignIn, kind, person.as_deref(), Outcome::Refused)
        .await
    {
        tracing::error!(%error, "a refused sign-in could not be audited");
    }
}

/// End a sign-in that cannot finish: queue every refresh token it holds,
/// including `extra`, for revocation, and audit the refusal.
async fn abandon<G: Grants>(
    app: &App<G>,
    pending: PendingSignIn,
    extra: Vec<RefreshToken>,
    failure: Failure,
) -> Step {
    let mut tokens = pending.refresh_tokens();
    tokens.extend(extra);
    app.store.revoke_later(&pending.kind, tokens);
    audit_refusal(
        app,
        &pending.kind,
        pending
            .person
            .as_ref()
            .map(|person| person.subject.as_str()),
    )
    .await;
    Step::Failed {
        failure,
        return_to: Some(pending.return_to),
    }
}

/// The claims `me.claims` allows, from the verified ID token's claims.
fn allowed_claims<G>(app: &App<G>, claims: &Map<String, Value>) -> Map<String, Value> {
    app.config
        .who_am_i
        .claim_names()
        .into_iter()
        .filter_map(|name| claims.get(&name).cloned().map(|value| (name, value)))
        .collect()
}

async fn complete<G: Grants + Redeemer>(
    app: &App<G>,
    query: Option<&str>,
    headers: &HeaderMap,
) -> Step {
    // Taking the pending sign-in consumes it, so a replayed callback finds
    // nothing, whatever it carries.
    let pending = match BrowserCookie::SignIn.read(&app.config, headers) {
        Some(cookie) => match app.store.finish_sign_in(cookie).await {
            Ok(pending) => pending,
            Err(StoreError::Unavailable) => {
                return Step::Failed {
                    failure: Failure::Unavailable,
                    return_to: None,
                };
            }
        },
        None => None,
    };
    let Some(mut pending) = pending else {
        return Step::Failed {
            failure: Failure::Refused,
            return_to: None,
        };
    };
    let Some(pairs) = query.and_then(single_valued) else {
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    let state_matches =
        parameter(&pairs, "state").is_some_and(|state| tokens_match(state, &pending.state));
    if !state_matches {
        tracing::info!("a sign-in callback carried the wrong state");
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    }
    let Some(sign_in) = app.config.sign_in(&pending.kind) else {
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    let issuer = sign_in.issuer_id(&app.config.issuer);
    // RFC 9207: the issuer always names itself, so its absence is a refusal.
    if parameter(&pairs, "iss") != Some(issuer) {
        tracing::info!("a sign-in callback named no issuer or another one");
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    }
    if parameter(&pairs, "error").is_some() {
        tracing::info!("the issuer returned an error instead of a code");
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    }
    let Some(code) = parameter(&pairs, "code").filter(|code| !code.is_empty()) else {
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    let identity_only = pending.audiences.is_empty() && pending.hop == 0;
    let Some(audience) = pending
        .audience()
        .or_else(|| identity_only.then_some(""))
        .map(str::to_owned)
    else {
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };

    let redirect_uri = app.redirect_uri();
    let kind = pending.kind.clone();
    let redemption = Redemption {
        kind: &kind,
        code,
        verifier: &pending.verifier,
        redirect_uri: &redirect_uri,
        resource: &audience,
        nonce: &pending.nonce,
    };
    if sign_in.identity_provider.is_some() || identity_only {
        let identity = match app.grants.redeem_identity(&redemption).await {
            Ok(identity) => identity,
            Err(error) => return abandon(app, pending, Vec::new(), grant_failure(error)).await,
        };
        if !admit_person(app, issuer, &identity.subject).await {
            return abandon(app, pending, Vec::new(), Failure::RateLimited).await;
        }
        pending.person = Some(Person {
            subject: identity.subject.clone(),
            claims: allowed_claims(app, &identity.claims),
        });
        for audience in &pending.audiences {
            let issued_at = app.store.now();
            let exchanged = app
                .grants
                .exchange_identity(&kind, audience, &identity, issued_at)
                .await;
            let (access_token, expires_at) = match exchanged {
                Ok(token) => token,
                Err(error) => {
                    drop(identity);
                    return abandon(app, pending, Vec::new(), grant_failure(error)).await;
                }
            };
            pending.grants.push(AudienceGrant {
                audience: audience.clone(),
                access_token,
                expires_at,
                issued_at,
                refresh_token: None,
            });
        }
        drop(identity);
        return open_session(
            app,
            pending,
            BrowserCookie::Session.read(&app.config, headers),
        )
        .await;
    }
    let redeemed = app.grants.redeem(&redemption).await;
    let redeemed = match redeemed {
        Ok(redeemed) => redeemed,
        Err(GrantError::Unavailable) => {
            tracing::warn!("the authorization code could not be redeemed");
            return abandon(app, pending, Vec::new(), Failure::Unavailable).await;
        }
        Err(GrantError::Refused) => {
            tracing::warn!("the authorization code or the ID token was refused");
            return abandon(app, pending, Vec::new(), Failure::Refused).await;
        }
    };

    if let Some(person) = &pending.person {
        if redeemed.subject != person.subject {
            tracing::warn!("a later sign-in hop named another person");
            let extra = redeemed.refresh_token.into_iter().collect();
            return abandon(app, pending, extra, Failure::Refused).await;
        }
    } else if redeemed.subject.is_empty() {
        let extra = redeemed.refresh_token.into_iter().collect();
        return abandon(app, pending, extra, Failure::Refused).await;
    } else {
        // The per-person limit applies to every request that names a person,
        // sign-in included.
        if !admit_person(app, issuer, &redeemed.subject).await {
            let extra = redeemed.refresh_token.into_iter().collect();
            return abandon(app, pending, extra, Failure::RateLimited).await;
        }
        pending.person = Some(Person {
            subject: redeemed.subject.clone(),
            claims: allowed_claims(app, &redeemed.claims),
        });
    }
    let Some(refresh_token) = redeemed.refresh_token else {
        tracing::error!(
            "the issuer returned no refresh token: the sign-in client needs the refresh grant"
        );
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    let grant = AudienceGrant {
        audience,
        access_token: redeemed.access_token,
        expires_at: redeemed.expires_at,
        issued_at: app.store.now(),
        refresh_token: Some(refresh_token),
    };

    if !pending.is_last_hop() {
        return next_hop(app, pending, grant).await;
    }
    pending.grants.push(grant);
    open_session(
        app,
        pending,
        BrowserCookie::Session.read(&app.config, headers),
    )
    .await
}

async fn admit_person<G>(app: &App<G>, issuer: &str, subject: &str) -> bool {
    match app.journal.person_at(issuer, subject) {
        Ok(person) => App::<G>::admit(&app.per_person, &person).await.is_ok(),
        Err(_) => false,
    }
}

fn grant_failure(error: GrantError) -> Failure {
    match error {
        GrantError::Refused => Failure::Refused,
        GrantError::Unavailable => Failure::Unavailable,
    }
}

/// Put the pending sign-in back for the next audience under a fresh flow
/// cookie, and point the browser at the issuer again.
async fn next_hop<G: Grants + Redeemer>(
    app: &App<G>,
    mut pending: PendingSignIn,
    grant: AudienceGrant,
) -> Step {
    let Some(secrets) = HopSecrets::new() else {
        pending.grants.push(grant);
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    pending.advance(
        grant,
        secrets.state.clone(),
        secrets.nonce.clone(),
        secrets.verifier.to_string(),
    );
    let location = pending
        .audience()
        .and_then(|audience| authorization_location(app, &pending.kind, audience, &secrets));
    let Some(location) = location else {
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    let (kind, return_to) = (pending.kind.clone(), pending.return_to.clone());
    let subject = pending.person.as_ref().map(|person| person.subject.clone());
    let tokens = pending.refresh_tokens();
    let failure = match app
        .store
        .begin_sign_in(&secrets.cookie, pending, lifetime(app))
        .await
    {
        Ok(Ok(())) => {
            return Step::Next {
                location,
                flow_cookie: secrets.cookie,
            };
        }
        Ok(Err(Exhausted)) => Failure::Busy,
        Err(StoreError::Unavailable) => Failure::Unavailable,
    };
    app.store.revoke_later(&kind, tokens);
    audit_refusal(app, &kind, subject.as_deref()).await;
    Step::Failed {
        failure,
        return_to: Some(return_to),
    }
}

/// Audit the sign-in, open the session, and release the cookie. A session the
/// browser already presents (`previous`) ends: whoever signs in through a
/// browser replaces whoever was signed in there.
async fn open_session<G: Grants + Redeemer>(
    app: &App<G>,
    mut pending: PendingSignIn,
    previous: Option<&str>,
) -> Step {
    let Some(sign_in) = app.config.sign_in(&pending.kind) else {
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    let issuer = sign_in.issuer_id(&app.config.issuer);
    let absolute = Duration::from_secs(app.config.session.absolute_lifetime_seconds.get());
    let now = app.store.now();
    let absolute_deadline = now + absolute;
    let external = sign_in.identity_provider.is_some();
    let deadline = if external && !pending.audiences.is_empty() {
        let Some(expiry) = pending.grants.iter().map(|grant| grant.expires_at).min() else {
            return abandon(app, pending, Vec::new(), Failure::Refused).await;
        };
        if expiry <= now {
            return abandon(app, pending, Vec::new(), Failure::Refused).await;
        }
        absolute_deadline.min(expiry)
    } else {
        absolute_deadline
    };
    let Some(person) = pending.person.take() else {
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    let (Some(cookie), Ok(pseudonym)) = (fresh(), app.journal.person_at(issuer, &person.subject))
    else {
        tracing::error!("a session identifier or a person pseudonym could not be derived");
        return abandon(app, pending, Vec::new(), Failure::Refused).await;
    };
    let kind = pending.kind.clone();
    let return_to = pending.return_to.clone();
    let mut session = Session::new(
        kind.clone(),
        issuer.to_owned(),
        person.subject.clone(),
        person.claims,
        pending.grants,
        deadline,
    );
    if external {
        session = session.external();
    }
    let tokens = session.refresh_tokens();
    // Every fallible step comes before the insert, because nothing brings an
    // ended session back: the audit confirms the sign-in, then the store takes
    // the session. A store that is full after the audit is audited as refused.
    if let Err(error) = app
        .journal
        .record(Action::SignIn, &kind, Some(&pseudonym), Outcome::Ok)
        .await
    {
        tracing::error!(%error, "the sign-in could not be audited");
        app.store.revoke_later(&kind, tokens);
        return Step::Failed {
            failure: Failure::AuditUnavailable,
            return_to: Some(return_to),
        };
    }
    let key = SessionKey::of_cookie(&cookie);
    let failure = match app.store.insert(&key, session).await {
        Ok(Ok(replaced)) => Ok(replaced),
        Ok(Err(Exhausted)) if external && app.store.now() >= deadline => Err(Failure::Refused),
        Ok(Err(Exhausted)) => Err(Failure::Busy),
        Err(StoreError::Unavailable) => Err(Failure::Unavailable),
    };
    let replaced = match failure {
        Ok(replaced) => replaced,
        Err(failure) => {
            app.store.revoke_later(&kind, tokens);
            audit_refusal(app, &kind, Some(&person.subject)).await;
            return Step::Failed {
                failure,
                return_to: Some(return_to),
            };
        }
    };
    // From here on, every exit that does not hand the cookie over drops the
    // guard, which ends the session.
    let session = OpenSession::new(app.store.clone(), app.journal.clone(), cookie, kind, tokens);
    let failed = |failure| Step::Failed {
        failure,
        return_to: Some(return_to.clone()),
    };
    // The person's oldest sessions ended to make room, and the session this
    // browser held: their tokens go too.
    for ended in replaced.sessions() {
        end_audited(app, ended).await;
    }
    if let Some(held) = previous {
        match app.store.remove(&SessionKey::of_cookie(held)).await {
            Ok(Some(held)) => end_audited(app, &held).await,
            Ok(None) => {}
            Err(StoreError::Unavailable) => return failed(Failure::Unavailable),
        }
    }
    if external {
        match app.store.read(&key, false).await {
            Ok(Some(_)) => {}
            Ok(None) => return failed(Failure::Refused),
            Err(StoreError::Unavailable) => return failed(Failure::Unavailable),
        }
    }
    Step::Done {
        session,
        return_to,
        max_age: if external {
            let remaining = deadline.saturating_duration_since(app.store.now());
            remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0)
        } else {
            absolute.as_secs()
        },
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use axum::body::{to_bytes, Body};
    use axum::http::{Request, StatusCode};
    use axum::Router;
    use registry_platform_audit::{AuditProfile, AuditWriter};
    use registry_platform_httputil::BearerToken;
    use registry_platform_oidc::call_context::ActingForContext;
    use registry_platform_ratelimit::token_bucket::{TokenBucketConfig, TokenBucketLimiter};
    use serde_json::json;
    use tower::ServiceExt;

    use super::*;
    use crate::clock::SystemClock;
    use crate::grants::{GrantError, Redeemed, Renewed};
    use crate::journal::Journal;
    use crate::public::router;
    use crate::store::ChoiceStored;

    /// An issuer double for the production posture, whose plain-HTTP token
    /// endpoint the real client could not reach.
    struct Issuer {
        redemptions: AtomicUsize,
        /// The refresh tokens the revocation queue delivered.
        revoked: std::sync::Mutex<Vec<String>>,
        /// Fills the pending store while a redemption is in flight, so the
        /// next hop finds it full.
        crowd: Option<Arc<Store>>,
        /// Makes the next store call fail once the next redemption answers.
        store_fails_next: std::sync::Mutex<Option<Arc<Store>>>,
    }

    impl Redeemer for Issuer {
        async fn redeem_identity(
            &self,
            redemption: &Redemption<'_>,
        ) -> Result<crate::grants::ExternalIdentity, GrantError> {
            assert!(redemption.resource.is_empty());
            Ok(crate::grants::ExternalIdentity {
                id_token: zeroize::Zeroizing::new("identity".into()),
                subject: "person-1".into(),
                claims: Map::new(),
            })
        }

        async fn redeem(&self, _redemption: &Redemption<'_>) -> Result<Redeemed, GrantError> {
            let count = self.redemptions.fetch_add(1, Ordering::SeqCst);
            if let Some(store) = self.store_fails_next.lock().expect("store").take() {
                store.fail_next();
            }
            if let Some(store) = &self.crowd {
                let crowded = PendingSignIn::new(
                    "citizen".to_owned(),
                    "/apply/".to_owned(),
                    vec!["urn:x".to_owned()],
                    "s".to_owned(),
                    "n".to_owned(),
                    "v".to_owned(),
                );
                store
                    .begin_sign_in("crowd", crowded, Duration::from_secs(60))
                    .await
                    .expect("store")
                    .expect("room for the crowd");
            }
            Ok(Redeemed {
                access_token: BearerToken::new(format!("access-{count}")).expect("token"),
                expires_at: Instant::now() + Duration::from_secs(300),
                refresh_token: Some(RefreshToken::new(format!("refresh-{count}")).expect("token")),
                subject: "person-1".to_owned(),
                claims: Map::new(),
            })
        }
    }

    impl Grants for Issuer {
        async fn refresh(
            &self,
            _kind: &str,
            _refresh_token: &RefreshToken,
            _resource: &str,
            _subject: &str,
        ) -> Result<Renewed, GrantError> {
            Err(GrantError::Refused)
        }

        async fn revoke(&self, _kind: &str, token: &RefreshToken) -> Result<(), GrantError> {
            self.revoked
                .lock()
                .expect("revoked")
                .push(token.expose().to_owned());
            Ok(())
        }
    }

    type WriteHook = Box<dyn FnOnce() -> std::io::Result<()> + Send>;

    #[derive(Clone, Default)]
    pub(crate) struct Sink {
        bytes: Arc<std::sync::Mutex<Vec<u8>>>,
        hook: Arc<std::sync::Mutex<Option<WriteHook>>>,
    }

    impl Sink {
        pub(crate) fn on_next_write(
            &self,
            hook: impl FnOnce() -> std::io::Result<()> + Send + 'static,
        ) {
            *self.hook.lock().expect("hook") = Some(Box::new(hook));
        }

        pub(crate) fn text(&self) -> String {
            String::from_utf8(self.bytes.lock().expect("sink").clone()).expect("utf-8")
        }
    }

    impl std::io::Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let hook = self.hook.lock().expect("hook").take();
            if let Some(hook) = hook {
                hook()?;
            }
            self.bytes.lock().expect("sink").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub(crate) struct Fixture {
        pub(crate) router: Router,
        pub(crate) store: Arc<Store>,
        pub(crate) sink: Sink,
        issuer: Arc<Issuer>,
        journal: Arc<Journal>,
    }

    /// The production runtime file served over a double issuer.
    pub(crate) fn production(crowd_the_store: bool, has_call_context_signer: bool) -> Fixture {
        serving(
            &crate::config::tests::document(),
            crowd_the_store,
            has_call_context_signer,
        )
    }

    fn serving(text: &str, crowd_the_store: bool, has_call_context_signer: bool) -> Fixture {
        let config =
            Arc::new(crate::config::tests::load(text).expect("the production document loads"));
        let (ended, revoker) = crate::revoker::channel(16);
        let store = Arc::new(
            Store::new(
                Arc::new(SystemClock),
                config.session.sessions(),
                if crowd_the_store {
                    1
                } else {
                    config.session.pending_sign_ins()
                },
            )
            .with_ended_sessions(ended),
        );
        let sink = Sink::default();
        let profile = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![7; 32]))
            .expect("audit profile");
        let journal = Arc::new(
            Journal::new(
                AuditWriter::from_line_sink_without_posture(Box::new(sink.clone())),
                profile.key_hasher(),
                config.issuer.id.as_str(),
                config
                    .sign_ins
                    .iter()
                    .map(|sign_in| (sign_in.id.as_str(), sign_in.client_id.as_str())),
            )
            .expect("journal"),
        );
        let limiter = |requests_per_minute, burst| {
            TokenBucketLimiter::new(TokenBucketConfig {
                requests_per_minute,
                burst,
            })
            .expect("limiter")
        };
        let issuer = Arc::new(Issuer {
            redemptions: AtomicUsize::new(0),
            revoked: std::sync::Mutex::new(Vec::new()),
            crowd: crowd_the_store.then(|| store.clone()),
            store_fails_next: std::sync::Mutex::new(None),
        });
        tokio::spawn(revoker.run(issuer.clone()));
        let app = Arc::new(App {
            config,
            store: store.clone(),
            grants: issuer.clone(),
            journal: journal.clone(),
            global_sign_in: Arc::new(limiter(6000, 600)),
            per_person: Arc::new(limiter(6000, 600)),
        });
        Fixture {
            router: router(app, has_call_context_signer),
            store,
            sink,
            issuer,
            journal,
        }
    }

    pub(crate) async fn send(router: &Router, request: Request<Body>) -> axum::response::Response {
        router.clone().oneshot(request).await.expect("a response")
    }

    fn set_cookies(response: &axum::response::Response) -> Vec<String> {
        response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|value| value.to_str().expect("ascii").to_owned())
            .collect()
    }

    pub(crate) fn cookie_named(response: &axum::response::Response, name: &str) -> String {
        set_cookies(response)
            .into_iter()
            .find(|cookie| cookie.starts_with(&format!("{name}=")))
            .unwrap_or_else(|| panic!("a {name} cookie"))
    }

    pub(crate) fn pair(cookie: &str) -> String {
        cookie.split(';').next().expect("a pair").to_owned()
    }

    fn state_of(response: &axum::response::Response) -> String {
        let location = response
            .headers()
            .get(header::LOCATION)
            .expect("a location")
            .to_str()
            .expect("ascii");
        url::Url::parse(location)
            .expect("url")
            .query_pairs()
            .find(|(name, _)| name == "state")
            .map(|(_, value)| value.into_owned())
            .expect("a state")
    }

    pub(crate) fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
        let mut request = Request::get(path);
        if let Some(cookie) = cookie {
            request = request.header(header::COOKIE, cookie);
        }
        request.body(Body::empty()).expect("request")
    }

    fn callback_path(state: &str) -> String {
        format!("/session/callback?code=c&state={state}&iss=https%3A%2F%2Fid.example")
    }

    #[tokio::test]
    async fn an_open_flow_can_be_the_only_module_of_a_signed_in_page() {
        let pages = crate::config::tests::flow_pages();
        let other_modules = pages
            .split_once("modules:\n")
            .unwrap()
            .1
            .split_once("  - id: flow\n")
            .unwrap()
            .0;
        let only_flow = pages
            .replace(other_modules, "")
            .replace("personAudience: https://api.example/person\n", "")
            .replace("scopes: [registry:read]", "scopes: []")
            .replace("scopes: [registry:read, casework:work]", "scopes: []");
        for (text, issuer) in [
            (only_flow.clone(), "id.example"),
            (
                crate::config::tests::external_sign_in(
                    &only_flow,
                    "citizen",
                    "https://outside.example",
                ),
                "outside.example",
            ),
        ] {
            let router = serving(&text, false, true).router;
            let started = send(&router, get("/session/sign-in?return=%2Fapply%2F", None)).await;
            assert_eq!(started.status(), StatusCode::FOUND);
            assert!(!started.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .contains("resource="));
            let flow = cookie_named(&started, crate::config::FLOW_COOKIE);
            let path = callback_path(&state_of(&started)).replace("id.example", issuer);
            let done = send(&router, get(&path, Some(&pair(&flow)))).await;
            assert_eq!(done.status(), StatusCode::OK);
            cookie_named(&done, crate::config::SESSION_COOKIE);
        }
    }

    /// Every attribute of the cookies a production service sets, end to end:
    /// the `__Host-` names, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/` and
    /// no `Domain`, at sign-in, at the callback and at sign-out.
    #[tokio::test]
    async fn production_cookies_are_host_prefixed_secure_host_only_and_small() {
        let router = production(false, false).router;
        let started = send(&router, get("/session/sign-in?return=%2Fapply%2F", None)).await;
        assert_eq!(started.status(), StatusCode::FOUND);
        let flow = cookie_named(&started, crate::config::FLOW_COOKIE);
        let state = state_of(&started);

        let done = send(&router, get(&callback_path(&state), Some(&pair(&flow)))).await;
        assert_eq!(done.status(), StatusCode::OK);
        let session = cookie_named(&done, crate::config::SESSION_COOKIE);
        let cleared_flow = cookie_named(&done, crate::config::FLOW_COOKIE);
        let sign_out = Request::post("/session/sign-out")
            .header(header::COOKIE, pair(&session))
            .header("origin", "https://app.example")
            .body(Body::empty())
            .expect("request");
        let out = send(&router, sign_out).await;
        assert_eq!(out.status(), StatusCode::SEE_OTHER);
        let cleared_session = cookie_named(&out, crate::config::SESSION_COOKIE);

        for cookie in [&flow, &session, &cleared_flow, &cleared_session] {
            for attribute in ["; Path=/", "; HttpOnly", "; SameSite=Lax", "; Secure"] {
                assert!(cookie.contains(attribute), "{attribute} is missing");
            }
            assert!(cookie.starts_with("__Host-"), "the name is host-prefixed");
            assert!(!cookie.contains("Domain"), "the cookie is host-only");
        }
        assert!(session.contains("Max-Age=28800"));
        assert!(cleared_flow.contains("Max-Age=0"));
        assert!(cleared_session.contains("Max-Age=0"));

        // The browser sends both names back on every call: the whole header
        // stays well inside the limits proxies and servers apply.
        let header = format!("{}; {}", pair(&session), pair(&flow));
        assert!(header.len() <= 150, "{} bytes", header.len());
    }

    #[tokio::test]
    async fn a_refusal_between_hops_is_audited_and_queues_the_first_hops_token() {
        let Fixture {
            router,
            store,
            sink,
            issuer,
            ..
        } = production(true, false);
        let started = send(&router, get("/session/sign-in?return=%2Fstaff%2F", None)).await;
        assert_eq!(started.status(), StatusCode::FOUND);
        let flow = cookie_named(&started, crate::config::FLOW_COOKIE);
        let state = state_of(&started);

        // The first hop returns while another sign-in took the only slot.
        let refused = send(&router, get(&callback_path(&state), Some(&pair(&flow)))).await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        let audit = sink.text();
        assert!(audit.contains("\"action\":\"sign-in\""), "{audit}");
        assert!(audit.contains("refused"), "{audit}");
        assert_eq!(store.session_count().await, Ok(0));
        // The first hop's refresh token reached the revocation queue.
        tokio::time::timeout(Duration::from_secs(60), async {
            while issuer.revoked.lock().expect("revoked").is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the first hop's token was revoked");
        assert_eq!(*issuer.revoked.lock().expect("revoked"), ["refresh-0"]);
    }

    /// A session whose callback answer is dropped after a successful send,
    /// before anything received it, ends with the answer.
    #[tokio::test]
    async fn dropping_an_unreceived_answer_ends_the_session_and_queues_its_tokens() {
        let Fixture {
            store,
            issuer,
            journal,
            ..
        } = production(false, false);
        let session = Session::new(
            "citizen".to_owned(),
            "https://id.example".to_owned(),
            "person-1".to_owned(),
            Map::new(),
            vec![AudienceGrant {
                audience: "urn:person".to_owned(),
                access_token: BearerToken::new("access-x").expect("token"),
                expires_at: Instant::now() + Duration::from_secs(300),
                issued_at: Instant::now(),
                refresh_token: Some(RefreshToken::new("refresh-x").expect("token")),
            }],
            Instant::now() + Duration::from_secs(3600),
        );
        let _ = store
            .insert(&SessionKey::of_cookie("cookie"), session)
            .await
            .expect("store")
            .expect("room");
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let step = Step::Done {
            session: guard(&store, journal, "refresh-x"),
            return_to: "/apply/".to_owned(),
            max_age: 60,
        };
        assert!(sender.send(step).is_ok(), "the receiver was still there");
        drop(receiver);
        // The guard's cleanup runs on its own task: the tokens are queued
        // once the session has gone from the store.
        tokio::time::timeout(Duration::from_secs(60), async {
            while issuer.revoked.lock().expect("revoked").is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the session's token was revoked");
        assert_eq!(store.session_count().await, Ok(0));
        assert_eq!(*issuer.revoked.lock().expect("revoked"), ["refresh-x"]);
    }

    /// The guard of the citizen session stored under `cookie`, holding a
    /// copy of its refresh token `refresh`.
    fn guard(store: &Arc<Store>, journal: Arc<Journal>, refresh: &str) -> OpenSession {
        OpenSession::new(
            store.clone(),
            journal,
            "cookie".to_owned(),
            "citizen".to_owned(),
            vec![RefreshToken::new(refresh).expect("token")],
        )
    }

    /// Wait until the revocation queue has delivered `tokens` to the issuer.
    async fn until_revoked(issuer: &Issuer, tokens: &[&str]) {
        tokio::time::timeout(Duration::from_secs(60), async {
            while *issuer.revoked.lock().expect("revoked") != tokens {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "revoked {:?}, not {tokens:?}",
                issuer.revoked.lock().expect("revoked")
            )
        });
    }

    fn citizen_session(subject: &str, refresh: Option<&str>) -> Session {
        Session::new(
            "citizen".to_owned(),
            "https://id.example".to_owned(),
            subject.to_owned(),
            Map::new(),
            refresh
                .map(|refresh| AudienceGrant {
                    audience: "urn:person".to_owned(),
                    access_token: BearerToken::new("access-x").expect("token"),
                    expires_at: Instant::now() + Duration::from_secs(300),
                    issued_at: Instant::now(),
                    refresh_token: Some(RefreshToken::new(refresh).expect("token")),
                })
                .into_iter()
                .collect(),
            Instant::now() + Duration::from_secs(3600),
        )
    }

    /// The store cannot remove an undelivered session: the guard queues its
    /// own copy of the tokens, writes no `session-ended` entry, and logs it.
    /// The row ends at its expiry.
    #[tokio::test]
    async fn an_undelivered_sign_in_is_revoked_from_the_guard_when_the_store_fails() {
        crate::check::tests::captured_logs();
        let Fixture {
            store,
            issuer,
            journal,
            sink,
            ..
        } = production(false, false);
        let _ = store
            .insert(
                &SessionKey::of_cookie("cookie"),
                citizen_session("person-1", Some("refresh-x")),
            )
            .await
            .expect("store")
            .expect("room");
        store.fail_next();
        drop(guard(&store, journal, "refresh-x"));
        until_revoked(&issuer, &["refresh-x"]).await;
        assert_eq!(store.session_count().await, Ok(1), "the row stays");
        assert!(!sink.text().contains("session-ended"), "{}", sink.text());
        assert!(crate::check::tests::captured_logs().contains(
            "an undelivered sign-in could not be removed from the store: its tokens are \
             queued for revocation and its entry ends at its expiry"
        ));
    }

    /// The store fails after it took the session: the sign-in fails, and the
    /// guard created at the insert ends the session it could not deliver.
    #[tokio::test]
    async fn a_store_failure_after_the_insert_fails_the_sign_in_and_cleans_up() {
        let Fixture {
            router,
            store,
            sink,
            issuer,
            ..
        } = production(false, false);
        // The person already holds the most sessions a person may: the new
        // one ends the oldest, and the browser presents the newest.
        let mut newest = String::new();
        for _ in 0..3 {
            newest = random_token().expect("cookie");
            let _ = store
                .insert(
                    &SessionKey::of_cookie(&newest),
                    citizen_session("person-1", None),
                )
                .await
                .expect("store")
                .expect("room");
        }
        let started = send(&router, get("/session/sign-in?return=%2Fapply%2F", None)).await;
        let flow = cookie_named(&started, crate::config::FLOW_COOKIE);
        let state = state_of(&started);
        // The sign-in entry is two writes, and the end of the oldest session
        // is the next: the store fails from that point on, after the insert.
        let (first, second) = (sink.clone(), store.clone());
        sink.on_next_write(move || {
            let after = first.clone();
            first.on_next_write(move || {
                after.on_next_write(move || {
                    second.fail_next();
                    Ok(())
                });
                Ok(())
            });
            Ok(())
        });
        let cookies = format!(
            "{}; {}={newest}",
            pair(&flow),
            crate::config::SESSION_COOKIE
        );
        let failed = send(&router, get(&callback_path(&state), Some(&cookies))).await;
        assert_eq!(
            failed.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "{}",
            sink.text()
        );
        assert!(
            set_cookies(&failed)
                .iter()
                .all(|cookie| !cookie.starts_with(crate::config::SESSION_COOKIE)),
            "no session cookie leaves"
        );
        let page = to_bytes(failed.into_body(), 64 * 1024).await.expect("page");
        let page = String::from_utf8(page.to_vec()).expect("utf-8");
        assert!(page.contains("sign-in-unavailable"), "{page}");
        // The guard ends the new session: its token is revoked, its end
        // audited, and the two sessions left are the person's older ones.
        until_revoked(&issuer, &["refresh-0"]).await;
        tokio::time::timeout(Duration::from_secs(60), async {
            while sink.text().matches("\"session-ended\"").count() < 4 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both ends are audited");
        assert_eq!(store.session_count().await, Ok(2));
        assert!(store
            .read(&SessionKey::of_cookie(&newest), false)
            .await
            .expect("store")
            .is_some());
    }

    /// A store failure while a sign-in carries tokens refuses it with the
    /// failed page and a refused `sign-in` entry, and queues every token.
    #[tokio::test]
    async fn a_store_failure_at_the_next_hop_or_the_insert_refuses_the_sign_in() {
        for (label, return_to) in [("next hop", "%2Fstaff%2F"), ("insert", "%2Fapply%2F")] {
            let Fixture {
                router,
                store,
                sink,
                issuer,
                ..
            } = production(false, false);
            let started = send(
                &router,
                get(&format!("/session/sign-in?return={return_to}"), None),
            )
            .await;
            let flow = cookie_named(&started, crate::config::FLOW_COOKIE);
            let state = state_of(&started);
            *issuer.store_fails_next.lock().expect("store") = Some(store.clone());
            let failed = send(&router, get(&callback_path(&state), Some(&pair(&flow)))).await;
            assert_eq!(failed.status(), StatusCode::SERVICE_UNAVAILABLE, "{label}");
            assert!(failed.headers().get(header::LOCATION).is_none(), "{label}");
            let page = to_bytes(failed.into_body(), 64 * 1024).await.expect("page");
            let page = String::from_utf8(page.to_vec()).expect("utf-8");
            assert!(page.contains("sign-in-unavailable"), "{label}: {page}");
            let audit = sink.text();
            assert!(audit.contains("\"action\":\"sign-in\""), "{label}: {audit}");
            assert!(
                audit.contains("\"outcome\":\"refused\""),
                "{label}: {audit}"
            );
            until_revoked(&issuer, &["refresh-0"]).await;
            assert_eq!(store.session_count().await, Ok(0), "{label}");
        }
    }

    #[tokio::test]
    async fn a_disarmed_guard_leaves_the_session_alone() {
        let Fixture { store, journal, .. } = production(false, false);
        let session = Session::new(
            "citizen".to_owned(),
            "https://id.example".to_owned(),
            "person-1".to_owned(),
            Map::new(),
            Vec::new(),
            Instant::now() + Duration::from_secs(3600),
        );
        let _ = store
            .insert(&SessionKey::of_cookie("cookie"), session)
            .await
            .expect("store")
            .expect("room");
        let guard = guard(&store, journal, "refresh-x");
        assert_eq!(guard.disarm(), "cookie");
        assert_eq!(store.session_count().await, Ok(1));
    }

    #[tokio::test]
    async fn me_exposes_acting_for_choice_and_keeps_it_out_of_claims() {
        let Fixture { router, store, .. } = production(false, false);
        let cookie = random_token().expect("cookie");
        let cookie_header = format!("{}={cookie}", crate::config::SESSION_COOKIE);
        let key = SessionKey::of_cookie(&cookie);
        let mut claims = Map::new();
        claims.insert("sub".to_owned(), Value::from("citizen-a"));
        let session = Session::new(
            "citizen".to_owned(),
            "https://id.example".to_owned(),
            "citizen-a".to_owned(),
            claims,
            Vec::new(),
            Instant::now() + Duration::from_secs(3600),
        );
        let _ = store
            .insert(&key, session)
            .await
            .expect("store")
            .expect("room");

        let get_me = || async {
            let response = send(&router, get("/session/me", Some(&cookie_header))).await;
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("body bytes");
            serde_json::from_slice::<Value>(&bytes).expect("json body")
        };

        let initial = get_me().await;
        assert_eq!(initial["signIn"], "citizen");
        assert_eq!(initial["claims"], json!({ "sub": "citizen-a" }));
        assert_eq!(initial.get("actingFor"), Some(&Value::Null));

        let choice = ActingForContext {
            register: "urn:register:alpha".to_owned(),
            party: "11111111-1111-4111-8111-111111111111".to_owned(),
        };
        assert_eq!(
            store.set_acting_for(&key, None, choice).await,
            Ok(ChoiceStored::Stored)
        );
        let chosen = get_me().await;
        assert_eq!(chosen["signIn"], "citizen");
        assert_eq!(chosen["claims"], json!({ "sub": "citizen-a" }));
        assert_eq!(
            chosen["actingFor"],
            json!({
                "register": "urn:register:alpha",
                "party": "11111111-1111-4111-8111-111111111111",
            })
        );

        assert!(matches!(
            store.clear_acting_for(&key).await,
            Ok(Some(Some(_)))
        ));
        let cleared = get_me().await;
        assert_eq!(cleared["signIn"], "citizen");
        assert_eq!(cleared["claims"], json!({ "sub": "citizen-a" }));
        assert_eq!(cleared.get("actingFor"), Some(&Value::Null));
    }
}

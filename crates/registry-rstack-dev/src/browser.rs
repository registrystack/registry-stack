// SPDX-License-Identifier: Apache-2.0
//! Browser authorization for one synthetic development run.

use anyhow::{ensure, Context, Result};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, RawQuery, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::TcpListener,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex, Weak,
    },
    thread,
    time::Duration,
};
use url::{form_urlencoded, Url};
use zeroize::Zeroizing;

use super::{
    bindings::{issue_session_service_token, SessionServiceClient},
    clock,
    issuer::{Issuer, BROWSER_TOKEN_LIFETIME_SECONDS},
    plan::{self, Plan, Product},
    RunInput,
};

const FORM_LIMIT: usize = 16 * 1024;
const MAXIMUM_PENDING: usize = 256;
const MAXIMUM_REFRESH_GRANTS: usize = 256;
const REQUEST_LIFETIME: u64 = 300;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

pub(super) struct BrowserClient {
    pub(super) id: String,
    pub(super) secret: Zeroizing<String>,
    pub(super) redirect_uri: String,
    pub(super) post_logout_redirect_uris: Vec<String>,
}

impl BrowserClient {
    pub(super) fn for_callback(
        id: String,
        secret: Zeroizing<String>,
        origin: &str,
        callback_path: &str,
    ) -> Self {
        let mut post_logout_redirect_uris = vec![origin.to_owned()];
        if callback_path == "/session/callback" {
            post_logout_redirect_uris.push(format!("{origin}/session/signed-out"));
        }
        Self {
            id,
            secret,
            redirect_uri: format!("{origin}{callback_path}"),
            post_logout_redirect_uris,
        }
    }
}

struct Session {
    person: String,
    expires: u64,
}

struct Pending {
    authorization: Authorization,
    expires: u64,
}

struct Code {
    authorization: Authorization,
    person: String,
    expires: u64,
}

#[derive(Clone)]
struct RefreshGrant {
    person: String,
    resource: BrowserResource,
    scopes: Vec<String>,
}

#[derive(Clone, Eq, PartialEq)]
enum BrowserResource {
    Application(Product),
    Preview { key: String, product: Product },
}

impl BrowserResource {
    fn product(&self) -> Product {
        match self {
            Self::Application(product) | Self::Preview { product, .. } => *product,
        }
    }

    fn entry<'a>(&self, input: &'a RunInput) -> Option<&'a super::plan::ProductPlan> {
        match self {
            Self::Application(product) => Some(input.plan.product(*product)),
            Self::Preview { key, .. } => input.plan.entry(key),
        }
    }

    fn preview_key(&self) -> Option<&str> {
        match self {
            Self::Application(_) => None,
            Self::Preview { key, .. } => Some(key),
        }
    }
}

type RefreshDigest = [u8; 32];

#[derive(Default)]
struct RefreshStore {
    // Successful issuance or rotation appends to the back under the store lock.
    grants: VecDeque<(RefreshDigest, RefreshGrant)>,
}

impl RefreshStore {
    fn get(&self, digest: &RefreshDigest) -> Option<&RefreshGrant> {
        self.grants
            .iter()
            .find(|(key, _)| key == digest)
            .map(|(_, grant)| grant)
    }

    fn remove(&mut self, digest: &RefreshDigest) -> Option<RefreshGrant> {
        let index = self.grants.iter().position(|(key, _)| key == digest)?;
        self.grants.remove(index).map(|(_, grant)| grant)
    }

    fn insert(
        &mut self,
        digest: RefreshDigest,
        previous: Option<RefreshDigest>,
        grant: RefreshGrant,
    ) -> Result<(), StoreRefreshError> {
        if self.get(&digest).is_some() {
            return Err(StoreRefreshError::Unavailable);
        }
        if let Some(previous) = previous {
            // A competing exchange or revocation may have removed it during signing.
            if self.remove(&previous).is_none() {
                return Err(StoreRefreshError::InvalidGrant);
            }
        } else if self.grants.len() == MAXIMUM_REFRESH_GRANTS {
            self.grants.pop_front();
        }
        self.grants.push_back((digest, grant));
        Ok(())
    }
}

struct BrowserState {
    input: Arc<RunInput>,
    issuer: Weak<Issuer>,
    origin: String,
    cookie_name: String,
    client: BrowserClient,
    session_service_clients: Vec<SessionServiceClient>,
    audiences: BTreeMap<String, BrowserResource>,
    allowed_actors: Option<BTreeSet<String>>,
    jwks: Value,
    expires: Arc<AtomicU64>,
    sessions: Mutex<BTreeMap<String, Session>>,
    pending: Mutex<BTreeMap<String, Pending>>,
    codes: Mutex<BTreeMap<String, Code>>,
    // The store belongs to this run's one authenticated client.
    refresh: Mutex<RefreshStore>,
}

pub(super) struct BrowserServer {
    pub(super) origin: String,
    alive: Arc<AtomicBool>,
    expires: Arc<AtomicU64>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
    _issuer: Arc<Issuer>,
}

struct MarkStopped(Arc<AtomicBool>);

impl Drop for MarkStopped {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Drop for BrowserServer {
    fn drop(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) fn check_preview_subjects<'a>(
    plan: &Plan,
    actors: impl IntoIterator<Item = &'a str>,
) -> plan::SemanticResult<()> {
    let mut subjects = BTreeMap::new();
    for alias in actors {
        let Some(person) = plan
            .people
            .get(alias)
            .filter(|person| plan.browser_eligible(alias, person))
        else {
            continue;
        };
        if let Some(first) = subjects.insert(person.subject.as_str(), alias) {
            if first != alias {
                return Err(plan::SemanticRefusal::new(
                    format!(
                        "/people/{}/subject",
                        registry_platform_yaml::escape_pointer_segment(alias)
                    ),
                    format!("Browser preview aliases {first} and {alias} use the same subject."),
                    "Give each browser-eligible preview actor a distinct subject.",
                ));
            }
        }
    }
    Ok(())
}

impl BrowserServer {
    pub(super) fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    /// Permit grants only after the application has become ready.
    pub(super) fn activate(&self, expires_at: u64) {
        self.expires.store(expires_at, Ordering::Release);
    }

    pub(super) fn start(
        listener: TcpListener,
        input: Arc<RunInput>,
        issuer: Arc<Issuer>,
        client: BrowserClient,
    ) -> Result<Self> {
        Self::start_with(listener, input, issuer, client, None, None, Vec::new())
    }

    pub(super) fn start_preview(
        listener: TcpListener,
        input: Arc<RunInput>,
        issuer: Arc<Issuer>,
        client: BrowserClient,
        allowed_actors: BTreeSet<String>,
        product_keys: BTreeSet<String>,
        session_service_clients: Vec<SessionServiceClient>,
    ) -> Result<Self> {
        ensure!(
            !allowed_actors.is_empty(),
            "preview browser actors cannot be empty"
        );
        ensure!(
            !product_keys.is_empty(),
            "preview browser products cannot be empty"
        );
        check_preview_subjects(&input.plan, allowed_actors.iter().map(String::as_str))?;
        for key in &product_keys {
            ensure!(
                input.plan.entry(key).is_some(),
                "preview browser product {key} is not in the run plan"
            );
        }
        Self::start_with(
            listener,
            input,
            issuer,
            client,
            Some(allowed_actors),
            Some(product_keys),
            session_service_clients,
        )
    }

    fn start_with(
        listener: TcpListener,
        input: Arc<RunInput>,
        issuer: Arc<Issuer>,
        client: BrowserClient,
        allowed_actors: Option<BTreeSet<String>>,
        preview_product_keys: Option<BTreeSet<String>>,
        session_service_clients: Vec<SessionServiceClient>,
    ) -> Result<Self> {
        listener.set_nonblocking(true)?;
        ensure!(
            listener.local_addr()?.ip().is_loopback() && listener.local_addr()?.is_ipv4(),
            "browser issuer must bind IPv4 loopback"
        );
        let origin = format!("http://{}", listener.local_addr()?);
        ensure!(
            origin == input.plan.issuer,
            "run issuer URL does not match the bound listener"
        );
        ensure!(
            input.run_id.len() == 32 && input.run_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid development run ID"
        );
        validate_client(&client)?;
        // Each authorization resource retains the exact preview plan key. The
        // code and refresh grants can therefore never fall back to another
        // project of the same product kind.
        let mut audiences = BTreeMap::new();
        let product_entries: Vec<_> = if let Some(keys) = preview_product_keys.as_ref() {
            keys.iter()
                .map(|key| {
                    let entry = input.plan.entry(key).expect("validated preview product");
                    (
                        entry,
                        BrowserResource::Preview {
                            key: key.clone(),
                            product: entry.product,
                        },
                    )
                })
                .collect()
        } else {
            input
                .plan
                .products
                .iter()
                .map(|entry| (entry, BrowserResource::Application(entry.product)))
                .collect()
        };
        for (entry, resource) in product_entries {
            ensure!(
                audiences.insert(entry.audience.clone(), resource).is_none(),
                "one audience maps to two products"
            );
        }
        let expires = Arc::new(AtomicU64::new(0));
        let state = Arc::new(BrowserState {
            cookie_name: cookie_name(&input.run_id),
            input,
            issuer: Arc::downgrade(&issuer),
            origin: origin.clone(),
            client,
            session_service_clients,
            audiences,
            allowed_actors,
            jwks: issuer.public_jwks(),
            expires: expires.clone(),
            sessions: Mutex::new(BTreeMap::new()),
            pending: Mutex::new(BTreeMap::new()),
            codes: Mutex::new(BTreeMap::new()),
            refresh: Mutex::new(RefreshStore::default()),
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize).post(select_person))
            .route("/token", axum::routing::post(token))
            .route("/revoke", axum::routing::post(revoke))
            .route("/logout", get(logout))
            .layer(DefaultBodyLimit::max(FORM_LIMIT))
            .with_state(state);
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let alive = Arc::new(AtomicBool::new(true));
        let thread_alive = alive.clone();
        let thread = thread::Builder::new()
            .name("rstack-dev-browser-issuer".to_owned())
            .spawn(move || {
                let _stopped = MarkStopped(thread_alive);
                let runtime = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(error) => {
                        let _ = ready_tx.send(Err(error.to_string()));
                        return;
                    }
                };
                runtime.block_on(async move {
                    let listener = match tokio::net::TcpListener::from_std(listener) {
                        Ok(listener) => listener,
                        Err(error) => {
                            let _ = ready_tx.send(Err(error.to_string()));
                            return;
                        }
                    };
                    if ready_tx.send(Ok(())).is_err() {
                        return;
                    }
                    let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
                    let server = async move {
                        if let Err(error) = axum::serve(listener, app)
                            .with_graceful_shutdown(async move {
                                let _ = drain_rx.await;
                            })
                            .await
                        {
                            eprintln!("development browser issuer stopped: {error}");
                        }
                    };
                    tokio::pin!(server);
                    tokio::select! {
                        () = &mut server => return,
                        _ = shutdown_rx => {}
                    }
                    let _ = drain_tx.send(());
                    let _ = tokio::time::timeout(SHUTDOWN_GRACE, server).await;
                });
                runtime.shutdown_timeout(SHUTDOWN_GRACE);
            })?;
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                let _ = thread.join();
                anyhow::bail!("cannot start development browser issuer: {error}");
            }
            Err(error) => {
                let _ = shutdown_tx.send(());
                let _ = thread.join();
                anyhow::bail!("development browser issuer did not initialize: {error}");
            }
        }
        Ok(Self {
            origin,
            alive,
            expires,
            shutdown: Some(shutdown_tx),
            thread: Some(thread),
            _issuer: issuer,
        })
    }
}

fn validate_client(client: &BrowserClient) -> Result<()> {
    ensure!(
        (1..=256).contains(&client.id.len())
            && !client.id.chars().any(char::is_whitespace)
            && !client.id.chars().any(char::is_control),
        "invalid browser client ID"
    );
    ensure!(
        (32..=4096).contains(&client.secret.len()) && !client.secret.chars().any(char::is_control),
        "invalid browser client credential"
    );
    validate_redirect_uri(&client.redirect_uri, "callback")?;
    for uri in &client.post_logout_redirect_uris {
        validate_redirect_uri(uri, "post-logout return")?;
    }
    Ok(())
}

fn validate_redirect_uri(uri: &str, purpose: &str) -> Result<()> {
    let redirect = Url::parse(uri)?;
    ensure!(
        redirect.scheme() == "http"
            && redirect.host_str() == Some("127.0.0.1")
            && redirect.port().is_some()
            && redirect.username().is_empty()
            && redirect.password().is_none()
            && redirect.path().starts_with('/')
            && redirect.path().len() <= 256
            && redirect.query().is_none()
            && redirect.fragment().is_none(),
        "browser {purpose} must be an exact loopback URI"
    );
    Ok(())
}

async fn discovery(State(state): State<Arc<BrowserState>>) -> impl IntoResponse {
    let origin = &state.origin;
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "issuer": origin,
            "authorization_endpoint": format!("{origin}/authorize"),
            "authorization_response_iss_parameter_supported": true,
            "token_endpoint": format!("{origin}/token"),
            "jwks_uri": format!("{origin}/jwks"),
            "end_session_endpoint": format!("{origin}/logout"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "revocation_endpoint": format!("{origin}/revoke"),
            "revocation_endpoint_auth_methods_supported": ["client_secret_post"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post"],
            "code_challenge_methods_supported": ["S256"],
        })),
    )
}

async fn jwks(State(state): State<Arc<BrowserState>>) -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(state.jwks.clone()),
    )
}

async fn authorize(
    State(state): State<Arc<BrowserState>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Some(query) = query else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(authorization) = parse_authorization(
        &query,
        &state.client.id,
        &state.client.redirect_uri,
        &state.audiences,
    ) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    if now >= state.expires.load(Ordering::Acquire) {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    }
    if !authorization.fresh {
        if let Some(session_id) = session_cookie(&headers, &state.cookie_name) {
            let person = match state.sessions.lock() {
                Ok(sessions) => sessions
                    .get(&session_id)
                    .filter(|session| session.expires > now)
                    .map(|session| session.person.clone()),
                Err(_) => {
                    return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
                }
            };
            if let Some(person) = person {
                if person_can_use(&state, &person, &authorization) {
                    return issue_code(&state, authorization, person, now, None);
                }
            }
        }
    }
    let choices = state.input.plan.people.iter()
        .filter(|(name, _)| person_can_use(&state, name, &authorization))
        .map(|(name, person)| format!("<label><input type=\"radio\" name=\"identity\" value=\"{}\" required> {}</label><br>", escape_html(name), escape_html(person.display_name.as_deref().unwrap_or(name))))
        .collect::<String>();
    if choices.is_empty() {
        return oauth_error(StatusCode::BAD_REQUEST, "access_denied");
    }
    let Ok(transaction) = random_id() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Ok(mut pending) = state.pending.lock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    pending.retain(|_, item| item.expires > now);
    if pending.len() >= MAXIMUM_PENDING {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    }
    pending.insert(
        transaction.clone(),
        Pending {
            authorization: authorization.clone(),
            expires: now + REQUEST_LIFETIME,
        },
    );
    drop(pending);
    let page = format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Choose a test person</title><h1>Choose a test person</h1><p>Synthetic development identities only.</p><form method=\"post\" action=\"/authorize\"><input type=\"hidden\" name=\"transaction\" value=\"{}\">{}<button type=\"submit\">Sign in</button></form></html>", escape_html(&transaction), choices);
    let callback_origin = authorization.redirect.origin().ascii_serialization();
    let content_security_policy = format!(
        "default-src 'none'; form-action 'self' {callback_origin}; base-uri 'none'; frame-ancestors 'none'"
    );
    (
        [
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (header::CONTENT_SECURITY_POLICY, content_security_policy),
            (header::REFERRER_POLICY, "no-referrer".to_owned()),
        ],
        Html(page),
    )
        .into_response()
}

async fn select_person(
    State(state): State<Arc<BrowserState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_form(&headers) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Ok(text) = std::str::from_utf8(&body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(form) = parse_form(text) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if form.len() != 2 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let (Some(transaction), Some(person)) = (form.get("transaction"), form.get("identity")) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let pending = match state.pending.lock() {
        Ok(mut pending) => pending.remove(transaction),
        Err(_) => return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    };
    let expires = state.expires.load(Ordering::Acquire);
    let Some(pending) = pending.filter(|pending| pending.expires > now && expires > now) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !person_can_use(&state, person, &pending.authorization) {
        return oauth_error(StatusCode::FORBIDDEN, "access_denied");
    }
    let Ok(session_id) = random_id() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Ok(mut sessions) = state.sessions.lock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    sessions.retain(|_, session| session.expires > now);
    if let Some(previous) = session_cookie(&headers, &state.cookie_name) {
        sessions.remove(&previous);
    }
    if sessions.len() >= MAXIMUM_PENDING {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    }
    sessions.insert(
        session_id.clone(),
        Session {
            person: person.clone(),
            expires,
        },
    );
    drop(sessions);
    issue_code(
        &state,
        pending.authorization,
        person.clone(),
        now,
        Some(&session_id),
    )
}

fn person_can_use(state: &BrowserState, alias: &str, authorization: &Authorization) -> bool {
    granted_scopes(state, alias, &authorization.resource, &authorization.scopes).is_some()
}

fn granted_scopes(
    state: &BrowserState,
    alias: &str,
    resource: &BrowserResource,
    requested: &[String],
) -> Option<Vec<String>> {
    let plan = &state.input.plan;
    let person = plan
        .people
        .get(alias)
        .filter(|_| {
            state
                .allowed_actors
                .as_ref()
                .is_none_or(|actors| actors.contains(alias))
        })
        .filter(|person| plan.browser_eligible(alias, person))?;
    let entry = resource.entry(&state.input)?;
    let grant = person.grant_for(entry);
    if matches!(resource, BrowserResource::Preview { .. }) && grant.is_none() {
        return Some(Vec::new());
    }
    let grant = grant?;
    let scopes: Vec<_> = requested
        .iter()
        .filter(|scope| grant.scopes.contains(scope))
        .cloned()
        .collect();
    if matches!(resource, BrowserResource::Preview { .. })
        || requested.is_empty()
        || !scopes.is_empty()
    {
        Some(scopes)
    } else {
        None
    }
}

fn issue_code(
    state: &BrowserState,
    authorization: Authorization,
    person: String,
    now: u64,
    session_id: Option<&str>,
) -> Response {
    let Ok(code) = random_id() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let mut redirect = authorization.redirect.clone();
    redirect
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &authorization.state)
        .append_pair("iss", &state.origin);
    let Ok(mut codes) = state.codes.lock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    codes.retain(|_, item| item.expires > now);
    if codes.len() >= MAXIMUM_PENDING {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    }
    codes.insert(
        code,
        Code {
            authorization,
            person,
            expires: now + REQUEST_LIFETIME,
        },
    );
    drop(codes);
    let mut response = (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, redirect.as_str()),
            (header::CACHE_CONTROL, "no-store"),
        ],
    )
        .into_response();
    if let Some(session_id) = session_id {
        if let Ok(cookie) = HeaderValue::from_str(&format!(
            "{}={session_id}; HttpOnly; SameSite=Lax; Path=/",
            state.cookie_name
        )) {
            response.headers_mut().insert(header::SET_COOKIE, cookie);
        }
    }
    response
}

fn read_token_form(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<BTreeMap<String, String>, (StatusCode, &'static str)> {
    let invalid = (StatusCode::BAD_REQUEST, "invalid_request");
    if !is_form(headers) {
        return Err(invalid);
    }
    let text = std::str::from_utf8(body).map_err(|_| invalid)?;
    parse_form(text).map_err(|_| invalid)
}

fn authenticate_browser_client(
    state: &BrowserState,
    form: &BTreeMap<String, String>,
) -> Result<(), (StatusCode, &'static str)> {
    if form.get("client_id") != Some(&state.client.id)
        || !form.get("client_secret").is_some_and(|secret| {
            constant_time_equal(secret.as_bytes(), state.client.secret.as_bytes())
        })
    {
        return Err((StatusCode::UNAUTHORIZED, "invalid_client"));
    }
    Ok(())
}

async fn token(
    State(state): State<Arc<BrowserState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = match read_token_form(&headers, &body) {
        Ok(form) => form,
        Err((status, code)) => return oauth_error(status, code),
    };
    let grant_type = form.get("grant_type").map(String::as_str);
    if grant_type == Some("client_credentials") && state.allowed_actors.is_some() {
        if !body.is_ascii() {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
        }
        return match tokio::time::timeout(
            Duration::from_secs(5),
            issue_session_service_token(
                &state.input,
                &state.issuer,
                &state.session_service_clients,
                &form,
                &state.expires,
            ),
        )
        .await
        {
            Ok(response) => response,
            Err(_) => oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
        };
    }
    if let Err((status, code)) = authenticate_browser_client(&state, &form) {
        return oauth_error(status, code);
    }
    match grant_type {
        Some("authorization_code") => exchange_code(&state, &form).await,
        Some("refresh_token") => refresh(&state, &form).await,
        _ => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    }
}

async fn exchange_code(state: &BrowserState, form: &BTreeMap<String, String>) -> Response {
    let Some(code) = form.get("code") else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let issued = match state.codes.lock() {
        Ok(mut codes) => codes.remove(code),
        Err(_) => return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    };
    let expires = state.expires.load(Ordering::Acquire);
    let Some(issued) = issued.filter(|issued| issued.expires > now && expires > now) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    if form.get("redirect_uri").map(String::as_str) != Some(issued.authorization.redirect.as_str())
        || !form
            .get("code_verifier")
            .is_some_and(|verifier| verify_pkce(verifier, &issued.authorization.challenge))
        || !form.get("resource").is_some_and(|resource| {
            state.audiences.get(resource) == Some(&issued.authorization.resource)
        })
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    }
    let Some(person) = state.input.plan.people.get(&issued.person) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    let resource = issued.authorization.resource.clone();
    let Some(scopes) = granted_scopes(
        state,
        &issued.person,
        &resource,
        &issued.authorization.scopes,
    ) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    };
    let Some(issuer) = state.issuer.upgrade() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let access = if let Some(key) = resource.preview_key() {
        issuer
            .sign_preview_browser_access(&state.input, &issued.person, key, &scopes, expires)
            .await
    } else {
        issuer
            .sign_browser_access(
                &state.input,
                &issued.person,
                resource.product(),
                &state.client.id,
                &scopes,
                expires,
            )
            .await
    };
    let identity = if resource.preview_key().is_some() {
        issuer
            .sign_preview_id_token(
                &state.origin,
                &state.client.id,
                &person.subject,
                &issued.authorization.nonce,
                &issued.person,
                expires,
            )
            .await
    } else {
        issuer
            .sign_id_token(
                &state.origin,
                &state.client.id,
                &person.subject,
                &issued.authorization.nonce,
                expires,
            )
            .await
    };
    let (Ok(access), Ok(identity)) = (access, identity) else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let grant = RefreshGrant {
        person: issued.person,
        resource,
        scopes,
    };
    let scopes = format_scope(&grant.scopes);
    let refresh_token = match store_refresh(state, None, grant) {
        Ok(token) => token,
        Err(StoreRefreshError::InvalidGrant) => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant")
        }
        Err(StoreRefreshError::Unavailable) => {
            return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
    };
    token_response(
        &access,
        &refresh_token,
        expires,
        now,
        scopes,
        Some(&identity),
    )
}

async fn refresh(state: &BrowserState, form: &BTreeMap<String, String>) -> Response {
    let invalid_request = || oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    let invalid_grant = || oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    let unavailable = || oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    if form.keys().any(|key| {
        !matches!(
            key.as_str(),
            "client_id" | "client_secret" | "grant_type" | "refresh_token" | "resource" | "scope"
        )
    }) {
        return invalid_request();
    }
    let Some(token) = form.get("refresh_token").filter(|token| !token.is_empty()) else {
        return invalid_request();
    };
    let Ok(now) = clock() else {
        return unavailable();
    };
    let expires = state.expires.load(Ordering::Acquire);
    if expires <= now {
        return invalid_grant();
    }
    let digest = Sha256::digest(token.as_bytes()).into();
    let grant = match state.refresh.lock() {
        Ok(tokens) => tokens.get(&digest).cloned(),
        Err(_) => return unavailable(),
    };
    let Some(grant) = grant else {
        return invalid_grant();
    };
    if form.get("resource").is_some_and(|requested| {
        grant
            .resource
            .entry(&state.input)
            .is_none_or(|entry| requested != &entry.audience)
    }) {
        return invalid_grant();
    }
    let Some(mut scopes) = granted_scopes(state, &grant.person, &grant.resource, &grant.scopes)
    else {
        return invalid_grant();
    };
    if let Some(requested) = form.get("scope") {
        let requested: BTreeSet<_> = requested.split(' ').collect();
        if requested
            .iter()
            .any(|scope| *scope != "openid" && !scopes.iter().any(|granted| granted == scope))
        {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope");
        }
        scopes.retain(|scope| requested.contains(scope.as_str()));
    }
    let Some(issuer) = state.issuer.upgrade() else {
        return unavailable();
    };
    let access = if let Some(key) = grant.resource.preview_key() {
        issuer
            .sign_preview_browser_access(&state.input, &grant.person, key, &scopes, expires)
            .await
    } else {
        issuer
            .sign_browser_access(
                &state.input,
                &grant.person,
                grant.resource.product(),
                &state.client.id,
                &scopes,
                expires,
            )
            .await
    };
    let Ok(access) = access else {
        return unavailable();
    };
    let refresh_token = match store_refresh(state, Some(digest), grant) {
        Ok(token) => token,
        Err(StoreRefreshError::InvalidGrant) => return invalid_grant(),
        Err(StoreRefreshError::Unavailable) => return unavailable(),
    };
    token_response(
        &access,
        &refresh_token,
        expires,
        now,
        format_scope(&scopes),
        None,
    )
}

enum StoreRefreshError {
    InvalidGrant,
    Unavailable,
}

fn store_refresh(
    state: &BrowserState,
    previous: Option<RefreshDigest>,
    grant: RefreshGrant,
) -> Result<Zeroizing<String>, StoreRefreshError> {
    let token = Zeroizing::new(random_id().map_err(|_| StoreRefreshError::Unavailable)?);
    let digest = Sha256::digest(token.as_bytes()).into();
    let mut tokens = state
        .refresh
        .lock()
        .map_err(|_| StoreRefreshError::Unavailable)?;
    let now = clock().map_err(|_| StoreRefreshError::Unavailable)?;
    if state.expires.load(Ordering::Acquire) <= now {
        return Err(StoreRefreshError::InvalidGrant);
    }
    tokens.insert(digest, previous, grant)?;
    Ok(token)
}

async fn revoke(
    State(state): State<Arc<BrowserState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = match read_token_form(&headers, &body) {
        Ok(form) => form,
        Err((status, code)) => return oauth_error(status, code),
    };
    if let Err((status, code)) = authenticate_browser_client(&state, &form) {
        return oauth_error(status, code);
    }
    let Some(token) = form.get("token").filter(|token| !token.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if form.keys().any(|key| {
        !matches!(
            key.as_str(),
            "client_id" | "client_secret" | "token" | "token_type_hint"
        )
    }) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Ok(mut tokens) = state.refresh.lock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let digest: RefreshDigest = Sha256::digest(token.as_bytes()).into();
    tokens.remove(&digest);
    (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")]).into_response()
}

fn format_scope(scopes: &[String]) -> String {
    format!("openid {}", scopes.join(" ")).trim().to_owned()
}

fn token_response(
    access: &str,
    refresh: &str,
    expires: u64,
    now: u64,
    scope: String,
    identity: Option<&str>,
) -> Response {
    let mut response = json!({
        "access_token": access, "refresh_token": refresh, "token_type": "Bearer",
        "expires_in": BROWSER_TOKEN_LIFETIME_SECONDS.min(expires.saturating_sub(now)),
        "scope": scope,
    });
    if let Some(identity) = identity {
        response["id_token"] = json!(identity);
    }
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(response),
    )
        .into_response()
}

async fn logout(
    State(state): State<Arc<BrowserState>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let Ok(values) = parse_form(query.as_deref().unwrap_or_default()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(return_uri) = values
        .get("post_logout_redirect_uri")
        .filter(|uri| state.client.post_logout_redirect_uris.contains(uri))
    else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let state_value = values.get("state");
    if values.len() != 2 + usize::from(state_value.is_some())
        || values.get("client_id") != Some(&state.client.id)
        || state_value.is_some_and(|value| {
            !(1..=512).contains(&value.len()) || value.chars().any(char::is_control)
        })
    {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let Ok(mut return_to) = Url::parse(return_uri) else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    if let Some(value) = state_value {
        return_to.query_pairs_mut().append_pair("state", value);
    }
    if let Some(session_id) = session_cookie(&headers, &state.cookie_name) {
        let Ok(mut sessions) = state.sessions.lock() else {
            return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
        };
        sessions.remove(&session_id);
    }
    let mut response = (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, return_to.to_string()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    )
        .into_response();
    if let Ok(cookie) = HeaderValue::from_str(&format!(
        "{}=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/",
        state.cookie_name
    )) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    response
}

fn oauth_error(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"error": code})),
    )
        .into_response()
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            let mut parts = value.split(';').map(str::trim);
            parts.next().is_some_and(|type_| {
                type_.eq_ignore_ascii_case("application/x-www-form-urlencoded")
            }) && parts
                .next()
                .is_none_or(|parameter| parameter.eq_ignore_ascii_case("charset=utf-8"))
                && parts.next().is_none()
        })
}

fn cookie_name(run_id: &str) -> String {
    format!("rstack_dev_session_{run_id}")
}

fn session_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        for pair in value.to_str().ok()?.split(';') {
            let Some((cookie_name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if cookie_name != name {
                continue;
            }
            if found.is_some()
                || value.len() != 43
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                return None;
            }
            found = Some(value.to_owned());
        }
    }
    found
}

fn random_id() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).context("cannot create development authorization state")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    let mut difference = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()).min(4096) {
        difference |= usize::from(
            left.get(index).copied().unwrap_or(0) ^ right.get(index).copied().unwrap_or(0),
        );
    }
    difference == 0
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[derive(Clone)]
struct Authorization {
    redirect: Url,
    resource: BrowserResource,
    scopes: Vec<String>,
    state: String,
    nonce: String,
    challenge: String,
    fresh: bool,
}

fn parse_form(raw: &str) -> Result<BTreeMap<String, String>> {
    ensure!(raw.len() <= FORM_LIMIT, "authorization form is too large");
    let mut values = BTreeMap::new();
    for (key, value) in form_urlencoded::parse(raw.as_bytes()) {
        ensure!(
            !key.is_empty() && !values.contains_key(key.as_ref()),
            "duplicate or empty authorization parameter"
        );
        values.insert(key.into_owned(), value.into_owned());
    }
    Ok(values)
}

fn parse_authorization(
    query: &str,
    client_id: &str,
    redirect_uri: &str,
    audiences: &BTreeMap<String, BrowserResource>,
) -> Result<Authorization> {
    let values = parse_form(query)?;
    let required = |key: &str| -> Result<&str> {
        values
            .get(key)
            .map(String::as_str)
            .context("missing authorization parameter")
    };
    ensure!(required("client_id")? == client_id, "unregistered client");
    ensure!(
        required("redirect_uri")? == redirect_uri,
        "unregistered redirect URI"
    );
    ensure!(
        required("response_type")? == "code",
        "unsupported response type"
    );
    ensure!(
        required("code_challenge_method")? == "S256",
        "PKCE S256 is required"
    );
    let challenge = required("code_challenge")?;
    ensure!(
        challenge.len() == 43
            && challenge
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "invalid PKCE challenge"
    );
    let state = required("state")?;
    let nonce = required("nonce")?;
    ensure!(
        (1..=512).contains(&state.len()) && (1..=512).contains(&nonce.len()),
        "invalid state or nonce"
    );
    let resource = required("resource")?;
    let resource = audiences.get(resource).context("unknown resource")?.clone();
    let scopes: Vec<_> = required("scope")?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    ensure!(
        (1..=32).contains(&scopes.len()) && scopes.iter().any(|scope| scope == "openid"),
        "openid scope is required"
    );
    ensure!(
        scopes
            .iter()
            .all(|scope| !scope.chars().any(char::is_whitespace) && scope.len() <= 256),
        "invalid scope"
    );
    ensure!(
        scopes.iter().collect::<BTreeSet<_>>().len() == scopes.len(),
        "duplicate scope"
    );
    if let Some(claims) = values.get("claims") {
        let parsed: serde_json::Value =
            serde_json::from_str(claims).context("invalid claims parameter")?;
        ensure!(parsed.is_object(), "claims parameter must be an object");
    }
    let prompt = values.get("prompt").map(String::as_str);
    ensure!(
        prompt.is_none_or(|value| value == "login"),
        "unsupported prompt"
    );
    for key in values.keys() {
        ensure!(
            matches!(
                key.as_str(),
                "client_id"
                    | "redirect_uri"
                    | "response_type"
                    | "code_challenge"
                    | "code_challenge_method"
                    | "state"
                    | "nonce"
                    | "scope"
                    | "resource"
                    | "claims"
                    | "prompt"
            ),
            "unsupported authorization parameter"
        );
    }
    Ok(Authorization {
        redirect: Url::parse(redirect_uri)?,
        resource,
        scopes: scopes
            .into_iter()
            .filter(|scope| scope != "openid" && scope != "profile")
            .collect(),
        state: state.to_owned(),
        nonce: nonce.to_owned(),
        challenge: challenge.to_owned(),
        fresh: prompt == Some("login"),
    })
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn verify_pkce(verifier: &str, challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len())
        || !verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let actual = pkce_challenge(verifier);
    actual.len() == challenge.len()
        && actual
            .bytes()
            .zip(challenge.bytes())
            .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

#[cfg(test)]
#[path = "browser_session_test.rs"]
mod session_test;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    fn preview_subject_plan() -> super::super::plan::Plan {
        serde_json::from_value(json!({
            "issuer": "run",
            "products": [{"product": "breg", "project": ".", "audience": "registry-service"}],
            "people": {
                "reader": {"subject": "shared-subject", "client": "reader-client",
                    "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                        "claims": {"registry_actor_kind": "human"}}}},
                "writer": {"subject": "shared-subject", "client": "writer-client",
                    "grants": {"breg": {"profile": "editor", "scopes": ["registry.read", "registry.write"],
                        "claims": {"registry_actor_kind": "human"}}}},
                "machine": {"subject": "shared-subject", "client": "machine-client",
                    "client_credentials": true,
                    "grants": {"breg": {"profile": "service", "scopes": ["registry.read"],
                        "claims": {"registry_actor_kind": "service"}}}}
            },
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap()
    }

    #[test]
    fn preview_subject_check_rejects_different_route_actors_with_one_subject() {
        let plan = preview_subject_plan();
        let preview: super::super::preview::Preview = serde_json::from_value(json!({
            "page": "index.html",
            "actors": {
                "reader": {"breg": {"get": ["/records"]}},
                "writer": {"breg": {"post": ["/records"]}}
            }
        }))
        .unwrap();

        let error = check_preview_subjects(&plan, preview.browser_actors(&plan)).unwrap_err();

        assert_eq!(
            error.to_string(),
            "dev.yaml /people/writer/subject: Browser preview aliases reader and writer use the same subject. Next: Give each browser-eligible preview actor a distinct subject."
        );
    }

    #[test]
    fn preview_subject_check_ignores_machine_only_aliases() {
        let plan = preview_subject_plan();

        check_preview_subjects(&plan, ["reader", "machine"]).unwrap();
    }

    #[test]
    fn authorization_rejects_foreign_redirect_and_weak_pkce() {
        let valid = "client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256&state=state-1&nonce=nonce-1&scope=openid%20registry.read&resource=registry-service";
        let audiences = [(
            "registry-service".to_owned(),
            BrowserResource::Application(super::super::plan::Product::Breg),
        )]
        .into_iter()
        .collect();
        assert!(
            parse_authorization(valid, "app", "http://127.0.0.1:4000/callback", &audiences).is_ok()
        );
        assert!(parse_authorization(
            &valid.replace("4000", "4001"),
            "app",
            "http://127.0.0.1:4000/callback",
            &audiences
        )
        .is_err());
        assert!(parse_authorization(
            &valid.replace("S256", "plain"),
            "app",
            "http://127.0.0.1:4000/callback",
            &audiences
        )
        .is_err());
        assert!(parse_authorization(
            &format!("{valid}&state=duplicate"),
            "app",
            "http://127.0.0.1:4000/callback",
            &audiences
        )
        .is_err());
    }

    #[test]
    fn browser_sign_in_runs_unchanged_when_breg_is_the_person_audience_member() {
        let scratch = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef", "project": "/project",
            "ttl_seconds": 1800,
            "plan": {"issuer": origin,
                "personAudience": "urn:test:people",
                "products": [
                    {"product": "breg", "project": ".", "audience": "urn:test:people"},
                    {"product": "casework", "project": ".", "audience": "casework-service"}
                ],
                "people": {"person": {"subject": "subject-1", "client": "cli-client",
                    "displayName": "Test Person",
                    "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                        "claims": {"registry_actor_kind": "human", "role": "viewer"}}}}},
                "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_authority": {"principal": "registry_principal", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
            "casework_principals": {"viewer": "sub"}, "binaries": {}
        }))
        .unwrap();
        let mut input = input;
        for alias in ["marked", "bound"] {
            let machine = serde_json::from_value(json!({
                "subject": alias, "client": format!("{alias}-client"),
                "client_credentials": alias == "marked",
                "grants": {"breg": {"profile": "lookup", "scopes": ["registry.read"],
                    "claims": {"registry_actor_kind": "service"}}}
            }))
            .unwrap();
            input.plan.people.insert(alias.to_owned(), machine);
        }
        input.plan.bindings = serde_json::from_value(json!({"caseworkContextProvider": {
            "id": "local-context", "identity": "bound", "action": "review-action"
        }}))
        .unwrap();
        let issuer = Arc::new(Issuer::create(scratch.path()).unwrap());
        let server = BrowserServer::start(
            listener,
            Arc::new(input),
            issuer,
            BrowserClient {
                id: "app".to_owned(),
                secret: Zeroizing::new("a-secret-longer-than-thirty-two-bytes".to_owned()),
                redirect_uri: "http://127.0.0.1:4000/callback".to_owned(),
                post_logout_redirect_uris: vec!["http://127.0.0.1:4000".to_owned()],
            },
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let http = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
            server.activate(clock().unwrap() + 1800);
            let verifier = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
            let auth_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-1&nonce=nonce-1&scope=openid%20registry.read&resource=urn%3Atest%3Apeople", server.origin, pkce_challenge(verifier));
            for machine in ["marked", "bound"] {
                let page = http.get(&auth_url).send().await.unwrap();
                assert_eq!(page.status(), StatusCode::OK);
                let page = page.text().await.unwrap();
                assert!(!page.contains(&format!("value=\"{machine}\"")));
                let transaction = page.split("name=\"transaction\" value=\"").nth(1).unwrap().split('"').next().unwrap();
                let refused = http.post(format!("{}/authorize", server.origin))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(format!("transaction={transaction}&identity={machine}"))
                    .send().await.unwrap();
                assert_eq!(refused.status(), StatusCode::FORBIDDEN);
                assert_eq!(refused.json::<Value>().await.unwrap()["error"], "access_denied");
            }
            let page = http.get(auth_url).send().await.unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            let page = page.text().await.unwrap();
            let transaction = page.split("name=\"transaction\" value=\"").nth(1).unwrap().split('"').next().unwrap();
            let selected = http.post(format!("{}/authorize", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("transaction={transaction}&identity=person"))
                .send().await.unwrap();
            assert_eq!(selected.status(), StatusCode::SEE_OTHER);
            let callback = Url::parse(selected.headers().get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
            let code = callback.query_pairs().find(|(name, _)| name == "code").unwrap().1.to_string();
            let exchanged = http.post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("grant_type=authorization_code&client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource=urn%3Atest%3Apeople"))
                .send().await.unwrap();
            assert_eq!(exchanged.status(), StatusCode::OK);
            let tokens: Value = exchanged.json().await.unwrap();
            let encoded = tokens["access_token"].as_str().unwrap().split('.').nth(1).unwrap();
            let access: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
            assert_eq!(access["aud"], "urn:test:people");
            assert_eq!(access["sub"], "subject-1");
            assert!(tokens["id_token"].as_str().is_some());
            assert!(tokens["refresh_token"].as_str().is_some());
            assert!(tokens["expires_in"].as_u64().is_some_and(|seconds| (1795..=1800).contains(&seconds)));
        });
    }

    #[test]
    fn preview_browser_only_offers_explicit_eligible_actors() {
        let scratch = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef", "project": "/project",
            "ttl_seconds": 1800,
            "plan": {"issuer": origin,
                "products": [{"id": "businesses", "product": "breg", "project": ".",
                    "audience": "registry-service"}],
                "people": {
                    "allowed": {"subject": "subject-1", "client": "allowed-client",
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                            "claims": {"registry_actor_kind": "human"}}}},
                    "excluded": {"subject": "subject-2", "client": "excluded-client",
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                            "claims": {"registry_actor_kind": "human"}}}},
                    "machine": {"subject": "subject-3", "client": "machine-client",
                        "client_credentials": true,
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                            "claims": {"registry_actor_kind": "service"}}}}
                }, "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_projects": {"businesses": {"principal": "sub", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []}},
            "casework_principals": {}, "binaries": {}
        }))
        .unwrap();
        input.breg_authority = None;
        let project = registry_platform_yaml::LocalId::new("businesses").unwrap();
        for person in input.plan.people.values_mut() {
            let grant = person.grants.remove(&Product::Breg).unwrap();
            person.project_grants.insert(project.clone(), grant);
        }
        let issuer = Arc::new(Issuer::create(scratch.path()).unwrap());
        let server = BrowserServer::start_preview(
            listener,
            Arc::new(input),
            issuer,
            BrowserClient {
                id: "app".to_owned(),
                secret: Zeroizing::new("a-secret-longer-than-thirty-two-bytes".to_owned()),
                redirect_uri: "http://127.0.0.1:4000/callback".to_owned(),
                post_logout_redirect_uris: vec!["http://127.0.0.1:4000".to_owned()],
            },
            BTreeSet::from(["allowed".to_owned(), "machine".to_owned()]),
            BTreeSet::from(["businesses".to_owned()]),
            Vec::new(),
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            server.activate(clock().unwrap() + 1800);
            let http = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let verifier = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
            let auth_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-1&nonce=nonce-1&scope=openid%20registry.read&resource=registry-service", server.origin, pkce_challenge(verifier));
            for refused_actor in ["excluded", "machine"] {
                let page = http.get(&auth_url).send().await.unwrap();
                assert_eq!(page.status(), StatusCode::OK);
                let page = page.text().await.unwrap();
                assert!(page.contains("value=\"allowed\""));
                assert!(!page.contains(&format!("value=\"{refused_actor}\"")));
                let transaction = page
                    .split("name=\"transaction\" value=\"")
                    .nth(1)
                    .unwrap()
                    .split('"')
                    .next()
                    .unwrap();
                let refused = http
                    .post(format!("{}/authorize", server.origin))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(format!("transaction={transaction}&identity={refused_actor}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(refused.status(), StatusCode::FORBIDDEN);
                assert_eq!(refused.json::<Value>().await.unwrap()["error"], "access_denied");
            }
        });
    }

    #[test]
    fn preview_browser_uses_exact_products_and_keeps_no_grant_sign_in() {
        use crate::preview::{Build, BuildPlan, FunctionServiceProducts};
        use registry_platform_yaml::LocalId;

        let scratch = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let mut input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef", "project": "/project",
            "ttl_seconds": 1800,
            "plan": {"issuer": origin,
                "products": [
                    {"id": "businesses", "product": "breg", "project": ".",
                        "audience": "registry-service"},
                    {"id": "permit-flow", "product": "coordinator", "project": "coordinator",
                        "audience": "coordinator-service"}
                ],
                "people": {
                    "breg-only": {"subject": "subject-1", "client": "breg-authored-client",
                        "displayName": "BReg Person",
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                            "claims": {"registry_actor_kind": "human", "office": "central"}}}},
                    "coordinator": {"subject": "subject-2", "client": "coordinator-authored-client",
                        "displayName": "Coordinator Person",
                        "grants": {"coordinator": {"profile": "producer", "scopes": ["coordinator.run"],
                            "claims": {"registry_actor_kind": "human", "workflow_role": "producer"}}}},
                    "excluded": {"subject": "subject-3", "client": "excluded-client",
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"]}}},
                    "machine": {"subject": "subject-4", "client": "machine-client",
                        "client_credentials": true,
                        "grants": {"coordinator": {"profile": "producer", "scopes": ["coordinator.run"]}}}
                }, "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_projects": {"businesses": {"principal": "sub", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []}},
            "casework_principals": {}, "binaries": {}
        }))
        .unwrap();
        input.breg_authority = None;
        for (alias, product, key) in [
            ("breg-only", Product::Breg, "businesses"),
            ("coordinator", Product::Coordinator, "permit-flow"),
            ("excluded", Product::Breg, "businesses"),
            ("machine", Product::Coordinator, "permit-flow"),
        ] {
            let grant = input
                .plan
                .people
                .get_mut(alias)
                .unwrap()
                .grants
                .remove(&product)
                .unwrap();
            input
                .plan
                .people
                .get_mut(alias)
                .unwrap()
                .project_grants
                .insert(registry_platform_yaml::LocalId::new(key).unwrap(), grant);
        }
        let role = LocalId::new("service-role").unwrap();
        input.plan.function_identities.insert(
            role.to_string(),
            serde_json::from_value(json!({
                "subject": "service", "client": "function-service", "grants": {},
                "project_grants": {
                    "businesses": {"profile": "function-role", "scopes": [],
                        "claims": {"registry_actor_kind": "service"}}
                }
            }))
            .unwrap(),
        );
        let preview = BuildPlan::serving(&["claim"], &[]);
        let authority = FunctionServiceProducts {
            role,
            products: vec![preview.product.id.clone()],
        };
        input.preview = Some(Build {
            helper: Default::default(),
            plan: preview,
        });
        let (registrations, _) = crate::bindings::prepare_session_service_clients(
            scratch.path(),
            &input,
            [&authority].into_iter(),
        )
        .unwrap();
        let server = BrowserServer::start_preview(
            listener,
            Arc::new(input),
            Arc::new(Issuer::create(scratch.path()).unwrap()),
            BrowserClient {
                id: "app".to_owned(),
                secret: Zeroizing::new("a-secret-longer-than-thirty-two-bytes".to_owned()),
                redirect_uri: "http://127.0.0.1:4000/callback".to_owned(),
                post_logout_redirect_uris: vec!["http://127.0.0.1:4000".to_owned()],
            },
            BTreeSet::from([
                "breg-only".to_owned(),
                "coordinator".to_owned(),
                "machine".to_owned(),
            ]),
            BTreeSet::from(["businesses".to_owned(), "permit-flow".to_owned()]),
            registrations,
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            server.activate(clock().unwrap() + 1800);
            let http = reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let verifier = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
            let authorize = |state: &str, resource: &str, scope: &str, prompt: bool| format!(
                "{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state={state}&nonce=nonce-{state}&scope=openid%20{scope}&resource={resource}{}",
                server.origin,
                pkce_challenge(verifier),
                if prompt { "&prompt=login" } else { "" },
            );
            let code_from = |response: &reqwest::Response| {
                Url::parse(response.headers()[header::LOCATION].to_str().unwrap())
                    .unwrap()
                    .query_pairs()
                    .find(|(name, _)| name == "code")
                    .unwrap()
                    .1
                    .into_owned()
            };
            let exchange = |code: &str, resource: &str| format!(
                "grant_type=authorization_code&client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource={resource}"
            );
            let claims = |token: &str| {
                let encoded = token.split('.').nth(1).unwrap();
                serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap()
            };

            let page = http
                .get(authorize("breg", "registry-service", "registry.read", true))
                .send()
                .await
                .unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            let page = page.text().await.unwrap();
            assert!(page.contains("BReg Person"));
            assert!(page.contains("Coordinator Person"));
            assert!(!page.contains("value=\"excluded\""));
            assert!(!page.contains("value=\"machine\""));
            let transaction = page
                .split("name=\"transaction\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            let selected = http
                .post(format!("{}/authorize", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("transaction={transaction}&identity=breg-only"))
                .send()
                .await
                .unwrap();
            assert_eq!(selected.status(), StatusCode::SEE_OTHER);
            let cookie = selected.headers()[header::SET_COOKIE]
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            let breg: Value = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(exchange(&code_from(&selected), "registry-service"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let breg_access = claims(breg["access_token"].as_str().unwrap());
            assert_eq!(breg["scope"], "openid registry.read");
            assert_eq!(breg_access["client_id"], "breg-authored-client");
            assert_eq!(breg_access["office"], "central");
            assert_eq!(breg_access["rstack_dev_actor"], "breg-only");

            let sso = http
                .get(authorize("coordinator", "coordinator-service", "coordinator.run", false))
                .header(header::COOKIE, &cookie)
                .send()
                .await
                .unwrap();
            assert_eq!(sso.status(), StatusCode::SEE_OTHER, "the existing person session skips the picker");
            let empty: Value = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(exchange(&code_from(&sso), "coordinator-service"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(empty["scope"], "openid");
            let empty_access = claims(empty["access_token"].as_str().unwrap());
            assert_eq!(empty_access["aud"], "coordinator-service");
            assert_eq!(
                empty_access["client_id"],
                "rstack-preview-identity:0123456789abcdef0123456789abcdef"
            );
            assert_eq!(empty_access["sub"], "subject-1");
            assert_eq!(empty_access["rstack_dev_actor"], "breg-only");
            assert_eq!(empty_access["scope"], "");
            assert!(empty_access.get("office").is_none());
            assert!(empty_access.get("registry_actor_kind").is_none());

            let refreshed: Value = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!(
                    "client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&grant_type=refresh_token&refresh_token={}&resource=coordinator-service",
                    empty["refresh_token"].as_str().unwrap(),
                ))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(refreshed["scope"], "openid");
            let refreshed_access = claims(refreshed["access_token"].as_str().unwrap());
            assert_eq!(refreshed_access["client_id"], empty_access["client_id"]);
            assert_eq!(refreshed_access["scope"], "");
            assert_eq!(refreshed_access["rstack_dev_actor"], "breg-only");
            let rotated = refreshed["refresh_token"].as_str().unwrap();
            let initial = empty["refresh_token"].as_str().unwrap();
            assert_ne!(rotated, initial);
            let replayed = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!(
                    "client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&grant_type=refresh_token&refresh_token={initial}&resource=coordinator-service"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(replayed.status(), StatusCode::BAD_REQUEST);
            assert_eq!(replayed.json::<Value>().await.unwrap()["error"], "invalid_grant");

            let picker = http
                .get(authorize("fresh", "coordinator-service", "coordinator.run", true))
                .header(header::COOKIE, &cookie)
                .send()
                .await
                .unwrap();
            assert_eq!(picker.status(), StatusCode::OK);
            let picker = picker.text().await.unwrap();
            assert!(picker.contains("BReg Person"));
            assert!(picker.contains("Coordinator Person"));
            let transaction = picker
                .split("name=\"transaction\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            let selected = http
                .post(format!("{}/authorize", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("transaction={transaction}&identity=coordinator"))
                .send()
                .await
                .unwrap();
            let coordinator: Value = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(exchange(&code_from(&selected), "coordinator-service"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let coordinator_access = claims(coordinator["access_token"].as_str().unwrap());
            assert_eq!(coordinator["scope"], "openid coordinator.run");
            assert_eq!(coordinator_access["client_id"], "coordinator-authored-client");
            assert_eq!(coordinator_access["workflow_role"], "producer");
            assert_eq!(coordinator_access["rstack_dev_actor"], "coordinator");
        });
    }

    #[test]
    fn start_refuses_one_audience_shared_by_two_products() {
        let scratch = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef", "project": "/project",
            "ttl_seconds": 1800,
            "plan": {"issuer": origin,
                "products": [
                    {"product": "breg", "project": ".", "audience": "urn:test:people"},
                    {"product": "casework", "project": ".", "audience": "urn:test:people"}
                ],
                "people": {"person": {"subject": "subject-1", "client": "cli-client",
                    "grants": {"breg": {"profile": "viewer", "scopes": []}}}},
                "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_authority": {"principal": "registry_principal", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
            "casework_principals": {"viewer": "sub"}, "binaries": {}
        }))
        .unwrap();
        let error = BrowserServer::start(
            listener,
            Arc::new(input),
            Arc::new(Issuer::create(scratch.path()).unwrap()),
            BrowserClient {
                id: "app".to_owned(),
                secret: Zeroizing::new("a-secret-longer-than-thirty-two-bytes".to_owned()),
                redirect_uri: "http://127.0.0.1:4000/callback".to_owned(),
                post_logout_redirect_uris: vec!["http://127.0.0.1:4000".to_owned()],
            },
        )
        .err()
        .expect("a shared audience is refused")
        .to_string();
        assert_eq!(error, "one audience maps to two products");
    }

    #[test]
    fn pkce_verifier_must_match_the_challenge() {
        let verifier = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
        let challenge = pkce_challenge(verifier);
        assert!(verify_pkce(verifier, &challenge));
        assert!(!verify_pkce(
            "different-verifier-with-valid-length-01234567890123456789",
            &challenge
        ));
    }

    #[test]
    fn form_content_type_allows_utf8_charset_only() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=UTF-8"),
        );
        assert!(is_form(&headers));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        assert!(!is_form(&headers));
    }

    #[test]
    fn concurrent_runs_have_distinct_browser_cookie_names() {
        assert_ne!(
            cookie_name("0123456789abcdef0123456789abcdef"),
            cookie_name("fedcba9876543210fedcba9876543210")
        );
    }

    #[test]
    fn browser_callback_registration_preserves_exact_logout_returns() {
        let scratch = tempfile::tempdir().unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let app_origin = "http://127.0.0.1:4000";
        let signed_out = "http://127.0.0.1:4000/session/signed-out";
        let run_id = "0123456789abcdef0123456789abcdef";
        for callback_path in ["/callback", "/session/callback/other", "/session/callback"] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let issuer_origin = format!("http://{}", listener.local_addr().unwrap());
            let input: RunInput = serde_json::from_value(json!({
                "run_id": run_id, "project": "/project", "ttl_seconds": 1800,
                "plan": {"issuer": issuer_origin, "products": [], "people": {},
                    "journeyFile": "dev-journeys.yaml"},
                "schema_people": [], "casework_principals": {}, "binaries": {}
            }))
            .unwrap();
            let client = BrowserClient::for_callback(
                "app".to_owned(),
                Zeroizing::new("a-secret-longer-than-thirty-two-bytes".to_owned()),
                app_origin,
                callback_path,
            );
            assert_eq!(client.redirect_uri, format!("{app_origin}{callback_path}"));
            let server = BrowserServer::start(
                listener,
                Arc::new(input),
                Arc::new(Issuer::create(scratch.path()).unwrap()),
                client,
            )
            .unwrap();
            runtime.block_on(async {
                let http = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap();
                let logout = |return_uri: &str| {
                    http.get(format!("{}/logout", server.origin))
                        .query(&[
                            ("client_id", "app"),
                            ("post_logout_redirect_uri", return_uri),
                        ])
                        .send()
                };
                let bare_origin = logout(app_origin).await.unwrap();
                assert_eq!(
                    bare_origin.status(),
                    StatusCode::SEE_OTHER,
                    "bare origin for {callback_path}"
                );
                assert_eq!(
                    bare_origin.headers()[header::LOCATION],
                    format!("{app_origin}/")
                );
                let landing = logout(signed_out).await.unwrap();
                if callback_path == "/session/callback" {
                    assert_eq!(landing.status(), StatusCode::SEE_OTHER);
                    assert_eq!(landing.headers()[header::LOCATION], signed_out);
                } else {
                    assert_eq!(landing.status(), StatusCode::BAD_REQUEST);
                    assert!(!landing.headers().contains_key(header::SET_COOKIE));
                }
                let cookie = format!(
                    "{}=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/",
                    cookie_name(run_id)
                );
                for response in [&bare_origin, &landing] {
                    if response.status() == StatusCode::SEE_OTHER {
                        assert_eq!(response.headers()[header::SET_COOKIE], cookie);
                        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                    }
                }
                for unrelated in ["http://127.0.0.1:4000/session/other", "http://evil.invalid"] {
                    let refused = logout(unrelated).await.unwrap();
                    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
                    assert!(!refused.headers().contains_key(header::SET_COOKIE));
                    assert_eq!(
                        refused.json::<Value>().await.unwrap()["error"],
                        "invalid_request"
                    );
                }
            });
        }
    }

    #[test]
    fn browser_client_registration_checks_callback_and_logout_urls() {
        let mut client = BrowserClient {
            id: "app".to_owned(),
            secret: Zeroizing::new("a-secret-longer-than-thirty-two-bytes".to_owned()),
            redirect_uri: "http://127.0.0.1:4000/callback".to_owned(),
            post_logout_redirect_uris: vec!["http://127.0.0.1:4000/session/signed-out".to_owned()],
        };
        assert!(validate_client(&client).is_ok());
        for refused in [
            "http://name@127.0.0.1:4000/return",
            "http://127.0.0.1:4000/return#fragment",
            "http://example.invalid:4000/return",
        ] {
            client.post_logout_redirect_uris[0] = refused.to_owned();
            assert!(validate_client(&client).is_err(), "{refused}");
        }
        client.post_logout_redirect_uris[0] = "http://127.0.0.1:4000/session/signed-out".to_owned();
        client.id.clear();
        assert!(validate_client(&client).is_err());
        client.id = "app".to_owned();
        client.redirect_uri = "http://name@127.0.0.1:4000/callback".to_owned();
        assert!(validate_client(&client).is_err());
    }

    #[test]
    fn browser_code_exchange_is_one_use_and_binds_the_selected_person() {
        let scratch = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef", "project": "/project",
            "ttl_seconds": 1800,
            "plan": {"issuer": origin,
                "products": [
                    {"product": "breg", "project": ".", "audience": "registry-service"},
                    {"product": "casework", "project": ".", "audience": "casework-service"}
                ],
                "people": {"person": {"subject": "subject-1", "client": "cli-client",
                    "displayName": "Test <Person>",
                    "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                        "claims": {"registry_actor_kind": "human", "role": "viewer"}},
                        "casework": {"profile": "viewer", "scopes": ["casework.read"],
                        "claims": {"registry_actor_kind": "human", "role": "viewer"}}}},
                    "other": {"subject": "subject-2", "client": "cli-client",
                    "displayName": "Other Person",
                    "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                        "claims": {"registry_actor_kind": "human", "role": "viewer"}}}}},
                "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_authority": {"principal": "registry_principal", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
            "casework_principals": {"viewer": "sub"}, "binaries": {}
        }))
        .unwrap();
        let issuer = Arc::new(Issuer::create(scratch.path()).unwrap());
        let server = BrowserServer::start(
            listener,
            Arc::new(input),
            issuer,
            BrowserClient {
                id: "app".to_owned(),
                secret: Zeroizing::new("a-secret-longer-than-thirty-two-bytes".to_owned()),
                redirect_uri: "http://127.0.0.1:4000/callback".to_owned(),
                post_logout_redirect_uris: vec![
                    "http://127.0.0.1:4000".to_owned(),
                    "http://127.0.0.1:4000/session/signed-out".to_owned(),
                ],
            },
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let http = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
            let metadata: Value = http.get(format!("{}/.well-known/openid-configuration", server.origin))
                .send().await.unwrap().json().await.unwrap();
            assert!(server.alive());
            assert_eq!(metadata["issuer"], server.origin);
            let public_keys: Value = http.get(format!("{}/jwks", server.origin))
                .send().await.unwrap().json().await.unwrap();
            assert!(public_keys["keys"][0].get("d").is_none());
            let verifier = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
            let before_ready = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-before-ready&nonce=nonce-before-ready&scope=openid%20registry.read&resource=registry-service", server.origin, pkce_challenge(verifier));
            let refused = http.get(before_ready).send().await.unwrap();
            assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
            server.activate(clock().unwrap() + 1800);
            let ineligible_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-denied&nonce=nonce-denied&scope=openid%20casework.write&resource=casework-service", server.origin, pkce_challenge(verifier));
            for _ in 0..=MAXIMUM_PENDING {
                let denied = http.get(&ineligible_url).send().await.unwrap();
                assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
                assert_eq!(denied.json::<Value>().await.unwrap()["error"], "access_denied");
            }
            let auth_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-1&nonce=nonce-1&scope=openid%20registry.read%20registry.other&resource=registry-service", server.origin, pkce_challenge(verifier));
            let foreign_redirect = http.get(auth_url.replace(
                "redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback",
                "redirect_uri=http%3A%2F%2F127.0.0.1%3A4001%2Fcallback",
            )).send().await.unwrap();
            assert_eq!(foreign_redirect.status(), StatusCode::BAD_REQUEST);
            assert_eq!(foreign_redirect.json::<Value>().await.unwrap()["error"], "invalid_request");
            let page = http.get(auth_url).send().await.unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            assert_eq!(
                page.headers().get(header::CONTENT_SECURITY_POLICY).unwrap(),
                "default-src 'none'; form-action 'self' http://127.0.0.1:4000; base-uri 'none'; frame-ancestors 'none'"
            );
            let page = page.text().await.unwrap();
            assert!(page.contains("Test &lt;Person&gt;"));
            assert!(!page.contains("Test <Person>"));
            let transaction = page.split("name=\"transaction\" value=\"").nth(1).unwrap().split('"').next().unwrap();
            let selected = http.post(format!("{}/authorize", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("transaction={transaction}&identity=person"))
                .send().await.unwrap();
            assert_eq!(selected.status(), StatusCode::SEE_OTHER);
            let cookie = selected.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap()
                .split(';').next().unwrap().to_owned();
            let callback = Url::parse(selected.headers().get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
            assert_eq!(callback.query_pairs().find(|(name, _)| name == "state").unwrap().1, "state-1");
            let code = callback.query_pairs().find(|(name, _)| name == "code").unwrap().1.to_string();
            let form = format!("grant_type=authorization_code&client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource=registry-service");
            let wrong_client = http.post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form.replace("client_id=app", "client_id=other"))
                .send().await.unwrap();
            assert_eq!(wrong_client.status(), StatusCode::UNAUTHORIZED);
            let exchanged = http.post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form.clone()).send().await.unwrap();
            assert_eq!(exchanged.status(), StatusCode::OK);
            let tokens: Value = exchanged.json().await.unwrap();
            assert_eq!(tokens["token_type"], "Bearer");
            assert_eq!(tokens["scope"], "openid registry.read");
            let refresh = tokens["refresh_token"].as_str().expect("code issues a refresh token");
            assert_eq!(metadata["grant_types_supported"], json!(["authorization_code", "refresh_token"]));
            assert_eq!(metadata["revocation_endpoint"], format!("{}/revoke", server.origin));
            let post = |path: &str, body: String| {
                http.post(format!("{}{path}", server.origin))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(body).send()
            };
            let auth = "client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes";
            let grant = |refresh: &str| format!("{auth}&grant_type=refresh_token&refresh_token={refresh}");
            let revoke = |refresh: &str| format!("{auth}&token={refresh}&token_type_hint=refresh_token");
            let wrong_client = post("/token", grant(refresh).replace("client_id=app", "client_id=other")).await.unwrap();
            assert_eq!(wrong_client.status(), StatusCode::UNAUTHORIZED);
            for (extra, error) in [
                ("&resource=casework-service", "invalid_grant"),
                ("&scope=openid%20registry.other", "invalid_scope"),
                ("&grant_type=refresh_token", "invalid_request"),
            ] {
                let refused = post("/token", format!("{}{extra}", grant(refresh))).await.unwrap();
                assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
                assert_eq!(refused.json::<Value>().await.unwrap()["error"], error);
            }
            let (left, right) = tokio::join!(
                post("/token", format!("{}&resource=registry-service", grant(refresh))),
                post("/token", grant(refresh)),
            );
            let (left, right) = (left.unwrap(), right.unwrap());
            let (rotated, replay) = if left.status() == StatusCode::OK { (left, right) } else { (right, left) };
            assert_eq!(rotated.status(), StatusCode::OK);
            assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
            assert_eq!(replay.json::<Value>().await.unwrap()["error"], "invalid_grant");
            let rotated: Value = rotated.json().await.unwrap();
            let current = rotated["refresh_token"].as_str().unwrap();
            assert!(current != refresh);
            assert!(rotated.get("id_token").is_none());
            assert_eq!(rotated["scope"], "openid registry.read");
            let encoded = rotated["access_token"].as_str().unwrap().split('.').nth(1).unwrap();
            let access: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
            assert_eq!(access["aud"], "registry-service");
            assert_eq!(access["sub"], "subject-1");
            assert_eq!(access["client_id"], "app");
            assert_eq!(access["scope"], "registry.read");
            let denied = post("/revoke", revoke(current).replace("client_id=app", "client_id=other")).await.unwrap();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
            for _ in 0..2 {
                let revoked = post("/revoke", revoke(current)).await.unwrap();
                assert_eq!(revoked.status(), StatusCode::OK);
            }
            for token in [current, refresh] {
                let denied = post("/token", grant(token)).await.unwrap();
                assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
                assert_eq!(denied.json::<Value>().await.unwrap()["error"], "invalid_grant");
            }

            let encoded = tokens["access_token"].as_str().unwrap().split('.').nth(1).unwrap();
            let access: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
            assert_eq!(access["sub"], "subject-1");
            assert_eq!(access["client_id"], "app");
            assert_eq!(access["aud"], "registry-service");
            assert_eq!(access["name"], "Test <Person>");
            assert_eq!(access["scope"], "registry.read");
            assert_eq!(access["registry_scopes"], "registry.read");
            let replay = http.post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(form).send().await.unwrap();
            assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

            let mismatch_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-mismatch&nonce=nonce-mismatch&scope=openid%20registry.read&resource=registry-service", server.origin, pkce_challenge(verifier));
            let mismatch = http.get(mismatch_url).header(header::COOKIE, &cookie).send().await.unwrap();
            assert_eq!(mismatch.status(), StatusCode::SEE_OTHER);
            let mismatch_callback = Url::parse(mismatch.headers().get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
            let mismatch_code = mismatch_callback.query_pairs().find(|(name, _)| name == "code").unwrap().1.to_string();
            let wrong_resource = http.post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("grant_type=authorization_code&client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&code={mismatch_code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource=casework-service"))
                .send().await.unwrap();
            assert_eq!(wrong_resource.status(), StatusCode::BAD_REQUEST);
            assert_eq!(wrong_resource.json::<Value>().await.unwrap()["error"], "invalid_grant");

            let second_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-2&nonce=nonce-2&scope=openid%20casework.read&resource=casework-service", server.origin, pkce_challenge(verifier));
            let second = http.get(second_url).header(header::COOKIE, &cookie).send().await.unwrap();
            assert_eq!(second.status(), StatusCode::SEE_OTHER);
            let second_callback = Url::parse(second.headers().get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
            let second_code = second_callback.query_pairs().find(|(name, _)| name == "code").unwrap().1.to_string();
            let second_form = format!("grant_type=authorization_code&client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&code={second_code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource=casework-service");
            let second_tokens: Value = http.post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(second_form).send().await.unwrap().json().await.unwrap();
            let encoded = second_tokens["access_token"].as_str().unwrap().split('.').nth(1).unwrap();
            let second_access: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
            assert_eq!(second_access["aud"], "casework-service");
            assert_eq!(second_access["sub"], "subject-1");
            assert_eq!(second_access["registry_principal"], "subject-1");

            let casework_picker_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-person&nonce=nonce-person&scope=openid%20casework.read&resource=casework-service&prompt=login", server.origin, pkce_challenge(verifier));
            let casework_picker = http.get(casework_picker_url).header(header::COOKIE, &cookie).send().await.unwrap();
            assert_eq!(casework_picker.status(), StatusCode::OK);
            let casework_page = casework_picker.text().await.unwrap();
            assert!(!casework_page.contains("Other Person"));
            let casework_transaction = casework_page.split("name=\"transaction\" value=\"").nth(1).unwrap().split('"').next().unwrap();
            let ungranted_person = http.post(format!("{}/authorize", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("transaction={casework_transaction}&identity=other"))
                .send().await.unwrap();
            assert_eq!(ungranted_person.status(), StatusCode::FORBIDDEN);

            let fresh_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-3&nonce=nonce-3&scope=openid%20registry.read&resource=registry-service&prompt=login", server.origin, pkce_challenge(verifier));
            let fresh = http.get(fresh_url).header(header::COOKIE, &cookie).send().await.unwrap();
            assert_eq!(fresh.status(), StatusCode::OK);
            let fresh_page = fresh.text().await.unwrap();
            assert!(fresh_page.contains("Other Person"));
            let fresh_transaction = fresh_page.split("name=\"transaction\" value=\"").nth(1).unwrap().split('"').next().unwrap();
            let switched = http.post(format!("{}/authorize", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("transaction={fresh_transaction}&identity=other"))
                .send().await.unwrap();
            assert_eq!(switched.status(), StatusCode::SEE_OTHER);
            let switched_cookie = switched.headers().get(header::SET_COOKIE).unwrap().to_str().unwrap()
                .split(';').next().unwrap().to_owned();
            let switched_callback = Url::parse(switched.headers().get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
            let switched_code = switched_callback.query_pairs().find(|(name, _)| name == "code").unwrap().1.to_string();
            let switched_form = format!("grant_type=authorization_code&client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&code={switched_code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource=registry-service");
            let switched_tokens: Value = http.post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(switched_form).send().await.unwrap().json().await.unwrap();
            let encoded = switched_tokens["access_token"].as_str().unwrap().split('.').nth(1).unwrap();
            let switched_access: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
            assert_eq!(switched_access["sub"], "subject-2");

            let bad_logout = http.get(format!("{}/logout?client_id=app&post_logout_redirect_uri=http%3A%2F%2Fevil.invalid", server.origin))
                .header(header::COOKIE, &switched_cookie).send().await.unwrap();
            assert_eq!(bad_logout.status(), StatusCode::BAD_REQUEST);
            let extra_logout = http.get(format!("{}/logout?client_id=app&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A4000&next=http%3A%2F%2Fevil.invalid", server.origin))
                .header(header::COOKIE, &switched_cookie).send().await.unwrap();
            assert_eq!(extra_logout.status(), StatusCode::BAD_REQUEST);
            let unregistered_return = http.get(format!("{}/logout?client_id=app&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fsession%2Fother", server.origin))
                .header(header::COOKIE, &switched_cookie).send().await.unwrap();
            assert_eq!(unregistered_return.status(), StatusCode::BAD_REQUEST);
            assert_eq!(unregistered_return.json::<Value>().await.unwrap()["error"], "invalid_request");
            for (return_uri, expected_location) in [
                ("http://127.0.0.1:4000", "http://127.0.0.1:4000/"),
                ("http://127.0.0.1:4000/session/signed-out", "http://127.0.0.1:4000/session/signed-out"),
            ] {
                let returned = http.get(format!("{}/logout", server.origin))
                    .query(&[("client_id", "app"), ("post_logout_redirect_uri", return_uri)])
                    .send().await.unwrap();
                assert_eq!(returned.status(), StatusCode::SEE_OTHER);
                assert_eq!(returned.headers()[header::LOCATION], expected_location);
                assert_eq!(returned.headers()[header::CACHE_CONTROL], "no-store");
            }
            let logout = http.get(format!("{}/logout?client_id=app&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A4000&state=appkit-switch.abc", server.origin))
                .header(header::COOKIE, &switched_cookie).send().await.unwrap();
            assert_eq!(logout.status(), StatusCode::SEE_OTHER);
            assert_eq!(logout.headers().get(header::LOCATION).unwrap(), "http://127.0.0.1:4000/?state=appkit-switch.abc");
            assert!(logout.headers()[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
            let capacity_url = format!("{}/authorize?client_id=app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=capacity&nonce=capacity&scope=openid%20registry.read&resource=registry-service", server.origin, pkce_challenge(verifier));
            let acquire = || async {
                let started = http.get(&capacity_url).header(header::COOKIE, &cookie).send().await.unwrap();
                assert_eq!(started.status(), StatusCode::SEE_OTHER);
                let callback = Url::parse(started.headers().get(header::LOCATION).unwrap().to_str().unwrap()).unwrap();
                let code = callback.query_pairs().find(|(name, _)| name == "code").unwrap().1;
                post("/token", format!("{auth}&grant_type=authorization_code&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource=registry-service")).await.unwrap()
            };
            // The Casework and switched-person refresh tokens are still live.
            for _ in 2..MAXIMUM_REFRESH_GRANTS {
                assert_eq!(acquire().await.status(), StatusCode::OK);
            }
            let casework_refresh = second_tokens["refresh_token"].as_str().unwrap();
            let at_capacity = post("/token", grant(casework_refresh)).await.unwrap();
            assert_eq!(at_capacity.status(), StatusCode::OK);
            let capacity_tokens: Value = at_capacity.json().await.unwrap();

            let admitted = acquire().await;
            assert_eq!(admitted.status(), StatusCode::OK);
            let newest: Value = admitted.json().await.unwrap();
            let oldest = switched_tokens["refresh_token"].as_str().unwrap();
            for token in [oldest, casework_refresh, current, refresh] {
                let refused = post("/token", grant(token)).await.unwrap();
                assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
                assert_eq!(refused.json::<Value>().await.unwrap()["error"], "invalid_grant");
            }
            let mut live_refresh = String::new();
            for tokens in [&capacity_tokens, &newest] {
                let accepted = post("/token", grant(tokens["refresh_token"].as_str().unwrap())).await.unwrap();
                assert_eq!(accepted.status(), StatusCode::OK);
                let rotated: Value = accepted.json().await.unwrap();
                live_refresh = rotated["refresh_token"].as_str().unwrap().to_owned();
            }

            server.activate(clock().unwrap());
            let expired = post("/token", grant(&live_refresh)).await.unwrap();
            assert_eq!(expired.status(), StatusCode::BAD_REQUEST);
            assert_eq!(expired.json::<Value>().await.unwrap()["error"], "invalid_grant");
        });
        drop(server);
        runtime.block_on(async {
            let response = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(format!("{origin}/.well-known/openid-configuration"))
                .send()
                .await;
            assert!(response.is_err(), "stopped issuer must refuse old clients");
        });
        drop(runtime);
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Browser authorization for one synthetic development run.

use super::shared_sign_in::{Callback, Clients, Offer};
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
use registry_platform_crypto::{
    jws::{parse_compact_jws, JwsLimits},
    parse_json_strict, PublicJwk,
};
use registry_platform_httputil::validate_requested_scopes;
use serde::{Deserialize, Serialize};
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
    issuer::{EsignetIssuer, Issuer, BROWSER_TOKEN_LIFETIME_SECONDS},
    plan::{self, Plan, Product},
    RunInput,
};

const FORM_LIMIT: usize = 16 * 1024;
const MAXIMUM_PENDING: usize = 256;
const MAXIMUM_REFRESH_GRANTS: usize = 256;
const REQUEST_LIFETIME: u64 = 300;
const ASSERTION_LIMIT: usize = 12 * 1024;
const ASSERTION_LIFETIME_SECONDS: u64 = 300;
const CLOCK_LEEWAY_SECONDS: u64 = 5;
const CLIENT_ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const ID_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const AUTHORIZATION_STYLE: &str = concat!(
    ":root{font-family:system-ui,-apple-system,BlinkMacSystemFont,sans-serif;color:#17243f;background:#eaf1fa}",
    "*{box-sizing:border-box}",
    "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1rem;background:linear-gradient(145deg,#e8f1ff,#f8fafc 55%,#eaf7f2)}",
    ".card{width:min(100%,34rem);padding:clamp(1.35rem,6vw,2.75rem);background:#fff;border:1px solid #d6e0ec;border-radius:1.25rem;box-shadow:0 1.25rem 3.5rem rgba(27,45,76,.16)}",
    ".kicker{margin:0 0 .65rem;color:#1d5b82;font-size:.78rem;font-weight:800;letter-spacing:.09em;text-transform:uppercase}",
    "h1{margin:0;font-size:clamp(1.8rem,8vw,2.5rem);line-height:1.1;letter-spacing:-.03em}",
    ".intro{margin:.8rem 0 1.5rem;color:#53647c;line-height:1.55}",
    "fieldset{margin:0;padding:0;border:0}",
    "legend{padding:0;font-weight:750}",
    ".choices{display:grid;gap:.7rem;margin:1rem 0 1.25rem}",
    ".choice{display:grid;grid-template-columns:auto 1fr;align-items:center;gap:.8rem;padding:1rem;border:1px solid #ccd8e6;border-radius:.8rem;background:#fbfcfe;cursor:pointer}",
    ".choice:hover{border-color:#6b91bd;background:#f4f8fd}",
    ".choice:focus-within{outline:3px solid #91b9e6;outline-offset:2px}",
    ".choice:has(input:checked){border-color:#2467a6;background:#edf5ff}",
    ".choice input{inline-size:1.15rem;block-size:1.15rem;margin:0;accent-color:#175b9b}",
    "button{width:100%;padding:.85rem 1.1rem;border:0;border-radius:.7rem;background:#175b9b;color:#fff;font:inherit;font-weight:750;cursor:pointer}",
    "button:hover{background:#11497d}",
    "button:focus-visible{outline:3px solid #8ab4f8;outline-offset:3px}",
    "@media (max-width:26rem){body{padding:.6rem}.card{border-radius:1rem}}",
);
const AUTHORIZATION_STYLE_SOURCE: &str = "'sha256-i3mi5pWBOKbHzl4SKLXncpP9LxCxqcnrWUa8Byx/DVs='";

struct PickerPage<'a> {
    kicker: &'a str,
    intro: &'a str,
    action: &'a str,
    transaction: &'a str,
    choices: &'a str,
    callback_origin: &'a str,
    referrer_policy: &'static str,
}

fn render_person_choice(alias: &str, display_name: Option<&str>) -> String {
    format!(
        "<label class=\"choice\"><input type=\"radio\" name=\"identity\" value=\"{}\" required><span>{}</span></label>",
        escape_html(alias),
        escape_html(display_name.unwrap_or(alias)),
    )
}

fn authorization_picker_response(picker: PickerPage<'_>) -> Response {
    let page = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Choose a test person</title><style>{AUTHORIZATION_STYLE}</style></head><body><main class=\"card\"><p class=\"kicker\">{}</p><h1>Choose a test person</h1><p class=\"intro\">{}</p><form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"transaction\" value=\"{}\"><fieldset><legend>Available identities</legend><div class=\"choices\">{}</div><button type=\"submit\">Sign in</button></fieldset></form></main></body></html>",
        escape_html(picker.kicker),
        escape_html(picker.intro),
        escape_html(picker.action),
        escape_html(picker.transaction),
        picker.choices,
    );
    let content_security_policy = format!(
        "default-src 'none'; style-src {AUTHORIZATION_STYLE_SOURCE}; form-action 'self' {}; base-uri 'none'; frame-ancestors 'none'",
        picker.callback_origin,
    );
    (
        [
            (header::CACHE_CONTROL, "no-store".to_owned()),
            (header::CONTENT_SECURITY_POLICY, content_security_policy),
            (header::REFERRER_POLICY, picker.referrer_policy.to_owned()),
        ],
        Html(page),
    )
        .into_response()
}

#[derive(Clone)]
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
        let session_callback = callback_path == super::session_run::CALLBACK_PATH;
        let mut post_logout_redirect_uris = Vec::new();
        // The HTTPS preview relay serves only the Session landing page.
        if !session_callback || !origin.starts_with("https://") {
            post_logout_redirect_uris.push(origin.to_owned());
        }
        if session_callback {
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

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EsignetClient {
    pub(super) id: String,
    pub(super) public_key: PublicJwk,
    pub(super) redirect_uri: String,
}

pub(super) struct EsignetExchangeClient {
    pub(super) kind: String,
    pub(super) provider_issuer: String,
    pub(super) provider_client_id: String,
    pub(super) provider_key: PublicJwk,
    pub(super) client_id: String,
    pub(super) public_key: PublicJwk,
    /// The requested scopes each admitted preview product may receive.
    pub(super) product_scopes: BTreeMap<String, BTreeSet<String>>,
    /// Pairwise provider subject to the synthetic alias it was derived from.
    pub(super) subjects: BTreeMap<String, String>,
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
struct EsignetAuthorization {
    registration: Weak<Callback>,
    redirect: Url,
    state: String,
    nonce: String,
    challenge: String,
    scopes: Vec<String>,
}

struct EsignetPending {
    authorization: EsignetAuthorization,
    expires: u64,
}

struct EsignetCode {
    authorization: EsignetAuthorization,
    person: String,
    expires: u64,
}

#[derive(Clone)]
struct RefreshGrant {
    person: String,
    client_id: String,
    resource: BrowserResource,
    scopes: Vec<String>,
}

#[derive(Clone, Eq, PartialEq)]
enum BrowserResource {
    Application(Product),
    Preview { key: String, product: Product },
    PreviewRoles,
}

impl BrowserResource {
    fn expires_at(&self, now: u64, expires: u64) -> u64 {
        if matches!(self, Self::PreviewRoles) {
            expires.min(now.saturating_add(super::session_run::ROLE_LIFETIME))
        } else {
            expires
        }
    }

    async fn sign(
        &self,
        issuer: &Issuer,
        input: &RunInput,
        alias: &str,
        client: &str,
        scopes: &[String],
        expires: u64,
    ) -> Result<Zeroizing<String>> {
        match self {
            Self::PreviewRoles => {
                issuer
                    .sign_preview_roles(input, alias, client, scopes, expires)
                    .await
            }
            Self::Preview { key, .. } => {
                issuer
                    .sign_preview_browser_access(input, alias, key, scopes, expires)
                    .await
            }
            Self::Application(product) => {
                issuer
                    .sign_browser_access(input, alias, *product, client, scopes, expires)
                    .await
            }
        }
    }

    fn entry<'a>(&self, input: &'a RunInput) -> Option<&'a super::plan::ProductPlan> {
        match self {
            Self::Application(product) => Some(input.plan.product(*product)),
            Self::Preview { key, .. } => input.plan.entry(key),
            Self::PreviewRoles => None,
        }
    }

    fn preview_key(&self) -> Option<&str> {
        match self {
            Self::Application(_) | Self::PreviewRoles => None,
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
    clients: BTreeMap<String, BrowserClient>,
    session_service_clients: Vec<SessionServiceClient>,
    audiences: BTreeMap<String, BrowserResource>,
    allowed_actors: Option<BTreeSet<String>>,
    jwks: Value,
    expires: Arc<AtomicU64>,
    sessions: Mutex<BTreeMap<String, Session>>,
    pending: Mutex<BTreeMap<String, Pending>>,
    codes: Mutex<BTreeMap<String, Code>>,
    // Every grant retains its authenticated client, so a second registered
    // Session kind cannot rotate or revoke another client's refresh token.
    refresh: Mutex<RefreshStore>,
    esignet_exchanges: BTreeMap<String, EsignetExchangeClient>,
    exchange_assertions: Mutex<BTreeMap<(String, String), u64>>,
}

struct EsignetState {
    input: Arc<RunInput>,
    issuer: Weak<EsignetIssuer>,
    origin: String,
    clients: Arc<Clients>,
    jwks: Value,
    expires: Arc<AtomicU64>,
    pending: Mutex<BTreeMap<String, EsignetPending>>,
    codes: Mutex<BTreeMap<String, EsignetCode>>,
    assertions: Mutex<BTreeMap<(String, String), u64>>,
}

pub(super) struct BrowserServer {
    pub(super) origin: String,
    alive: Arc<AtomicBool>,
    expires: Arc<AtomicU64>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
    preview_state: Option<Weak<BrowserState>>,
    _issuer: Option<Arc<Issuer>>,
    _esignet_issuer: Option<Arc<EsignetIssuer>>,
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
    pub(super) fn clear_preview_sign_ins(&self) -> Result<()> {
        let state = self
            .preview_state
            .as_ref()
            .and_then(Weak::upgrade)
            .context("missing running preview issuer")?;
        state
            .sessions
            .lock()
            .map_err(|_| anyhow::anyhow!("cannot clear preview issuer sessions"))?
            .clear();
        state
            .pending
            .lock()
            .map_err(|_| anyhow::anyhow!("cannot clear pending preview sign-ins"))?
            .clear();
        state
            .codes
            .lock()
            .map_err(|_| anyhow::anyhow!("cannot clear preview authorization codes"))?
            .clear();
        *state
            .refresh
            .lock()
            .map_err(|_| anyhow::anyhow!("cannot clear preview refresh grants"))? =
            RefreshStore::default();
        Ok(())
    }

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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_preview_with_clients_and_esignet_exchanges(
        listener: TcpListener,
        input: Arc<RunInput>,
        issuer: Arc<Issuer>,
        clients: Vec<BrowserClient>,
        allowed_actors: BTreeSet<String>,
        product_keys: BTreeSet<String>,
        exchanges: Vec<EsignetExchangeClient>,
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
        Self::start_with_clients(
            listener,
            input,
            issuer,
            clients,
            Some(allowed_actors),
            Some(product_keys),
            exchanges,
            session_service_clients,
        )
    }

    pub(super) fn start_esignet(
        listener: TcpListener,
        input: Arc<RunInput>,
        issuer: Arc<EsignetIssuer>,
        client: EsignetClient,
        allowed_actors: BTreeSet<String>,
        offer: Option<Offer>,
    ) -> Result<Self> {
        listener.set_nonblocking(true)?;
        ensure!(
            listener.local_addr()?.ip().is_loopback() && listener.local_addr()?.is_ipv4(),
            "eSignet stand-in must bind IPv4 loopback"
        );
        ensure!(
            input.run_id.len() == 32 && input.run_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid development run ID"
        );
        validate_esignet_client(&client)?;
        ensure!(
            allowed_actors.iter().any(|alias| {
                input
                    .plan
                    .people
                    .get(alias)
                    .is_some_and(|person| input.plan.browser_eligible(alias, person))
            }),
            "eSignet stand-in actors contain no browser person"
        );
        let origin = format!("http://{}", listener.local_addr()?);
        let expires = Arc::new(AtomicU64::new(0));
        let people = allowed_actors
            .into_iter()
            .filter_map(|alias| {
                let person = input.plan.people.get(&alias)?;
                input
                    .plan
                    .browser_eligible(&alias, person)
                    .then(|| (alias, person.subject.clone()))
            })
            .collect();
        let clients = Arc::new(Clients::new(Arc::new(Callback::new(
            client,
            people,
            expires.clone(),
        ))));
        let state = Arc::new(EsignetState {
            input,
            issuer: Arc::downgrade(&issuer),
            origin: origin.clone(),
            clients: clients.clone(),
            jwks: issuer.public_jwks(),
            expires: expires.clone(),
            pending: Mutex::new(BTreeMap::new()),
            codes: Mutex::new(BTreeMap::new()),
            assertions: Mutex::new(BTreeMap::new()),
        });
        let app = Router::new()
            .route("/jwks", get(esignet_jwks))
            .route(
                "/authorize",
                get(esignet_authorize).post(esignet_select_person),
            )
            .route("/token", axum::routing::post(esignet_token))
            .layer(DefaultBodyLimit::max(FORM_LIMIT))
            .with_state(state);
        Self::spawn(
            listener,
            origin,
            expires,
            app,
            "rstack-dev-esignet-provider",
            "eSignet stand-in",
            None,
            Some(issuer),
            offer.map(|offer| (offer, clients)),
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
        Self::start_with_clients(
            listener,
            input,
            issuer,
            vec![client],
            allowed_actors,
            preview_product_keys,
            Vec::new(),
            session_service_clients,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_clients(
        listener: TcpListener,
        input: Arc<RunInput>,
        issuer: Arc<Issuer>,
        clients: Vec<BrowserClient>,
        allowed_actors: Option<BTreeSet<String>>,
        preview_product_keys: Option<BTreeSet<String>>,
        exchanges: Vec<EsignetExchangeClient>,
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
        ensure!(
            !clients.is_empty() || !exchanges.is_empty(),
            "browser issuer needs a native or product-exchange client"
        );
        let mut clients_by_id = BTreeMap::new();
        for client in clients {
            validate_client_for_origin(&client, input.public_origin.as_deref())?;
            ensure!(
                clients_by_id.insert(client.id.clone(), client).is_none(),
                "duplicate browser client ID"
            );
        }
        let esignet_exchanges =
            validate_esignet_exchanges(&input, allowed_actors.as_ref(), exchanges)?;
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
        if preview_product_keys.is_some() && input.preview.is_some() {
            let audience = super::session_run::ROLE_AUDIENCE;
            ensure!(
                input
                    .plan
                    .products
                    .iter()
                    .all(|product| product.audience != audience),
                "the local preview role audience must differ from every product audience"
            );
            audiences.insert(audience.to_owned(), BrowserResource::PreviewRoles);
        }
        let expires = Arc::new(AtomicU64::new(0));
        let state = Arc::new(BrowserState {
            cookie_name: cookie_name(&input.run_id, input.public_origin.is_some()),
            input,
            issuer: Arc::downgrade(&issuer),
            origin: origin.clone(),
            clients: clients_by_id,
            session_service_clients,
            audiences,
            allowed_actors,
            jwks: issuer.public_jwks(),
            expires: expires.clone(),
            sessions: Mutex::new(BTreeMap::new()),
            pending: Mutex::new(BTreeMap::new()),
            codes: Mutex::new(BTreeMap::new()),
            refresh: Mutex::new(RefreshStore::default()),
            esignet_exchanges,
            exchange_assertions: Mutex::new(BTreeMap::new()),
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize).post(select_person))
            .route("/token", axum::routing::post(token))
            .route("/revoke", axum::routing::post(revoke))
            .route("/logout", get(logout))
            .layer(DefaultBodyLimit::max(FORM_LIMIT))
            .with_state(Arc::clone(&state));
        let mut server = Self::spawn(
            listener,
            origin,
            expires,
            app,
            "rstack-dev-browser-issuer",
            "browser issuer",
            Some(issuer),
            None,
            None,
        )?;
        server.preview_state = state
            .allowed_actors
            .is_some()
            .then(|| Arc::downgrade(&state));
        Ok(server)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn(
        listener: TcpListener,
        origin: String,
        expires: Arc<AtomicU64>,
        app: Router,
        thread_name: &'static str,
        description: &'static str,
        issuer: Option<Arc<Issuer>>,
        esignet_issuer: Option<Arc<EsignetIssuer>>,
        offer: Option<(Offer, Arc<Clients>)>,
    ) -> Result<Self> {
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let alive = Arc::new(AtomicBool::new(true));
        let thread_alive = alive.clone();
        let shared = offer
            .zip(esignet_issuer.clone())
            .map(|((offer, clients), signer)| offer.serve(clients, signer, origin.clone()));
        let thread = thread::Builder::new()
            .name(thread_name.to_owned())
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
                            eprintln!("development {description} stopped: {error}");
                        }
                    };
                    tokio::pin!(server);
                    let registrations = async move {
                        match shared {
                            Some(task) => task.await,
                            None => std::future::pending().await,
                        }
                    };
                    tokio::select! {
                        () = &mut server => return,
                        _ = registrations => {
                            eprintln!("development shared sign-in listener stopped");
                            return;
                        },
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
                anyhow::bail!("cannot start development {description}: {error}");
            }
            Err(error) => {
                let _ = shutdown_tx.send(());
                let _ = thread.join();
                anyhow::bail!("development {description} did not initialize: {error}");
            }
        }
        Ok(Self {
            origin,
            alive,
            expires,
            shutdown: Some(shutdown_tx),
            thread: Some(thread),
            preview_state: None,
            _issuer: issuer,
            _esignet_issuer: esignet_issuer,
        })
    }
}

#[cfg(test)]
fn validate_client(client: &BrowserClient) -> Result<()> {
    validate_client_for_origin(client, None)
}

fn validate_client_for_origin(client: &BrowserClient, public_origin: Option<&str>) -> Result<()> {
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
    validate_native_redirect(&client.redirect_uri, "callback", public_origin)?;
    for uri in &client.post_logout_redirect_uris {
        validate_native_redirect(uri, "post-logout return", public_origin)?;
    }
    Ok(())
}

fn validate_esignet_exchanges(
    input: &RunInput,
    allowed_actors: Option<&BTreeSet<String>>,
    exchanges: Vec<EsignetExchangeClient>,
) -> Result<BTreeMap<String, EsignetExchangeClient>> {
    let mut registered = BTreeMap::new();
    let mut kinds = BTreeSet::new();
    for exchange in exchanges {
        ensure!(
            kinds.insert(exchange.kind.clone()),
            "duplicate eSignet exchange kind {}",
            exchange.kind
        );
        ensure!(
            (1..=256).contains(&exchange.client_id.len())
                && !exchange.client_id.chars().any(char::is_whitespace)
                && !exchange.client_id.chars().any(char::is_control)
                && exchange.client_id != exchange.provider_client_id,
            "invalid or non-distinct eSignet product-token client for {}",
            exchange.kind
        );
        ensure!(
            (1..=256).contains(&exchange.provider_client_id.len())
                && !exchange.provider_client_id.chars().any(char::is_whitespace)
                && !exchange.provider_client_id.chars().any(char::is_control),
            "invalid eSignet provider client for {}",
            exchange.kind
        );
        let provider = Url::parse(&exchange.provider_issuer)?;
        ensure!(
            provider.scheme() == "http"
                && provider.host_str() == Some("127.0.0.1")
                && provider.port().is_some()
                && provider.username().is_empty()
                && provider.password().is_none()
                && provider.path() == "/"
                && provider.query().is_none()
                && provider.fragment().is_none(),
            "eSignet provider issuer for {} must be an exact loopback origin",
            exchange.kind
        );
        ensure!(
            matches!(
                exchange.provider_key.algorithm(),
                Ok(registry_platform_crypto::SigningAlgorithm::Rs256)
            ) && exchange
                .provider_key
                .kid
                .as_deref()
                .is_some_and(|kid| !kid.is_empty() && kid.len() <= 256),
            "invalid eSignet provider key for {}",
            exchange.kind
        );
        ensure!(
            exchange.public_key.algorithm().is_ok()
                && exchange
                    .public_key
                    .kid
                    .as_deref()
                    .is_some_and(|kid| !kid.is_empty() && kid.len() <= 256)
                && !same_public_key(&exchange.public_key, &exchange.provider_key),
            "invalid or reused eSignet product-token key for {}",
            exchange.kind
        );
        for scopes in exchange
            .product_scopes
            .values()
            .filter(|scopes| !scopes.is_empty())
        {
            let scopes = scopes.iter().cloned().collect::<Vec<_>>();
            validate_requested_scopes(&scopes).map_err(|error| {
                anyhow::anyhow!("invalid eSignet product-token scopes: {error}")
            })?;
        }
        ensure!(
            !exchange.product_scopes.is_empty()
                && exchange
                    .product_scopes
                    .keys()
                    .all(|key| input.plan.entry(key).is_some()),
            "eSignet exchange kind {} names an unplanned product",
            exchange.kind
        );
        ensure!(
            !exchange.subjects.is_empty()
                && exchange.subjects.iter().all(|(subject, alias)| {
                    !subject.is_empty()
                        && subject.len() <= 256
                        && !subject.chars().any(char::is_control)
                        && allowed_actors.is_none_or(|actors| actors.contains(alias))
                        && input
                            .plan
                            .people
                            .get(alias)
                            .is_some_and(|person| input.plan.browser_eligible(alias, person))
                }),
            "eSignet exchange kind {} has an invalid synthetic subject binding",
            exchange.kind
        );
        ensure!(
            registered
                .insert(exchange.client_id.clone(), exchange)
                .is_none(),
            "duplicate eSignet product-token client"
        );
    }
    Ok(registered)
}

fn same_public_key(left: &PublicJwk, right: &PublicJwk) -> bool {
    left.kty == right.kty
        && left.crv == right.crv
        && left.x == right.x
        && left.y == right.y
        && left.n == right.n
        && left.e == right.e
}

pub(super) fn validate_esignet_client(client: &EsignetClient) -> Result<()> {
    ensure!(
        (1..=256).contains(&client.id.len())
            && !client.id.chars().any(char::is_whitespace)
            && !client.id.chars().any(char::is_control),
        "invalid eSignet client ID"
    );
    ensure!(
        client
            .public_key
            .kid
            .as_deref()
            .is_some_and(|kid| !kid.is_empty() && kid.len() <= 256)
            && client.public_key.algorithm().is_ok(),
        "invalid eSignet client assertion key"
    );
    validate_redirect_uri(&client.redirect_uri, "eSignet callback")
}

fn validate_native_redirect(uri: &str, purpose: &str, public_origin: Option<&str>) -> Result<()> {
    let Some(origin) = public_origin else {
        return validate_redirect_uri(uri, purpose);
    };
    let redirect = Url::parse(uri)?;
    ensure!(
        redirect.origin().ascii_serialization() == origin
            && redirect.username().is_empty()
            && redirect.password().is_none()
            && redirect.path().len() <= 256
            && redirect.query().is_none()
            && redirect.fragment().is_none(),
        "browser {purpose} must be on the configured public origin"
    );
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

#[derive(Deserialize)]
struct EsignetAssertionClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
    jti: String,
}

async fn esignet_jwks(State(state): State<Arc<EsignetState>>) -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(state.jwks.clone()),
    )
}

async fn esignet_authorize(
    State(state): State<Arc<EsignetState>>,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(query) = query else {
        return esignet_refusal(
            "authorization request",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    };
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    if now >= state.expires.load(Ordering::Acquire) {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    }
    let Ok((authorization, callback)) = parse_esignet_authorization(&query, &state.clients, now)
    else {
        return esignet_refusal(
            "authorization request",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    };
    let choices = callback
        .people
        .keys()
        .map(|alias| {
            let display = if Arc::ptr_eq(&callback, &state.clients.local) {
                state.input.plan.people[alias].display_name.as_deref()
            } else {
                None
            };
            render_person_choice(alias, display)
        })
        .collect::<String>();
    if choices.is_empty() {
        return esignet_refusal("person selection", StatusCode::BAD_REQUEST, "access_denied");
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
        EsignetPending {
            authorization: authorization.clone(),
            expires: now + REQUEST_LIFETIME,
        },
    );
    drop(pending);
    let callback_origin = authorization.redirect.origin().ascii_serialization();
    authorization_picker_response(PickerPage {
        kicker: "Local eSignet stand-in",
        intro: "Synthetic development identities only.",
        action: "/authorize",
        transaction: &transaction,
        choices: &choices,
        callback_origin: &callback_origin,
        referrer_policy: "no-referrer",
    })
}

async fn esignet_select_person(
    State(state): State<Arc<EsignetState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_form(&headers) {
        return esignet_refusal(
            "person selection",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    let Ok(text) = std::str::from_utf8(&body) else {
        return esignet_refusal(
            "person selection",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    };
    let Ok(form) = parse_form(text) else {
        return esignet_refusal(
            "person selection",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    };
    if form.len() != 2 {
        return esignet_refusal(
            "person selection",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    let (Some(transaction), Some(alias)) = (form.get("transaction"), form.get("identity")) else {
        return esignet_refusal(
            "person selection",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    };
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let pending = match state.pending.lock() {
        Ok(mut pending) => pending.remove(transaction),
        Err(_) => return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    };
    let Some(pending) = pending
        .filter(|pending| pending.expires > now && state.expires.load(Ordering::Acquire) > now)
    else {
        return esignet_refusal(
            "person selection",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    };
    let eligible = pending
        .authorization
        .registration
        .upgrade()
        .is_some_and(|callback| callback.live(now) && callback.people.contains_key(alias));
    if !eligible {
        return esignet_refusal("person selection", StatusCode::FORBIDDEN, "access_denied");
    }
    let Ok(code) = random_id() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let mut redirect = pending.authorization.redirect.clone();
    redirect
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &pending.authorization.state)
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
        EsignetCode {
            authorization: pending.authorization,
            person: alias.clone(),
            expires: now + REQUEST_LIFETIME,
        },
    );
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, redirect.to_string()),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
    )
        .into_response()
}

async fn esignet_token(
    State(state): State<Arc<EsignetState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !is_form(&headers) {
        return esignet_refusal(
            "client authentication",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    let Ok(text) = std::str::from_utf8(&body) else {
        return esignet_refusal(
            "client authentication",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    };
    let Ok(form) = parse_form(text) else {
        return esignet_refusal(
            "client authentication",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    };
    for required in [
        "grant_type",
        "client_id",
        "code",
        "redirect_uri",
        "code_verifier",
    ] {
        if !form.contains_key(required) {
            return esignet_refusal(
                "client authentication",
                StatusCode::BAD_REQUEST,
                "invalid_request",
            );
        }
    }
    if form["grant_type"] != "authorization_code" {
        return esignet_refusal(
            "client authentication",
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
        );
    }
    let signed_keys = [
        "grant_type",
        "client_id",
        "client_assertion_type",
        "client_assertion",
        "code",
        "redirect_uri",
        "code_verifier",
    ];
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Some(callback) = state
        .clients
        .find(&form["client_id"], &form["redirect_uri"], now)
    else {
        return esignet_refusal(
            "client authentication",
            StatusCode::UNAUTHORIZED,
            "invalid_client",
        );
    };
    if form["client_id"] != callback.client.id
        || form.get("client_assertion_type").map(String::as_str) != Some(CLIENT_ASSERTION_TYPE)
        || form.len() != signed_keys.len()
        || !form.keys().all(|key| signed_keys.contains(&key.as_str()))
    {
        return esignet_refusal(
            "client authentication",
            StatusCode::UNAUTHORIZED,
            "invalid_client",
        );
    }
    let Some(assertion) = form.get("client_assertion").and_then(|assertion| {
        verify_signed_client_assertion(
            assertion,
            &callback.client.id,
            &callback.client.public_key,
            &state.origin,
            now,
        )
    }) else {
        return esignet_refusal(
            "client authentication",
            StatusCode::UNAUTHORIZED,
            "invalid_client",
        );
    };
    let assertion_fresh = match state.assertions.lock() {
        Ok(mut assertions) => {
            assertions.retain(|_, expiry| *expiry > now);
            assertions
                .insert((callback.client.id.clone(), assertion.jti), assertion.exp)
                .is_none()
        }
        Err(_) => return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    };
    if !assertion_fresh {
        return esignet_refusal(
            "client authentication",
            StatusCode::UNAUTHORIZED,
            "invalid_client",
        );
    }
    let issued = match state.codes.lock() {
        Ok(mut codes) => codes.remove(&form["code"]),
        Err(_) => return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    };
    let expires = state
        .expires
        .load(Ordering::Acquire)
        .min(callback.expires.load(Ordering::Acquire));
    let Some(issued) = issued.filter(|item| {
        item.expires > now
            && expires > now
            && Weak::ptr_eq(&item.authorization.registration, &Arc::downgrade(&callback))
            && form["redirect_uri"] == item.authorization.redirect.as_str()
            && verify_pkce(&form["code_verifier"], &item.authorization.challenge)
    }) else {
        return esignet_refusal(
            "authorization code validation",
            StatusCode::BAD_REQUEST,
            "invalid_grant",
        );
    };
    let Some(person) = callback.people.get(&issued.person) else {
        return esignet_refusal(
            "authorization code validation",
            StatusCode::BAD_REQUEST,
            "invalid_grant",
        );
    };
    let Some(issuer) = state.issuer.upgrade() else {
        return esignet_refusal(
            "ID token issuance",
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        );
    };
    let subject = issuer.pairwise_subject(&callback.client.id, person);
    let Ok(access_token) = issuer
        .sign_access_token(
            &state.origin,
            &callback.client.id,
            &subject,
            &issued.authorization.scopes,
            expires,
        )
        .await
    else {
        return esignet_refusal(
            "ID token issuance",
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        );
    };
    let Ok(id_token) = issuer
        .sign_id_token(
            &state.origin,
            &callback.client.id,
            &subject,
            &issued.authorization.nonce,
            &access_token,
            expires,
        )
        .await
    else {
        return esignet_refusal(
            "ID token issuance",
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        );
    };
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(json!({
            "access_token": &*access_token,
            "token_type": "Bearer",
            "expires_in": expires.saturating_sub(now).min(BROWSER_TOKEN_LIFETIME_SECONDS),
            "id_token": &*id_token,
        })),
    )
        .into_response()
}

fn verify_signed_client_assertion(
    assertion: &str,
    client_id: &str,
    public_key: &PublicJwk,
    expected_audience: &str,
    now: u64,
) -> Option<EsignetAssertionClaims> {
    if assertion.len() > ASSERTION_LIMIT {
        return None;
    }
    let limits = JwsLimits {
        max_compact_bytes: ASSERTION_LIMIT,
        max_header_bytes: 1024,
        max_payload_bytes: 2048,
    };
    let parsed = parse_compact_jws(assertion, &limits).ok()?;
    let kid = parsed.header().get("kid").and_then(Value::as_str)?;
    let algorithm = public_key.algorithm().ok()?;
    if public_key.kid.as_deref() != Some(kid)
        || parsed.header().len() != 3
        || !matches!(
            parsed.header().get("typ").and_then(Value::as_str),
            Some("client-authentication+jwt" | "JWT")
        )
        || parsed.header().get("alg").and_then(Value::as_str) != Some(algorithm.jwa_name())
    {
        return None;
    }
    let payload = parsed.verify(public_key, &[algorithm]).ok()?;
    let payload = parse_json_strict(payload).ok()?;
    let claims = serde_json::from_value::<EsignetAssertionClaims>(payload).ok()?;
    if claims.iss != client_id
        || claims.sub != client_id
        || claims.aud != expected_audience
        || claims.jti.is_empty()
        || claims.jti.len() > 128
        || claims
            .jti
            .chars()
            .any(|value| value.is_control() || value.is_whitespace())
        || claims.iat > now.saturating_add(CLOCK_LEEWAY_SECONDS)
        || claims.exp <= now
        || !(1..=ASSERTION_LIFETIME_SECONDS).contains(&claims.exp.saturating_sub(claims.iat))
    {
        return None;
    }
    Some(claims)
}

fn parse_esignet_authorization(
    query: &str,
    clients: &Clients,
    now: u64,
) -> Result<(EsignetAuthorization, Arc<Callback>)> {
    let values = parse_form(query)?;
    let required = |key: &str| -> Result<&str> {
        values
            .get(key)
            .map(String::as_str)
            .context("missing authorization parameter")
    };
    ensure!(values.len() == 8, "unsupported authorization parameter");
    let redirect_uri = required("redirect_uri")?;
    let callback = clients
        .find(required("client_id")?, redirect_uri, now)
        .context("unregistered client or callback")?;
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
    let scopes: Vec<_> = required("scope")?.split_whitespace().collect();
    ensure!(
        (1..=32).contains(&scopes.len()) && scopes.contains(&"openid"),
        "openid scope is required"
    );
    ensure!(
        scopes
            .iter()
            .all(|scope| scope.len() <= 256 && !scope.chars().any(char::is_whitespace)),
        "invalid scope"
    );
    ensure!(
        scopes.iter().collect::<BTreeSet<_>>().len() == scopes.len(),
        "duplicate scope"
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
            ),
            "unsupported authorization parameter"
        );
    }
    Ok((
        EsignetAuthorization {
            registration: Arc::downgrade(&callback),
            redirect: Url::parse(redirect_uri)?,
            state: state.to_owned(),
            nonce: nonce.to_owned(),
            challenge: challenge.to_owned(),
            scopes: scopes.into_iter().map(str::to_owned).collect(),
        },
        callback,
    ))
}

async fn discovery(State(state): State<Arc<BrowserState>>) -> impl IntoResponse {
    let origin = &state.origin;
    // Keep the issuer identity and machine endpoints on loopback. Browser endpoints
    // are published through the gateway only when an HTTPS preview was requested.
    let browser = state
        .input
        .public_origin
        .as_ref()
        .map(|public| format!("{public}{}", super::session_run::ISSUER_PREFIX));
    let browser = browser.as_deref().unwrap_or(origin);
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({
            "issuer": origin,
            "authorization_endpoint": format!("{browser}/authorize"),
            "authorization_response_iss_parameter_supported": true,
            "token_endpoint": format!("{origin}/token"),
            "jwks_uri": format!("{origin}/jwks"),
            "end_session_endpoint": format!("{browser}/logout"),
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
    let Ok(authorization) = parse_authorization(&query, &state.clients, &state.audiences) else {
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
    let choices = state
        .input
        .plan
        .people
        .iter()
        .filter(|(name, _)| person_can_use(&state, name, &authorization))
        .map(|(name, person)| render_person_choice(name, person.display_name.as_deref()))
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
    // A no-referrer policy makes the browser submit an opaque Origin.
    // The HTTPS picker needs its own origin on the form POST.
    let (prefix, referrer_policy) = if state.input.public_origin.is_some() {
        (super::session_run::ISSUER_PREFIX, "same-origin")
    } else {
        ("", "no-referrer")
    };
    let action = format!("{prefix}/authorize");
    let callback_origin = authorization.redirect.origin().ascii_serialization();
    authorization_picker_response(PickerPage {
        kicker: "Development preview",
        intro: "Use a synthetic identity to explore this local application.",
        action: &action,
        transaction: &transaction,
        choices: &choices,
        callback_origin: &callback_origin,
        referrer_policy,
    })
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
    if matches!(resource, BrowserResource::PreviewRoles) {
        return Some(
            state
                .input
                .preview
                .as_ref()?
                .plan
                .role_scopes(alias, requested),
        );
    }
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
            "{}={session_id}; HttpOnly; SameSite=Lax; Path={}",
            state.cookie_name,
            issuer_cookie_path(&state.input)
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
    let client = form.get("client_id").and_then(|id| state.clients.get(id));
    if client.is_none_or(|client| {
        !form
            .get("client_secret")
            .is_some_and(|secret| constant_time_equal(secret.as_bytes(), client.secret.as_bytes()))
    }) {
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
    if grant_type == Some(TOKEN_EXCHANGE_GRANT_TYPE) && !state.esignet_exchanges.is_empty() {
        return exchange_esignet_identity(&state, &form).await;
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

pub(super) struct VerifiedEsignetIdentity<'a> {
    pub(super) alias: String,
    pub(super) subject: String,
    pub(super) assertion_issuer: &'a str,
    expires: u64,
    pub(super) claims: serde_json::Map<String, Value>,
}

fn verify_esignet_identity<'a>(
    token: &str,
    client: &'a EsignetExchangeClient,
    now: u64,
) -> Option<VerifiedEsignetIdentity<'a>> {
    if token.len() > ASSERTION_LIMIT {
        return None;
    }
    let parsed = parse_compact_jws(
        token,
        &JwsLimits {
            max_compact_bytes: ASSERTION_LIMIT,
            max_header_bytes: 1024,
            max_payload_bytes: 4096,
        },
    )
    .ok()?;
    if parsed.header().len() != 2
        || parsed.header().get("alg").and_then(Value::as_str) != Some("RS256")
        || parsed.header().get("kid").and_then(Value::as_str) != client.provider_key.kid.as_deref()
    {
        return None;
    }
    let payload = parsed
        .verify(
            &client.provider_key,
            &[registry_platform_crypto::SigningAlgorithm::Rs256],
        )
        .ok()?;
    let Value::Object(claims) = parse_json_strict(payload).ok()? else {
        return None;
    };
    let expected_claims = BTreeSet::from([
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "acr",
        "at_hash",
        "registry_posture",
    ]);
    if claims.keys().map(String::as_str).collect::<BTreeSet<_>>() != expected_claims
        || claims.get("iss").and_then(Value::as_str) != Some(&client.provider_issuer)
        || claims.get("aud").and_then(Value::as_str) != Some(&client.provider_client_id)
        || claims.get("registry_posture").and_then(Value::as_str)
            != Some(registry_platform_config::DEVELOPMENT)
        || !["nonce", "acr", "at_hash"].iter().all(|name| {
            claims
                .get(*name)
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
        })
    {
        return None;
    }
    let subject = claims.get("sub")?.as_str()?;
    let issued = claims.get("iat")?.as_u64()?;
    let authenticated = claims.get("auth_time")?.as_u64()?;
    let expires = claims.get("exp")?.as_u64()?;
    if subject.is_empty()
        || subject.len() > 256
        || subject.chars().any(char::is_control)
        || issued > now.saturating_add(CLOCK_LEEWAY_SECONDS)
        || authenticated > now.saturating_add(CLOCK_LEEWAY_SECONDS)
        || authenticated > issued.saturating_add(CLOCK_LEEWAY_SECONDS)
        || !(1..=BROWSER_TOKEN_LIFETIME_SECONDS).contains(&expires.saturating_sub(issued))
        || expires <= now
    {
        return None;
    }
    let alias = client.subjects.get(subject)?.clone();
    Some(VerifiedEsignetIdentity {
        alias,
        subject: subject.to_owned(),
        assertion_issuer: &client.provider_issuer,
        expires,
        claims,
    })
}

fn esignet_exchange_scopes(
    raw: Option<&String>,
    configured: &BTreeSet<String>,
) -> Option<Vec<String>> {
    if configured.is_empty() {
        return raw.is_none().then(Vec::new);
    }
    let scopes = raw?
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    validate_requested_scopes(&scopes).ok()?;
    let requested = scopes.iter().collect::<BTreeSet<_>>();
    (requested.len() == scopes.len() && scopes.iter().all(|scope| configured.contains(scope)))
        .then(|| requested.into_iter().cloned().collect())
}

async fn exchange_esignet_identity(
    state: &BrowserState,
    form: &BTreeMap<String, String>,
) -> Response {
    let Some(client) = form
        .get("client_id")
        .and_then(|client_id| state.esignet_exchanges.get(client_id))
    else {
        return esignet_exchange_refusal(
            "client authentication",
            StatusCode::UNAUTHORIZED,
            "invalid_client",
        );
    };
    let mut exact_keys = BTreeSet::from([
        "grant_type",
        "client_id",
        "client_assertion_type",
        "client_assertion",
        "subject_token",
        "subject_token_type",
        "requested_token_type",
        "resource",
    ]);
    if form.contains_key("scope") {
        exact_keys.insert("scope");
    }
    if form.keys().map(String::as_str).collect::<BTreeSet<_>>() != exact_keys
        || form.get("client_assertion_type").map(String::as_str) != Some(CLIENT_ASSERTION_TYPE)
        || form.get("subject_token_type").map(String::as_str) != Some(ID_TOKEN_TYPE)
        || form.get("requested_token_type").map(String::as_str) != Some(ACCESS_TOKEN_TYPE)
    {
        return esignet_exchange_refusal(
            "request validation",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    let Ok(now) = clock() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Some(assertion) = verify_signed_client_assertion(
        &form["client_assertion"],
        &client.client_id,
        &client.public_key,
        &state.origin,
        now,
    ) else {
        return esignet_exchange_refusal(
            "client authentication",
            StatusCode::UNAUTHORIZED,
            "invalid_client",
        );
    };
    let fresh = match state.exchange_assertions.lock() {
        Ok(mut assertions) => {
            assertions.retain(|_, expiry| *expiry > now);
            assertions
                .insert((client.client_id.clone(), assertion.jti), assertion.exp)
                .is_none()
        }
        Err(_) => return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
    };
    if !fresh {
        return esignet_exchange_refusal(
            "client authentication",
            StatusCode::UNAUTHORIZED,
            "invalid_client",
        );
    }
    let Some(identity) = verify_esignet_identity(&form["subject_token"], client, now) else {
        return esignet_exchange_refusal(
            "ID token validation",
            StatusCode::BAD_REQUEST,
            "invalid_grant",
        );
    };
    let Some(resource) = state.audiences.get(&form["resource"]) else {
        return esignet_exchange_refusal(
            "request validation",
            StatusCode::BAD_REQUEST,
            "invalid_target",
        );
    };
    let Some((product_key, configured_scopes)) = resource
        .preview_key()
        .and_then(|key| client.product_scopes.get(key).map(|scopes| (key, scopes)))
    else {
        return esignet_exchange_refusal(
            "request validation",
            StatusCode::BAD_REQUEST,
            "invalid_target",
        );
    };
    let Some(scopes) = esignet_exchange_scopes(form.get("scope"), configured_scopes) else {
        return esignet_exchange_refusal(
            "request validation",
            StatusCode::BAD_REQUEST,
            "invalid_scope",
        );
    };
    let Some(entry) = resource.entry(&state.input) else {
        return esignet_exchange_refusal(
            "request validation",
            StatusCode::BAD_REQUEST,
            "invalid_target",
        );
    };
    let granted = state
        .input
        .plan
        .people
        .get(&identity.alias)
        .and_then(|person| person.grant_for(entry));
    if granted.is_none_or(|grant| {
        scopes
            .iter()
            .any(|scope| !grant.scopes.iter().any(|granted| granted == scope))
    }) {
        return esignet_exchange_refusal(
            "request validation",
            StatusCode::BAD_REQUEST,
            "invalid_scope",
        );
    }
    let run_expires = state.expires.load(Ordering::Acquire);
    let expires = run_expires
        .min(identity.expires)
        .min(now.saturating_add(BROWSER_TOKEN_LIFETIME_SECONDS));
    if expires <= now {
        return esignet_exchange_refusal(
            "ID token validation",
            StatusCode::BAD_REQUEST,
            "invalid_grant",
        );
    }
    let Some(issuer) = state.issuer.upgrade() else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable");
    };
    let Ok(access_token) = issuer
        .sign_esignet_exchange(
            &state.input,
            product_key,
            &identity,
            &client.client_id,
            &scopes,
            expires,
        )
        .await
    else {
        return esignet_exchange_refusal(
            "token issuance",
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        );
    };
    let mut response = json!({
        "access_token": &*access_token,
        "issued_token_type": ACCESS_TOKEN_TYPE,
        "token_type": "Bearer",
        "expires_in": expires.saturating_sub(now),
    });
    if !scopes.is_empty() {
        response["scope"] = json!(scopes.join(" "));
    }
    (
        StatusCode::OK,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::PRAGMA, "no-cache"),
        ],
        Json(response),
    )
        .into_response()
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
    if form.get("client_id") != Some(&issued.authorization.client_id)
        || form.get("redirect_uri").map(String::as_str)
            != Some(issued.authorization.redirect.as_str())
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
    let client_id = issued.authorization.client_id.clone();
    let expires = resource.expires_at(now, expires);
    let access = resource
        .sign(
            &issuer,
            &state.input,
            &issued.person,
            &client_id,
            &scopes,
            expires,
        )
        .await;
    let identity = if !matches!(resource, BrowserResource::Application(_)) {
        issuer
            .sign_preview_id_token(
                &state.origin,
                &client_id,
                person,
                &issued.authorization.nonce,
                &issued.person,
                expires,
            )
            .await
    } else {
        issuer
            .sign_id_token(
                &state.origin,
                &client_id,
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
        client_id,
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
    if form.get("client_id") != Some(&grant.client_id)
        || form
            .get("resource")
            .is_some_and(|requested| state.audiences.get(requested) != Some(&grant.resource))
    {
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
    let expires = grant.resource.expires_at(now, expires);
    let access = grant
        .resource
        .sign(
            &issuer,
            &state.input,
            &grant.person,
            &grant.client_id,
            &scopes,
            expires,
        )
        .await;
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
    if tokens
        .get(&digest)
        .is_some_and(|grant| form.get("client_id") == Some(&grant.client_id))
    {
        tokens.remove(&digest);
    }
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
    let Some(client) = values
        .get("client_id")
        .and_then(|client_id| state.clients.get(client_id))
    else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(return_uri) = values
        .get("post_logout_redirect_uri")
        .filter(|uri| client.post_logout_redirect_uris.contains(uri))
    else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let state_value = values.get("state");
    if values.len() != 2 + usize::from(state_value.is_some())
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
        "{}=; Max-Age=0; HttpOnly; SameSite=Lax; Path={}",
        state.cookie_name,
        issuer_cookie_path(&state.input)
    )) {
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    response
}

fn issuer_cookie_path(input: &RunInput) -> String {
    if input.public_origin.is_some() {
        format!("{}; Secure", super::session_run::ISSUER_PREFIX)
    } else {
        "/".to_owned()
    }
}

fn oauth_error(status: StatusCode, code: &'static str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"error": code})),
    )
        .into_response()
}

/// Emit only a fixed protocol phase. The supervisor's owner-only log can then
/// distinguish a local provider refusal without receiving request material.
fn esignet_refusal(phase: &'static str, status: StatusCode, code: &'static str) -> Response {
    eprintln!("development eSignet stand-in refusal: {phase}");
    oauth_error(status, code)
}

fn esignet_exchange_refusal(
    phase: &'static str,
    status: StatusCode,
    code: &'static str,
) -> Response {
    eprintln!("development eSignet product exchange refusal: {phase}");
    oauth_error(status, code)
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

fn cookie_name(run_id: &str, https: bool) -> String {
    if https {
        format!("__Secure-rstack_dev_session_{run_id}")
    } else {
        format!("rstack_dev_session_{run_id}")
    }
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
    client_id: String,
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
    clients: &BTreeMap<String, BrowserClient>,
    audiences: &BTreeMap<String, BrowserResource>,
) -> Result<Authorization> {
    let values = parse_form(query)?;
    let required = |key: &str| -> Result<&str> {
        values
            .get(key)
            .map(String::as_str)
            .context("missing authorization parameter")
    };
    let client_id = required("client_id")?;
    let client = clients.get(client_id).context("unregistered client")?;
    ensure!(
        required("redirect_uri")? == client.redirect_uri,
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
        client_id: client_id.to_owned(),
        redirect: Url::parse(&client.redirect_uri)?,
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
        let clients = BTreeMap::from([(
            "app".to_owned(),
            BrowserClient::for_callback(
                "app".to_owned(),
                Zeroizing::new("s".repeat(32)),
                "http://127.0.0.1:4000",
                "/callback",
            ),
        )]);
        assert!(parse_authorization(valid, &clients, &audiences).is_ok());
        assert!(parse_authorization(&valid.replace("4000", "4001"), &clients, &audiences).is_err());
        assert!(
            parse_authorization(&valid.replace("S256", "plain"), &clients, &audiences).is_err()
        );
        assert!(
            parse_authorization(&format!("{valid}&state=duplicate"), &clients, &audiences).is_err()
        );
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
            let http = registry_platform_httputil::reqwest_client_builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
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
    fn native_clients_bind_codes_refresh_tokens_and_logout_returns_to_their_registration() {
        let scratch = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef", "project": "/project",
            "ttl_seconds": 1800,
            "plan": {"issuer": origin, "personAudience": "urn:test:people",
                "products": [{"id": "businesses", "product": "breg", "project": ".",
                    "audience": "urn:test:people"}],
                "people": {"person": {"subject": "subject-1", "client": "cli-client",
                    "displayName": "Test Person",
                    "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                        "claims": {"registry_actor_kind": "human", "role": "viewer"}}}}},
                "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_authority": {"principal": "registry_principal", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
            "casework_principals": {}, "binaries": {}
        }))
        .unwrap();
        let issuer = Arc::new(Issuer::create(scratch.path()).unwrap());
        let first_secret = "first-native-client-secret-longer-than-32";
        let second_secret = "second-native-client-secret-longer-than-32";
        let clients = vec![
            BrowserClient::for_callback(
                "native-one".to_owned(),
                Zeroizing::new(first_secret.to_owned()),
                "http://127.0.0.1:4000",
                "/callback",
            ),
            BrowserClient::for_callback(
                "native-two".to_owned(),
                Zeroizing::new(second_secret.to_owned()),
                "http://127.0.0.1:4001",
                "/callback",
            ),
        ];
        let server = BrowserServer::start_preview_with_clients_and_esignet_exchanges(
            listener,
            Arc::new(input),
            issuer,
            clients,
            BTreeSet::from(["person".to_owned()]),
            BTreeSet::from(["businesses".to_owned()]),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let http = registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            server.activate(clock().unwrap() + 1800);
            let verifier = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
            let authorize = |state: &str| format!(
                "{}/authorize?client_id=native-one&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state={state}&nonce=nonce-{state}&scope=openid%20registry.read&resource=urn%3Atest%3Apeople",
                server.origin,
                pkce_challenge(verifier)
            );
            let page = http.get(authorize("cross")).send().await.unwrap();
            let page = page.text().await.unwrap();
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
                .body(format!("transaction={transaction}&identity=person"))
                .send()
                .await
                .unwrap();
            let callback = Url::parse(
                selected
                    .headers()
                    .get(header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
            let cross_code = callback
                .query_pairs()
                .find(|(name, _)| name == "code")
                .unwrap()
                .1
                .to_string();
            let crossed = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("grant_type=authorization_code&client_id=native-two&client_secret={second_secret}&code={cross_code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource=urn%3Atest%3Apeople"))
                .send()
                .await
                .unwrap();
            assert_eq!(crossed.status(), StatusCode::BAD_REQUEST);
            assert_eq!(crossed.json::<Value>().await.unwrap()["error"], "invalid_grant");

            let page = http.get(authorize("own")).send().await.unwrap();
            let page = page.text().await.unwrap();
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
                .body(format!("transaction={transaction}&identity=person"))
                .send()
                .await
                .unwrap();
            let callback = Url::parse(
                selected
                    .headers()
                    .get(header::LOCATION)
                    .unwrap()
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
            let code = callback
                .query_pairs()
                .find(|(name, _)| name == "code")
                .unwrap()
                .1
                .to_string();
            let exchanged = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("grant_type=authorization_code&client_id=native-one&client_secret={first_secret}&code={code}&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fcallback&code_verifier={verifier}&resource=urn%3Atest%3Apeople"))
                .send()
                .await
                .unwrap();
            assert_eq!(exchanged.status(), StatusCode::OK);
            let tokens: Value = exchanged.json().await.unwrap();
            let refresh = tokens["refresh_token"].as_str().unwrap();
            let crossed = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("grant_type=refresh_token&client_id=native-two&client_secret={second_secret}&refresh_token={refresh}&resource=urn%3Atest%3Apeople"))
                .send()
                .await
                .unwrap();
            assert_eq!(crossed.status(), StatusCode::BAD_REQUEST);
            assert_eq!(crossed.json::<Value>().await.unwrap()["error"], "invalid_grant");
            let refreshed = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("grant_type=refresh_token&client_id=native-one&client_secret={first_secret}&refresh_token={refresh}&resource=urn%3Atest%3Apeople"))
                .send()
                .await
                .unwrap();
            assert_eq!(refreshed.status(), StatusCode::OK);

            let wrong_logout = http
                .get(format!("{}/logout?client_id=native-two&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A4000", server.origin))
                .send()
                .await
                .unwrap();
            assert_eq!(wrong_logout.status(), StatusCode::BAD_REQUEST);
            let own_logout = http
                .get(format!("{}/logout?client_id=native-one&post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A4000", server.origin))
                .send()
                .await
                .unwrap();
            assert_eq!(own_logout.status(), StatusCode::SEE_OTHER);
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
            let http = registry_platform_httputil::reqwest_client_builder()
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
                    {"id": "permit-check", "product": "evidence", "project": "evidence",
                        "audience": "evidence-service"}
                ],
                "people": {
                    "breg-only": crate::roles::preview_viewer(serde_json::from_value(json!({
                        "subject": "subject-1", "client": "breg-authored-client",
                        "displayName": "BReg Person", "emailVerified": true,
                        "roles": ["reader"], "claims": {"breg": {"office": "central"}}
                    })).unwrap()),
                    "evidence": {"subject": "subject-2", "client": "evidence-authored-client",
                        "displayName": "Evidence Person",
                        "grants": {"evidence": {"profile": "producer", "scopes": ["evidence.run"],
                            "claims": {"registry_actor_kind": "human", "assertion_role": "producer"}}}},
                    "excluded": {"subject": "subject-3", "client": "excluded-client",
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"]}}},
                    "machine": {"subject": "subject-4", "client": "machine-client",
                        "client_credentials": true,
                        "grants": {"evidence": {"profile": "producer", "scopes": ["evidence.run"]}}}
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
            ("evidence", Product::Evidence, "permit-check"),
            ("excluded", Product::Breg, "businesses"),
            ("machine", Product::Evidence, "permit-check"),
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
        let mut preview = BuildPlan::serving(&["claim"], &[]);
        preview.actor_roles = BTreeMap::from([
            ("breg-only".into(), BTreeSet::from(["resident".into()])),
            ("evidence".into(), BTreeSet::from(["officer".into()])),
        ]);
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
                "evidence".to_owned(),
                "machine".to_owned(),
            ]),
            BTreeSet::from(["businesses".to_owned(), "permit-check".to_owned()]),
            registrations,
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            server.activate(clock().unwrap() + 1800);
            let http = registry_platform_httputil::reqwest_client_builder()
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
            assert!(page.contains("Evidence Person"));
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
            assert!(breg_access.get("email_verified").is_none());
            let breg_identity = claims(breg["id_token"].as_str().unwrap());
            assert_eq!(breg_identity["email"], "breg-only@example.invalid");
            assert_eq!(breg_identity["email_verified"], true);

            let sso = http
                .get(authorize("evidence", "evidence-service", "evidence.run", false))
                .header(header::COOKIE, &cookie)
                .send()
                .await
                .unwrap();
            assert_eq!(sso.status(), StatusCode::SEE_OTHER, "the existing person session skips the picker");
            let empty: Value = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(exchange(&code_from(&sso), "evidence-service"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(empty["scope"], "openid");
            let empty_access = claims(empty["access_token"].as_str().unwrap());
            assert_eq!(empty_access["aud"], "evidence-service");
            assert_eq!(
                empty_access["client_id"],
                "rstack-preview-identity:0123456789abcdef0123456789abcdef"
            );
            assert_eq!(empty_access["sub"], "subject-1");
            assert!(empty_access.get("email_verified").is_none());
            assert_eq!(empty_access["rstack_dev_actor"], "breg-only");
            assert_eq!(empty_access["scope"], "");
            assert!(empty_access.get("office").is_none());
            assert!(empty_access.get("registry_actor_kind").is_none());

            let refreshed: Value = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!(
                    "client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&grant_type=refresh_token&refresh_token={}&resource=evidence-service",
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
            assert!(refreshed_access.get("email_verified").is_none());
            let rotated = refreshed["refresh_token"].as_str().unwrap();
            let initial = empty["refresh_token"].as_str().unwrap();
            assert_ne!(rotated, initial);
            let replayed = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!(
                    "client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&grant_type=refresh_token&refresh_token={initial}&resource=evidence-service"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(replayed.status(), StatusCode::BAD_REQUEST);
            assert_eq!(replayed.json::<Value>().await.unwrap()["error"], "invalid_grant");

            let picker = http
                .get(authorize("fresh", "evidence-service", "evidence.run", true))
                .header(header::COOKIE, &cookie)
                .send()
                .await
                .unwrap();
            assert_eq!(picker.status(), StatusCode::OK);
            let picker = picker.text().await.unwrap();
            assert!(picker.contains("BReg Person"));
            assert!(picker.contains("Evidence Person"));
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
                .body(format!("transaction={transaction}&identity=evidence"))
                .send()
                .await
                .unwrap();
            let evidence: Value = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(exchange(&code_from(&selected), "evidence-service"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let evidence_access = claims(evidence["access_token"].as_str().unwrap());
            assert_eq!(evidence["scope"], "openid evidence.run");
            assert_eq!(evidence_access["client_id"], "evidence-authored-client");
            assert_eq!(evidence_access["assertion_role"], "producer");
            assert_eq!(evidence_access["rstack_dev_actor"], "evidence");
            let evidence_identity = claims(evidence["id_token"].as_str().unwrap());
            assert_eq!(evidence_identity["email"], "evidence@example.invalid");
            assert!(evidence_identity.get("email_verified").is_none());

            // Both actors use the same sign-in. Only the officer can prove the
            // function permission, on the initial call and after renewal.
            let officer_cookie = selected.headers()[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap();
            let audience = "urn:registry-stack:rstack:preview:person-roles";
            for (name, session, expected) in [
                ("resident", cookie.as_str(), ""),
                ("officer", officer_cookie, "flow:role:officer"),
            ] {
                let code = http.get(authorize(name, audience, "flow:role:officer", false))
                    .header(header::COOKIE, session).send().await.unwrap();
                assert_eq!(code.status(), StatusCode::SEE_OTHER);
                let mut form = exchange(&code_from(&code), audience);
                for _ in 0..2 {
                    let reply: Value = http.post(format!("{}/token", server.origin))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(form).send().await.unwrap().json().await.unwrap();
                    let access = claims(reply["access_token"].as_str().unwrap());
                    assert_eq!(access["aud"], audience);
                    assert_eq!(access["client_id"], "app");
                    assert_eq!(access["scope"], expected);
                    assert_eq!(access["registry_actor_kind"], "human");
                    assert!(access["exp"].as_u64().unwrap() - access["iat"].as_u64().unwrap() <= 300);
                    assert!(reply["expires_in"].as_u64().unwrap() <= 300);
                    let refresh = reply["refresh_token"].as_str().unwrap();
                    form = format!("client_id=app&client_secret=a-secret-longer-than-thirty-two-bytes&grant_type=refresh_token&refresh_token={refresh}&resource={audience}");
                }
            }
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
    fn the_authorization_style_matches_the_csp_hash() {
        use base64::engine::general_purpose::STANDARD;

        let source = format!(
            "'sha256-{}'",
            STANDARD.encode(Sha256::digest(AUTHORIZATION_STYLE))
        );
        assert_eq!(source, AUTHORIZATION_STYLE_SOURCE);
    }

    #[test]
    fn concurrent_runs_have_distinct_browser_cookie_names() {
        assert_ne!(
            cookie_name("0123456789abcdef0123456789abcdef", false),
            cookie_name("fedcba9876543210fedcba9876543210", false)
        );
    }

    #[test]
    fn cookie_name_plain_http_has_no_prefix() {
        assert_eq!(cookie_name("abcd", false), "rstack_dev_session_abcd");
    }

    #[test]
    fn cookie_name_https_gets_secure_prefix() {
        assert_eq!(
            cookie_name("abcd", true),
            "__Secure-rstack_dev_session_abcd"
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
                let http = registry_platform_httputil::reqwest_client_builder()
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
                    cookie_name(run_id, false)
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
            let http = registry_platform_httputil::reqwest_client_builder().no_proxy().redirect(reqwest::redirect::Policy::none()).build().unwrap();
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
            let policy = page.headers().get(header::CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap();
            assert_eq!(
                policy,
                format!(
                    "default-src 'none'; style-src {AUTHORIZATION_STYLE_SOURCE}; form-action 'self' http://127.0.0.1:4000; base-uri 'none'; frame-ancestors 'none'"
                )
            );
            let page = page.text().await.unwrap();
            assert!(page.contains("<main class=\"card\">"));
            assert!(page.contains("<fieldset>"));
            assert!(page.contains("class=\"choice\""));
            assert!(page.contains("<form method=\"post\" action=\"/authorize\">"));
            assert!(page.contains("name=\"identity\" value=\"person\" required"));
            assert!(page.contains("<style>"));
            assert!(page.contains("Test &lt;Person&gt;"));
            assert!(!page.contains("Test <Person>"));
            assert!(!page.contains("<script"));
            assert!(!page.contains(" style="));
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
            let response = registry_platform_httputil::reqwest_client_builder()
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

    #[test]
    fn esignet_provider_reproduces_exact_code_and_private_key_jwt_flow() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef", "project": "/project",
            "ttl_seconds": 1800,
            "plan": {"issuer": "http://127.0.0.1:45678",
                "products": [{"product": "breg", "project": ".", "audience": "registry-service"}],
                "people": {
                    "person": {"subject": "synthetic-person", "client": "person-client",
                        "displayName": "External Person",
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"]}}},
                    "other": {"subject": "synthetic-other", "client": "other-client",
                        "displayName": "Other <Person>",
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"]}}},
                    "machine": {"subject": "synthetic-machine", "client": "machine-client",
                        "client_credentials": true,
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"]}}}
                }, "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_authority": {"principal": "sub", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []},
            "casework_principals": {}, "binaries": {}
        }))
        .unwrap();
        let client_key = registry_platform_crypto::generate_private_jwk(
            registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
        )
        .unwrap();
        let provider = Arc::new(super::super::issuer::EsignetIssuer::create(&[4; 32]).unwrap());
        let server = BrowserServer::start_esignet(
            listener,
            Arc::new(input),
            provider.clone(),
            EsignetClient {
                id: "journey-app".to_owned(),
                public_key: client_key.public(),
                redirect_uri: "http://127.0.0.1:4000/session/callback".to_owned(),
            },
            BTreeSet::from([
                "person".to_owned(),
                "other".to_owned(),
                "machine".to_owned(),
            ]),
            None,
        )
        .unwrap();
        server.activate(clock().unwrap() + 1800);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let http = registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            let verifier = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
            let authorize = format!(
                "{}/authorize?client_id=journey-app&redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fsession%2Fcallback&response_type=code&code_challenge={}&code_challenge_method=S256&state=state-1&nonce=nonce-1&scope=openid%20resident-id",
                server.origin,
                pkce_challenge(verifier),
            );
            for absent in ["/.well-known/openid-configuration", "/userinfo", "/logout"] {
                assert_eq!(
                    http.get(format!("{}{absent}", server.origin))
                        .send()
                        .await
                        .unwrap()
                        .status(),
                    StatusCode::NOT_FOUND,
                );
            }
            let foreign_redirect = http
                .get(authorize.replace(
                    "redirect_uri=http%3A%2F%2F127.0.0.1%3A4000%2Fsession%2Fcallback",
                    "redirect_uri=http%3A%2F%2F127.0.0.1%3A4001%2Fsession%2Fcallback",
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(foreign_redirect.status(), StatusCode::BAD_REQUEST);
            let weak = http
                .get(authorize.replace("code_challenge_method=S256", "code_challenge_method=plain"))
                .send()
                .await
                .unwrap();
            assert_eq!(weak.status(), StatusCode::BAD_REQUEST);
            let page = http.get(&authorize).send().await.unwrap();
            assert_eq!(page.status(), StatusCode::OK);
            assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(page.headers()[header::REFERRER_POLICY], "no-referrer");
            assert_eq!(
                page.headers()[header::CONTENT_SECURITY_POLICY]
                    .to_str()
                    .unwrap(),
                format!(
                    "default-src 'none'; style-src {AUTHORIZATION_STYLE_SOURCE}; form-action 'self' http://127.0.0.1:4000; base-uri 'none'; frame-ancestors 'none'"
                )
            );
            let page = page.text().await.unwrap();
            assert!(page.contains(&format!("<style>{AUTHORIZATION_STYLE}</style>")));
            assert!(page.contains("<main class=\"card\">"));
            assert!(page.contains("<p class=\"kicker\">Local eSignet stand-in</p>"));
            assert!(page.contains("<h1>Choose a test person</h1>"));
            assert!(page.contains("<p class=\"intro\">Synthetic development identities only.</p>"));
            assert!(page.contains("<form method=\"post\" action=\"/authorize\">"));
            assert!(page.contains("<fieldset><legend>Available identities</legend>"));
            assert!(page.contains("<div class=\"choices\">"));
            assert!(page.contains(
                "<label class=\"choice\"><input type=\"radio\" name=\"identity\" value=\"person\" required><span>External Person</span></label>"
            ));
            assert!(page.contains(
                "<label class=\"choice\"><input type=\"radio\" name=\"identity\" value=\"other\" required><span>Other &lt;Person&gt;</span></label>"
            ));
            assert!(page.contains("<button type=\"submit\">Sign in</button></fieldset></form>"));
            assert!(!page.contains("Other <Person>"));
            assert!(!page.contains("value=\"machine\""));
            assert!(!page.contains("<script"));
            assert!(!page.contains(" style="));
            let transaction = page
                .split("name=\"transaction\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap();
            let machine = http
                .post(format!("{}/authorize", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(format!("transaction={transaction}&identity=machine"))
                .send()
                .await
                .unwrap();
            assert_eq!(machine.status(), StatusCode::FORBIDDEN);
            assert_eq!(machine.json::<Value>().await.unwrap()["error"], "access_denied");
            let page = http.get(&authorize).send().await.unwrap().text().await.unwrap();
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
                .body(format!("transaction={transaction}&identity=person"))
                .send()
                .await
                .unwrap();
            assert_eq!(selected.status(), StatusCode::SEE_OTHER);
            let callback = Url::parse(selected.headers()[header::LOCATION].to_str().unwrap()).unwrap();
            assert_eq!(callback.query_pairs().count(), 3);
            assert_eq!(
                callback.query_pairs().find(|(name, _)| name == "state").unwrap().1,
                "state-1"
            );
            assert_eq!(
                callback.query_pairs().find(|(name, _)| name == "iss").unwrap().1,
                server.origin
            );
            let code = callback
                .query_pairs()
                .find(|(name, _)| name == "code")
                .unwrap()
                .1
                .into_owned();

            let secret_form = form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "authorization_code")
                .append_pair("client_id", "journey-app")
                .append_pair("client_secret", "not-supported")
                .append_pair("code", &code)
                .append_pair("redirect_uri", "http://127.0.0.1:4000/session/callback")
                .append_pair("code_verifier", verifier)
                .finish();
            let secret = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(secret_form)
                .send()
                .await
                .unwrap();
            assert_eq!(secret.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(secret.json::<Value>().await.unwrap()["error"], "invalid_client");

            let now = clock().unwrap();
            let assertion_claims = serde_json::to_vec(&json!({
                "iss": "journey-app", "sub": "journey-app", "aud": server.origin,
                "iat": now, "exp": now + 60, "jti": "one-client-assertion"
            }))
            .unwrap();
            let assertion = registry_platform_crypto::jws::sign_compact_jws(
                serde_json::Map::from_iter([(
                    "typ".to_owned(),
                    json!("client-authentication+jwt"),
                )]),
                &assertion_claims,
                &registry_platform_crypto::LocalJwkSigner::new(client_key).unwrap(),
            )
            .await
            .unwrap();
            let token_form = form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "authorization_code")
                .append_pair("client_id", "journey-app")
                .append_pair(
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                )
                .append_pair("client_assertion", &assertion)
                .append_pair("code", &code)
                .append_pair("redirect_uri", "http://127.0.0.1:4000/session/callback")
                .append_pair("code_verifier", verifier)
                .finish();
            let exchanged = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(token_form.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(exchanged.status(), StatusCode::OK);
            let tokens: Value = exchanged.json().await.unwrap();
            assert_eq!(tokens["token_type"], "Bearer");
            let access = tokens["access_token"].as_str().unwrap();
            let access_claims: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(access.split('.').nth(1).unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(access_claims["registry_posture"], "development");
            assert_eq!(access_claims["scope"], "openid resident-id");
            let identity = tokens["id_token"].as_str().unwrap();
            let claims: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD.decode(identity.split('.').nth(1).unwrap()).unwrap(),
            )
            .unwrap();
            assert_eq!(claims["aud"], "journey-app");
            assert_eq!(claims["nonce"], "nonce-1");
            assert_eq!(
                claims["sub"],
                provider.pairwise_subject("journey-app", "synthetic-person")
            );
            assert!(claims.get("name").is_none());

            let replay = http
                .post(format!("{}/token", server.origin))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(token_form)
                .send()
                .await
                .unwrap();
            assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(replay.json::<Value>().await.unwrap()["error"], "invalid_client");
        });
    }

    #[test]
    fn esignet_product_exchange_binds_each_provider_and_downstream_client() {
        use registry_platform_oidc::{
            AccessTokenAlgorithm, JwksFetcher, JwksFetcherConfig, OidcError, TokenVerifier,
            TokenVerifierConfig, ASSERTION_ISSUER_CLAIM,
        };

        let scratch = tempfile::tempdir().unwrap();
        let run_root = scratch.path().join("run");
        std::fs::create_dir(&run_root).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef", "project": "/project",
            "ttl_seconds": 1800,
            "plan": {"issuer": origin,
                "products": [
                    {"id": "businesses", "product": "breg", "project": ".", "audience": "registry-service"},
                    {"id": "reviews", "product": "casework", "project": ".", "audience": "casework-service"}
                ],
                "people": {
                    "resident": {"subject": "resident-subject", "client": "resident-cli",
                        "displayName": "Resident", "email_verified": true,
                        "grants": {
                            "breg": {"profile": "viewer", "scopes": ["registry.read", "casework:work"],
                                "claims": {"registry_actor_kind": "human"}},
                            "casework": {"profile": "staff", "scopes": ["casework:work"],
                                "claims": {"registry_actor_kind": "human"}}
                        }},
                    "registrar": {"subject": "registrar-subject", "client": "registrar-cli",
                        "displayName": "Registrar", "email_verified": true,
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                            "claims": {"registry_actor_kind": "human"}}}}
                }, "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_projects": {"businesses": {"principal": "sub", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []}},
            "casework_principals": {"staff": "sub"}, "binaries": {}
        }))
        .unwrap();
        let mut input = input;
        input.breg_authority = None;
        let project = registry_platform_yaml::LocalId::new("businesses").unwrap();
        let reviews = registry_platform_yaml::LocalId::new("reviews").unwrap();
        for person in input.plan.people.values_mut() {
            let grant = person.grants.remove(&Product::Breg).unwrap();
            person.project_grants.insert(project.clone(), grant);
            if let Some(grant) = person.grants.remove(&Product::Casework) {
                person.project_grants.insert(reviews.clone(), grant);
            }
        }
        let first_provider =
            Arc::new(super::super::issuer::EsignetIssuer::create(&[5; 32]).unwrap());
        let second_provider =
            Arc::new(super::super::issuer::EsignetIssuer::create(&[6; 32]).unwrap());
        let first_client_key = registry_platform_crypto::generate_private_jwk(
            registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
        )
        .unwrap();
        let second_client_key = registry_platform_crypto::generate_private_jwk(
            registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
        )
        .unwrap();
        let exchanges = vec![
            EsignetExchangeClient {
                kind: "resident".to_owned(),
                provider_issuer: "http://127.0.0.1:41001".to_owned(),
                provider_client_id: "resident-login".to_owned(),
                provider_key: first_provider.public_key(),
                client_id: "resident-product".to_owned(),
                public_key: first_client_key.public(),
                product_scopes: BTreeMap::from([
                    (
                        "businesses".to_owned(),
                        BTreeSet::from(["registry.read".to_owned()]),
                    ),
                    (
                        "reviews".to_owned(),
                        BTreeSet::from(["casework:work".to_owned()]),
                    ),
                ]),
                subjects: first_provider
                    .subject_bindings(
                        &input,
                        "resident-login",
                        &BTreeSet::from(["resident".to_owned()]),
                    )
                    .unwrap(),
            },
            EsignetExchangeClient {
                kind: "registrar".to_owned(),
                provider_issuer: "http://127.0.0.1:41002".to_owned(),
                provider_client_id: "registrar-login".to_owned(),
                provider_key: second_provider.public_key(),
                client_id: "registrar-product".to_owned(),
                public_key: second_client_key.public(),
                product_scopes: BTreeMap::from([("businesses".to_owned(), BTreeSet::new())]),
                subjects: second_provider
                    .subject_bindings(
                        &input,
                        "registrar-login",
                        &BTreeSet::from(["registrar".to_owned()]),
                    )
                    .unwrap(),
            },
        ];
        let server = BrowserServer::start_preview_with_clients_and_esignet_exchanges(
            listener,
            Arc::new(input),
            Arc::new(Issuer::create(&run_root).unwrap()),
            Vec::new(),
            BTreeSet::from(["resident".to_owned(), "registrar".to_owned()]),
            BTreeSet::from(["businesses".to_owned(), "reviews".to_owned()]),
            exchanges,
            Vec::new(),
        )
        .unwrap();
        server.activate(clock().unwrap() + 1800);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let now = clock().unwrap();
            let first_identity = first_provider
                .sign_id_token(
                    "http://127.0.0.1:41001",
                    "resident-login",
                    &first_provider.pairwise_subject("resident-login", "resident-subject"),
                    "resident-nonce",
                    "resident-access",
                    now + 1800,
                )
                .await
                .unwrap();
            let second_identity = second_provider
                .sign_id_token(
                    "http://127.0.0.1:41002",
                    "registrar-login",
                    &second_provider.pairwise_subject("registrar-login", "registrar-subject"),
                    "registrar-nonce",
                    "registrar-access",
                    now + 1800,
                )
                .await
                .unwrap();
            let http = registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .build()
                .unwrap();
            let assertion = |key: registry_platform_crypto::PrivateJwk,
                             client: &'static str,
                             jti: &'static str| {
                let audience = server.origin.clone();
                async move {
                    registry_platform_crypto::jws::sign_compact_jws(
                        serde_json::Map::from_iter([(
                            "typ".to_owned(),
                            json!("client-authentication+jwt"),
                        )]),
                        &serde_json::to_vec(&json!({
                            "iss": client, "sub": client, "aud": audience,
                            "iat": now, "exp": now + 60, "jti": jti,
                        }))
                        .unwrap(),
                        &registry_platform_crypto::LocalJwkSigner::new(key).unwrap(),
                    )
                    .await
                    .unwrap()
                }
            };
            let exchange_for = |client: &str,
                                assertion: &str,
                                identity: &str,
                                scope: Option<&str>,
                                resource: &str| {
                let mut form = form_urlencoded::Serializer::new(String::new());
                form.append_pair(
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                )
                .append_pair("client_id", client)
                .append_pair("client_assertion_type", CLIENT_ASSERTION_TYPE)
                .append_pair("client_assertion", assertion)
                .append_pair("subject_token", identity)
                .append_pair(
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:id_token",
                )
                .append_pair(
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:access_token",
                )
                .append_pair("resource", resource);
                if let Some(scope) = scope {
                    form.append_pair("scope", scope);
                }
                form.finish()
            };
            let post = |body: String| {
                http.post(format!("{}/token", server.origin))
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(body)
            };
            let jwks = Arc::new(JwksFetcher::new_with_fetch_url_policy(
                format!("{}/jwks", server.origin),
                JwksFetcherConfig::defaults(),
                registry_platform_httputil::FetchUrlPolicy::https_or_loopback(),
            ));
            let verifier_for = |client: &str, authority: &str| {
                TokenVerifier::new(
                    TokenVerifierConfig::access_token_profile(
                        server.origin.clone(),
                        vec!["registry-service".to_owned()],
                        vec![AccessTokenAlgorithm::ES256.to_jsonwebtoken()],
                        vec!["at+jwt".to_owned()],
                    )
                    .with_allowed_clients(vec![client.to_owned()])
                    .with_assertion_issuers(BTreeMap::from([(
                        client.to_owned(),
                        vec![authority.to_owned()],
                    )])),
                    jwks.clone(),
                )
            };

            let crossed_assertion = assertion(
                second_client_key.clone(),
                "registrar-product",
                "cross-provider",
            )
            .await;
            let crossed = post(exchange_for(
                "registrar-product",
                &crossed_assertion,
                &first_identity,
                None,
                "registry-service",
            ))
            .send()
            .await
            .unwrap();
            assert_eq!(crossed.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                crossed.json::<Value>().await.unwrap()["error"],
                "invalid_grant"
            );

            let wrong_key_assertion = assertion(
                second_client_key.clone(),
                "resident-product",
                "wrong-downstream-key",
            )
            .await;
            let wrong_key = post(exchange_for(
                "resident-product",
                &wrong_key_assertion,
                &first_identity,
                Some("registry.read"),
                "registry-service",
            ))
            .send()
            .await
            .unwrap();
            assert_eq!(wrong_key.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                wrong_key.json::<Value>().await.unwrap()["error"],
                "invalid_client"
            );

            let wrong_audience_identity = first_provider
                .sign_id_token(
                    "http://127.0.0.1:41001",
                    "another-login",
                    &first_provider.pairwise_subject("resident-login", "resident-subject"),
                    "wrong-audience-nonce",
                    "wrong-audience-access",
                    now + 1800,
                )
                .await
                .unwrap();
            let wrong_audience_assertion = assertion(
                first_client_key.clone(),
                "resident-product",
                "wrong-provider-audience",
            )
            .await;
            let wrong_audience = post(exchange_for(
                "resident-product",
                &wrong_audience_assertion,
                &wrong_audience_identity,
                Some("registry.read"),
                "registry-service",
            ))
            .send()
            .await
            .unwrap();
            assert_eq!(wrong_audience.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                wrong_audience.json::<Value>().await.unwrap()["error"],
                "invalid_grant"
            );

            let wrong_scope_assertion = assertion(
                first_client_key.clone(),
                "resident-product",
                "wrong-product-scope",
            )
            .await;
            let wrong_scope_form = exchange_for(
                "resident-product",
                &wrong_scope_assertion,
                &first_identity,
                Some("registry.write"),
                "registry-service",
            );
            let wrong_scope = post(wrong_scope_form).send().await.unwrap();
            assert_eq!(wrong_scope.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                wrong_scope.json::<Value>().await.unwrap()["error"],
                "invalid_scope"
            );

            for (resource, scope, status, error) in [
                (
                    "casework-service",
                    Some("casework:work"),
                    StatusCode::OK,
                    None,
                ),
                (
                    "registry-service",
                    Some("casework:work"),
                    StatusCode::BAD_REQUEST,
                    Some("invalid_scope"),
                ),
                (
                    "another-service",
                    Some("registry.read"),
                    StatusCode::BAD_REQUEST,
                    Some("invalid_target"),
                ),
            ] {
                let jti = match resource {
                    "casework-service" => "review-audience-scope",
                    "registry-service" => "another-audience-scope",
                    _ => "another-audience",
                };
                let signed = assertion(first_client_key.clone(), "resident-product", jti).await;
                let answer = post(exchange_for(
                    "resident-product",
                    &signed,
                    &first_identity,
                    scope,
                    resource,
                ))
                .send()
                .await
                .unwrap();
                assert_eq!(answer.status(), status);
                let answer = answer.json::<Value>().await.unwrap();
                if let Some(error) = error {
                    assert_eq!(answer["error"], error);
                } else {
                    assert_eq!(answer["scope"], "casework:work");
                }
            }

            // Casework exists in this run, but this kind is admitted only to BReg.
            let signed = assertion(
                second_client_key.clone(),
                "registrar-product",
                "other-kind-audience",
            )
            .await;
            let answer = post(exchange_for(
                "registrar-product",
                &signed,
                &second_identity,
                None,
                "casework-service",
            ))
            .send()
            .await
            .unwrap();
            assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
            assert_eq!(
                answer.json::<Value>().await.unwrap()["error"],
                "invalid_target"
            );

            for (
                client,
                key,
                identity,
                requested_scope,
                expected_scope,
                expected_actor,
                expected_subject,
                provider_issuer,
                jti,
            ) in [
                (
                    "resident-product",
                    first_client_key,
                    first_identity.as_str(),
                    Some("registry.read"),
                    "registry.read",
                    "resident",
                    first_provider.pairwise_subject("resident-login", "resident-subject"),
                    "http://127.0.0.1:41001",
                    "resident-exchange",
                ),
                (
                    "registrar-product",
                    second_client_key,
                    second_identity.as_str(),
                    None,
                    "",
                    "registrar",
                    second_provider.pairwise_subject("registrar-login", "registrar-subject"),
                    "http://127.0.0.1:41002",
                    "registrar-exchange",
                ),
            ] {
                let signed = assertion(key, client, jti).await;
                let answer = post(exchange_for(
                    client,
                    &signed,
                    identity,
                    requested_scope,
                    "registry-service",
                ))
                .send()
                .await
                .unwrap();
                assert_eq!(answer.status(), StatusCode::OK);
                let answer: Value = answer.json().await.unwrap();
                assert_eq!(
                    answer["issued_token_type"],
                    "urn:ietf:params:oauth:token-type:access_token"
                );
                if expected_scope.is_empty() {
                    assert!(answer.get("scope").is_none());
                } else {
                    assert_eq!(answer["scope"], expected_scope);
                }
                let access_token = answer["access_token"].as_str().unwrap();
                let verified = verifier_for(client, provider_issuer)
                    .verify(access_token)
                    .await
                    .expect("the product admits the verified external assertion issuer");
                assert_eq!(
                    verified.claims.extra[ASSERTION_ISSUER_CLAIM],
                    provider_issuer
                );
                assert!(matches!(
                    verifier_for(client, &server.origin)
                        .verify(access_token)
                        .await,
                    Err(OidcError::AssertionIssuerNotAllowed)
                ));
                let encoded = access_token.split('.').nth(1).unwrap();
                let claims: Value =
                    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).unwrap()).unwrap();
                assert_eq!(claims["aud"], "registry-service");
                assert_eq!(claims["sub"], expected_subject);
                assert_eq!(claims["client_id"], client);
                assert_eq!(claims["scope"], expected_scope);
                assert_eq!(claims["rstack_dev_actor"], expected_actor);
                assert!(claims.get("email_verified").is_none());
                assert_eq!(claims["registry_actor_kind"], "human");
                assert_eq!(claims["registry_posture"], "development");
            }
        });
    }

    #[test]
    fn external_sign_in_dev_issuer_enforces_per_audience_scopes_and_refuses_out_of_grant_exchanges()
    {
        // R1 and R2: a two-product external sign-in gives each audience only the
        // role scopes for that product, and refuses another kind's client,
        // another provider's ID token, an audience outside the kind, and a scope
        // outside the grant (both unconfigured and outside the person's role grant).
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let run_root = dir.path().join("run");
        std::fs::create_dir_all(&run_root).unwrap();
        let mut input: RunInput = serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef",
            "project": dir.path(),
            "ttl_seconds": 1800,
            "plan": {
                "issuer": origin,
                "products": [
                    {"id": "businesses", "product": "breg", "project": ".", "audience": "registry-service"},
                    {"id": "reviews", "product": "casework", "project": ".", "audience": "casework-service"}
                ],
                "people": {
                    "resident": {"subject": "resident-subject", "client": "resident-cli",
                        "displayName": "Resident",
                        "grants": {
                            "breg": {"profile": "viewer", "scopes": ["registry.read"],
                                "claims": {"registry_actor_kind": "human"}},
                            "casework": {"profile": "applicant", "scopes": ["casework:apply"],
                                "claims": {"registry_actor_kind": "human"}}
                        }},
                    "registrar": {"subject": "registrar-subject", "client": "registrar-cli",
                        "displayName": "Registrar",
                        "grants": {"breg": {"profile": "viewer", "scopes": ["registry.read"],
                            "claims": {"registry_actor_kind": "human"}}}}
                }, "journeyFile": "dev-journeys.yaml"},
            "schema_people": [],
            "breg_projects": {"businesses": {"principal": "sub", "purpose": false,
                "requires_postgis": false, "encrypts_fields": false, "named_clients": []}},
            "casework_principals": {"applicant": "sub"}, "binaries": {}
        }))
        .unwrap();
        input.breg_authority = None;
        let businesses = registry_platform_yaml::LocalId::new("businesses").unwrap();
        let reviews = registry_platform_yaml::LocalId::new("reviews").unwrap();
        for person in input.plan.people.values_mut() {
            let grant = person.grants.remove(&Product::Breg).unwrap();
            person.project_grants.insert(businesses.clone(), grant);
            if let Some(grant) = person.grants.remove(&Product::Casework) {
                person.project_grants.insert(reviews.clone(), grant);
            }
        }
        let provider_a = Arc::new(super::super::issuer::EsignetIssuer::create(&[7; 32]).unwrap());
        let provider_b = Arc::new(super::super::issuer::EsignetIssuer::create(&[8; 32]).unwrap());
        let resident_key = registry_platform_crypto::generate_private_jwk(
            registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
        )
        .unwrap();
        let registrar_key = registry_platform_crypto::generate_private_jwk(
            registry_platform_crypto::GeneratedKeyAlgorithm::Es256,
        )
        .unwrap();
        let exchanges = vec![
            EsignetExchangeClient {
                kind: "resident".to_owned(),
                provider_issuer: "http://127.0.0.1:42001".to_owned(),
                provider_client_id: "resident-login".to_owned(),
                provider_key: provider_a.public_key(),
                client_id: "resident-exchange".to_owned(),
                public_key: resident_key.public(),
                product_scopes: BTreeMap::from([
                    (
                        "businesses".to_owned(),
                        BTreeSet::from(["registry.read".to_owned()]),
                    ),
                    (
                        "reviews".to_owned(),
                        // Includes an extra scope not in the resident's role grant to prove
                        // the person's role grant still bounds issuance.
                        BTreeSet::from([
                            "casework:apply".to_owned(),
                            "casework:staff-only".to_owned(),
                        ]),
                    ),
                ]),
                subjects: provider_a
                    .subject_bindings(
                        &input,
                        "resident-login",
                        &BTreeSet::from(["resident".to_owned()]),
                    )
                    .unwrap(),
            },
            EsignetExchangeClient {
                kind: "registrar".to_owned(),
                provider_issuer: "http://127.0.0.1:42002".to_owned(),
                provider_client_id: "registrar-login".to_owned(),
                provider_key: provider_b.public_key(),
                client_id: "registrar-exchange".to_owned(),
                public_key: registrar_key.public(),
                product_scopes: BTreeMap::from([("businesses".to_owned(), BTreeSet::new())]),
                subjects: provider_b
                    .subject_bindings(
                        &input,
                        "registrar-login",
                        &BTreeSet::from(["registrar".to_owned()]),
                    )
                    .unwrap(),
            },
        ];
        let server = BrowserServer::start_preview_with_clients_and_esignet_exchanges(
            listener,
            Arc::new(input),
            Arc::new(Issuer::create(&run_root).unwrap()),
            Vec::new(),
            BTreeSet::from(["resident".to_owned(), "registrar".to_owned()]),
            BTreeSet::from(["businesses".to_owned(), "reviews".to_owned()]),
            exchanges,
            Vec::new(),
        )
        .unwrap();
        server.activate(clock().unwrap() + 1800);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let now = clock().unwrap();
            let resident_nonce = random_id().unwrap();
            let resident_id_token = provider_a
                .sign_id_token(
                    "http://127.0.0.1:42001",
                    "resident-login",
                    &provider_a.pairwise_subject("resident-login", "resident-subject"),
                    &resident_nonce,
                    "r1-access",
                    now + 1800,
                )
                .await
                .unwrap();
            let registrar_nonce = random_id().unwrap();
            let registrar_id_token = provider_b
                .sign_id_token(
                    "http://127.0.0.1:42002",
                    "registrar-login",
                    &provider_b.pairwise_subject("registrar-login", "registrar-subject"),
                    &registrar_nonce,
                    "r2-access",
                    now + 1800,
                )
                .await
                .unwrap();
            let http = registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .build()
                .unwrap();
            let exchange = |client: &'static str,
                            key: registry_platform_crypto::PrivateJwk,
                            id_token: zeroize::Zeroizing<String>,
                            resource: &'static str,
                            scope: Option<&'static str>,
                            jti: &'static str| {
                let origin = server.origin.clone();
                let http = http.clone();
                async move {
                    let assertion = registry_platform_crypto::jws::sign_compact_jws(
                        serde_json::Map::from_iter([(
                            "typ".to_owned(),
                            json!("client-authentication+jwt"),
                        )]),
                        &serde_json::to_vec(&json!({
                            "iss": client, "sub": client, "aud": origin,
                            "iat": now, "exp": now + 60, "jti": jti,
                        }))
                        .unwrap(),
                        &registry_platform_crypto::LocalJwkSigner::new(key).unwrap(),
                    )
                    .await
                    .unwrap();
                    let mut form = form_urlencoded::Serializer::new(String::new());
                    form.append_pair(
                        "grant_type",
                        "urn:ietf:params:oauth:grant-type:token-exchange",
                    )
                    .append_pair("client_id", client)
                    .append_pair("client_assertion_type", CLIENT_ASSERTION_TYPE)
                    .append_pair("client_assertion", &assertion)
                    .append_pair("subject_token", &id_token)
                    .append_pair(
                        "subject_token_type",
                        "urn:ietf:params:oauth:token-type:id_token",
                    )
                    .append_pair(
                        "requested_token_type",
                        "urn:ietf:params:oauth:token-type:access_token",
                    )
                    .append_pair("resource", resource);
                    if let Some(scope) = scope {
                        form.append_pair("scope", scope);
                    }
                    let response = http
                        .post(format!("{origin}/token"))
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(form.finish())
                        .send()
                        .await
                        .unwrap();
                    let status = response.status();
                    let body: Value = response.json().await.unwrap();
                    (status, body)
                }
            };

            // R1: two-product external sign-in receives exact per-audience scopes.
            for (resource, expected_scope, jti) in [
                ("registry-service", "registry.read", "r1-breg"),
                ("casework-service", "casework:apply", "r1-casework"),
            ] {
                let (status, body) = exchange(
                    "resident-exchange",
                    resident_key.clone(),
                    resident_id_token.clone(),
                    resource,
                    Some(expected_scope),
                    jti,
                )
                .await;
                assert_eq!(status, StatusCode::OK, "{resource}: {body}");
                assert_eq!(body["scope"], expected_scope);
                let token = body["access_token"].as_str().unwrap();
                let payload = token.split('.').nth(1).unwrap();
                let claims: Value =
                    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
                assert_eq!(claims["aud"], resource);
                assert_eq!(claims["scope"], expected_scope);
                assert_eq!(claims["client_id"], "resident-exchange");
                assert_eq!(
                    claims[registry_platform_oidc::ASSERTION_ISSUER_CLAIM],
                    "http://127.0.0.1:42001"
                );
            }

            // R2a: another kind's client presenting resident's ID token is refused.
            let (status, body) = exchange(
                "registrar-exchange",
                registrar_key.clone(),
                resident_id_token.clone(),
                "registry-service",
                None,
                "r2-other-client",
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body["error"], "invalid_grant");

            // R2b: another provider's ID token presented to resident's exchange client is refused.
            let (status, body) = exchange(
                "resident-exchange",
                resident_key.clone(),
                registrar_id_token.clone(),
                "registry-service",
                Some("registry.read"),
                "r2-other-provider",
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(body["error"], "invalid_grant");

            // R2c: an audience outside the kind is refused (both unlisted product and unknown).
            for (client, key, id_token, resource, scope, jti) in [
                (
                    "registrar-exchange",
                    registrar_key.clone(),
                    registrar_id_token.clone(),
                    "casework-service",
                    None,
                    "r2-out-of-kind-aud",
                ),
                (
                    "resident-exchange",
                    resident_key.clone(),
                    resident_id_token.clone(),
                    "unknown-service",
                    Some("registry.read"),
                    "r2-unknown-aud",
                ),
            ] {
                let (status, body) = exchange(client, key, id_token, resource, scope, jti).await;
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(body["error"], "invalid_target");
            }

            // R2d: a scope outside the grant is refused (cross-product scope,
            // role-ungranted scope, and any scope on a scope-free product).
            for (client, key, id_token, resource, scope, jti) in [
                (
                    "resident-exchange",
                    resident_key.clone(),
                    resident_id_token.clone(),
                    "registry-service",
                    Some("casework:apply"),
                    "r2-cross-product-scope",
                ),
                (
                    "resident-exchange",
                    resident_key.clone(),
                    resident_id_token.clone(),
                    "casework-service",
                    Some("casework:staff-only"),
                    "r2-outside-role-grant",
                ),
                (
                    "registrar-exchange",
                    registrar_key.clone(),
                    registrar_id_token.clone(),
                    "registry-service",
                    Some("registry.read"),
                    "r2-scope-on-empty-grant",
                ),
            ] {
                let (status, body) = exchange(client, key, id_token, resource, scope, jti).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{jti}: {body}");
                assert_eq!(body["error"], "invalid_scope");
            }
        });
    }
}

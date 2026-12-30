// SPDX-License-Identifier: Apache-2.0

//! A server-rendered page where a signed-in person reviews and submits their
//! own Base Registry Engine Proposal.
//!
//! The page is an OpenID Connect relying party and a confidential OAuth
//! client. It signs a person in with the authorization code flow, keeps the
//! person's access token server-side in a bounded in-memory session, reads
//! the draft and the record it changes under that token, and submits exactly
//! the action it rendered. It has no authority of its own: every read and
//! every submit is the registry's decision about the signed-in person.

// A handler step that refuses answers with the rendered refusal page itself,
// so its error is an HTTP response, carried to the handler once and returned.
#![allow(clippy::result_large_err)]

pub mod check;
mod config;
mod journal;
mod pages;
mod registry;
#[cfg(feature = "schema")]
pub mod schema;
mod session;
mod signin;
mod templates;

pub use config::{
    check_runtime, LogLevel, RuntimeCheck, RuntimeConfig, RuntimeConfigError, RUNTIME_API_VERSION,
    RUNTIME_KIND,
};

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, MethodRouter};
use axum::Router;
use clap::{value_parser, Arg, ArgAction, Command};
use jsonwebtoken::Algorithm;
use registry_breg_client::{BaseRegistryClient, BaseRegistryClientConfig};
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_config::{
    DevelopmentSetting, FoundSetting, Posture, PostureReport, SettingOrigin,
};
use registry_platform_crypto::PrivateJwk;
use registry_platform_httpsec::{security_headers, CspBuilder};
use registry_platform_httputil::client::{PrivateKeyJwt, PrivateKeyJwtConfig};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{
    fetch_discovery_for_issuer, IssuerNetworkPolicy, JwksFetcher, JwksFetcherConfig,
    OidcDiscoveryConfig, TokenVerifier, TokenVerifierConfig,
};
use registry_platform_ratelimit::token_bucket::{
    TokenBucketConfig, TokenBucketError, TokenBucketLimiter,
};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use crate::check::OutputFormat;
use crate::config::{allowed_discovered_endpoint, describe_secret_failure, RateLimitConfig};
use crate::journal::Journal;
use crate::session::{well_formed_token, Store};
use crate::templates::Templates;

/// The one key of the global sign-in limit.
const GLOBAL_SIGN_IN_KEY: &str = "global";
/// The largest form body the page reads.
const MAXIMUM_FORM_BYTES: usize = 16 * 1024;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);
const MAXIMUM_DISCOVERY_BYTES: u64 = 64 * 1024;
/// Clock skew tolerated on an ID token's time claims.
const ID_TOKEN_LEEWAY: Duration = Duration::from_secs(60);
/// The asymmetric algorithms an ID token may be signed with.
const ID_TOKEN_ALGORITHMS: [Algorithm; 5] = [
    Algorithm::EdDSA,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::RS256,
    Algorithm::PS256,
];

/// The complete clap command tree, built so help and the CLI reference can
/// render it.
#[must_use]
pub fn command() -> Command {
    Command::new("confirmation")
        .version(registry_platform_buildinfo::DISPLAY_VERSION)
        .about("Serve Registry Confirmation, where a signed-in person reviews and submits a draft request")
        .arg(
            Arg::new("runtime-config")
                .long("runtime-config")
                .value_name("FILE")
                .help("Runtime configuration file")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("posture")
                .long("posture")
                .global(true)
                .value_name("POSTURE")
                .help("Declared posture: development or production. Unset means production."),
        )
        .subcommand_required(true)
        .subcommand(
            Command::new("check")
                .arg(
                    Arg::new("production")
                        .long("production")
                        .action(ArgAction::SetTrue)
                        .help("Declare production posture."),
                )
                .about("Check the runtime file offline, reading no secret and opening no socket")
                .long_about(
                    "Check the runtime file offline, reading no secret and opening no socket.\n\n\
                     The check reads the runtime file as `serve` does, with no secret material, \
                     network call, audit file, or listener. It does not prove that a secret the \
                     file names resolves or that the audit directory can be opened: `serve` \
                     proves both when it starts.",
                )
                .arg(
                    Arg::new("format")
                        .long("format")
                        .help("Emit the selected command's report in this format")
                        .value_parser(value_parser!(OutputFormat))
                        .default_value("human"),
                )
                .arg(
                    Arg::new("deny-warnings")
                        .long("deny-warnings")
                        .help("Exit 1 when a warning is reported. Development posture listings do not count.")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("environment")
                        .long("environment")
                        .help(
                            "Fill `${NAME}` expressions in the runtime file from the process \
                             environment and check the values they produce. Without it, each \
                             expression is checked by syntax and position only",
                        )
                        .action(ArgAction::SetTrue),
                ),
        )
        .subcommand(Command::new("serve").about("Serve the review page until it is terminated"))
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("{0}")]
    Posture(String),
    #[error("{0}")]
    Secret(String),
    #[error("signIn.clientKeyRef does not hold a private JWK the page can sign with")]
    ClientKey,
    #[error("the provider's OpenID discovery document could not be used: {0}")]
    Discovery(String),
    #[error("the confidential sign-in client could not be configured: {0}")]
    SignInClient(String),
    #[error("the registry client could not be configured: {0}")]
    Registry(String),
    #[error("the audit journal could not be opened: {0}")]
    Audit(String),
    #[error("the page templates could not be compiled: {0}")]
    Templates(String),
    #[error("rateLimits could not be configured")]
    Limits,
}

/// Cookie names and attributes for the declared transport.
pub(crate) struct Cookies {
    pub session: &'static str,
    pub sign_in: &'static str,
    pub secure: bool,
}

impl Cookies {
    fn for_mode(plaintext_origin: bool) -> Self {
        if plaintext_origin {
            // Plain HTTP cannot carry a Secure cookie, and a
            // `__Host-` name requires one.
            Self {
                session: "confirmation-session",
                sign_in: "confirmation-signin",
                secure: false,
            }
        } else {
            Self {
                session: "__Host-confirmation-session",
                sign_in: "__Host-confirmation-signin",
                secure: true,
            }
        }
    }

    pub(crate) fn set(
        &self,
        name: &str,
        value: &str,
        max_age: u64,
        same_site: &str,
    ) -> HeaderValue {
        let secure = if self.secure { "; Secure" } else { "" };
        HeaderValue::from_str(&format!(
            "{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite={same_site}{secure}"
        ))
        .expect("cookie names, tokens, and attributes are header-safe")
    }

    pub(crate) fn clear(&self, name: &str, same_site: &str) -> HeaderValue {
        self.set(name, "", 0, same_site)
    }
}

/// Everything a request handler shares.
pub(crate) struct App {
    pub(crate) posture: PostureReport,
    pub issuer: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub resource: String,
    pub action: String,
    pub target_input: String,
    pub access_profile: String,
    pub authorization_endpoint: Url,
    /// Whether the provider promises an `iss` parameter on every
    /// authorization response (RFC 9207), which then becomes required.
    pub requires_iss: bool,
    pub redirect_uri: Url,
    pub sign_in_client: PrivateKeyJwt,
    pub verifier: TokenVerifier,
    pub registry: BaseRegistryClient,
    pub templates: Templates,
    pub sessions: Store,
    pub journal: Journal,
    /// Keyed by the signed-in person a session names.
    pub per_citizen: TokenBucketLimiter,
    /// One bucket for everyone on the unauthenticated sign-in routes.
    pub global_sign_in: TokenBucketLimiter,
    pub cookies: Cookies,
    pub maximum_session: Duration,
    pub sign_in_lifetime: Duration,
}

/// A stable machine-readable refusal, rendered as an HTML page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Problem {
    NotFound,
    MethodNotAllowed,
    RequestTooLarge,
    FormRefused,
    CsrfRefused,
    ReturnPathRefused,
    SignInRefused,
    SignInUnavailable,
    SessionsExhausted,
    SignInsExhausted,
    AuditUnavailable,
    RegistryUnavailable,
    RegistryRefused,
    ActionChanged,
    RequestConflict,
    RateLimited,
    Internal,
}

impl Problem {
    const fn parts(self) -> (StatusCode, &'static str, &'static str, &'static str) {
        match self {
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                "not-found",
                "Not found",
                "There is no request to review here. Check the link you were given.",
            ),
            Self::MethodNotAllowed => (
                StatusCode::METHOD_NOT_ALLOWED,
                "method-not-allowed",
                "Not allowed",
                "This page does not accept that kind of request.",
            ),
            Self::RequestTooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "request-too-large",
                "Request too large",
                "The form sent was larger than this page accepts.",
            ),
            Self::FormRefused => (
                StatusCode::BAD_REQUEST,
                "form-refused",
                "Form not accepted",
                "The form sent was not one this page rendered. Open the request again.",
            ),
            Self::CsrfRefused => (
                StatusCode::FORBIDDEN,
                "csrf-refused",
                "Form expired",
                "This form is no longer valid. Open the request again and submit from there.",
            ),
            Self::ReturnPathRefused => (
                StatusCode::BAD_REQUEST,
                "return-path-refused",
                "Sign-in link not accepted",
                "Sign-in can only return to a request page. Use the link you were given.",
            ),
            Self::SignInRefused => (
                StatusCode::BAD_REQUEST,
                "sign-in-refused",
                "Sign-in did not complete",
                "Sign-in could not be completed. Open the link you were given and sign in again.",
            ),
            Self::SignInUnavailable => (
                StatusCode::BAD_GATEWAY,
                "sign-in-unavailable",
                "Sign-in unavailable",
                "Sign-in is not available right now. Try again later.",
            ),
            Self::SessionsExhausted => (
                StatusCode::SERVICE_UNAVAILABLE,
                "sessions-exhausted",
                "Busy",
                "Too many people are signed in right now. Try again later.",
            ),
            Self::SignInsExhausted => (
                StatusCode::SERVICE_UNAVAILABLE,
                "sign-ins-exhausted",
                "Busy",
                "Too many sign-ins are in progress right now. Try again in a few minutes.",
            ),
            Self::AuditUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "audit-unavailable",
                "Unavailable",
                "This page cannot record what it does right now, so it does nothing. Try again later.",
            ),
            Self::RegistryUnavailable => (
                StatusCode::BAD_GATEWAY,
                "registry-unavailable",
                "Registry unavailable",
                "The registry did not answer as expected. Try again later.",
            ),
            Self::RegistryRefused => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "registry-refused",
                "Request declined",
                "The registry declined this request, and nothing was changed.",
            ),
            Self::RequestConflict => (
                StatusCode::CONFLICT,
                "request-conflict",
                "Request changed",
                "This request changed while it was being submitted. Open it again.",
            ),
            Self::ActionChanged => (
                StatusCode::CONFLICT,
                "action-changed",
                "Service changed",
                "This service changed after the request was prepared. Your request is still saved. Contact the service to update it before reviewing again.",
            ),
            Self::RateLimited => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate-limited",
                "Too many requests",
                "Too many requests arrived. Wait a moment and try again.",
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "unexpected",
                "Something went wrong",
                "This page could not answer. Try again later.",
            ),
        }
    }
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

impl App {
    pub(crate) fn problem(&self, problem: Problem) -> Response {
        let (status, code, title, message) = problem.parts();
        match self.templates.error(code, title, message) {
            Ok(body) => html(status, body),
            Err(error) => {
                tracing::error!(%error, "the error page could not be rendered");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the page could not answer",
                )
                    .into_response()
            }
        }
    }

    pub(crate) fn rendered(
        &self,
        status: StatusCode,
        rendered: Result<String, minijinja::Error>,
    ) -> Response {
        self.try_rendered(status, rendered)
            .unwrap_or_else(|response| response)
    }

    /// Answer `rendered`, or the problem page that replaces it when it could
    /// not be rendered.
    pub(crate) fn try_rendered(
        &self,
        status: StatusCode,
        rendered: Result<String, minijinja::Error>,
    ) -> Result<Response, Response> {
        match rendered {
            Ok(body) => Ok(html(status, body)),
            Err(error) => {
                tracing::error!(%error, "a page could not be rendered");
                Err(self.problem(Problem::Internal))
            }
        }
    }

    /// Admit a request to a sign-in route against the one limit everyone
    /// shares. The page cannot tell browsers apart before sign-in, so a
    /// per-client limit on these routes belongs at the edge proxy.
    pub(crate) async fn admit_sign_in(&self) -> Result<(), Response> {
        self.admit(&self.global_sign_in, GLOBAL_SIGN_IN_KEY).await
    }

    pub(crate) async fn admit_citizen(&self, citizen: &str) -> Result<(), Response> {
        self.admit(&self.per_citizen, citizen).await
    }

    async fn admit(&self, limiter: &TokenBucketLimiter, key: &str) -> Result<(), Response> {
        match limiter.check(key, 1).await {
            Ok(()) => Ok(()),
            Err(error) => {
                let mut response = self.problem(Problem::RateLimited);
                if let TokenBucketError::Exceeded { retry_after } = error {
                    let seconds = retry_after.as_secs() + u64::from(retry_after.subsec_nanos() > 0);
                    response
                        .headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from(seconds.max(1)));
                } else {
                    tracing::warn!(%error, "a rate limit refused a request");
                }
                Err(response)
            }
        }
    }
}

/// The one value of cookie `name` a request presents, when it presents
/// exactly one value of the shape this page issues.
pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for value in headers.get_all(header::COOKIE) {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for pair in value.split(';') {
            let Some((candidate, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if candidate == name {
                if found.is_some() {
                    return None;
                }
                found = Some(value);
            }
        }
    }
    found.filter(|value| well_formed_token(value))
}

/// Whether `value` is a UUID in the one canonical form the page links to:
/// lowercase and hyphenated.
pub(crate) fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|parsed| parsed.hyphenated().to_string() == value)
}

fn resolve_secret(
    resolver: &registry_platform_config::SecretResolver,
    field: &'static str,
    reference: &str,
) -> Result<registry_platform_config::ProtectedSecret, RuntimeError> {
    resolver
        .resolve(reference)
        .map_err(|error| RuntimeError::Secret(describe_secret_failure(field, reference, &error)))
}

fn limiter(rate: RateLimitConfig) -> Result<TokenBucketLimiter, RuntimeError> {
    TokenBucketLimiter::new(TokenBucketConfig {
        requests_per_minute: rate.requests_per_minute.get(),
        burst: rate.burst.get(),
    })
    .map_err(|_| RuntimeError::Limits)
}

fn discovered_endpoint(
    document: &registry_platform_oidc::DiscoveryDocument,
    member: &str,
) -> Result<Url, RuntimeError> {
    document
        .extra
        .get(member)
        .and_then(serde_json::Value::as_str)
        .and_then(|value| Url::parse(value).ok())
        .filter(|url| {
            if member == "authorization_endpoint" {
                matches!(url.scheme(), "http" | "https")
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.host().is_some()
                    && url.fragment().is_none()
            } else {
                allowed_discovered_endpoint(url)
            }
        })
        .ok_or_else(|| {
            RuntimeError::Discovery(format!(
                "{member} is missing or is not an endpoint this runtime may call"
            ))
        })
}

/// The confidential client the page redeems sign-in codes with. Building it
/// makes no network call.
fn sign_in_client(
    config: &RuntimeConfig,
    token_endpoint: Url,
    client_key: PrivateJwk,
    policy: FetchUrlPolicy,
) -> Result<PrivateKeyJwt, RuntimeError> {
    PrivateKeyJwt::new(
        PrivateKeyJwtConfig::new(
            token_endpoint,
            config.sign_in.client_id.as_str().to_owned(),
            client_key,
        )
        .with_audience(config.sign_in.issuer.as_str().to_owned())
        .with_resource(config.registry.resource.as_str().to_owned())
        .with_scopes(scopes(config))
        .with_fetch_url_policy(policy),
    )
    .map_err(|error| RuntimeError::SignInClient(error.to_string()))
}

/// The scopes the page requests beside `openid`, as written.
fn scopes(config: &RuntimeConfig) -> Vec<String> {
    config
        .sign_in
        .scopes
        .iter()
        .map(|scope| scope.as_str().to_owned())
        .collect()
}

/// Everything startup derives from the configuration without a network call
/// or a write.
struct Offline {
    client_key: PrivateJwk,
    audit_profile: AuditProfile,
    redirect_uri: Url,
    registry: BaseRegistryClient,
    templates: Templates,
    per_citizen: TokenBucketLimiter,
    global_sign_in: TokenBucketLimiter,
}

/// Read and parse the secrets of a loaded configuration and compile the
/// templates, failing on the first fault. It neither calls the provider nor
/// opens the audit journal.
fn offline(
    config: &RuntimeConfig,
    redirect_uri: Url,
    posture: Posture,
    development: Option<&registry_platform_config::DevelopmentWitness>,
) -> Result<Offline, RuntimeError> {
    let secrets = config
        .secret_providers
        .resolver(development)
        .map_err(|error| {
            RuntimeError::Secret(describe_secret_failure(
                "secretProviders",
                "secret providers",
                &error,
            ))
        })?;
    let client_key = resolve_secret(
        &secrets,
        "signIn.clientKeyRef",
        config.sign_in.client_key_ref.as_str(),
    )?;
    let client_key = std::str::from_utf8(client_key.expose_secret())
        .ok()
        .and_then(|text| PrivateJwk::parse(text).ok())
        .ok_or(RuntimeError::ClientKey)?;
    let audit_key = resolve_secret(
        &secrets,
        "audit.hashKeyRef",
        config.audit.key.hash_key_ref.as_str(),
    )?;
    let audit_profile = AuditProfile::production_from_secret_bytes(Zeroizing::new(
        audit_key.expose_secret().to_vec(),
    ))
    .map_err(|error| RuntimeError::Audit(error.to_string()))?;
    drop(audit_key);

    let base_url = config.registry.base_url.to_url();
    // The page owns same-key recovery: after an uncertain submit the person
    // retries the original action under the same key from the retained view.
    // Client resends stacked under each submit would multiply the wait of a
    // person looking at the page.
    let registry = registry_client(base_url, posture)?;
    let templates =
        Templates::load().map_err(|error| RuntimeError::Templates(error.to_string()))?;
    Ok(Offline {
        client_key,
        audit_profile,
        redirect_uri,
        registry,
        templates,
        per_citizen: limiter(config.rate_limits.per_citizen)?,
        global_sign_in: limiter(config.rate_limits.global_sign_in)?,
    })
}

fn registry_client(base_url: Url, posture: Posture) -> Result<BaseRegistryClient, RuntimeError> {
    use registry_platform_httputil::PeerPolicy;

    let peer_policy = match posture {
        Posture::Production => PeerPolicy::RefuseDevelopmentPeer,
        Posture::Development => PeerPolicy::AcceptDevelopmentPeer,
    };
    BaseRegistryClient::new(
        BaseRegistryClientConfig::new(base_url, peer_policy).with_maximum_mutation_retries(0),
    )
    .map_err(|error| RuntimeError::Registry(error.to_string()))
}

fn posture_refusal(posture: &PostureReport, source: &str) -> RuntimeError {
    let diagnostics = posture.diagnostics(std::path::Path::new(source));
    let finding = diagnostics
        .last()
        .expect("the refused setting was recorded");
    RuntimeError::Posture(format!(
        "{} [{}] {}. {}",
        finding.path, finding.code, finding.message, finding.suggested_action
    ))
}

/// Every setting in `settings` refused as production refuses it, each with
/// its pointer, code and remedy.
fn production_refusal(settings: Vec<FoundSetting>, source: &str) -> RuntimeError {
    let mut refused = PostureReport::new(config::default_posture());
    for found in settings {
        refused.record(found);
    }
    RuntimeError::Posture(
        refused
            .diagnostics(std::path::Path::new(source))
            .iter()
            .map(|finding| {
                format!(
                    "{} [{}] {}. {}",
                    finding.path, finding.code, finding.message, finding.suggested_action
                )
            })
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// Build the page from what the runtime loader returned: the configuration,
/// the posture report and the witness. Startup reads the secrets, fetches the
/// provider's discovery document, opens the audit journal, and compiles the
/// templates, and fails on the first fault.
pub async fn router_with_posture(
    loaded: registry_platform_config::LoadedRuntimeConfig<RuntimeConfig>,
) -> Result<Router, RuntimeError> {
    build(
        loaded.config,
        None,
        &loaded.posture,
        loaded.development.as_ref(),
    )
    .await
}

/// Build the page as [`router_with_posture`] does, using the supplied audit sink
/// instead of opening the configured journal. Tests use it to hold an audit
/// destination whose refusals they control.
#[doc(hidden)]
pub async fn router_with_audit_writer(
    loaded: registry_platform_config::LoadedRuntimeConfig<RuntimeConfig>,
    sink: Box<dyn std::io::Write + Send>,
) -> Result<Router, RuntimeError> {
    let writer = AuditWriter::from_line_sink(sink, loaded.posture.posture());
    build(
        loaded.config,
        Some(writer),
        &loaded.posture,
        loaded.development.as_ref(),
    )
    .await
}

async fn build(
    config: RuntimeConfig,
    writer: Option<AuditWriter>,
    posture: &PostureReport,
    development: Option<&registry_platform_config::DevelopmentWitness>,
) -> Result<Router, RuntimeError> {
    let loopback_listener = config.loopback_listener();
    let app = prepare_app(config, writer, posture, development).await?;
    let posture = app.posture.posture();
    let csp = CspBuilder::deny_by_default()
        .with_style_src(&["'self'"])
        .with_form_action(&["'self'"]);
    let mut headers = security_headers(csp, posture);
    if loopback_listener && posture == Posture::Development {
        headers = headers.without_hsts();
    }
    Ok(Router::new()
        .route("/health", guarded(get(health)))
        .route("/ready", guarded(get(ready)))
        .route("/review.css", guarded(get(stylesheet)))
        .route("/signin", guarded(get(signin::start)))
        .route("/signin/callback", guarded(get(signin::callback)))
        .route("/signout", guarded(post(pages::sign_out)))
        .route("/proposals/{request_id}", guarded(get(pages::review)))
        .route(
            "/proposals/{request_id}/submit",
            guarded(post(pages::submit)),
        )
        .fallback(not_found)
        .with_state(app)
        .layer(middleware::map_response(no_store))
        .layer(headers))
}

async fn prepare_app(
    config: RuntimeConfig,
    writer: Option<AuditWriter>,
    posture: &PostureReport,
    development: Option<&registry_platform_config::DevelopmentWitness>,
) -> Result<Arc<App>, RuntimeError> {
    if development.is_some() != (posture.posture() == Posture::Development) {
        return Err(RuntimeError::Posture(
            "the development witness does not match the declared posture. Use the \
             configuration, posture and witness the runtime loader returned. For a laptop or \
             test run, start it with `rstack dev`, or declare development with \
             REGISTRY_STACK_POSTURE=development or --posture development."
                .to_owned(),
        ));
    }
    let settings = config.development_settings();
    if posture.posture() == Posture::Production && !settings.is_empty() {
        return Err(production_refusal(settings, "runtime configuration"));
    }
    let mut posture = posture.clone();
    let origin = config
        .public_origin(development)
        .map_err(|error| RuntimeError::Posture(error.to_string()))?
        .to_url();
    let plaintext_origin = origin.scheme() == "http";
    let redirect_uri = origin
        .join(config::CALLBACK_PATH)
        .map_err(|_| RuntimeError::Posture("Use a valid public origin.".to_owned()))?;
    let Offline {
        client_key,
        audit_profile,
        redirect_uri,
        registry,
        templates,
        per_citizen,
        global_sign_in,
    } = offline(&config, redirect_uri, posture.posture(), development)?;
    let issuer = config.sign_in.issuer.as_str().to_owned();
    // Sign-in sends client credentials to the token endpoint, so the page
    // never opts in to plain HTTP beyond loopback.
    let network = IssuerNetworkPolicy::new(&issuer, false)
        .map_err(|error| RuntimeError::Discovery(error.to_string()))?;
    let (discovery, jwks_policy) = fetch_discovery_for_issuer(
        &OidcDiscoveryConfig {
            issuer: issuer.clone(),
            jwks_uri_override: None,
            discovery_timeout: DISCOVERY_TIMEOUT,
            max_doc_bytes: MAXIMUM_DISCOVERY_BYTES,
        },
        false,
    )
    .await
    .map_err(|error| RuntimeError::Discovery(error.to_string()))?;
    let authorization_endpoint = discovered_endpoint(&discovery, "authorization_endpoint")?;
    if authorization_endpoint.scheme() != "https" {
        // The value is not in the file: the issuer's discovery document
        // publishes it, so the setting points at the issuer the file names.
        static HTTP_AUTHORIZATION_ENDPOINT: DevelopmentSetting = DevelopmentSetting {
            code: "confirmation.posture.http-authorization-endpoint",
            key: "issuer",
            summary: "The authorization endpoint discovered from signIn.issuer is plain http",
            production:
                "Publish an https authorization_endpoint in the issuer's discovery document.",
        };
        posture.record(FoundSetting {
            setting: &HTTP_AUTHORIZATION_ENDPOINT,
            pointer: Some("/signIn/issuer".to_owned()),
            position: None,
            origin: SettingOrigin::Combination,
        });
        if posture.posture() == Posture::Production {
            return Err(posture_refusal(&posture, "OIDC discovery"));
        }
    }
    let token_endpoint = discovered_endpoint(&discovery, "token_endpoint")?;
    let requires_iss = discovery
        .extra
        .get("authorization_response_iss_parameter_supported")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    let jwks = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        discovery.jwks_uri.clone(),
        JwksFetcherConfig::defaults(),
        jwks_policy,
    ));
    // The verifier accepts ID tokens only: with no access-token `typ`
    // allowed, it refuses every access token, which the page never reads.
    let verifier = TokenVerifier::new(
        TokenVerifierConfig::access_token_profile(
            issuer.clone(),
            vec![config.sign_in.client_id.as_str().to_owned()],
            ID_TOKEN_ALGORITHMS.to_vec(),
            Vec::new(),
        )
        .with_allowed_clients(vec![config.sign_in.client_id.as_str().to_owned()])
        .with_leeway(ID_TOKEN_LEEWAY),
        jwks,
    );
    let token_policy = network
        .discovered_endpoint_fetch_policy(token_endpoint.as_str())
        .map_err(|error| RuntimeError::Discovery(error.to_string()))?;
    let sign_in_client = sign_in_client(&config, token_endpoint, client_key, token_policy)?;

    let writer = match writer {
        Some(writer) => writer,
        None => AuditWriter::open(
            config
                .audit
                .destination()
                .map_err(|error| RuntimeError::Audit(error.to_string()))?,
            posture.posture(),
        )
        .await
        .map_err(|error| RuntimeError::Audit(error.operator_description()))?,
    };
    let journal = Journal::new(
        writer,
        audit_profile.key_hasher(),
        &issuer,
        config.sign_in.client_id.as_str(),
    )
    .map_err(|_| RuntimeError::Audit("the client pseudonym could not be derived".to_owned()))?;

    Ok(Arc::new(App {
        posture,
        issuer,
        client_id: config.sign_in.client_id.as_str().to_owned(),
        scopes: scopes(&config),
        resource: config.registry.resource.as_str().to_owned(),
        action: config.registry.action.as_str().to_owned(),
        target_input: config.registry.target_input.as_str().to_owned(),
        access_profile: config.registry.access_profile.as_str().to_owned(),
        authorization_endpoint,
        requires_iss,
        redirect_uri,
        sign_in_client,
        verifier,
        registry,
        templates,
        sessions: Store::new(config.session.sessions(), config.session.pending_sign_ins()),
        journal,
        per_citizen,
        global_sign_in,
        cookies: Cookies::for_mode(plaintext_origin),
        maximum_session: Duration::from_secs(config.session.maximum_lifetime_seconds.get()),
        sign_in_lifetime: Duration::from_secs(config.session.sign_in_lifetime_seconds.get()),
    }))
}

/// Answer every method a route does not serve with the HTML refusal.
fn guarded(route: MethodRouter<Arc<App>>) -> MethodRouter<Arc<App>> {
    route.fallback(method_not_allowed)
}

async fn not_found(axum::extract::State(app): axum::extract::State<Arc<App>>) -> Response {
    app.problem(Problem::NotFound)
}

async fn method_not_allowed(axum::extract::State(app): axum::extract::State<Arc<App>>) -> Response {
    app.problem(Problem::MethodNotAllowed)
}

/// Nothing the page answers may be stored, except the stylesheet, which
/// sets its own policy.
async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    response
}

async fn health() -> Response {
    json_status(StatusCode::OK, "{\"status\":\"alive\"}")
}

async fn ready(axum::extract::State(app): axum::extract::State<Arc<App>>) -> Response {
    if app.journal.ready().await {
        let mut body = app.posture.ready_member();
        body.insert("status".to_owned(), serde_json::json!("ready"));
        axum::Json(body).into_response()
    } else {
        json_status(
            StatusCode::SERVICE_UNAVAILABLE,
            "{\"status\":\"not-ready\"}",
        )
    }
}

fn json_status(status: StatusCode, body: &'static str) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        body,
    )
        .into_response()
}

async fn stylesheet() -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/css; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=3600"),
            ),
        ],
        templates::STYLESHEET,
    )
        .into_response()
}

/// Serve `router` on `listener` until SIGINT or SIGTERM, then stop accepting
/// connections and return once the requests in flight have been answered.
///
/// A signal that cannot be observed is an error: installing the SIGTERM
/// handler fails before serving, and a failure to observe SIGINT stops the
/// page and is returned.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let (fault_sender, mut fault) = tokio::sync::oneshot::channel::<std::io::Error>();
    let shutdown = async move {
        #[cfg(unix)]
        let terminated = terminate.recv();
        #[cfg(not(unix))]
        let terminated = std::future::pending::<Option<()>>();
        tokio::select! {
            interrupted = tokio::signal::ctrl_c() => {
                if let Err(error) = interrupted {
                    tracing::error!(%error, "the interrupt signal cannot be observed");
                    // The receiver lives until `serve` returns, after this
                    // future completes.
                    let _ = fault_sender.send(error);
                    return;
                }
            }
            _ = terminated => {}
        }
        tracing::info!("the review page is shutting down");
    };
    serve_until(listener, router, shutdown).await?;
    match fault.try_recv() {
        Ok(error) => Err(error),
        Err(_) => Ok(()),
    }
}

/// Serve `router` on `listener` until `shutdown` completes, then stop
/// accepting connections and return once the requests in flight have been
/// answered.
pub async fn serve_until(
    listener: tokio::net::TcpListener,
    router: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_review_client_accepts_a_marked_registry_only_in_development() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let issuer = origin.as_str().trim_end_matches('/').to_owned();
        let discovery = serde_json::json!({
            "issuer": issuer,
            "jwks_uri": origin.join("jwks").unwrap().as_str(),
            "authorization_endpoint": "https://review-issuer.example/authorize",
            "token_endpoint": origin.join("token").unwrap().as_str(),
        });
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move { axum::Json(discovery) }),
            )
            .fallback(|| async {
                (
                    [
                        ("Registry-Posture", "development"),
                        (
                            "traceparent",
                            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
                        ),
                        ("cache-control", "no-store"),
                    ],
                    axum::Json(serde_json::json!({})),
                )
            });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
            .unwrap();
        let secrets = root.path().join("secrets");
        std::fs::create_dir(&secrets).unwrap();
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
        for (name, bytes) in [
            (
                "client-key.jwk",
                registry_platform_testing::fixtures::ED25519_PRIVATE_JWK.as_bytes(),
            ),
            ("audit-key", &[0x5a; 32]),
        ] {
            let path = secrets.join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let path = root.path().join("runtime.yaml");
        let runtime = config::tests::document()
            .replace(
                "root: /run/secrets",
                &format!("root: {}", secrets.display()),
            )
            .replace("secret:env/CONFIRMATION_AUDIT_KEY", "secret:file/audit-key")
            .replace("issuer: https://id.example", &format!("issuer: {issuer}"))
            .replace(
                "baseUrl: https://registry.example/base",
                &format!("baseUrl: {origin}"),
            );
        std::fs::write(&path, runtime).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        for (posture, accepted) in [(Posture::Production, false), (Posture::Development, true)] {
            let declared =
                registry_platform_config::declared_from(Some(posture.as_str()), None).unwrap();
            let loaded = RuntimeConfig::load_with_posture(&path, declared).unwrap();
            let writer = AuditWriter::from_line_sink(Box::new(Vec::<u8>::new()), posture);
            let startup = prepare_app(
                loaded.config,
                Some(writer),
                &loaded.posture,
                loaded.development.as_ref(),
            )
            .await
            .unwrap();
            let result = startup.registry.registry_metadata(None).await;
            if accepted {
                assert!(result.is_ok(), "{:?}", result.err());
            } else {
                assert!(
                    matches!(
                        result,
                        Err(registry_breg_client::BaseRegistryClientError::DevelopmentPeer)
                    ),
                    "{:?}",
                    result.err()
                );
            }
        }
        server.abort();
    }

    #[test]
    fn production_sign_in_refuses_plain_http_beyond_loopback() {
        let document = registry_platform_oidc::DiscoveryDocument {
            issuer: "http://id.example:8090".to_owned(),
            jwks_uri: "http://id.example:8090/jwks".to_owned(),
            userinfo_endpoint: None,
            extra: serde_json::Map::from_iter([
                (
                    "authorization_endpoint".to_owned(),
                    serde_json::json!("http://id.example:8090/authorize"),
                ),
                (
                    "token_endpoint".to_owned(),
                    serde_json::json!("http://id.example:8090/token"),
                ),
            ]),
        };
        assert!(discovered_endpoint(&document, "token_endpoint").is_err());
        assert!(matches!(
            IssuerNetworkPolicy::new("http://id.example:8090", false),
            Err(registry_platform_oidc::OidcError::InsecureHttpRequiresOptIn)
        ));

        let network = IssuerNetworkPolicy::new("https://id.example", false).unwrap();
        for refused in [
            Url::parse("https://10.20.30.40/token").unwrap(),
            Url::parse("https://169.254.169.254/token").unwrap(),
        ] {
            let error = network
                .discovered_endpoint_fetch_policy(refused.as_str())
                .unwrap()
                .validate_dns_pinned_for_immediate_fetch(&refused)
                .expect_err("cross-origin private and metadata endpoints remain denied");
            assert!(matches!(
                error,
                registry_platform_httputil::FetchUrlError::PrivateRangeDenied { .. }
                    | registry_platform_httputil::FetchUrlError::CloudMetadataDenied { .. }
            ));
        }
    }

    #[test]
    fn only_lowercase_hyphenated_uuids_are_canonical() {
        let id = "3f6c8a3e-0b8e-4c52-9d0e-6a4f1c2b7d10";
        assert!(canonical_uuid(id));
        assert!(!canonical_uuid(&id.to_ascii_uppercase()));
        assert!(!canonical_uuid(&format!("{{{id}}}")));
        assert!(!canonical_uuid(&id.replace('-', "")));
        assert!(!canonical_uuid(&format!("urn:uuid:{id}")));
    }

    #[test]
    fn a_repeated_or_malformed_cookie_is_absent() {
        let token = "A".repeat(43);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("other=1; name={token}")).unwrap(),
        );
        assert_eq!(cookie(&headers, "name"), Some(token.as_str()));
        headers.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("name={token}")).unwrap(),
        );
        assert_eq!(cookie(&headers, "name"), None);
        let mut malformed = HeaderMap::new();
        malformed.insert(header::COOKIE, HeaderValue::from_static("name=<script>"));
        assert_eq!(cookie(&malformed, "name"), None);
    }

    #[test]
    fn a_full_sign_in_store_answers_its_own_refusal() {
        let (status, code, _, message) = Problem::SignInsExhausted.parts();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(code, "sign-ins-exhausted");
        assert!(message.contains("sign-ins are in progress"), "{message}");
    }

    #[test]
    fn production_cookies_are_host_prefixed_and_secure() {
        let cookies = Cookies::for_mode(false);
        let value = cookies.set(cookies.session, &"A".repeat(43), 60, "Strict");
        let value = value.to_str().unwrap();
        assert!(value.starts_with("__Host-confirmation-session="));
        assert!(value.ends_with("; HttpOnly; SameSite=Strict; Secure"));
        assert!(!value.contains("Domain"));
    }
}

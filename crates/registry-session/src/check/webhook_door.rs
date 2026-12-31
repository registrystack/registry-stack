// SPDX-License-Identifier: Apache-2.0

//! Admission for webhook deliveries: the gateway hands Session each
//! delivery's exact body on a separate check listener, and Session verifies
//! it before any function runs.
//!
//! A delivery that fails verification is refused with 401 and only counted
//! and logged: it names no one the journal could hold to account. A verified
//! delivery is journaled before the answer, and its pass reaches only the
//! function's `asService` authority.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::SystemTime;

use axum::body::{to_bytes, Body};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use registry_platform_config::service_compiler::WebhookScheme;
use registry_platform_config::{describe_secret_failure, SecretReference, SecretResolver};
use registry_platform_crypto::delivery_signature::{
    self, DeliveryKey, DeliveryKeys, SignedContent, DELIVERY_TOLERANCE, MAX_BODY_BYTES,
};
use registry_platform_crypto::mac::constant_time_eq;
use serde_json::json;
use time::format_description::FormatItem;
use time::macros::format_description;
use time::UtcOffset;
use zeroize::Zeroizing;

use super::{
    clean_path, healthy, random_call_id, random_hex, readiness, single_header, CallHeaders,
    Checker, Decision, MintedPass,
};
use crate::config::{FunctionConfig, RuntimeConfig, WEBHOOK_FUNCTIONS_PREFIX};
use crate::grants::Grants;
use crate::journal::{Action, CallFacts, Outcome};
use crate::pass::{CallTimes, MintError, PassGrant, PassHolder};
use crate::runtime::RuntimeError;
use crate::wire::{
    problem, ProblemKind, CALL_WEBHOOK_HEADERS, FUNCTION_PROBLEM_TYPE_PREFIX,
    WEBHOOK_CHECK_REQUEST_HEADERS,
};

pub(crate) const WEBHOOK_CHECK_PREFIX: &str = "/webhook";

/// A path token is 32 random bytes, written as base64url without padding.
const PATH_TOKEN_CHARACTERS: usize = 43;

/// `receivedAt`: RFC 3339 in UTC, with milliseconds.
const RECEIVED_AT: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z");

/// What verifies one function's deliveries.
enum WebhookSecret {
    StandardWebhooks(DeliveryKeys),
    /// The token's exact 43 characters.
    PathToken(Zeroizing<Vec<u8>>),
}

/// Each webhook function's verification material, resolved at start.
pub(crate) struct WebhookKeys(BTreeMap<String, WebhookSecret>);

impl WebhookKeys {
    /// Resolve every webhook caller's secret, or refuse to start. The
    /// message names the field, never the value.
    pub(crate) fn load(
        config: &RuntimeConfig,
        secrets: &SecretResolver,
    ) -> Result<Option<Self>, RuntimeError> {
        let mut keys = BTreeMap::new();
        for function in config.functions() {
            let Some(webhook) = &function.callers.webhook else {
                continue;
            };
            let field = format!(
                "functions.entries.{}.callers.webhook.secretRef",
                function.id.as_str()
            );
            let reference = webhook.secret_ref.as_str();
            let bytes = SecretReference::parse(reference)
                .and_then(|parsed| secrets.resolve_binary_reference(&parsed))
                .map_err(|error| {
                    RuntimeError::Secret(describe_secret_failure(&field, reference, &error))
                })?;
            let bytes = bytes.expose_secret();
            let secret = match webhook.scheme {
                WebhookScheme::StandardWebhooks => {
                    let key = DeliveryKey::new(bytes)
                        .and_then(|key| DeliveryKeys::new(key, None))
                        .map_err(|_| {
                            RuntimeError::Secret(format!(
                                "{field} must hold 32 to 64 exact key bytes for standard-webhooks"
                            ))
                        })?;
                    WebhookSecret::StandardWebhooks(key)
                }
                WebhookScheme::PathToken => {
                    if !is_path_token(bytes) {
                        return Err(RuntimeError::Secret(format!(
                            "{field} must hold 32 random bytes written as 43 base64url characters without padding for path-token"
                        )));
                    }
                    WebhookSecret::PathToken(Zeroizing::new(bytes.to_vec()))
                }
            };
            keys.insert(function.id.as_str().to_owned(), secret);
        }
        Ok((!keys.is_empty()).then_some(Self(keys)))
    }
}

/// Whether `bytes` are 32 bytes written as base64url without padding.
fn is_path_token(bytes: &[u8]) -> bool {
    bytes.len() == PATH_TOKEN_CHARACTERS
        && URL_SAFE_NO_PAD
            .decode(bytes)
            .is_ok_and(|decoded| Zeroizing::new(decoded).len() == 32)
}

/// Why a delivery failed verification, as the log names it.
#[derive(Clone, Copy)]
enum Unverified {
    Header,
    Signature(delivery_signature::DeliverySignatureError),
    Token,
}

impl Unverified {
    fn reason(self) -> &'static str {
        match self {
            Self::Header => "missing-or-repeated-header",
            Self::Signature(error) => error.code(),
            Self::Token => "token-mismatch",
        }
    }
}

/// Where a request on the webhook door goes, before its body is read.
enum Target<'a> {
    Answer(Response),
    Deliver {
        function: &'a FunctionConfig,
        token: Option<&'a str>,
    },
}

#[derive(Clone)]
struct Door<G: Grants> {
    checker: Checker<G>,
    keys: Arc<WebhookKeys>,
    /// Deliveries refused for failed verification since the service started.
    refused: Arc<AtomicU64>,
}

/// The function a path names, and the path token if its scheme has one. An
/// unknown path or one of the wrong shape is not found; a known one takes
/// only POST.
fn target<'a>(config: &'a RuntimeConfig, method: &Method, path: &'a str) -> Target<'a> {
    let not_found = || Target::Answer(problem(ProblemKind::NotFound, StatusCode::NOT_FOUND));
    let Some(rest) = path
        .strip_prefix(WEBHOOK_CHECK_PREFIX)
        .filter(|path| clean_path(path))
        .and_then(|path| path.strip_prefix(WEBHOOK_FUNCTIONS_PREFIX))
    else {
        return not_found();
    };
    let mut segments = rest.split('/');
    let id = segments.next().unwrap_or("");
    let token = segments.next();
    if segments.next().is_some() {
        return not_found();
    }
    let Some((function, webhook)) = config
        .function(id)
        .and_then(|function| Some((function, function.callers.webhook.as_ref()?)))
    else {
        return not_found();
    };
    let shaped = match webhook.scheme {
        WebhookScheme::StandardWebhooks => token.is_none(),
        WebhookScheme::PathToken => token.is_some_and(|token| !token.is_empty()),
    };
    if !shaped {
        return not_found();
    }
    if method != Method::POST {
        let mut answer = problem(
            ProblemKind::MethodNotAllowed,
            StatusCode::METHOD_NOT_ALLOWED,
        );
        answer
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
        return Target::Answer(answer);
    }
    Target::Deliver { function, token }
}

impl<G: Grants> Door<G> {
    /// Verify the delivery's exact bytes against its function's secret,
    /// and name its event.
    fn verify(
        &self,
        function: &FunctionConfig,
        token: Option<&str>,
        headers: &HeaderMap,
        body: &[u8],
        call_id: &str,
    ) -> Result<String, Unverified> {
        match self.keys.0.get(function.id.as_str()) {
            Some(WebhookSecret::StandardWebhooks(keys)) => {
                let [id, timestamp, signature] = WEBHOOK_CHECK_REQUEST_HEADERS
                    .map(|name| single_header(headers, name).ok().flatten());
                let (Some(id), Some(timestamp), Some(signature)) = (id, timestamp, signature)
                else {
                    return Err(Unverified::Header);
                };
                let now = SystemTime::from(self.checker.inner.store.clock().wall_now());
                delivery_signature::verify(
                    keys,
                    SignedContent {
                        id,
                        timestamp,
                        signature,
                        body,
                    },
                    now,
                    DELIVERY_TOLERANCE,
                )
                .map_err(Unverified::Signature)?;
                Ok(id.to_owned())
            }
            Some(WebhookSecret::PathToken(expected)) => {
                let presented = token.unwrap_or("").as_bytes();
                if constant_time_eq(presented, expected) {
                    Ok(call_id.to_owned())
                } else {
                    Err(Unverified::Token)
                }
            }
            None => Err(Unverified::Token),
        }
    }

    async fn deliver(
        &self,
        function: &FunctionConfig,
        token: Option<&str>,
        headers: &HeaderMap,
        body: Body,
    ) -> Response {
        let started = self.checker.inner.passes.now();
        let Ok(body) = to_bytes(body, MAX_BODY_BYTES).await else {
            return body_too_large();
        };
        let Ok(call_id) = random_call_id() else {
            tracing::error!("the operating system random source failed");
            return Decision::Unavailable.into_response();
        };
        let event = match self.verify(function, token, headers, &body, &call_id) {
            Ok(event) => event,
            Err(unverified) => {
                let refused = self.refused.fetch_add(1, Ordering::Relaxed) + 1;
                tracing::warn!(
                    function = function.id.as_str(),
                    reason = unverified.reason(),
                    refused,
                    "a webhook delivery failed verification"
                );
                return problem(ProblemKind::Refused, StatusCode::UNAUTHORIZED);
            }
        };
        self.checker
            .webhook_admission(function, call_id, event, started)
            .await
            .into_response()
    }
}

/// 413 `function.body-too-large`, as the gateway answers it.
fn body_too_large() -> Response {
    let mut response = registry_platform_httpsec::Problem::new(
        &format!("{FUNCTION_PROBLEM_TYPE_PREFIX}body-too-large"),
        "Request body too large",
        StatusCode::PAYLOAD_TOO_LARGE,
    )
    .with_extra("code", serde_json::Value::from("function.body-too-large"))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The three call headers only a verified delivery carries.
pub(super) struct WebhookHeaders {
    event: String,
    received_at: String,
}

impl WebhookHeaders {
    pub(super) fn attach(&self, headers: &mut HeaderMap) {
        let [key, event, received_at] = CALL_WEBHOOK_HEADERS;
        for (name, value) in [
            (key, format!("webhook:{}", self.event)),
            (event, self.event.clone()),
            (received_at, self.received_at.clone()),
        ] {
            headers.insert(name, super::header_value(&value));
        }
    }
}

impl<G: Grants> Checker<G> {
    async fn webhook_admission(
        &self,
        function: &FunctionConfig,
        call_id: String,
        event: String,
        started: std::time::Instant,
    ) -> Decision {
        let destination = &self.inner;
        let Some(journal) = &destination.journal else {
            tracing::error!("webhook admission has no audit journal");
            return Decision::Unavailable;
        };
        let Some(declaration) = destination.config.declaration_digest() else {
            return Decision::Unavailable;
        };
        let (Ok(span), Ok(received_at)) = (
            random_hex(8),
            destination
                .store
                .clock()
                .wall_now()
                .to_offset(UtcOffset::UTC)
                .format(RECEIVED_AT),
        ) else {
            tracing::error!("webhook admission could not derive its call identifiers");
            return Decision::Unavailable;
        };
        let holder = PassHolder::Webhook {
            event: event.clone(),
        };
        let facts = CallFacts::webhook_admission(function.id.as_str(), &call_id, declaration);
        let times = CallTimes::of(function, started);
        let pass = destination.passes.reserve_machine(PassGrant {
            holder: holder.clone(),
            function: function.id.as_str().to_owned(),
            as_caller: vec![],
            as_service: crate::pass::PassService::declared(function),
            call_id: call_id.clone(),
            deadline: times.deadline,
            bound: times.bound,
        });
        let (pass, outcome, reason) = match pass {
            Ok(pass) => (
                Some(MintedPass {
                    table: &destination.passes,
                    pass: Some(pass),
                }),
                Outcome::Ok,
                None,
            ),
            Err(MintError::Busy) => (None, Outcome::Busy, Some(ProblemKind::Busy.suffix())),
            Err(MintError::Random(_)) => {
                tracing::error!("the operating system random source failed");
                return Decision::Unavailable;
            }
        };
        if let Err(error) = journal
            .record_holder(Action::WebhookAdmit, &holder, facts, outcome, reason)
            .await
        {
            tracing::error!(%error, "webhook admission could not be audited");
            return Decision::Unavailable;
        }
        let Some(pass) = pass else {
            return Decision::CallRefused {
                call_id,
                answer: Box::new(Decision::Busy),
            };
        };
        let pass = pass.keep();
        let Some(remaining) = destination.passes.finish_admission(&pass, times.first_byte) else {
            return Decision::CallRefused {
                call_id,
                answer: Box::new(Decision::Unavailable),
            };
        };
        let caller = URL_SAFE_NO_PAD.encode(
            json!({"kind": "service", "via": "webhook", "role": null, "clientId": "webhook"})
                .to_string(),
        );
        Decision::Call(Box::new(CallHeaders {
            pass,
            traceparent: format!("00-{call_id}-{span}-01"),
            call_id,
            caller,
            acting_for: None,
            timeout_milliseconds: remaining,
            machine: false,
            webhook: Some(WebhookHeaders { event, received_at }),
            public: false,
        }))
    }
}

async fn check<G: Grants + Clone>(State(door): State<Door<G>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let config = door.checker.inner.config.clone();
    let mut answer = match target(&config, &parts.method, parts.uri.path()) {
        Target::Answer(answer) => answer,
        Target::Deliver { function, token } => {
            door.deliver(function, token, &parts.headers, body).await
        }
    };
    tracing::info!(status = answer.status().as_u16(), "webhook check");
    // A provider retries an unavailable receiver only when told when.
    if answer.status() == StatusCode::SERVICE_UNAVAILABLE {
        answer
            .headers_mut()
            .entry(header::RETRY_AFTER)
            .or_insert(HeaderValue::from_static("1"));
    }
    answer
}

pub(crate) fn webhook_router<G: Grants + Clone>(
    checker: Checker<G>,
    keys: Arc<WebhookKeys>,
) -> Router {
    Router::new()
        .route("/healthz", get(healthy))
        .route("/readyz", get(readiness::<G>).with_state(checker.clone()))
        .fallback(check::<G>)
        .with_state(Door {
            checker,
            keys,
            refused: Arc::new(AtomicU64::new(0)),
        })
}

#[cfg(test)]
mod tests {
    use registry_platform_config::{SecretProvider, SecretResolver};

    use super::WebhookKeys;
    use crate::config::functions_tests::with_webhooks;
    use crate::issuer::tests::write_fixture_secret;

    const KEY: &str = "standard-webhooks-key-32-bytes!!";
    const TOKEN: &str = "c3ludGhldGljLXBhdGgtdG9rZW4tZml4dHVyZS0wMDE";

    fn load(key: Option<&str>, token: Option<&str>) -> Result<bool, String> {
        let config = crate::config::tests::load(&with_webhooks()).expect("webhook runtime");
        let dir = tempfile::tempdir().expect("secret directory");
        for (name, value) in [("webhook-payments", key), ("webhook-notify", token)] {
            if let Some(value) = value {
                write_fixture_secret(dir.path(), name, value);
            }
        }
        let resolver = SecretResolver::new([SecretProvider::File], dir.path()).expect("resolver");
        WebhookKeys::load(&config, &resolver)
            .map(|keys| keys.is_some())
            .map_err(|error| error.to_string())
    }

    #[test]
    fn each_webhook_secret_has_its_scheme_shape_or_session_refuses_to_start() {
        assert_eq!(KEY.len(), 32);
        assert_eq!(load(Some(KEY), Some(TOKEN)), Ok(true));
        let padded = format!("{TOKEN}=");
        let newline = format!("{TOKEN}\n");
        let standard = "+".repeat(43);
        for (label, key, token, field) in [
            (
                "whsec_ text",
                Some("whsec_c3ludGhldGljLWtleS1mb3ItdGVzdHM"),
                Some(TOKEN),
                "receive",
            ),
            ("a short key", Some(&KEY[..31]), Some(TOKEN), "receive"),
            ("an absent key", None, Some(TOKEN), "receive"),
            ("a short token", Some(KEY), Some(&TOKEN[..42]), "notify"),
            ("a padded token", Some(KEY), Some(padded.as_str()), "notify"),
            (
                "a token and a newline",
                Some(KEY),
                Some(newline.as_str()),
                "notify",
            ),
            (
                "standard base64",
                Some(KEY),
                Some(standard.as_str()),
                "notify",
            ),
            ("an absent token", Some(KEY), None, "notify"),
        ] {
            let message = load(key, token).expect_err(label);
            assert!(
                message.contains(&format!(
                    "functions.entries.{field}.callers.webhook.secretRef"
                )),
                "{label}: {message}"
            );
            for value in [KEY, &KEY[..31], TOKEN, "whsec_"] {
                assert!(
                    !message.contains(value),
                    "{label}: the message names no value"
                );
            }
        }
    }
}

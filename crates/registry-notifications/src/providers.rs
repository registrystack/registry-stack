// SPDX-License-Identifier: Apache-2.0

//! Provider activation: the runtime half of each configured provider joined
//! with its package half, at startup, into the transport the dispatch worker
//! sends through and, for an `http` provider declaring `receipts: callback`,
//! the receiver its delivery callbacks are verified and read with.
//!
//! Activation resolves every credential, trust bundle, and callback verifier
//! secret before either listener binds. A provider that cannot be activated
//! stops the runtime with an error naming the provider and the member, never
//! a secret value. A package provider the runtime configuration gives no
//! connection is not activated: startup logs it, and its messages fail with
//! `provider-unconfigured`.
//!
//! The adapters map each provider kind's classified attempt onto the
//! dispatch core's [`SendOutcome`]. Retry diagnostics are fixed product codes.

use std::collections::BTreeMap;
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use registry_notifications_core::{
    CallbackBodyEncoding, ResolvedCallbackVerifier, SenderProfile, UncertainPolicy,
};
use registry_platform_config::{ProtectedSecret, SecretResolver};
use registry_platform_dispatch::{SendOutcome, Sent};
use registry_platform_httputil::destination::DestinationSendError;
use thiserror::Error;

use crate::config::{describe_secret_failure, ProviderConnection, RuntimeConfig};
use crate::dispatch::{
    AttemptReason, MessageTransport, OutboundMessage, Transports, MINIMUM_ATTEMPT_TIMEOUT,
};
use crate::http_provider::{
    CallbackVerifierConfig, HttpAttemptDetail, HttpFailure, HttpProvider, HttpProviderMessage,
    HttpStage,
};
use crate::package::LoadedPackage;
use crate::smtp::{SmtpAttemptDetail, SmtpFailure, SmtpMessage, SmtpProvider, SmtpStage};

/// The longest resolved `path-token` secret accepted for one URL segment.
pub const MAXIMUM_CALLBACK_PATH_TOKEN_BYTES: usize = 1024;

/// Why a configured provider could not be activated. The reason names the
/// member or secret reference, never a secret value.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("provider {provider} could not be activated: {reason}")]
pub struct ProviderActivationError {
    pub provider: String,
    pub reason: String,
}

/// The callback receivers of the activated providers, by provider id.
pub type CallbackReceivers = BTreeMap<String, Arc<CallbackReceiver>>;

/// Activate every provider `config` gives a connection, registering its
/// transport in `transports`, and return the callback receivers.
///
/// # Errors
///
/// [`ProviderActivationError`] for the first provider whose settings,
/// credentials, trust bundle, scripts, or callback verifier secret cannot be
/// used, or that already has a registered transport.
pub fn activate_providers(
    config: &RuntimeConfig,
    loaded: &LoadedPackage,
    secrets: &SecretResolver,
    transports: &mut Transports,
) -> Result<CallbackReceivers, ProviderActivationError> {
    let mut receivers = CallbackReceivers::new();
    for (id, connection) in &config.providers {
        let refused = |reason: String| ProviderActivationError {
            provider: id.clone(),
            reason,
        };
        let transport: Arc<dyn MessageTransport> = match connection {
            ProviderConnection::Smtp { settings } => Arc::new(SmtpTransport {
                provider: settings
                    .activate(secrets)
                    .map_err(|error| refused(error.to_string()))?,
                health: ProviderHealth::new(id),
            }),
            ProviderConnection::Http { settings } => {
                let source = loaded.providers.get(id).ok_or_else(|| {
                    refused("the package ships no providers/<id>/provider.yaml".to_owned())
                })?;
                let trust = match &settings.tls_trust_profile {
                    None => None,
                    Some(name) => {
                        let profile = config.tls_trust_profiles.get(name).ok_or_else(|| {
                            refused(
                                "tlsTrustProfile names a profile tlsTrustProfiles does not \
                                 declare"
                                    .to_owned(),
                            )
                        })?;
                        Some(
                            secrets
                                .resolve_public_document(&profile.bundle_ref)
                                .map_err(|error| {
                                    let reason = describe_secret_failure(
                                        "bundleRef",
                                        &profile.bundle_ref,
                                        &error,
                                    );
                                    refused(format!("tlsTrustProfiles.{name}: {reason}"))
                                })?,
                        )
                    }
                };
                let provider = Arc::new(
                    settings
                        .activate(
                            id,
                            &source.package,
                            source.scripts(),
                            trust.as_ref().map(ProtectedSecret::expose_secret),
                            secrets,
                        )
                        .map_err(|error| refused(error.to_string()))?,
                );
                if let Some(verifier) = &settings.callback_verifier {
                    let verifier =
                        CallbackVerifierSecret::resolve(verifier, secrets).map_err(refused)?;
                    receivers.insert(
                        id.clone(),
                        Arc::new(CallbackReceiver {
                            provider: Arc::clone(&provider),
                            verifier,
                        }),
                    );
                }
                let maximum_segments = loaded
                    .package
                    .sender_profiles()
                    .filter(|profile| profile.provider == *id)
                    .map(|profile| (profile.id.clone(), profile.maximum_segments))
                    .collect();
                Arc::new(HttpTransport {
                    provider,
                    health: ProviderHealth::new(id),
                    maximum_segments,
                })
            }
        };
        transports
            .insert(id.clone(), transport)
            .map_err(|error| refused(error.to_string()))?;
    }
    for declared in loaded.package.providers() {
        if transports.get(&declared.id).is_none() {
            tracing::warn!(
                provider = declared.id.as_str(),
                "the runtime configuration gives this provider no connection; its messages \
                 fail with provider-unconfigured"
            );
        }
    }
    Ok(receivers)
}

fn resolve(
    secrets: &SecretResolver,
    field: &'static str,
    reference: &str,
) -> Result<ProtectedSecret, String> {
    secrets
        .resolve(reference)
        .map_err(|error| describe_secret_failure(field, reference, &error))
}

fn resolve_path_token(
    secrets: &SecretResolver,
    token_ref: &str,
) -> Result<ProtectedSecret, String> {
    let token = resolve(secrets, "callbackVerifier.tokenRef", token_ref)?;
    let bytes = token.expose_secret();
    if bytes.len() > MAXIMUM_CALLBACK_PATH_TOKEN_BYTES || std::str::from_utf8(bytes).is_err() {
        return Err(format!(
            "callbackVerifier.tokenRef must resolve to UTF-8 no longer than \
             {MAXIMUM_CALLBACK_PATH_TOKEN_BYTES} bytes"
        ));
    }
    Ok(token)
}

/// One `http` provider's delivery callback: the verifier with its secret
/// resolved, and the provider whose receipt script reads a verified callback.
pub struct CallbackReceiver {
    provider: Arc<HttpProvider>,
    verifier: CallbackVerifierSecret,
}

impl fmt::Debug for CallbackReceiver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallbackReceiver")
            .field("provider", &self.provider)
            .field("verifier", &self.verifier.kind())
            .finish()
    }
}

impl CallbackReceiver {
    /// The verifier, over the resolved secret.
    #[must_use]
    pub fn verifier(&self) -> ResolvedCallbackVerifier<'_> {
        match &self.verifier {
            CallbackVerifierSecret::HmacSha1UrlForm { header, secret, .. } => {
                ResolvedCallbackVerifier::HmacSha1UrlForm {
                    header,
                    secret: secret.expose_secret(),
                }
            }
            CallbackVerifierSecret::HmacSha256Body {
                header,
                encoding,
                secret,
            } => ResolvedCallbackVerifier::HmacSha256Body {
                header,
                encoding: *encoding,
                secret: secret.expose_secret(),
            },
            CallbackVerifierSecret::PathToken { token } => ResolvedCallbackVerifier::PathToken {
                token: token.expose_secret(),
            },
        }
    }

    /// Whether the verifier is `path-token`, whose callbacks arrive on the
    /// route that carries the token segment and only there.
    #[must_use]
    pub const fn uses_path_token(&self) -> bool {
        matches!(self.verifier, CallbackVerifierSecret::PathToken { .. })
    }

    /// The provider whose receipt script reads a verified callback.
    #[must_use]
    pub fn provider(&self) -> &HttpProvider {
        &self.provider
    }

    /// The URL a callback that reached `path` with `query` is verified and
    /// read over: the configured external URL for `hmac-sha1-url-form`,
    /// which is what the provider signs, and the received path otherwise,
    /// with the request's own query string appended in either case.
    #[must_use]
    pub fn request_url(&self, path: &str, query: Option<&str>) -> String {
        let base = match &self.verifier {
            CallbackVerifierSecret::HmacSha1UrlForm { url, .. } => url.as_str(),
            CallbackVerifierSecret::HmacSha256Body { .. }
            | CallbackVerifierSecret::PathToken { .. } => path,
        };
        match query {
            Some(query) => format!("{base}?{query}"),
            None => base.to_owned(),
        }
    }
}

enum CallbackVerifierSecret {
    HmacSha1UrlForm {
        url: String,
        header: String,
        secret: ProtectedSecret,
    },
    HmacSha256Body {
        header: String,
        encoding: CallbackBodyEncoding,
        secret: ProtectedSecret,
    },
    PathToken {
        token: ProtectedSecret,
    },
}

impl CallbackVerifierSecret {
    fn resolve(config: &CallbackVerifierConfig, secrets: &SecretResolver) -> Result<Self, String> {
        let field = |reason: String| format!("callbackVerifier: {reason}");
        Ok(match config {
            CallbackVerifierConfig::HmacSha1UrlForm {
                url,
                header,
                secret_ref,
            } => Self::HmacSha1UrlForm {
                url: url.clone(),
                header: header.clone(),
                secret: resolve(secrets, "callbackVerifier.secretRef", secret_ref)
                    .map_err(field)?,
            },
            CallbackVerifierConfig::HmacSha256Body {
                header,
                encoding,
                secret_ref,
            } => Self::HmacSha256Body {
                header: header.clone(),
                encoding: *encoding,
                secret: resolve(secrets, "callbackVerifier.secretRef", secret_ref)
                    .map_err(field)?,
            },
            CallbackVerifierConfig::PathToken { token_ref } => Self::PathToken {
                token: resolve_path_token(secrets, token_ref).map_err(field)?,
            },
        })
    }

    const fn kind(&self) -> &'static str {
        match self {
            Self::HmacSha1UrlForm { .. } => "hmac-sha1-url-form",
            Self::HmacSha256Body { .. } => "hmac-sha256-body",
            Self::PathToken { .. } => "path-token",
        }
    }
}

const UNREACHABLE: &str = "provider.unreachable";
const SIGN_IN_REFUSED: &str = "provider.sign-in-refused";

/// A connection failure tells us nothing about an outstanding sign-in
/// problem. Track the two independently on each activated provider.
#[derive(Default)]
struct Problems {
    unreachable: bool,
    sign_in_refused: bool,
}

struct ProviderHealth {
    id: String,
    problems: Mutex<Problems>,
}

impl ProviderHealth {
    fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            problems: Mutex::default(),
        }
    }

    fn observe_http(&self, sent: &Sent<HttpAttemptDetail>) -> &'static str {
        let reason = http_reason(sent.detail);
        // An OAuth response can precede any delivery request. Even a 2xx
        // from the gateway can carry a rejection or an unreadable reply.
        let reached = sent.detail.stage == HttpStage::Interpret && sent.detail.status.is_some();
        let signed_in = reached
            && matches!(sent.detail.status, Some(200..=299))
            && matches!(sent.outcome, SendOutcome::Accepted { .. });
        self.observe(reason, reached, signed_in);
        reason
    }

    fn observe(&self, reason: &'static str, reached: bool, signed_in: bool) {
        // Serialize changes and their log records across concurrent sends.
        let mut problems = self
            .problems
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let provider = self.id.as_str();
        let record = |active: &mut bool, problem: &'static str, recovered: bool| {
            if reason == problem && !*active {
                *active = true;
                tracing::warn!(provider, reason = problem, "provider problem started");
            } else if *active && recovered && reason != problem {
                *active = false;
                tracing::info!(provider, reason = problem, "provider problem ended");
            }
        };
        record(&mut problems.unreachable, UNREACHABLE, reached);
        record(&mut problems.sign_in_refused, SIGN_IN_REFUSED, signed_in);
    }
}

fn smtp_reason(detail: SmtpAttemptDetail) -> &'static str {
    match (detail.stage, detail.failure) {
        (SmtpStage::Authenticate, Some(SmtpFailure::Reply)) => SIGN_IN_REFUSED,
        (_, Some(SmtpFailure::Resolution))
        | (SmtpStage::Resolve, Some(SmtpFailure::TimedOut))
        | (SmtpStage::Connect, Some(SmtpFailure::Connection | SmtpFailure::TimedOut)) => {
            UNREACHABLE
        }
        (_, Some(SmtpFailure::TimedOut)) => "provider.timeout",
        (_, Some(SmtpFailure::Connection)) => "provider.connection-lost",
        (_, Some(SmtpFailure::DestinationRefused)) => "provider.destination-refused",
        (_, Some(SmtpFailure::StartTlsUnavailable)) => "smtp.starttls-unavailable",
        (_, Some(SmtpFailure::Unsupported)) => "smtp.unsupported",
        (_, Some(SmtpFailure::Reply)) => "smtp.temporary-refusal",
        _ => "provider.retry",
    }
}

fn http_reason(detail: HttpAttemptDetail) -> &'static str {
    match (detail.stage, detail.status, detail.failure) {
        (_, Some(401), _) => SIGN_IN_REFUSED,
        (
            _,
            _,
            Some(HttpFailure::Destination(
                DestinationSendError::ResolutionFailed
                | DestinationSendError::NoResolverAnswers
                | DestinationSendError::TransportFailed
                | DestinationSendError::DeadlineExceeded,
            )),
        ) => UNREACHABLE,
        (_, _, Some(HttpFailure::Destination(_))) => "provider.destination-failed",
        (HttpStage::Authenticate, _, _) => "provider.token-unavailable",
        (HttpStage::Queue, _, _) => "provider.queue-timeout",
        (HttpStage::Prepare, _, _) => "provider.prepare-failed",
        (_, Some(429), _) => "provider.rate-limited",
        (_, Some(503), _) => "provider.unavailable",
        _ => "provider.retry",
    }
}

/// An SMTP provider as a dispatch transport.
struct SmtpTransport {
    provider: SmtpProvider,
    health: ProviderHealth,
}

#[async_trait]
impl MessageTransport for SmtpTransport {
    fn attempt_timeout(&self) -> Duration {
        self.provider.attempt_timeout()
    }

    async fn send(&self, message: &OutboundMessage) -> SendOutcome {
        self.send_with_reason(message).await.outcome
    }

    async fn send_with_reason(&self, message: &OutboundMessage) -> Sent<AttemptReason> {
        let message_id = message.message_id.to_string();
        let sent = self
            .provider
            .send_within(
                &SmtpMessage {
                    message_id: &message_id,
                    accepted_at_micros: message.accepted_at_micros,
                    from: &message.sender,
                    to: &message.recipient,
                    parts: &message.parts,
                },
                message.budget,
            )
            .await;
        let reason = smtp_reason(sent.detail);
        let signed_in = matches!(
            sent.detail.stage,
            SmtpStage::MailFrom | SmtpStage::RcptTo | SmtpStage::Data | SmtpStage::EndOfData
        );
        let reached = signed_in
            || sent.detail.reply_code.is_some()
            || matches!(
                sent.detail.stage,
                SmtpStage::StartTls | SmtpStage::Authenticate
            );
        self.health.observe(reason, reached, signed_in);
        Sent {
            detail: matches!(sent.outcome, SendOutcome::Transient { .. }).then_some(reason),
            outcome: sent.outcome,
        }
    }
}

/// An HTTP provider as a dispatch transport.
struct HttpTransport {
    provider: Arc<HttpProvider>,
    health: ProviderHealth,
    /// The SMS segment bound of each sender profile routed through this
    /// provider, by profile id.
    maximum_segments: BTreeMap<String, Option<u8>>,
}

#[async_trait]
impl MessageTransport for HttpTransport {
    /// The provider's own timeout covers the whole send; the dispatch seam
    /// counts in whole seconds from one, so a shorter timeout is given one.
    fn attempt_timeout(&self) -> Duration {
        self.provider.timeout().max(MINIMUM_ATTEMPT_TIMEOUT)
    }

    fn rate_per_second(&self) -> Option<u32> {
        self.provider.capabilities().rate_per_second
    }

    /// A paced attempt holds this bound in the worker before it takes its
    /// turn at the rate, so the provider's own slot is free when it leaves.
    fn concurrency_limit(&self) -> Option<NonZeroUsize> {
        NonZeroUsize::new(usize::from(self.provider.concurrency_limit()))
    }

    async fn send(&self, message: &OutboundMessage) -> SendOutcome {
        self.send_with_reason(message).await.outcome
    }

    async fn send_with_reason(&self, message: &OutboundMessage) -> Sent<AttemptReason> {
        // The profile as the message was accepted with: its channel, provider,
        // and sender are the persisted ones, so a later package never changes
        // what a retry sends.
        let profile = SenderProfile {
            id: message.sender_profile.clone(),
            channel: message.channel,
            provider: message.provider.clone(),
            sender: message.sender.clone(),
            maximum_segments: self
                .maximum_segments
                .get(&message.sender_profile)
                .copied()
                .flatten(),
            retry: None,
            on_uncertain: UncertainPolicy::default(),
            accept_duplicates: false,
            default_expiry_seconds: None,
        };
        let message_id = message.message_id.to_string();
        let sent = self
            .provider
            .send_within(
                &HttpProviderMessage {
                    message_id: &message_id,
                    attempt: message.attempt,
                    generation: message.generation,
                    channel: message.channel,
                    profile: &profile,
                    recipient: &message.recipient,
                    parts: &message.parts,
                    idempotency_key: message
                        .provider_idempotent_submit
                        .then_some(message.idempotency_key.as_str()),
                },
                message.budget,
            )
            .await;
        let reason = self.health.observe_http(&sent);
        Sent {
            detail: matches!(sent.outcome, SendOutcome::Transient { .. }).then_some(reason),
            outcome: sent.outcome,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

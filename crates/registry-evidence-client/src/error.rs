//! One coarse failure type for the whole client.
//!
//! Diagnostics use fixed text, the HTTP status, registered public problem
//! codes, and the validated W3C trace identifier for support correlation.
//! Consumers can explicitly read validated future identifiers as structured
//! fields. Response prose, extension values and other response data are
//! withheld.

use std::fmt;

use registry_evidence_verifier::verifier::VerificationError;
use thiserror::Error;

use crate::{
    nonce::NonceError,
    problem::{problem_type_uri, registered_status},
    token::TokenError,
};
pub use registry_platform_httputil::TransportKind;

#[derive(Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceClientError {
    #[error(
        "the peer declared the development posture; a production runtime refuses its responses"
    )]
    DevelopmentPeer,

    /// The client configuration or the request specification is unusable. The
    /// reason is fixed text chosen here, never caller data.
    #[error("the client cannot be used as configured: {reason}")]
    Configuration { reason: &'static str },

    /// A request nonce could not be produced.
    #[error(transparent)]
    Nonce(#[from] NonceError),

    /// The token provider could not supply a usable credential.
    #[error(transparent)]
    Token(#[from] TokenError),

    /// The exchange did not complete. Connection setup, TLS negotiation, a
    /// timeout, and a body that exceeded the configured bound all arrive in this
    /// one variant, and [`TransportKind`] tells them apart: TLS negotiation is
    /// reported as a connection failure, and the other three each have their own
    /// kind.
    #[error("the Evidence request did not complete: {kind}")]
    Transport { kind: TransportKind },

    /// The deployment refused the request. Authentication, authorization, and
    /// rate limiting are indistinguishable by design at the public boundary.
    #[error("the deployment refused the request: status {status}{}", diagnostic_code(.code))]
    Denied {
        status: u16,
        code: String,
        trace_id: Option<String>,
        /// Present only when the deployment asked for a bounded wait.
        retry_after_seconds: Option<u64>,
    },

    /// The deployment could not produce evidence for this exact request. The
    /// public contract collapses no match, ambiguity, a missing required fact,
    /// and an unresolved derivation input into this one answer, so it must not
    /// be read as a statement about the subject.
    #[error("the deployment could not produce evidence for this request")]
    NotAvailable { trace_id: Option<String> },

    /// A valid but unrecognized Problem with HTTP 422. It uses the same coarse
    /// status fallback as `NotAvailable`, while retaining the distinct code.
    #[error("the deployment refused the request: status 422")]
    NotAvailableStatus {
        code: String,
        trace_id: Option<String>,
    },

    /// The deployment rejected the request shape or named resource. Correct
    /// the request before sending another one.
    #[error("the Evidence request is invalid: status {status}{}", diagnostic_code(.code))]
    InvalidRequest {
        status: u16,
        code: String,
        trace_id: Option<String>,
    },

    /// The Evidence service or one of its authoritative sources is currently
    /// unavailable. A retry is a caller decision and requires a fresh request.
    #[error("the Evidence service is unavailable: status {status}{}", diagnostic_code(.code))]
    Unavailable {
        status: u16,
        code: String,
        trace_id: Option<String>,
    },

    /// The response did not satisfy the wire contract, or the deployment
    /// reported a failure that is not a refusal.
    #[error("the Evidence response does not satisfy the wire contract: status {status}")]
    Protocol {
        status: u16,
        /// Present only when the owner itself answered: the error code of a
        /// private operation, or `invalid_receipt`. Something in front of the
        /// owner can add a status and a trace, so neither shows who answered.
        code: Option<String>,
        trace_id: Option<String>,
        /// Present only when the deployment reported a bounded transient
        /// failure and asked for a wait. A relying party that honors it must
        /// still prepare a fresh request before trying again.
        retry_after_seconds: Option<u64>,
    },

    /// Verification refused the response. The cause is the verifier's own
    /// coarse reason, passed through unchanged.
    #[error("the Evidence response failed verification: {0}")]
    Verification(VerificationError),
}

impl EvidenceClientError {
    pub(crate) fn configuration(reason: &'static str) -> Self {
        Self::Configuration { reason }
    }

    pub(crate) fn transport(kind: TransportKind) -> Self {
        Self::Transport { kind }
    }

    /// A stable, machine-readable name for which kind of failure this is.
    ///
    /// It exists for callers that have to branch or aggregate without matching
    /// an enum this crate may extend: a metric label, a structured log field, or
    /// a language binding that carries the discriminant across a boundary. The
    /// rendered message is for people and may be reworded; these names are part
    /// of the crate's contract and will not be renamed. The
    /// `not-available` kind covers the registered refusal and the HTTP 422
    /// fallback.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::DevelopmentPeer => "development-peer",
            Self::Configuration { .. } => "configuration",
            Self::Nonce(_) => "nonce",
            Self::Token(_) => "token",
            Self::Transport { .. } => "transport",
            Self::Denied { .. } => "denied",
            Self::NotAvailable { .. } | Self::NotAvailableStatus { .. } => "not-available",
            Self::InvalidRequest { .. } => "invalid-request",
            Self::Unavailable { .. } => "unavailable",
            Self::Protocol { .. } => "protocol",
            Self::Verification(_) => "verification",
        }
    }

    /// The explicit HTTP status attached to a refusal or protocol failure.
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Denied { status, .. }
            | Self::InvalidRequest { status, .. }
            | Self::Unavailable { status, .. }
            | Self::Protocol { status, .. } => Some(*status),
            Self::NotAvailableStatus { .. } => Some(422),
            _ => None,
        }
    }

    /// The structured Problem code attached to a classified refusal.
    #[must_use]
    pub fn problem_code(&self) -> Option<&str> {
        match self {
            Self::Denied { code, .. }
            | Self::NotAvailableStatus { code, .. }
            | Self::InvalidRequest { code, .. }
            | Self::Unavailable { code, .. } => Some(code),
            Self::Protocol { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// The structured Problem type URI. Evidence requires the exact URI
    /// derived from the validated code, so one identifier suffices to retain
    /// both. Protocol failures expose no type.
    #[must_use]
    pub fn problem_type(&self) -> Option<String> {
        match self {
            Self::Protocol { .. } => None,
            _ => self.problem_code().and_then(problem_type_uri),
        }
    }

    /// The bounded wait indicated by the HTTP response, when actionable.
    #[must_use]
    pub fn retry_after_seconds(&self) -> Option<u64> {
        match self {
            Self::Denied {
                retry_after_seconds,
                ..
            }
            | Self::Protocol {
                retry_after_seconds,
                ..
            } => *retry_after_seconds,
            _ => None,
        }
    }

    /// The validated W3C trace identifier to quote when asking the deployment
    /// operator about this failure. It is transport correlation only, not an
    /// Evidence audit operation identity.
    #[must_use]
    pub fn trace_id(&self) -> Option<&str> {
        match self {
            Self::Denied { trace_id, .. }
            | Self::NotAvailable { trace_id }
            | Self::NotAvailableStatus { trace_id, .. }
            | Self::InvalidRequest { trace_id, .. }
            | Self::Unavailable { trace_id, .. }
            | Self::Protocol { trace_id, .. } => trace_id.as_deref(),
            _ => None,
        }
    }
}

impl fmt::Debug for EvidenceClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EvidenceClientError")
            .field("kind", &self.kind())
            .field("message", &format_args!("{self}"))
            .field("trace_id", &self.trace_id())
            .finish()
    }
}

fn diagnostic_code(code: &str) -> String {
    if registered_status(code).is_some() {
        format!(", code {code}")
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renderings_carry_only_the_public_problem_members() {
        let denied = EvidenceClientError::Denied {
            status: 403,
            code: "evidence.denied".to_owned(),
            trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned()),
            retry_after_seconds: None,
        };
        assert_eq!(
            denied.to_string(),
            "the deployment refused the request: status 403, code evidence.denied"
        );
        assert_eq!(denied.trace_id(), Some("4bf92f3577b34da6a3ce929d0e0e4736"));

        let unavailable = EvidenceClientError::NotAvailable {
            trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".to_owned()),
        };
        assert_eq!(
            unavailable.to_string(),
            "the deployment could not produce evidence for this request"
        );

        let transport = EvidenceClientError::transport(TransportKind::ResponseTooLarge);
        assert_eq!(
            transport.to_string(),
            "the Evidence request did not complete: the response body exceeded the configured maximum"
        );
        assert_eq!(transport.trace_id(), None);
    }

    /// The discriminant is what a binding, a metric label, or a caller's own
    /// branch reads, so every variant has one and no two share it.
    #[test]
    fn every_failure_reports_its_own_stable_kind() {
        let cases = [
            (
                EvidenceClientError::configuration("unusable"),
                "configuration",
            ),
            (EvidenceClientError::Nonce(NonceError::Entropy), "nonce"),
            (EvidenceClientError::Token(TokenError::Unavailable), "token"),
            (
                EvidenceClientError::transport(TransportKind::Connect),
                "transport",
            ),
            (
                EvidenceClientError::Denied {
                    status: 403,
                    code: "evidence.denied".to_owned(),
                    trace_id: None,
                    retry_after_seconds: None,
                },
                "denied",
            ),
            (
                EvidenceClientError::NotAvailable { trace_id: None },
                "not-available",
            ),
            (
                EvidenceClientError::InvalidRequest {
                    status: 400,
                    code: "evidence.invalid-request".to_owned(),
                    trace_id: None,
                },
                "invalid-request",
            ),
            (
                EvidenceClientError::Unavailable {
                    status: 503,
                    code: "service.unavailable".to_owned(),
                    trace_id: None,
                },
                "unavailable",
            ),
            (
                EvidenceClientError::Protocol {
                    status: 200,
                    code: None,
                    trace_id: None,
                    retry_after_seconds: None,
                },
                "protocol",
            ),
            (
                EvidenceClientError::Verification(VerificationError::Signature),
                "verification",
            ),
        ];
        for (error, kind) in &cases {
            assert_eq!(error.kind(), *kind, "{error}");
        }
        let kinds: std::collections::BTreeSet<&str> =
            cases.iter().map(|(error, _)| error.kind()).collect();
        assert_eq!(kinds.len(), cases.len(), "two variants share a kind");
    }

    /// The discriminant is what a binding, a metric label, or a caller's own
    /// branch reads, so every variant has one and no two share it.
    #[test]
    fn every_transport_kind_reports_its_own_stable_kind() {
        let cases = [
            (TransportKind::Connect, "connect"),
            (TransportKind::Timeout, "timeout"),
            (TransportKind::Exchange, "exchange"),
            (TransportKind::ResponseTooLarge, "response-too-large"),
        ];
        for (kind, name) in &cases {
            assert_eq!(kind.kind(), *name, "{kind}");
        }
        let kinds: std::collections::BTreeSet<&str> =
            cases.iter().map(|(kind, _)| kind.kind()).collect();
        assert_eq!(kinds.len(), cases.len(), "two variants share a kind");
    }
}

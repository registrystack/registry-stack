use std::fmt;
use std::hash::{Hash, Hasher};

use registry_platform_httputil::client::TransportKind;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReviewProtocolFailure {
    HeaderBounds,
    ProducerIdentity,
    TraceContext,
    MediaType,
    Body,
    Problem,
    Status,
}

/// Whether a failed mutation can be safely corrected without first
/// reconciling the original idempotency key.
///
/// A connection that was never established is `Deterministic`, a connect
/// timeout included, because no request was sent on it. Every other transport
/// failure is `Ambiguous`: the service may have committed the mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReviewMutationErrorClass {
    Deterministic,
    Ambiguous,
}

#[derive(Clone, Eq)]
pub struct ReviewProblemCode {
    value: String,
    type_uri: String,
}

impl ReviewProblemCode {
    pub(crate) fn validated(value: String, type_uri: String) -> Self {
        Self { value, type_uri }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

// A provider's type URI is associated metadata. Code comparisons and hashing
// continue to use the Review code alone.
impl PartialEq for ReviewProblemCode {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl Hash for ReviewProblemCode {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.value.hash(state);
    }
}

impl fmt::Debug for ReviewProblemCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("ReviewProblemCode")
            .field(&self.value)
            .finish()
    }
}

impl fmt::Display for ReviewProblemCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.value)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReviewValidationReason {
    PolicyNotAllowed,
    ReferenceInvalid,
    ObjectRequired,
    MaximumBytesExceeded,
    MaximumDepthExceeded,
    SchemaMismatch,
    OutcomeNotDeclared,
    ReasonRequired,
    TextInvalid,
    ResultNotDeclared,
    ResultRequired,
    FieldNotDeclared,
    ConstraintInvalid,
    ConstraintViolated,
}

impl ReviewValidationReason {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "policy-not-allowed" => Self::PolicyNotAllowed,
            "reference-invalid" => Self::ReferenceInvalid,
            "object-required" => Self::ObjectRequired,
            "maximum-bytes-exceeded" => Self::MaximumBytesExceeded,
            "maximum-depth-exceeded" => Self::MaximumDepthExceeded,
            "schema-mismatch" => Self::SchemaMismatch,
            "outcome-not-declared" => Self::OutcomeNotDeclared,
            "reason-required" => Self::ReasonRequired,
            "text-invalid" => Self::TextInvalid,
            "result-not-declared" => Self::ResultNotDeclared,
            "result-required" => Self::ResultRequired,
            "field-not-declared" => Self::FieldNotDeclared,
            "constraint-invalid" => Self::ConstraintInvalid,
            "constraint-violated" => Self::ConstraintViolated,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewValidationError {
    pub path: String,
    pub reason: ReviewValidationReason,
}

#[derive(Clone, Eq, PartialEq)]
pub struct ReviewProblem {
    pub code: ReviewProblemCode,
    pub title: String,
    pub detail: String,
    pub trace_id: String,
    pub validation: Option<ReviewValidationError>,
}

impl ReviewProblem {
    /// The provider's validated Problem type URI, for use as an opaque identifier.
    #[must_use]
    pub fn problem_type(&self) -> &str {
        &self.code.type_uri
    }
}

impl fmt::Debug for ReviewProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReviewProblem")
            .field("code", &self.code)
            .field("title", &"<validated problem text>")
            .field("detail", &"<validated problem text>")
            .field("trace_id", &self.trace_id)
            .field("validation", &self.validation)
            .finish()
    }
}

impl fmt::Display for ReviewProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.code.fmt(formatter)
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ReviewClientError {
    #[error(
        "the peer declared the development posture; a production runtime refuses its responses"
    )]
    DevelopmentPeer,

    #[error("review client configuration is invalid: {reason}")]
    Configuration { reason: &'static str },
    #[error("review client request is invalid: {reason}")]
    InvalidRequest { reason: &'static str },
    #[error("review exchange did not complete: {kind}")]
    Transport { kind: TransportKind },
    #[error("review service refused the request (HTTP {status}, problem {problem})")]
    Problem {
        status: u16,
        problem: Box<ReviewProblem>,
    },
    /// A validated acceptance named a different configured producer. The
    /// provider may have committed that review, so this is not permission to
    /// send fresh work or treat the remote mutation as rolled back.
    #[error("review service accepted a different producer identity")]
    ProducerIdentityMismatch {
        status: u16,
        expected: String,
        actual: String,
        trace_id: String,
    },
    #[error("review service returned an invalid response")]
    Protocol {
        status: u16,
        failure: ReviewProtocolFailure,
        trace_id: Option<String>,
    },
}

impl ReviewClientError {
    pub(crate) fn configuration(reason: &'static str) -> Self {
        Self::Configuration { reason }
    }

    pub(crate) fn invalid_request(reason: &'static str) -> Self {
        Self::InvalidRequest { reason }
    }

    /// Classify a create, cancellation or ask answer failure without guessing whether the
    /// service committed a mutation before the failure became observable.
    #[must_use]
    pub fn mutation_class(&self) -> ReviewMutationErrorClass {
        match self {
            Self::Configuration { .. }
            | Self::InvalidRequest { .. }
            | Self::Transport {
                kind: TransportKind::Connect,
            } => ReviewMutationErrorClass::Deterministic,
            Self::Problem { status, .. } if *status < 500 => {
                ReviewMutationErrorClass::Deterministic
            }
            Self::DevelopmentPeer
            | Self::Transport { .. }
            | Self::Problem { .. }
            | Self::Protocol { .. }
            | Self::ProducerIdentityMismatch { .. } => ReviewMutationErrorClass::Ambiguous,
        }
    }
}

#[cfg(test)]
mod tests {
    use registry_platform_httputil::client::TransportKind;

    use super::{ReviewClientError, ReviewMutationErrorClass, ReviewValidationReason};

    /// A connection that was never established carried no request. After any
    /// other transport failure the service may have committed the mutation.
    #[test]
    fn only_a_connection_that_was_never_established_is_a_known_failure() {
        for (kind, class) in [
            (
                TransportKind::Connect,
                ReviewMutationErrorClass::Deterministic,
            ),
            (TransportKind::Timeout, ReviewMutationErrorClass::Ambiguous),
            (TransportKind::Exchange, ReviewMutationErrorClass::Ambiguous),
            (
                TransportKind::ResponseTooLarge,
                ReviewMutationErrorClass::Ambiguous,
            ),
        ] {
            assert_eq!(
                ReviewClientError::Transport { kind }.mutation_class(),
                class,
                "{kind:?}"
            );
        }
    }

    /// The client reads the validation reason header in the spelling the
    /// review provider writes; the previous spelling is an unknown word.
    #[test]
    fn every_validation_reason_is_read_in_kebab_case_only() {
        let reasons = [
            (
                "policy-not-allowed",
                ReviewValidationReason::PolicyNotAllowed,
            ),
            (
                "reference-invalid",
                ReviewValidationReason::ReferenceInvalid,
            ),
            ("object-required", ReviewValidationReason::ObjectRequired),
            (
                "maximum-bytes-exceeded",
                ReviewValidationReason::MaximumBytesExceeded,
            ),
            (
                "maximum-depth-exceeded",
                ReviewValidationReason::MaximumDepthExceeded,
            ),
            ("schema-mismatch", ReviewValidationReason::SchemaMismatch),
            (
                "outcome-not-declared",
                ReviewValidationReason::OutcomeNotDeclared,
            ),
            ("reason-required", ReviewValidationReason::ReasonRequired),
            ("text-invalid", ReviewValidationReason::TextInvalid),
            (
                "result-not-declared",
                ReviewValidationReason::ResultNotDeclared,
            ),
            ("result-required", ReviewValidationReason::ResultRequired),
            (
                "field-not-declared",
                ReviewValidationReason::FieldNotDeclared,
            ),
            (
                "constraint-invalid",
                ReviewValidationReason::ConstraintInvalid,
            ),
            (
                "constraint-violated",
                ReviewValidationReason::ConstraintViolated,
            ),
        ];
        for (word, reason) in reasons {
            assert_eq!(ReviewValidationReason::parse(word), Some(reason), "{word}");
            assert_eq!(
                ReviewValidationReason::parse(&word.replace('-', "_")),
                None,
                "{word}"
            );
        }
    }
}

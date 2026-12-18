//! Closed public problem details for the Evidence HTTP boundary.

use http::StatusCode;
use registry_platform_authcommon::RefusalNote;
use registry_platform_httpsec::{ProblemBody, TraceId};
use registry_platform_oidc::call_context::{
    ACTING_FOR_UNSUPPORTED_CODE, CALL_CONTEXT_INVALID_CODE,
};

const PROBLEM_BASE: &str = "https://id.registrystack.org/problems/registry-evidence/";

/// Static detail for a request nonce outside its canonical form. It names the
/// format a caller must send and never the value it sent.
const REQUEST_NONCE_DETAIL: &str = "requestNonce must be 32 random bytes encoded as unpadded base64url (43 characters), generated anew for each request";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemCode {
    MalformedRequest,
    InvalidRequestNonce,
    InvalidSelector,
    CallContextInvalid,
    AuthenticationFailed,
    DevelopmentAssertion,
    ActingForUnsupported,
    NotAuthorized,
    ResponseFormatNotAcceptable,
    EvidenceNotAvailable,
    RateLimited,
    DependencyUnavailable,
    ServiceUnavailable,
    ResourceNotFound,
    IdempotencyKeyReused,
    IdempotencyInProgress,
    StatusTransitionRefused,
}

/// Problems that can be returned without a failed caller check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlainCode {
    MalformedRequest,
    InvalidRequestNonce,
    InvalidSelector,
    ResponseFormatNotAcceptable,
    EvidenceNotAvailable,
    DependencyUnavailable,
    ServiceUnavailable,
    ResourceNotFound,
    IdempotencyKeyReused,
    IdempotencyInProgress,
    StatusTransitionRefused,
}

impl PlainCode {
    const fn problem(self) -> ProblemCode {
        match self {
            Self::MalformedRequest => ProblemCode::MalformedRequest,
            Self::InvalidRequestNonce => ProblemCode::InvalidRequestNonce,
            Self::InvalidSelector => ProblemCode::InvalidSelector,
            Self::ResponseFormatNotAcceptable => ProblemCode::ResponseFormatNotAcceptable,
            Self::EvidenceNotAvailable => ProblemCode::EvidenceNotAvailable,
            Self::DependencyUnavailable => ProblemCode::DependencyUnavailable,
            Self::ServiceUnavailable => ProblemCode::ServiceUnavailable,
            Self::ResourceNotFound => ProblemCode::ResourceNotFound,
            Self::IdempotencyKeyReused => ProblemCode::IdempotencyKeyReused,
            Self::IdempotencyInProgress => ProblemCode::IdempotencyInProgress,
            Self::StatusTransitionRefused => ProblemCode::StatusTransitionRefused,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefusalCode {
    CallContextInvalid,
    AuthenticationFailed,
    DevelopmentAssertion,
    ActingForUnsupported,
    NotAuthorized,
    RateLimited,
    KeySourceUnavailable,
}

impl RefusalCode {
    pub(crate) const fn problem(self) -> ProblemCode {
        match self {
            Self::CallContextInvalid => ProblemCode::CallContextInvalid,
            Self::AuthenticationFailed => ProblemCode::AuthenticationFailed,
            Self::DevelopmentAssertion => ProblemCode::DevelopmentAssertion,
            Self::ActingForUnsupported => ProblemCode::ActingForUnsupported,
            Self::NotAuthorized => ProblemCode::NotAuthorized,
            Self::RateLimited => ProblemCode::RateLimited,
            Self::KeySourceUnavailable => ProblemCode::ServiceUnavailable,
        }
    }
}

/// The internal classification used to build a response. The public catalog
/// supplies the wire representation, and a refusal carries its note for the
/// observation layer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureProblem {
    Plain(PlainCode),
    Refused {
        code: RefusalCode,
        note: RefusalNote,
    },
}

impl FailureProblem {
    pub(crate) const fn code(self) -> ProblemCode {
        match self {
            Self::Plain(code) => code.problem(),
            Self::Refused { code, .. } => code.problem(),
        }
    }

    pub(crate) const fn note(self) -> Option<RefusalNote> {
        match self {
            Self::Plain(_) => None,
            Self::Refused { note, .. } => Some(note),
        }
    }
}

impl ProblemCode {
    /// Complete inventory used to generate the public identifier catalog.
    pub const ALL: &'static [Self] = &[
        Self::MalformedRequest,
        Self::InvalidRequestNonce,
        Self::InvalidSelector,
        Self::CallContextInvalid,
        Self::AuthenticationFailed,
        Self::DevelopmentAssertion,
        Self::ActingForUnsupported,
        Self::NotAuthorized,
        Self::ResponseFormatNotAcceptable,
        Self::EvidenceNotAvailable,
        Self::RateLimited,
        Self::DependencyUnavailable,
        Self::ServiceUnavailable,
        Self::ResourceNotFound,
        Self::IdempotencyKeyReused,
        Self::IdempotencyInProgress,
        Self::StatusTransitionRefused,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedRequest => "evidence.invalid-request",
            Self::InvalidRequestNonce => "request.nonce-invalid",
            Self::InvalidSelector => "request.selector-invalid",
            Self::CallContextInvalid => CALL_CONTEXT_INVALID_CODE,
            Self::AuthenticationFailed => "auth.invalid-credential",
            Self::DevelopmentAssertion => registry_platform_oidc::DEVELOPMENT_ASSERTION_CODE,
            Self::ActingForUnsupported => ACTING_FOR_UNSUPPORTED_CODE,
            Self::NotAuthorized => "evidence.denied",
            Self::ResponseFormatNotAcceptable => "format.unsupported",
            Self::EvidenceNotAvailable => "evidence.unavailable",
            Self::RateLimited => "evidence.rate-limited",
            Self::DependencyUnavailable => "source.unavailable",
            Self::ServiceUnavailable => "service.unavailable",
            Self::ResourceNotFound => "resource.not-found",
            Self::IdempotencyKeyReused => "idempotency.key-reused",
            Self::IdempotencyInProgress => "idempotency.in-progress",
            Self::StatusTransitionRefused => "credential-status.transition-refused",
        }
    }

    pub const fn status(self) -> StatusCode {
        match self {
            Self::MalformedRequest
            | Self::InvalidRequestNonce
            | Self::InvalidSelector
            | Self::CallContextInvalid => StatusCode::BAD_REQUEST,
            Self::AuthenticationFailed | Self::DevelopmentAssertion => StatusCode::UNAUTHORIZED,
            Self::ActingForUnsupported | Self::NotAuthorized => StatusCode::FORBIDDEN,
            Self::ResponseFormatNotAcceptable => StatusCode::NOT_ACCEPTABLE,
            Self::EvidenceNotAvailable => StatusCode::UNPROCESSABLE_ENTITY,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::DependencyUnavailable | Self::ServiceUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::ResourceNotFound => StatusCode::NOT_FOUND,
            Self::IdempotencyKeyReused
            | Self::IdempotencyInProgress
            | Self::StatusTransitionRefused => StatusCode::CONFLICT,
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::MalformedRequest => "Evidence request is invalid",
            Self::InvalidRequestNonce => "Request nonce is invalid",
            Self::InvalidSelector => "Selector is invalid",
            Self::CallContextInvalid => "Call context is invalid",
            Self::AuthenticationFailed => "Bearer access token is invalid",
            Self::DevelopmentAssertion => "Development task assertion refused",
            Self::ActingForUnsupported => "Acting for a party is unsupported",
            Self::NotAuthorized => "Evidence request is not permitted",
            Self::ResponseFormatNotAcceptable => "Requested format is not supported",
            Self::EvidenceNotAvailable => "Evidence could not be produced",
            Self::RateLimited => "Evidence request rate is exhausted",
            Self::DependencyUnavailable => "Authoritative source is unavailable",
            Self::ServiceUnavailable => "Service is unavailable",
            Self::ResourceNotFound => "Requested resource was not found",
            Self::IdempotencyKeyReused => "Idempotency key was reused",
            Self::IdempotencyInProgress => "Idempotent request is in progress",
            Self::StatusTransitionRefused => "Credential status change refused",
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            Self::MalformedRequest => "the Evidence request is invalid",
            Self::InvalidRequestNonce => REQUEST_NONCE_DETAIL,
            Self::InvalidSelector => "selector does not match an available request profile",
            Self::CallContextInvalid => {
                "the signed call context could not be verified for this request"
            }
            Self::AuthenticationFailed => "bearer access token validation failed",
            Self::DevelopmentAssertion => "task grant was issued in the development posture",
            Self::ActingForUnsupported => {
                "Evidence does not accept requests on behalf of a represented party"
            }
            Self::NotAuthorized => "the Evidence request is not permitted",
            Self::ResponseFormatNotAcceptable => "the requested format is not supported",
            Self::EvidenceNotAvailable => "evidence could not be produced for this request",
            Self::RateLimited => "the Evidence request rate is exhausted",
            Self::DependencyUnavailable => "the authoritative source is unavailable",
            Self::ServiceUnavailable => "the request could not be served",
            Self::ResourceNotFound => "the requested resource was not found",
            Self::IdempotencyKeyReused => "the idempotency key names another request",
            Self::IdempotencyInProgress => {
                "a request under this idempotency key has not finished; repeat it later"
            }
            Self::StatusTransitionRefused => {
                "the entry's status does not allow this change; revocation is final"
            }
        }
    }

    pub fn type_uri(self) -> String {
        format!("{PROBLEM_BASE}{}", self.code().replace('.', "/"))
    }

    pub fn body(self, trace_id: TraceId) -> ProblemBody {
        ProblemBody {
            type_uri: self.type_uri(),
            title: self.title(),
            status: self.status().as_u16(),
            detail: self.detail(),
            code: self.code(),
            trace_id,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unresolved_internal_classes_share_one_exact_public_shape() {
        let trace = TraceId::parse("0123456789abcdef0123456789abcdef").expect("trace parses");
        let no_match = ProblemCode::EvidenceNotAvailable.body(trace.clone());
        let ambiguous = ProblemCode::EvidenceNotAvailable.body(trace);
        assert_eq!(no_match, ambiguous);
        assert_eq!(
            serde_json::to_value(no_match).expect("problem serializes"),
            serde_json::json!({
                "type": "https://id.registrystack.org/problems/registry-evidence/evidence/unavailable",
                "title": "Evidence could not be produced",
                "status": 422,
                "detail": "evidence could not be produced for this request",
                "code": "evidence.unavailable",
                "traceId": "0123456789abcdef0123456789abcdef"
            })
        );
    }

    #[test]
    fn every_code_segment_is_kebab_case_and_the_type_follows_the_code() {
        for problem in ProblemCode::ALL {
            let code = problem.code();
            for segment in code.split('.') {
                let mut characters = segment.chars();
                assert!(
                    characters
                        .next()
                        .is_some_and(|first| first.is_ascii_lowercase())
                        && !segment.ends_with('-')
                        && !segment.contains("--")
                        && segment
                            .chars()
                            .all(|character| character.is_ascii_lowercase()
                                || character.is_ascii_digit()
                                || character == '-'),
                    "{code}"
                );
            }
            assert_eq!(
                problem.type_uri(),
                format!("{PROBLEM_BASE}{}", code.replace('.', "/"))
            );
        }
        assert_eq!(
            [
                ProblemCode::MalformedRequest.code(),
                ProblemCode::InvalidSelector.code(),
                ProblemCode::AuthenticationFailed.code(),
                ProblemCode::RateLimited.code(),
                ProblemCode::ResourceNotFound.code(),
            ],
            [
                "evidence.invalid-request",
                "request.selector-invalid",
                "auth.invalid-credential",
                "evidence.rate-limited",
                "resource.not-found",
            ]
        );
        assert_eq!(
            ProblemCode::AuthenticationFailed.type_uri(),
            "https://id.registrystack.org/problems/registry-evidence/auth/invalid-credential"
        );
    }

    #[test]
    fn every_code_has_the_contract_status_and_title() {
        let cases = [
            (
                ProblemCode::MalformedRequest,
                400,
                "Evidence request is invalid",
            ),
            (
                ProblemCode::InvalidRequestNonce,
                400,
                "Request nonce is invalid",
            ),
            (ProblemCode::InvalidSelector, 400, "Selector is invalid"),
            (
                ProblemCode::AuthenticationFailed,
                401,
                "Bearer access token is invalid",
            ),
            (
                ProblemCode::NotAuthorized,
                403,
                "Evidence request is not permitted",
            ),
            (
                ProblemCode::ResponseFormatNotAcceptable,
                406,
                "Requested format is not supported",
            ),
            (
                ProblemCode::EvidenceNotAvailable,
                422,
                "Evidence could not be produced",
            ),
            (
                ProblemCode::RateLimited,
                429,
                "Evidence request rate is exhausted",
            ),
            (
                ProblemCode::DependencyUnavailable,
                503,
                "Authoritative source is unavailable",
            ),
            (
                ProblemCode::ServiceUnavailable,
                503,
                "Service is unavailable",
            ),
            (
                ProblemCode::ResourceNotFound,
                404,
                "Requested resource was not found",
            ),
        ];
        for (code, status, title) in cases {
            assert_eq!(code.status().as_u16(), status);
            assert_eq!(code.title(), title);
        }
    }

    #[test]
    #[allow(
        clippy::disallowed_methods,
        reason = "the test reads the published problem contract, not operator configuration"
    )]
    fn every_code_matches_the_frozen_problem_contract_exactly() {
        let contract: serde_json::Value = serde_norway::from_slice(include_bytes!(
            "../../../products/evidence/contracts/problem-contract.yaml"
        ))
        .expect("problem contract parses");
        let codes = contract["codes"]
            .as_object()
            .expect("problem contract lists its codes");
        let served = ProblemCode::ALL
            .iter()
            .map(|code| code.code())
            .collect::<std::collections::BTreeSet<_>>();
        let contracted = codes
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(served, contracted);
        for code in ProblemCode::ALL {
            let entry = &codes[code.code()];
            assert_eq!(entry["status"], code.status().as_u16(), "{}", code.code());
            assert_eq!(entry["title"], code.title(), "{}", code.code());
            assert_eq!(entry["detail"], code.detail(), "{}", code.code());
        }
        let refusal_order = contract["authorization_refusal_audit"]["order"]
            .as_str()
            .expect("problem contract states authorization refusal audit ordering");
        let refusal_schemas = refusal_order
            .split_whitespace()
            .map(|token| {
                token.trim_matches(|character: char| {
                    matches!(character, '.' | ',' | ';' | ':' | '(' | ')' | '`')
                })
            })
            .filter(|token| token.starts_with("registry.evidence.audit.authorization-refusal/"))
            .collect::<Vec<_>>();
        assert_eq!(
            refusal_schemas,
            vec![crate::audit::AUTHORIZATION_REFUSAL_AUDIT_SCHEMA],
            "problem contract authorization_refusal_audit.order must name the runtime refusal audit schema"
        );
    }

    #[test]
    fn a_request_nonce_problem_names_the_format_and_never_a_value() {
        let detail = ProblemCode::InvalidRequestNonce.detail();
        for named in [
            "requestNonce",
            "32 random bytes",
            "base64url",
            "43 characters",
        ] {
            assert!(detail.contains(named), "{named}");
        }
        assert_eq!(
            ProblemCode::InvalidRequestNonce.status(),
            StatusCode::BAD_REQUEST
        );
    }
}

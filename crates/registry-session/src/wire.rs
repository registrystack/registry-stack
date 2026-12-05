// SPDX-License-Identifier: Apache-2.0

//! Names the service and its generated gateway configuration share.
//!
//! The service's answers and the gateway fragments it generates must agree on
//! these values, so both read them from here.

/// The response header that only the session service's own answers carry: the
/// check's denials, the gateway's local reply when the check fails, and the
/// public routes' problem answers. A page reads it to tell the session's own
/// `session.expired` or `session.unavailable` from a product's answer with the
/// same status or code. The gateway removes it from every upstream answer
/// except the service's own public routes.
pub const ANSWER_MARKER_HEADER: &str = "registry-session-answer";

/// The value of [`ANSWER_MARKER_HEADER`].
pub const ANSWER_MARKER_VALUE: &str = "1";

/// The status the check and pass listeners give in place of a 5xx answer of
/// their own. Envoy's HTTP check client takes any 5xx from the check as a
/// failed check and drops the answer, so the answer leaves with this status
/// and [`SESSION_STATUS_HEADER`], and the generated local reply mapper gives
/// it its own status back. Neither listener answers it for any other reason.
pub const CARRIER_STATUS: u16 = 424;

/// The header that holds the real status of an answer the check or pass
/// listener gives with [`CARRIER_STATUS`].
pub const SESSION_STATUS_HEADER: &str = "registry-session-status";

/// The request header a page sets on its calls to a module.
pub const CLIENT_HEADER: &str = "registry-client";

/// The request header that names the site a request came from.
pub const ORIGIN_HEADER: &str = "origin";

/// The request header the browser fills in with the relation between the
/// requesting site and the target.
pub const FETCH_SITE_HEADER: &str = "sec-fetch-site";

/// Casework source selector. Ordinary Casework and unclassified routes refuse it.
pub const SOURCE_PROFILE_HEADER: &str = "registry-source-profile";

/// Source bearer header stripped at the Session gateway.
pub const SOURCE_AUTHORIZATION_HEADER: &str = "registry-source-authorization";

/// The prefix every call header shares. The gateway removes every request
/// header with it before the check, and every answer header with it, so only
/// the check sets one and no answer carries one back.
pub const CALL_HEADER_PREFIX: &str = "registry-call-";

/// The call pass a function's host presents to the internal listener.
pub const CALL_PASS_HEADER: &str = "registry-call-pass";

/// The call's id, as the function's host was told it.
pub const CALL_ID_HEADER: &str = "registry-call-id";

/// The time the call has left, in milliseconds, a decimal integer. The
/// receiver converts it on its own clock.
pub const CALL_TIMEOUT_HEADER: &str = "registry-call-timeout";

/// Who called the function: base64url, without padding, of the JSON of the
/// caller, `{"kind": "person", "via": "page", "person": {"subject",
/// "issuer", "signInKind", "claims"}}` for a page's call.
pub const CALL_CALLER_HEADER: &str = "registry-call-caller";

pub const RUN_HEADERS: [&str; 4] = [
    "registry-run-id",
    "registry-run-step",
    "registry-run-attempt",
    "registry-run-timeout",
];
pub const CALL_RUN_HEADERS: [&str; 3] = [
    "registry-call-run-id",
    "registry-call-run-step",
    "registry-call-run-attempt",
];
pub(crate) const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
pub(crate) const MACHINE_REMOVES: &str =
    "authorization,cookie,registry-source-authorization,registry-run-id,registry-run-step,registry-run-attempt,registry-run-timeout";

/// The W3C trace context the check sets on a function call and on a pass
/// swap, with the call id as its trace id. It replaces any the caller sent.
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Which of the function's declared authorities a swap acts under:
/// `caller` or `service`. Sent by the function's binding to the pass door.
pub const FUNCTION_AUTHORITY_HEADER: &str = "registry-function-authority";

/// The digest of the service declaration the function's bundle was built
/// from, 64 hex. Sent by the binding on each swap.
pub const DECLARATION_DIGEST_HEADER: &str = "registry-declaration-digest";

/// The digest the function's host computed over its bundle, 64 hex. Sent by
/// the binding on each swap and on release, for the record only.
pub const BUNDLE_DIGEST_HEADER: &str = "registry-bundle-digest";

/// The status the function answered, sent by the binding on release.
pub const FUNCTION_STATUS_HEADER: &str = "registry-function-status";

/// The request headers the internal listener forwards to the pass door: the
/// pass, what the binding sends, and the cookie and source selector, which
/// the door reads only to refuse them.
pub const PASS_CHECK_REQUEST_HEADERS: [&str; 7] = [
    "authorization",
    FUNCTION_AUTHORITY_HEADER,
    DECLARATION_DIGEST_HEADER,
    BUNDLE_DIGEST_HEADER,
    FUNCTION_STATUS_HEADER,
    "cookie",
    SOURCE_PROFILE_HEADER,
];

/// The headers the check sets on a function call, in the order the gateway
/// allows them upstream.
pub const CALL_HEADERS: [&str; 5] = [
    CALL_PASS_HEADER,
    CALL_ID_HEADER,
    CALL_TIMEOUT_HEADER,
    CALL_CALLER_HEADER,
    TRACEPARENT_HEADER,
];

/// The request headers the gateway forwards to the check: the session cookie
/// the cross-site inputs and the source profile selector.
pub const CHECK_REQUEST_HEADERS: [&str; 5] = [
    "cookie",
    ORIGIN_HEADER,
    FETCH_SITE_HEADER,
    CLIENT_HEADER,
    SOURCE_PROFILE_HEADER,
];

/// The prefix of every session problem's `type` URI.
const PROBLEM_TYPE_PREFIX: &str =
    "https://id.registrystack.org/problems/registry-platform/session/";

/// Every problem the service answers: its code suffix and the one `type` URI
/// that goes with it. A client treats a 401 or 503 as the session's own answer
/// only when the marker header and this URI both arrive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProblemKind {
    Refused,
    Expired,
    Unavailable,
    ReturnRefused,
    RateLimited,
    Busy,
    NotFound,
    MethodNotAllowed,
    Internal,
    UpstreamUnavailable,
    UpstreamTimeout,
    RequestTimeout,
    CallEnded,
    Restarted,
    DeclarationMismatch,
    CoordinatorRunHeaders,
    CoordinatorTimeout,
}

impl ProblemKind {
    /// Every kind, for tests that cover each one.
    pub const ALL: [Self; 17] = [
        Self::Refused,
        Self::Expired,
        Self::Unavailable,
        Self::ReturnRefused,
        Self::RateLimited,
        Self::Busy,
        Self::NotFound,
        Self::MethodNotAllowed,
        Self::Internal,
        Self::UpstreamUnavailable,
        Self::UpstreamTimeout,
        Self::RequestTimeout,
        Self::CallEnded,
        Self::Restarted,
        Self::DeclarationMismatch,
        Self::CoordinatorRunHeaders,
        Self::CoordinatorTimeout,
    ];

    /// The HTTP status used by the service for this problem, for the catalog.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Refused | Self::CallEnded => 403,
            Self::DeclarationMismatch => 409,
            Self::Expired => 401,
            Self::Unavailable | Self::Busy | Self::Restarted => 503,
            Self::ReturnRefused | Self::CoordinatorRunHeaders => 400,
            Self::RateLimited => 429,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::Internal => 500,
            Self::UpstreamUnavailable => 502,
            Self::UpstreamTimeout | Self::CoordinatorTimeout => 504,
            Self::RequestTimeout => 408,
        }
    }

    /// Every HTTP status the service answers this problem with, for the
    /// catalog: the sender also answers `session.refused` with 400 for a
    /// malformed request, 413 for a body over its bound and 415 for a body
    /// that is not declared JSON.
    #[must_use]
    pub const fn http_statuses(self) -> &'static [u16] {
        match self {
            Self::Refused => &[403, 400, 401, 413, 415],
            Self::Expired => &[401],
            Self::CallEnded => &[403],
            Self::DeclarationMismatch => &[409],
            Self::Unavailable | Self::Busy | Self::Restarted => &[503],
            Self::ReturnRefused | Self::CoordinatorRunHeaders => &[400],
            Self::RateLimited => &[429],
            Self::NotFound => &[404],
            Self::MethodNotAllowed => &[405],
            Self::Internal => &[500],
            Self::UpstreamUnavailable => &[502],
            Self::UpstreamTimeout | Self::CoordinatorTimeout => &[504],
            Self::RequestTimeout => &[408],
        }
    }

    /// Value-free documentation of the refusal, for the identifier catalog.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Refused => "The request is not permitted by the session's route or origin rules.",
            Self::Expired => "The session is absent, expired, or no longer valid. Sign in again.",
            Self::Unavailable => "The session check cannot complete. Retry later.",
            Self::ReturnRefused => "The return path is not an allowed local page route.",
            Self::RateLimited => "The session service's request limit has been reached.",
            Self::Busy => {
                "The session service has no capacity for another sign-in or send. Retry after the \
                 seconds Retry-After gives."
            }
            Self::NotFound => "The requested session route does not exist.",
            Self::MethodNotAllowed => "The session route does not accept this HTTP method.",
            Self::Internal => "The session service cannot complete the request.",
            Self::UpstreamUnavailable => {
                "The session service could not get a usable answer from the product it sends the call to."
            }
            Self::UpstreamTimeout => {
                "The product the session service sends the call to did not answer in time."
            }
            Self::RequestTimeout => "The request body did not arrive in time.",
            Self::CallEnded => {
                "The call pass is unknown, was given back, or is past its deadline. The call is \
                 over."
            }
            Self::Restarted => {
                "The call pass is from before the session service restarted. Retry the call after \
                 the seconds Retry-After gives."
            }
            Self::CoordinatorRunHeaders => {
                "Coordinator must send one valid registry-run-id, registry-run-step, registry-run-attempt and registry-run-timeout header."
            }
            Self::CoordinatorTimeout => "The Coordinator call has no time left to start.",
            Self::DeclarationMismatch => {
                "The function was built from another declaration of the service than the session \
                 service holds. Deploy the function and the session service's configuration from \
                 one build."
            }
        }
    }

    /// The suffix of the code and of the `type` URI.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Expired => "expired",
            Self::Unavailable => "unavailable",
            Self::ReturnRefused => "return-refused",
            Self::RateLimited => "rate-limited",
            Self::Busy => "busy",
            Self::NotFound => "not-found",
            Self::MethodNotAllowed => "method-not-allowed",
            Self::Internal => "internal",
            Self::UpstreamUnavailable => "upstream-unavailable",
            Self::UpstreamTimeout => "upstream-timeout",
            Self::RequestTimeout => "request-timeout",
            Self::CallEnded => "call-ended",
            Self::Restarted => "restarted",
            Self::DeclarationMismatch => "declaration-mismatch",
            Self::CoordinatorRunHeaders => "coordinator-run-headers",
            Self::CoordinatorTimeout => "coordinator-timeout",
        }
    }

    /// The problem's `code` member.
    #[must_use]
    pub fn code(self) -> String {
        format!("session.{}", self.suffix())
    }

    /// The problem's `type` URI.
    #[must_use]
    pub fn type_uri(self) -> String {
        format!("{PROBLEM_TYPE_PREFIX}{}", self.suffix())
    }

    /// The problem's `title` member.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Refused => "Forbidden",
            Self::Expired => "Session expired",
            Self::Unavailable => "Session service unavailable",
            Self::ReturnRefused => "Return path not accepted",
            Self::RateLimited => "Too many requests",
            Self::Busy => "Busy",
            Self::NotFound => "Not found",
            Self::MethodNotAllowed => "Method not allowed",
            Self::Internal => "Something went wrong",
            Self::UpstreamUnavailable => "Upstream unavailable",
            Self::UpstreamTimeout => "Upstream timeout",
            Self::RequestTimeout => "Request timeout",
            Self::CallEnded => "Call ended",
            Self::Restarted => "Session service restarted",
            Self::DeclarationMismatch => "Declaration mismatch",
            Self::CoordinatorRunHeaders => "Invalid Coordinator run headers",
            Self::CoordinatorTimeout => "Coordinator call timed out",
        }
    }
}

/// The prefix of every function problem's `type` URI: Session's, with
/// `function` in place of `session`.
pub const FUNCTION_PROBLEM_TYPE_PREFIX: &str =
    "https://id.registrystack.org/problems/registry-platform/function/";

/// The platform-defined function problems, including answers produced by the
/// TypeScript binding and host. Handlers may also return their own problems.
pub const FUNCTION_PROBLEMS: &[(&str, &str, &[u16], &str)] = &[
    (
        "sign-in-expired",
        "Sign-in expired",
        &[401],
        "The person's session ended. Sign in again.",
    ),
    (
        FunctionProblem::UpstreamFailed.suffix(),
        FunctionProblem::UpstreamFailed.title(),
        &[502, 503, 504],
        "The function host or a product call failed or timed out.",
    ),
    (
        "busy",
        "Function busy",
        &[503],
        "The session service or a product is temporarily unavailable.",
    ),
    (
        "precondition-failed",
        "Product precondition failed",
        &[412],
        "The product refused the call because a precondition failed.",
    ),
    (
        "product-refused",
        "Product refused",
        &[403, 404, 409, 422],
        "The product refused the call.",
    ),
    (
        "timeout",
        "Function timed out",
        &[503, 504],
        "The call's deadline passed.",
    ),
    (
        "rate-limited",
        "Function rate limited",
        &[429, 503],
        "The person's service-authority call limit was reached.",
    ),
    (
        "body-too-large",
        "Request body too large",
        &[413],
        "The request body exceeds the function's limit.",
    ),
    (
        "answer-too-large",
        "Function answer too large",
        &[500],
        "The function's answer exceeds its size limit.",
    ),
    (
        FunctionProblem::NotStarted.suffix(),
        FunctionProblem::NotStarted.title(),
        &[503],
        "The function host could not start the call.",
    ),
    (
        "failed",
        "Function failed",
        &[500],
        "The function could not complete the call.",
    ),
];

/// The function problems the gateway answers itself, on a function route,
/// when the function's host is down. The binding answers the others. They
/// are not the service's own answers, so they carry no answer marker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FunctionProblem {
    /// The call never reached the host: nothing it would do was done.
    NotStarted,
    /// The call failed after it was sent to the host: it may have acted.
    UpstreamFailed,
}

impl FunctionProblem {
    /// The suffix of the code and of the `type` URI.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::NotStarted => "not-started",
            Self::UpstreamFailed => "upstream-failed",
        }
    }

    /// The problem's `code` member.
    #[must_use]
    pub fn code(self) -> String {
        format!("function.{}", self.suffix())
    }

    /// The problem's `type` URI.
    #[must_use]
    pub fn type_uri(self) -> String {
        format!("{FUNCTION_PROBLEM_TYPE_PREFIX}{}", self.suffix())
    }

    /// The HTTP status of the answer.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::NotStarted => 503,
            Self::UpstreamFailed => 502,
        }
    }

    /// The problem's `title` member.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::NotStarted => "Function not started",
            Self::UpstreamFailed => "Function failed",
        }
    }

    /// The problem's `detail` member.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::NotStarted => {
                "The function's host could not be reached, so the call did not start. Retry \
                 after the seconds Retry-After gives."
            }
            Self::UpstreamFailed => {
                "The connection to the function's host failed after the call was sent. The \
                 call may have acted."
            }
        }
    }

    /// The problem's `outcomeUnknown` member: whether the call may have
    /// acted.
    #[must_use]
    pub const fn outcome_unknown(self) -> bool {
        matches!(self, Self::UpstreamFailed)
    }
}

/// A no-store problem answer for `kind` with the answer marker. Nothing from
/// the request is echoed. A busy answer, and one to a pass from before a
/// restart, say to retry after one second.
#[must_use]
pub fn problem(kind: ProblemKind, status: axum::http::StatusCode) -> axum::response::Response {
    problem_detail(kind, status, None)
}

pub(crate) fn problem_detail(
    kind: ProblemKind,
    status: axum::http::StatusCode,
    detail: Option<&str>,
) -> axum::response::Response {
    use axum::http::{header, HeaderName, HeaderValue};
    let mut body = registry_platform_httpsec::Problem::new(&kind.type_uri(), kind.title(), status)
        .with_extra("code", serde_json::Value::from(kind.code()));
    if let Some(detail) = detail {
        body = body.detail(detail);
    }
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static(ANSWER_MARKER_HEADER),
        HeaderValue::from_static(ANSWER_MARKER_VALUE),
    );
    if matches!(kind, ProblemKind::Busy | ProblemKind::Restarted) {
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
    }
    response
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::*;

    #[test]
    fn the_catalog_inventory_covers_every_kind_and_pins_its_wire_metadata() {
        let source = include_str!("wire.rs");
        let variants: Vec<_> = source
            .split_once("pub enum ProblemKind {")
            .expect("problem enum")
            .1
            .split_once('}')
            .expect("enum body")
            .0
            .lines()
            .map(str::trim)
            .filter_map(|line| line.strip_suffix(','))
            .collect();
        let inventory: Vec<_> = ProblemKind::ALL
            .map(|kind| format!("{kind:?}"))
            .into_iter()
            .collect();
        assert_eq!(
            inventory, variants,
            "every enum variant appears once, in order"
        );
        for (kind, suffix, status) in [
            (ProblemKind::Refused, "refused", 403),
            (ProblemKind::Expired, "expired", 401),
            (ProblemKind::Unavailable, "unavailable", 503),
            (ProblemKind::ReturnRefused, "return-refused", 400),
            (ProblemKind::RateLimited, "rate-limited", 429),
            (ProblemKind::Busy, "busy", 503),
            (ProblemKind::NotFound, "not-found", 404),
            (ProblemKind::MethodNotAllowed, "method-not-allowed", 405),
            (ProblemKind::Internal, "internal", 500),
            (
                ProblemKind::UpstreamUnavailable,
                "upstream-unavailable",
                502,
            ),
            (ProblemKind::UpstreamTimeout, "upstream-timeout", 504),
            (ProblemKind::RequestTimeout, "request-timeout", 408),
            (ProblemKind::CallEnded, "call-ended", 403),
            (ProblemKind::Restarted, "restarted", 503),
            (
                ProblemKind::DeclarationMismatch,
                "declaration-mismatch",
                409,
            ),
            (
                ProblemKind::CoordinatorRunHeaders,
                "coordinator-run-headers",
                400,
            ),
            (ProblemKind::CoordinatorTimeout, "coordinator-timeout", 504),
        ] {
            assert_eq!(kind.code(), format!("session.{suffix}"));
            assert_eq!(kind.type_uri(), format!("{PROBLEM_TYPE_PREFIX}{suffix}"));
            assert_eq!(kind.http_status(), status);
            assert_eq!(kind.http_statuses()[0], status);
            assert!(!kind.description().is_empty());
        }
    }

    #[tokio::test]
    async fn every_problem_carries_its_own_type_uri_its_code_and_the_marker() {
        let mut seen = std::collections::HashSet::new();
        for kind in ProblemKind::ALL {
            let response = problem(kind, StatusCode::BAD_REQUEST);
            assert_eq!(
                response
                    .headers()
                    .get(ANSWER_MARKER_HEADER)
                    .map(|v| v.to_str().ok()),
                Some(Some(ANSWER_MARKER_VALUE))
            );
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .expect("body");
            let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
            assert_eq!(body["type"], kind.type_uri());
            assert_eq!(body["code"], kind.code());
            assert!(kind.type_uri().starts_with(PROBLEM_TYPE_PREFIX));
            assert!(seen.insert(kind.type_uri()), "one URI per code");
        }
        assert_eq!(seen.len(), 17);
    }

    /// A busy answer, and a pass from before a restart, say when to try
    /// again; no other answer does.
    #[test]
    fn only_busy_and_restarted_answers_carry_retry_after() {
        for kind in ProblemKind::ALL {
            let response = problem(kind, StatusCode::SERVICE_UNAVAILABLE);
            let retry = response
                .headers()
                .get(axum::http::header::RETRY_AFTER)
                .map(|value| value.to_str().expect("ascii"));
            if matches!(kind, ProblemKind::Busy | ProblemKind::Restarted) {
                assert_eq!(retry, Some("1"));
            } else {
                assert_eq!(retry, None, "{kind:?}");
            }
        }
    }
}

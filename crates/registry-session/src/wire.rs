// SPDX-License-Identifier: Apache-2.0

//! Names the service and its generated gateway configuration share.
//!
//! The service's answers and the gateway fragments it generates must agree on
//! these values, so both read them from here.

use registry_platform_oidc::call_context::{
    ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, ACTING_FOR_UNSUPPORTED_CODE, TXN_TOKEN_HEADER,
};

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
    "authorization,cookie,registry-run-id,registry-run-step,registry-run-attempt,registry-run-timeout";

/// The W3C trace context the check sets on a function call and on a pass
/// swap, with the call id as its trace id. It replaces any the caller sent.
pub const TRACEPARENT_HEADER: &str = "traceparent";

/// Pass check response marker for the private gateway's logging policy.
pub(crate) const PUBLIC_PASS_HEADER: &str = "registry-public-pass";

/// On release, the reviewed host saw a refusal from the product.
pub(crate) const PRODUCT_REFUSED_HEADER: &str = "registry-function-product-refused";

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

/// How the function's answer ended, sent by the binding on release:
/// `completed`, `timeout`, `idle`, `max`, `caller-gone` or `failed`.
pub const ANSWER_ENDED_HEADER: &str = "registry-function-answer-ended";

/// The binding's response marker for a handler failure after a possible write.
pub(crate) const FUNCTION_OUTCOME_HEADER: &str = "registry-function-outcome";

/// The party and signed-context request headers that Session owns. Each door
/// forwards them to its check so caller-sent values are refused, and gateway
/// verification protects them from operator filters and logs.
pub const CALL_CONTEXT_HEADERS: [&str; 3] =
    [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER, TXN_TOKEN_HEADER];

/// The context headers Session itself may overwrite on an allow answer from the
/// module check or pass door. Session never sets `registry-acting-for-actor`.
pub const CALL_CONTEXT_UPSTREAM_HEADERS: [&str; 2] = [TXN_TOKEN_HEADER, ACTING_FOR_HEADER];

/// The request headers the gateway forwards to the machine door: the bearer,
/// idempotency key, Coordinator run headers, and the party and signed-context
/// headers, which the door reads only to refuse them.
pub const MACHINE_CHECK_REQUEST_HEADERS: [&str; 9] = [
    "authorization",
    IDEMPOTENCY_KEY_HEADER,
    RUN_HEADERS[0],
    RUN_HEADERS[1],
    RUN_HEADERS[2],
    RUN_HEADERS[3],
    ACTING_FOR_HEADER,
    ACTING_FOR_ACTOR_HEADER,
    TXN_TOKEN_HEADER,
];

/// The request headers the review listener forwards to the review door: the
/// Casework bearer, and the party and signed-context headers, which the door
/// reads only to refuse them.
pub const REVIEW_CHECK_REQUEST_HEADERS: [&str; 4] = [
    "authorization",
    ACTING_FOR_HEADER,
    ACTING_FOR_ACTOR_HEADER,
    TXN_TOKEN_HEADER,
];

/// The request headers the internal listener forwards to the pass door: the
/// pass, what the binding sends, and the cookie, source selector, party and
/// signed-context headers, which the door reads only to refuse them.
pub const PASS_CHECK_REQUEST_HEADERS: [&str; 11] = [
    "authorization",
    FUNCTION_AUTHORITY_HEADER,
    DECLARATION_DIGEST_HEADER,
    BUNDLE_DIGEST_HEADER,
    FUNCTION_STATUS_HEADER,
    ANSWER_ENDED_HEADER,
    "cookie",
    SOURCE_PROFILE_HEADER,
    ACTING_FOR_HEADER,
    ACTING_FOR_ACTOR_HEADER,
    TXN_TOKEN_HEADER,
];

/// The request headers the gateway forwards to the webhook door, beside the
/// delivery's exact body: the provider's Standard Webhooks headers.
pub const WEBHOOK_CHECK_REQUEST_HEADERS: [&str; 3] =
    ["webhook-id", "webhook-timestamp", "webhook-signature"];

/// The headers the webhook door sets on a verified delivery beside
/// [`CALL_HEADERS`]: the call key `webhook:<eventId>`, the event id, and when
/// Session received the delivery, in RFC 3339 UTC with milliseconds.
pub const CALL_WEBHOOK_HEADERS: [&str; 3] = [
    "registry-call-key",
    "registry-call-webhook-event",
    "registry-call-webhook-received-at",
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

/// The request headers the gateway forwards to the check: the session cookie,
/// the cross-site inputs, and the source profile, party and signed-context
/// headers, which the check reads to refuse client-sent values.
pub const CHECK_REQUEST_HEADERS: [&str; 8] = [
    "cookie",
    ORIGIN_HEADER,
    FETCH_SITE_HEADER,
    CLIENT_HEADER,
    SOURCE_PROFILE_HEADER,
    ACTING_FOR_HEADER,
    ACTING_FOR_ACTOR_HEADER,
    TXN_TOKEN_HEADER,
];

/// The prefix of every `session.*` problem's `type` URI.
const PROBLEM_TYPE_PREFIX: &str =
    "https://id.registrystack.org/problems/registry-platform/session/";

/// The exact `type` URI of [`ProblemKind::ActingForUnsupported`], which
/// reuses the shared `acting-for.unsupported` code without a `session.` prefix.
const ACTING_FOR_UNSUPPORTED_TYPE_URI: &str =
    "https://id.registrystack.org/problems/registry-platform/acting-for/unsupported";

/// Every problem the service answers: its code (and journal reason) and the
/// one `type` URI that goes with it. All kinds use the `session.` prefix
/// except [`Self::ActingForUnsupported`], which uses the shared
/// `acting-for.unsupported` code and its platform `type` URI. A client treats
/// a 401 or 503 as the session's own answer only when the marker header and
/// this URI both arrive.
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
    CallEnded,
    Restarted,
    DeclarationMismatch,
    CoordinatorRunHeaders,
    CoordinatorTimeout,
    ActingForUnsupported,
    ActingForInvalid,
}

impl ProblemKind {
    /// Every kind, for tests that cover each one.
    pub const ALL: [Self; 16] = [
        Self::Refused,
        Self::Expired,
        Self::Unavailable,
        Self::ReturnRefused,
        Self::RateLimited,
        Self::Busy,
        Self::NotFound,
        Self::MethodNotAllowed,
        Self::Internal,
        Self::CallEnded,
        Self::Restarted,
        Self::DeclarationMismatch,
        Self::CoordinatorRunHeaders,
        Self::CoordinatorTimeout,
        Self::ActingForUnsupported,
        Self::ActingForInvalid,
    ];

    /// The HTTP status used by the service for this problem, for the catalog.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::Refused | Self::CallEnded | Self::ActingForUnsupported => 403,
            Self::DeclarationMismatch => 409,
            Self::Expired => 401,
            Self::Unavailable | Self::Busy | Self::Restarted => 503,
            Self::ReturnRefused | Self::CoordinatorRunHeaders | Self::ActingForInvalid => 400,
            Self::RateLimited => 429,
            Self::NotFound => 404,
            Self::MethodNotAllowed => 405,
            Self::Internal => 500,
            Self::CoordinatorTimeout => 504,
        }
    }

    /// Every HTTP status the service answers this problem with, for the
    /// catalog. Machine checks also use `session.refused` for a missing
    /// idempotency key or a refused bearer.
    #[must_use]
    pub const fn http_statuses(self) -> &'static [u16] {
        match self {
            Self::Refused => &[403, 400, 401],
            Self::Expired => &[401],
            Self::CallEnded | Self::ActingForUnsupported => &[403],
            Self::DeclarationMismatch => &[409],
            Self::Unavailable | Self::Busy | Self::Restarted => &[503],
            Self::ReturnRefused | Self::CoordinatorRunHeaders | Self::ActingForInvalid => &[400],
            Self::RateLimited => &[429],
            Self::NotFound => &[404],
            Self::MethodNotAllowed => &[405],
            Self::Internal => &[500],
            Self::CoordinatorTimeout => &[504],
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
            Self::CoordinatorTimeout => "The function call has no time left to start.",
            Self::DeclarationMismatch => {
                "The function was built from another declaration of the service than the session \
                 service holds. Deploy the function and the session service's configuration from \
                 one build."
            }
            Self::ActingForUnsupported => {
                "Acting for a party is not supported by this session service or destination."
            }
            Self::ActingForInvalid => {
                "The acting-for choice must be a JSON object supplying a register this service \
                 reaches and a canonical lowercase party UUID."
            }
        }
    }

    /// The journal reason for this problem: the suffix after `session.` for
    /// `session.*` problems, or the full shared `acting-for.unsupported` code
    /// for [`Self::ActingForUnsupported`].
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
            Self::CallEnded => "call-ended",
            Self::Restarted => "restarted",
            Self::DeclarationMismatch => "declaration-mismatch",
            Self::CoordinatorRunHeaders => "coordinator-run-headers",
            Self::CoordinatorTimeout => "coordinator-timeout",
            Self::ActingForUnsupported => ACTING_FOR_UNSUPPORTED_CODE,
            Self::ActingForInvalid => "acting-for-invalid",
        }
    }

    /// The problem's `code` member.
    #[must_use]
    pub fn code(self) -> String {
        match self {
            Self::ActingForUnsupported => ACTING_FOR_UNSUPPORTED_CODE.to_owned(),
            _ => format!("session.{}", self.suffix()),
        }
    }

    /// The problem's `type` URI.
    #[must_use]
    pub fn type_uri(self) -> String {
        match self {
            Self::ActingForUnsupported => ACTING_FOR_UNSUPPORTED_TYPE_URI.to_owned(),
            _ => format!("{PROBLEM_TYPE_PREFIX}{}", self.suffix()),
        }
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
            Self::CallEnded => "Call ended",
            Self::Restarted => "Session service restarted",
            Self::DeclarationMismatch => "Declaration mismatch",
            Self::CoordinatorRunHeaders => "Invalid Coordinator run headers",
            Self::CoordinatorTimeout => "Function call timed out",
            Self::ActingForUnsupported => "Acting for a party not supported",
            Self::ActingForInvalid => "Invalid acting-for choice",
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
        let session_kinds = [
            (ProblemKind::Refused, "refused", 403),
            (ProblemKind::Expired, "expired", 401),
            (ProblemKind::Unavailable, "unavailable", 503),
            (ProblemKind::ReturnRefused, "return-refused", 400),
            (ProblemKind::RateLimited, "rate-limited", 429),
            (ProblemKind::Busy, "busy", 503),
            (ProblemKind::NotFound, "not-found", 404),
            (ProblemKind::MethodNotAllowed, "method-not-allowed", 405),
            (ProblemKind::Internal, "internal", 500),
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
            (ProblemKind::ActingForInvalid, "acting-for-invalid", 400),
        ];
        let mut seen_codes = std::collections::HashSet::new();
        assert_eq!(ProblemKind::ALL.len(), session_kinds.len() + 1);
        for (kind, suffix, status) in session_kinds {
            assert!(ProblemKind::ALL.contains(&kind));
            assert!(seen_codes.insert(kind.code()), "unique code for {kind:?}");
            assert_eq!(kind.suffix(), suffix);
            assert_eq!(kind.code(), format!("session.{suffix}"));
            assert_eq!(kind.type_uri(), format!("{PROBLEM_TYPE_PREFIX}{suffix}"));
            assert_eq!(kind.http_status(), status);
            if kind == ProblemKind::Refused {
                assert_eq!(kind.http_statuses(), &[403, 400, 401]);
            } else {
                assert_eq!(kind.http_statuses(), &[status]);
            }
            assert!(!kind.description().is_empty());
        }
        assert_eq!(
            ProblemKind::ActingForInvalid.type_uri(),
            "https://id.registrystack.org/problems/registry-platform/session/acting-for-invalid"
        );
        assert_eq!(
            ProblemKind::ActingForInvalid.description(),
            "The acting-for choice must be a JSON object supplying a register this service reaches \
             and a canonical lowercase party UUID."
        );
        // ActingForUnsupported is the sole Session problem outside `session.`.
        let unsupported = ProblemKind::ActingForUnsupported;
        assert!(ProblemKind::ALL.contains(&unsupported));
        assert!(
            seen_codes.insert(unsupported.code()),
            "unique code for {unsupported:?}"
        );
        assert_eq!(seen_codes.len(), ProblemKind::ALL.len());
        assert_eq!(unsupported.suffix(), ACTING_FOR_UNSUPPORTED_CODE);
        assert_eq!(unsupported.code(), ACTING_FOR_UNSUPPORTED_CODE);
        assert_eq!(unsupported.type_uri(), ACTING_FOR_UNSUPPORTED_TYPE_URI);
        assert_eq!(unsupported.http_status(), 403);
        assert_eq!(unsupported.http_statuses(), &[403]);
        assert!(!unsupported.description().is_empty());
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
            if kind == ProblemKind::ActingForUnsupported {
                assert_eq!(kind.code(), ACTING_FOR_UNSUPPORTED_CODE);
                assert_eq!(kind.type_uri(), ACTING_FOR_UNSUPPORTED_TYPE_URI);
            } else {
                assert!(kind.code().starts_with("session."));
                assert!(kind.type_uri().starts_with(PROBLEM_TYPE_PREFIX));
            }
            assert!(seen.insert(kind.type_uri()), "one URI per code");
        }
        assert_eq!(seen.len(), 16);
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

    #[tokio::test]
    async fn session_unsupported_problem_has_shared_code_and_platform_type() {
        let mut matches = ProblemKind::ALL
            .into_iter()
            .filter(|kind| kind.code() == ACTING_FOR_UNSUPPORTED_CODE);
        let kind = matches
            .next()
            .expect("ProblemKind::ALL must include acting-for.unsupported");
        assert_eq!(matches.next(), None, "acting-for.unsupported appears once");
        assert_eq!(kind, ProblemKind::ActingForUnsupported);
        assert_eq!(kind.http_status(), 403);
        assert_eq!(kind.http_statuses(), &[403]);
        assert_eq!(kind.code(), ACTING_FOR_UNSUPPORTED_CODE);
        assert_eq!(kind.suffix(), ACTING_FOR_UNSUPPORTED_CODE);
        assert!(!kind.suffix().starts_with("session."));
        assert_eq!(
            kind.type_uri(),
            "https://id.registrystack.org/problems/registry-platform/acting-for/unsupported"
        );

        let response = problem(kind, StatusCode::FORBIDDEN);
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/problem+json")
        );
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            response
                .headers()
                .get(ANSWER_MARKER_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some(ANSWER_MARKER_VALUE)
        );
        assert!(response
            .headers()
            .get(axum::http::header::RETRY_AFTER)
            .is_none());

        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        let object = body.as_object().expect("problem object");
        assert_eq!(
            object.len(),
            4,
            "value-free problem carries no extra members"
        );
        assert_eq!(
            body["type"],
            "https://id.registrystack.org/problems/registry-platform/acting-for/unsupported"
        );
        assert_eq!(body["code"], ACTING_FOR_UNSUPPORTED_CODE);
        assert_eq!(body["status"], 403);
        assert!(body["title"]
            .as_str()
            .is_some_and(|title| !title.is_empty()));
    }

    #[test]
    fn call_context_header_lists_match_the_door_contracts() {
        assert_eq!(
            CALL_CONTEXT_HEADERS,
            [ACTING_FOR_HEADER, ACTING_FOR_ACTOR_HEADER, TXN_TOKEN_HEADER]
        );
        assert_eq!(
            CALL_CONTEXT_UPSTREAM_HEADERS,
            [TXN_TOKEN_HEADER, ACTING_FOR_HEADER]
        );
        assert!(!CALL_CONTEXT_UPSTREAM_HEADERS.contains(&ACTING_FOR_ACTOR_HEADER));
        for (door, list) in [
            ("check", CHECK_REQUEST_HEADERS.as_slice()),
            ("pass", PASS_CHECK_REQUEST_HEADERS.as_slice()),
            ("machine", MACHINE_CHECK_REQUEST_HEADERS.as_slice()),
            ("review", REVIEW_CHECK_REQUEST_HEADERS.as_slice()),
        ] {
            for header in CALL_CONTEXT_HEADERS {
                assert!(
                    list.contains(&header),
                    "{door} request headers must include {header}"
                );
            }
        }
    }
}

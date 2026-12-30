//! The bounded public problem body and its mapping onto client failures.
//!
//! Evidence problems require the six RFC 9457-style members `type`, `title`,
//! `status`, `detail`, `code`, and `traceId`, and may gain additive members.
//! Their trace identifier must agree with the response's `traceparent`;
//! otherwise neither correlation nor the problem classification is trustworthy.

use registry_platform_httpsec::ProblemDocument;

use crate::{error::EvidenceClientError, wire::decode_response_object};

pub(crate) const PROBLEM_MEDIA_TYPE: &str = "application/problem+json";
const JSON_MEDIA_TYPE: &str = "application/json";
#[cfg(test)]
pub(crate) const TRACEPARENT_HEADER: &str = "traceparent";
const PROBLEM_TYPE_PREFIX: &str = "https://id.registrystack.org/problems/registry-evidence/";
const EVIDENCE_NOT_AVAILABLE: &str = "evidence.unavailable";

/// The codes of the private operations of `evidence-oid4vci`.
const OPERATION_CODES: [&str; 5] = [
    "access_denied",
    "invalid_request",
    "invalid_token",
    "temporarily_unavailable",
    "server_error",
];

/// Longest accepted problem body. The closed contract is far smaller.
pub(crate) const MAXIMUM_PROBLEM_BYTES: usize = 4 * 1024;

const REGISTERED_PROBLEMS: [(u16, &str, &str, &str); 15] = [
    (
        400,
        "evidence.invalid-request",
        "Evidence request is invalid",
        "the Evidence request is invalid",
    ),
    (
        400,
        "request.nonce-invalid",
        "Request nonce is invalid",
        "requestNonce must be 32 random bytes encoded as unpadded base64url (43 characters), generated anew for each request",
    ),
    (
        400,
        "request.selector-invalid",
        "Selector is invalid",
        "selector does not match an available request profile",
    ),
    (
        401,
        "auth.invalid-credential",
        "Bearer access token is invalid",
        "bearer access token validation failed",
    ),
    (
        401,
        "platform.task-grant.development-assertion",
        "Development task assertion refused",
        "task grant was issued in the development posture",
    ),
    (
        403,
        "evidence.denied",
        "Evidence request is not permitted",
        "the Evidence request is not permitted",
    ),
    (
        406,
        "format.unsupported",
        "Requested format is not supported",
        "the requested format is not supported",
    ),
    (
        422,
        EVIDENCE_NOT_AVAILABLE,
        "Evidence could not be produced",
        "evidence could not be produced for this request",
    ),
    (
        429,
        "evidence.rate-limited",
        "Evidence request rate is exhausted",
        "the Evidence request rate is exhausted",
    ),
    (
        503,
        "source.unavailable",
        "Authoritative source is unavailable",
        "the authoritative source is unavailable",
    ),
    (
        503,
        "service.unavailable",
        "Service is unavailable",
        "the request could not be served",
    ),
    (
        404,
        "resource.not-found",
        "Requested resource was not found",
        "the requested resource was not found",
    ),    (
        400,
        "idempotency.key-invalid",
        "Idempotency key is invalid",
        "supply one Idempotency-Key header of 1 to 256 visible ASCII bytes",
    ),
    (
        409,
        "idempotency.key-reused",
        "Idempotency key was reused",
        "the idempotency key names another request",
    ),
    (
        409,
        "credential-status.transition-refused",
        "Credential status change refused",
        "the entry's status does not allow this change; revocation is final",
    ),
];

/// Map a refused or failed exchange onto one coarse client failure.
///
/// `Retry-After` is actionable only for a valid 429 problem response.
/// The caller passes the trace ID extracted from an exact v0 `traceparent`.
pub(crate) fn map_problem(
    status: u16,
    media_type: Option<&str>,
    body: &[u8],
    retry_after_seconds: Option<u64>,
    header_trace_id: Option<&str>,
) -> EvidenceClientError {
    let Some(problem) = parse_problem(media_type, body) else {
        return EvidenceClientError::Protocol {
            status,
            code: operation_code(media_type, body),
            trace_id: header_trace_id.map(str::to_owned),
            retry_after_seconds: None,
        };
    };
    if problem.status != status || header_trace_id != Some(problem.trace_id.as_str()) {
        return protocol(status, header_trace_id);
    }
    if !(400..=599).contains(&status)
        || problem_type_uri(&problem.code).as_deref() != Some(problem.type_uri.as_str())
    {
        return protocol(status, header_trace_id);
    }
    if registered_status(&problem.code).is_some_and(|registered| registered != status) {
        return protocol(status, header_trace_id);
    }

    let trace_id = Some(problem.trace_id.as_str().to_owned());
    let code = problem.code;
    match status {
        401 | 403 | 429 => EvidenceClientError::Denied {
            status,
            code,
            trace_id,
            retry_after_seconds: retry_after_seconds.filter(|_| status == 429),
        },
        422 if code == EVIDENCE_NOT_AVAILABLE => EvidenceClientError::NotAvailable { trace_id },
        422 => EvidenceClientError::NotAvailableStatus { code, trace_id },
        400..=499 => EvidenceClientError::InvalidRequest {
            status,
            code,
            trace_id,
        },
        500..=599 => EvidenceClientError::Unavailable {
            status,
            code,
            trace_id,
        },
        _ => protocol(status, header_trace_id),
    }
}

pub(crate) fn registered_status(code: &str) -> Option<u16> {
    REGISTERED_PROBLEMS
        .iter()
        .find_map(|(status, registered, _, _)| (*registered == code).then_some(*status))
}

fn protocol(status: u16, trace_id: Option<&str>) -> EvidenceClientError {
    EvidenceClientError::Protocol {
        status,
        code: None,
        trace_id: trace_id.map(str::to_owned),
        retry_after_seconds: None,
    }
}

/// The code with which a private operation refuses. Its peer answers in the
/// form of OAuth, and not with a problem.
fn operation_code(media_type: Option<&str>, body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Refusal {
        error: String,
        #[serde(rename = "error_description")]
        _description: String,
    }
    let json = media_type.is_some_and(|value| essence(value).eq_ignore_ascii_case(JSON_MEDIA_TYPE));
    if !json || body.len() > MAXIMUM_PROBLEM_BYTES {
        return None;
    }
    let refusal: Refusal = decode_response_object(body).ok()?;
    OPERATION_CODES
        .contains(&refusal.error.as_str())
        .then_some(refusal.error)
}

/// Parse the required common problem members under the response-size bound.
fn parse_problem(media_type: Option<&str>, body: &[u8]) -> Option<ProblemDocument> {
    if !media_type.is_some_and(|value| essence(value).eq_ignore_ascii_case(PROBLEM_MEDIA_TYPE))
        || body.is_empty()
        || body.len() > MAXIMUM_PROBLEM_BYTES
    {
        return None;
    }
    ProblemDocument::parse_exact(body, MAXIMUM_PROBLEM_BYTES).ok()
}

pub(crate) fn problem_type_uri(code: &str) -> Option<String> {
    valid_problem_code(code).then(|| expected_type_uri(code))
}

fn expected_type_uri(code: &str) -> String {
    format!("{}{}", PROBLEM_TYPE_PREFIX, code.replace('.', "/"))
}

fn valid_problem_code(code: &str) -> bool {
    if code.is_empty() || code.len() > 128 {
        return false;
    }
    code.contains('.') && code.split('.').all(valid_problem_code_segment)
}

fn valid_problem_code_segment(segment: &str) -> bool {
    segment
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_lowercase())
        && segment.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// The media type without its parameters.
pub(crate) fn essence(value: &str) -> &str {
    value.split(';').next().unwrap_or_default().trim()
}

/// Parse one exact lower-case W3C Trace Context version 0 header and return
/// its canonical 32-character trace ID.
#[cfg(test)]
fn trace_id_from_traceparent(value: &str) -> Option<String> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        "traceparent",
        reqwest::header::HeaderValue::from_str(value).ok()?,
    );
    registry_platform_httpsec::response_trace_id(&headers)
        .ok()
        .map(|trace_id| trace_id.as_str().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";
    const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    fn problem_json(status: u16, code: &str, trace_id: &str) -> Vec<u8> {
        let (_, _, title, detail) = REGISTERED_PROBLEMS
            .iter()
            .find(|(registered_status, registered_code, _, _)| {
                *registered_status == status && *registered_code == code
            })
            .expect("the fixture names a registered problem");
        serde_json::to_vec(&serde_json::json!({
            "type": expected_type_uri(code),
            "title": title,
            "status": status,
            "detail": detail,
            "code": code,
            "traceId": trace_id,
        }))
        .expect("the fixture serializes")
    }

    #[test]
    fn strict_v0_traceparent_extracts_only_a_canonical_trace_id() {
        assert_eq!(
            trace_id_from_traceparent(TRACEPARENT),
            Some(TRACE_ID.to_owned())
        );
        for invalid in [
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
        ] {
            assert_eq!(trace_id_from_traceparent(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn exact_registered_problems_preserve_the_typed_mapping() {
        for (status, code, kind) in [
            (401, "auth.invalid-credential", "denied"),
            (403, "evidence.denied", "denied"),
            (429, "evidence.rate-limited", "denied"),
            (422, EVIDENCE_NOT_AVAILABLE, "not-available"),
            (400, "evidence.invalid-request", "invalid-request"),
            (400, "request.nonce-invalid", "invalid-request"),
            (400, "request.selector-invalid", "invalid-request"),
            (406, "format.unsupported", "invalid-request"),
            (404, "resource.not-found", "invalid-request"),
            (503, "source.unavailable", "unavailable"),
            (503, "service.unavailable", "unavailable"),
        ] {
            let mapped = map_problem(
                status,
                Some(PROBLEM_MEDIA_TYPE),
                &problem_json(status, code, TRACE_ID),
                Some(1),
                Some(TRACE_ID),
            );
            assert_eq!(mapped.kind(), kind, "{status} {code}");
            assert_eq!(mapped.trace_id(), Some(TRACE_ID));
            assert_eq!(
                matches!(
                    mapped,
                    EvidenceClientError::Denied {
                        retry_after_seconds: Some(1),
                        ..
                    }
                ),
                status == 429
            );
        }
    }

    #[test]
    fn unknown_valid_codes_fall_back_by_http_status() {
        for (status, code, kind) in [
            (400, "request.future-invalid", "invalid-request"),
            (403, "evidence.future-denial", "denied"),
            (422, "evidence.future-unavailable", "not-available"),
            (503, "service.future-unavailable", "unavailable"),
        ] {
            let body = serde_json::to_vec(&serde_json::json!({
                "type": expected_type_uri(code),
                "title": "Future problem prose",
                "status": status,
                "detail": "Future detail prose.",
                "code": code,
                "traceId": TRACE_ID,
            }))
            .expect("the fixture serializes");
            let mapped = map_problem(
                status,
                Some(PROBLEM_MEDIA_TYPE),
                &body,
                Some(1),
                Some(TRACE_ID),
            );
            assert_eq!(mapped.kind(), kind, "{status} {code}");
            assert_eq!(mapped.trace_id(), Some(TRACE_ID));
        }
    }

    #[test]
    fn invalid_code_spelling_remains_a_protocol_failure() {
        for (status, registered, underscored) in [
            (401, "auth.invalid-credential", "auth.invalid_credential"),
            (429, "evidence.rate-limited", "evidence.rate_limited"),
            (400, "evidence.invalid-request", "evidence.invalid_request"),
            (400, "request.selector-invalid", "request.selector_invalid"),
            (404, "resource.not-found", "resource.not_found"),
        ] {
            let mut body: serde_json::Value =
                serde_json::from_slice(&problem_json(status, registered, TRACE_ID))
                    .expect("the fixture is JSON");
            body["code"] = serde_json::json!(underscored);
            body["type"] = serde_json::json!(expected_type_uri(underscored));
            let mapped = map_problem(
                status,
                Some(PROBLEM_MEDIA_TYPE),
                &serde_json::to_vec(&body).expect("the fixture serializes"),
                Some(1),
                Some(TRACE_ID),
            );
            assert!(
                matches!(mapped, EvidenceClientError::Protocol { code: None, .. }),
                "{status} {underscored}"
            );
        }
    }

    #[test]
    fn problem_prose_and_additive_members_do_not_change_classification() {
        let good = problem_json(403, "evidence.denied", TRACE_ID);
        let mut changed: serde_json::Value =
            serde_json::from_slice(&good).expect("the fixture is JSON");
        changed["title"] = serde_json::json!("Example problem");
        changed["detail"] = serde_json::json!("The request could not be completed.");
        changed["futureMember"] = serde_json::json!({"nested": true});
        let mapped = map_problem(
            403,
            Some(PROBLEM_MEDIA_TYPE),
            &serde_json::to_vec(&changed).expect("the fixture serializes"),
            Some(1),
            Some(TRACE_ID),
        );
        assert!(matches!(
            mapped,
            EvidenceClientError::Denied { ref code, .. } if code == "evidence.denied"
        ));
    }

    #[test]
    fn only_a_refusal_of_a_private_operation_keeps_its_code() {
        let mapped = |media: &str, body: &str| {
            let error = map_problem(403, Some(media), body.as_bytes(), None, Some(TRACE_ID));
            assert_eq!(error.status(), Some(403));
            error.problem_code().map(str::to_owned)
        };
        let refusal = r#"{"error":"access_denied","error_description":"refused"}"#;
        assert_eq!(
            mapped("application/json", refusal).as_deref(),
            Some("access_denied")
        );
        for (media, body) in [
            ("text/html", refusal),
            ("application/json", r#"{"error":"access_denied"}"#),
            (
                "application/json",
                r#"{"error":"gateway","error_description":"refused"}"#,
            ),
            ("application/json", r#"{"message":"no Route matched"}"#),
            ("application/json", ""),
        ] {
            assert_eq!(mapped(media, body), None, "{media} {body}");
        }
    }

    #[test]
    fn malformed_or_mismatched_problems_are_protocol() {
        let good = problem_json(403, "evidence.denied", TRACE_ID);
        for (body, header) in [
            (good.clone(), Some("0123456789abcdef0123456789abcdef")),
            (br#"{"type":"about:blank"}"#.to_vec(), Some(TRACE_ID)),
            (
                problem_json(403, "evidence.denied", "4bf92f3577b34da6a3ce929d0e0e4736"),
                None,
            ),
        ] {
            let mapped = map_problem(403, Some(PROBLEM_MEDIA_TYPE), &body, Some(1), header);
            assert!(matches!(mapped, EvidenceClientError::Protocol { .. }));
        }
    }
}

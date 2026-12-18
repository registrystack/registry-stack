//! Operator routes over credential status: the pending reinstatements, and
//! suspend, revoke and reinstate of one entry.
//!
//! These routes are the operator surface of the `evidence credential-status`
//! subcommands. They call the same operator layer
//! ([`CredentialStatus::apply_operator_change`] and
//! [`CredentialStatus::pending_report`]); the one difference is the actor,
//! which here is the verified subject of the admitted caller and never a
//! stated operator reference.
//!
//! The routes do not admit a caller. The admission layer in front of
//! [`status_operator_router`] verifies the caller and inserts its subject as
//! an [`AdmittedOperator`] request extension; a request that reaches a route
//! without one is refused before anything is read. A change body names one
//! entry only, never a selector value. Every change takes an
//! `Idempotency-Key`: a repeat of the same request answers the first answer,
//! and another request under the key is refused. The key, the request and
//! the subject are stored only as references keyed under the audit key.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::{
    body::{to_bytes, Body},
    extract::{Query, State},
    http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, Request, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use registry_platform_crypto::parse_json_strict;
use serde::{Deserialize, Serialize};

use crate::audit::STATUS_REFERENCE_SCOPE;
use crate::observability::{operation_id, OperationId};
use crate::problem::PlainCode;
use crate::runtime::EvidenceRuntime;
use crate::server::{bytes_response, problem_response};
use crate::status::{
    CaseReference, CredentialStatus, OperatorAction, OperatorActor, OperatorChange,
    OperatorRequestClaim, PendingItem, ReasonCategory, StatusTarget,
};

/// The pending reinstatements, a page at a time.
pub const PENDING_ROUTE: &str = "/v1/operator/credential-status/pending";
/// Suspend one entry.
pub const SUSPENSIONS_ROUTE: &str = "/v1/operator/credential-status/suspensions";
/// Revoke one entry. Revocation is final.
pub const REVOCATIONS_ROUTE: &str = "/v1/operator/credential-status/revocations";
/// Move one suspended entry back to valid; this also approves a pending
/// reinstatement.
pub const REINSTATEMENTS_ROUTE: &str = "/v1/operator/credential-status/reinstatements";

/// The header a change names its idempotency key in.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";
/// The longest idempotency key accepted.
pub const MAXIMUM_IDEMPOTENCY_KEY_BYTES: usize = 128;
/// Items on a page when the request names no limit.
pub const DEFAULT_PAGE_SIZE: usize = 50;
/// The most items a page may hold.
pub const MAXIMUM_PAGE_SIZE: usize = 100;
/// The longest cursor a caller may hand back.
const MAXIMUM_CURSOR_BYTES: usize = 256;
/// The largest change body read. The closed body is far smaller.
const MAXIMUM_CHANGE_BODY_BYTES: usize = 4096;
const JSON_MEDIA_TYPE: &str = "application/json";

/// Keyed-reference domain of an idempotency key, scoped to the caller's
/// subject and the action.
const OPERATOR_KEY_DOMAIN: &str = "evidence-status-operator-key-v1";
/// Keyed-reference domain of the request an idempotency key names.
const OPERATOR_REQUEST_DOMAIN: &str = "evidence-status-operator-request-v1";

/// The verified subject of a caller the admission layer let through to the
/// operator routes. `Debug` never shows it.
#[derive(Clone)]
pub struct AdmittedOperator(String);

impl AdmittedOperator {
    #[must_use]
    pub fn new(subject: impl Into<String>) -> Self {
        Self(subject.into())
    }
}

impl std::fmt::Debug for AdmittedOperator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AdmittedOperator([REDACTED])")
    }
}

/// The operator routes of `runtime`. The admission layer that mounts them
/// inserts an [`AdmittedOperator`] into every request it lets through.
pub fn status_operator_router(runtime: Arc<EvidenceRuntime>) -> Router {
    Router::new()
        .route(PENDING_ROUTE, get(pending))
        .route(SUSPENSIONS_ROUTE, post(suspend))
        .route(REVOCATIONS_ROUTE, post(revoke))
        .route(REINSTATEMENTS_ROUTE, post(reinstate))
        .with_state(runtime)
}

/// One page of pending reinstatements.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PendingPage {
    items: Vec<PendingItem>,
    /// The cursor of the next page; absent on the last page.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
}

/// The query of the pending list: an optional cursor and page size, and
/// nothing else.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PageQuery {
    cursor: Option<String>,
    limit: Option<String>,
}

/// The body of a change: one entry, the case it belongs to, and the closed
/// reason category.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ChangeBody {
    entry: String,
    case_reference: String,
    reason: String,
}

/// The operator report as it is stored and answered.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StoredReport {
    #[allow(dead_code, reason = "read to hold the stored report to its shape")]
    action: String,
    matched: usize,
    #[allow(dead_code, reason = "read to hold the stored report to its shape")]
    changed: usize,
    #[allow(dead_code, reason = "read to hold the stored report to its shape")]
    unchanged: usize,
    refused: BTreeMap<String, usize>,
}

/// The admitted subject and the open ledger, or the problem and category
/// that refuse a request that has neither.
fn admitted<'a>(
    runtime: &'a EvidenceRuntime,
    request: &Request<Body>,
) -> Result<(String, &'a Arc<CredentialStatus>), (PlainCode, &'static str)> {
    // The admission layer always inserts the subject; a request without one
    // never reached it, so nothing about it is trusted.
    let AdmittedOperator(subject) = request
        .extensions()
        .get::<AdmittedOperator>()
        .cloned()
        .ok_or((PlainCode::ServiceUnavailable, "operator-admission"))?;
    let status = runtime
        .credential_status()
        .ok_or((PlainCode::ResourceNotFound, "unknown-route"))?;
    Ok((subject, status))
}

async fn pending(State(runtime): State<Arc<EvidenceRuntime>>, request: Request<Body>) -> Response {
    let operation = operation_id(request.extensions());
    let status = match admitted(&runtime, &request) {
        Ok((_, status)) => status,
        Err((code, category)) => return problem_response(code, category, &operation),
    };
    let Some((after, limit)) = page_request(request.uri().query()) else {
        return problem_response(
            PlainCode::MalformedRequest,
            "operator-page-query",
            &operation,
        );
    };
    let report = match status.pending_report(None).await {
        Ok(report) => report,
        Err(_) => {
            return problem_response(
                PlainCode::ServiceUnavailable,
                "credential-status",
                &operation,
            )
        }
    };
    let page = page_of(report.pending, after.as_deref(), limit);
    match serde_json::to_vec(&page) {
        Ok(bytes) => bytes_response(StatusCode::OK, JSON_MEDIA_TYPE, bytes),
        Err(_) => problem_response(
            PlainCode::ServiceUnavailable,
            "operator-serialization",
            &operation,
        ),
    }
}

/// The entry a page starts after, and its size, or `None` for a query that
/// names anything else, a cursor this route did not hand out, or a limit
/// outside one to [`MAXIMUM_PAGE_SIZE`].
fn page_request(query: Option<&str>) -> Option<(Option<String>, usize)> {
    let uri = format!("/?{}", query.unwrap_or(""));
    let Query(query) = Query::<PageQuery>::try_from_uri(&uri.parse().ok()?).ok()?;
    let limit = match query.limit {
        None => DEFAULT_PAGE_SIZE,
        Some(text) => text
            .parse::<usize>()
            .ok()
            .filter(|limit| (1..=MAXIMUM_PAGE_SIZE).contains(limit))?,
    };
    let after = match query.cursor {
        None => None,
        Some(cursor) => {
            if cursor.len() > MAXIMUM_CURSOR_BYTES {
                return None;
            }
            let entry = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor).ok()?).ok()?;
            StatusTarget::parse_entry(&entry).ok()?;
            Some(entry)
        }
    };
    Some((after, limit))
}

/// The page of `items` after `after`, in list and index order. The cursor
/// names the last entry on the page, so a page is stable while entries
/// before it leave the list.
fn page_of(mut items: Vec<PendingItem>, after: Option<&str>, limit: usize) -> PendingPage {
    items.sort_by(|left, right| entry_order(&left.entry).cmp(&entry_order(&right.entry)));
    let start = after.map_or(0, |after| {
        let after = entry_order(after);
        items.partition_point(|item| entry_order(&item.entry) <= after)
    });
    let mut items = items.split_off(start.min(items.len()));
    let next_cursor = (items.len() > limit).then(|| {
        items.truncate(limit);
        URL_SAFE_NO_PAD.encode(&items[limit - 1].entry)
    });
    PendingPage { items, next_cursor }
}

/// The order of an entry named `<list-id>/<index>`: by list identifier
/// bytes, then by numeric index.
fn entry_order(entry: &str) -> (&str, u64) {
    let (list_id, idx) = entry.split_once('/').unwrap_or((entry, ""));
    (list_id, idx.parse().unwrap_or(u64::MAX))
}

async fn suspend(State(runtime): State<Arc<EvidenceRuntime>>, request: Request<Body>) -> Response {
    change(runtime, request, OperatorAction::Suspend).await
}

async fn revoke(State(runtime): State<Arc<EvidenceRuntime>>, request: Request<Body>) -> Response {
    change(runtime, request, OperatorAction::Revoke).await
}

async fn reinstate(
    State(runtime): State<Arc<EvidenceRuntime>>,
    request: Request<Body>,
) -> Response {
    change(runtime, request, OperatorAction::Reinstate).await
}

/// Apply one operator change under its idempotency key. The admitted
/// subject and the open ledger come first, then the key, then the body; a
/// refused request changes nothing and claims no key.
async fn change(
    runtime: Arc<EvidenceRuntime>,
    request: Request<Body>,
    action: OperatorAction,
) -> Response {
    let operation = operation_id(request.extensions());
    let (subject, status) = match admitted(&runtime, &request) {
        Ok((subject, status)) => (subject, Arc::clone(status)),
        Err((code, category)) => return problem_response(code, category, &operation),
    };
    let refused = |category| problem_response(PlainCode::MalformedRequest, category, &operation);
    let Some(key) = idempotency_key(request.headers()) else {
        return refused("operator-idempotency-key");
    };
    if !is_json(request.headers()) {
        return refused("operator-change-body");
    }
    let Ok(body) = to_bytes(request.into_body(), MAXIMUM_CHANGE_BODY_BYTES).await else {
        return refused("operator-change-body");
    };
    let Some((body, target, case_reference, reason)) = change_body(&body) else {
        return refused("operator-change-body");
    };

    let audit = runtime.audit();
    let references = (
        audit.pseudonym(
            OPERATOR_KEY_DOMAIN,
            STATUS_REFERENCE_SCOPE,
            &reference_input(&[&subject, action.as_str(), &key]),
        ),
        audit.pseudonym(
            OPERATOR_REQUEST_DOMAIN,
            STATUS_REFERENCE_SCOPE,
            &reference_input(&[
                action.as_str(),
                &body.entry,
                &body.case_reference,
                &body.reason,
            ]),
        ),
    );
    let (Ok(key_reference), Ok(request_reference)) = references else {
        return problem_response(PlainCode::ServiceUnavailable, "audit-reference", &operation);
    };
    let claim = status
        .ledger()
        .claim_operator_request(status.reserved(), &key_reference, &request_reference)
        .await;
    match claim {
        Ok(OperatorRequestClaim::Fresh) => {}
        Ok(OperatorRequestClaim::Replay(answer)) => return answer_response(&answer, &operation),
        Ok(OperatorRequestClaim::KeyReused) => {
            return problem_response(
                PlainCode::IdempotencyKeyReused,
                "operator-idempotency-key",
                &operation,
            )
        }
        Ok(OperatorRequestClaim::InProgress) => {
            return problem_response(
                PlainCode::IdempotencyInProgress,
                "operator-idempotency-key",
                &operation,
            )
        }
        Err(_) => {
            return problem_response(
                PlainCode::ServiceUnavailable,
                "credential-status",
                &operation,
            )
        }
    }

    let change = OperatorChange {
        action,
        target,
        actor: OperatorActor::Authenticated { subject },
        case_reference,
        reason,
    };
    // The change runs as its own task, so a caller that goes away cannot
    // stop it between a committed change and its recorded answer.
    let task = tokio::spawn(async move {
        let audit = runtime.audit();
        let assurance_profile = runtime.bundle().config.assurance_profile;
        let report = match status
            .apply_operator_change(audit, assurance_profile, &change)
            .await
        {
            Ok(report) => report,
            Err(_) => {
                // A failed change claims nothing, so a repeat runs it again.
                // A release that fails leaves the key answering in progress.
                if status
                    .ledger()
                    .release_operator_request(status.reserved(), &key_reference)
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        safe_error_category = "operator-idempotency-release",
                        "a failed credential status change left its idempotency key claimed"
                    );
                }
                return None;
            }
        };
        let answer = serde_json::to_string(&report).ok()?;
        if status
            .ledger()
            .complete_operator_request(status.reserved(), &key_reference, &answer)
            .await
            .is_err()
        {
            tracing::warn!(
                safe_error_category = "operator-idempotency-record",
                "a credential status change applied but its idempotency key holds no answer"
            );
            return None;
        }
        Some(answer)
    });
    match task.await {
        Ok(Some(answer)) => answer_response(&answer, &operation),
        _ => problem_response(
            PlainCode::ServiceUnavailable,
            "credential-status",
            &operation,
        ),
    }
}

/// The idempotency key of a change: present once, bounded, and graphical,
/// so it can never carry a header-breaking byte.
fn idempotency_key(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(IDEMPOTENCY_KEY_HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value
        .to_str()
        .ok()
        .filter(|value| {
            !value.is_empty()
                && value.len() <= MAXIMUM_IDEMPOTENCY_KEY_BYTES
                && value.bytes().all(|byte| byte.is_ascii_graphic())
        })
        .map(str::to_owned)
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value: &HeaderValue| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case(JSON_MEDIA_TYPE))
}

/// The change body and what it names, or `None` for a body that is not
/// strict JSON of the closed shape or names an invalid entry, case
/// reference or reason. No refusal repeats a value.
fn change_body(bytes: &[u8]) -> Option<(ChangeBody, StatusTarget, CaseReference, ReasonCategory)> {
    let value = parse_json_strict(bytes).ok()?;
    let body: ChangeBody = serde_json::from_value(value).ok()?;
    let target = StatusTarget::parse_entry(&body.entry).ok()?;
    let case_reference = CaseReference::new(&body.case_reference).ok()?;
    let reason = ReasonCategory::new(&body.reason).ok()?;
    Some((body, target, case_reference, reason))
}

/// The unambiguous bytes a keyed reference is derived from.
fn reference_input(parts: &[&str]) -> Vec<u8> {
    serde_json::to_vec(parts).unwrap_or_default()
}

/// The answer to a change from its operator report: the report itself when
/// every named entry holds the requested status, `resource.not-found` when
/// the entry is unknown, and `credential-status.transition-refused` when
/// its status does not allow the change.
fn answer_response(answer: &str, operation: &OperationId) -> Response {
    let Ok(report) = serde_json::from_str::<StoredReport>(answer) else {
        return problem_response(
            PlainCode::ServiceUnavailable,
            "credential-status",
            operation,
        );
    };
    if report.refused.contains_key("unknown-entry") || report.matched == 0 {
        problem_response(
            PlainCode::ResourceNotFound,
            "operator-unknown-entry",
            operation,
        )
    } else if !report.refused.is_empty() {
        problem_response(
            PlainCode::StatusTransitionRefused,
            "operator-transition-refused",
            operation,
        )
    } else {
        bytes_response(StatusCode::OK, JSON_MEDIA_TYPE, answer.as_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(entry: &str) -> PendingItem {
        PendingItem {
            entry: entry.to_owned(),
            requirement: "urn:example:requirement".to_owned(),
            source_revision: 1,
            observed_at: "2026-01-01T00:00:00Z".to_owned(),
        }
    }

    const LIST_A: &str = "AAAAAAAAAAAAAAAAAAAAAA";
    const LIST_B: &str = "BBBBBBBBBBBBBBBBBBBBBB";

    #[test]
    fn pages_follow_list_and_numeric_index_order_and_end_without_a_cursor() {
        let items = vec![
            item(&format!("{LIST_B}/0")),
            item(&format!("{LIST_A}/10")),
            item(&format!("{LIST_A}/9")),
        ];
        let first = page_of(items.clone(), None, 2);
        assert_eq!(
            first
                .items
                .iter()
                .map(|item| item.entry.clone())
                .collect::<Vec<_>>(),
            [format!("{LIST_A}/9"), format!("{LIST_A}/10")]
        );
        let cursor = first.next_cursor.expect("a next page");
        let (after, limit) = page_request(Some(&format!("cursor={cursor}&limit=2"))).unwrap();
        let second = page_of(items, after.as_deref(), limit);
        assert_eq!(second.items.len(), 1);
        assert_eq!(second.items[0].entry, format!("{LIST_B}/0"));
        assert!(second.next_cursor.is_none());
    }

    #[test]
    fn a_page_query_names_only_a_cursor_and_a_bounded_limit() {
        assert_eq!(page_request(None), Some((None, DEFAULT_PAGE_SIZE)));
        assert_eq!(page_request(Some("limit=100")), Some((None, 100)));
        for refused in [
            "limit=0",
            "limit=101",
            "limit=-1",
            "limit=ten",
            "cursor=zz",
            "cursor=",
            "other=1",
            "limit=1&limit=2",
        ] {
            assert_eq!(page_request(Some(refused)), None, "{refused}");
        }
        let entry = URL_SAFE_NO_PAD.encode(format!("{LIST_A}/3"));
        assert_eq!(
            page_request(Some(&format!("cursor={entry}"))),
            Some((Some(format!("{LIST_A}/3")), DEFAULT_PAGE_SIZE))
        );
    }

    #[test]
    fn the_idempotency_key_is_present_once_bounded_and_graphical() {
        let with = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(
                    IDEMPOTENCY_KEY_HEADER,
                    HeaderValue::from_str(value).unwrap(),
                );
            }
            headers
        };
        assert_eq!(idempotency_key(&HeaderMap::new()), None);
        assert_eq!(idempotency_key(&with(&["a b"])), None);
        assert_eq!(idempotency_key(&with(&[&"k".repeat(129)])), None);
        assert_eq!(idempotency_key(&with(&["one", "two"])), None);
        assert_eq!(
            idempotency_key(&with(&[&"k".repeat(128)])),
            Some("k".repeat(128))
        );
    }

    #[test]
    fn a_change_body_names_one_entry_a_case_and_a_reason_and_nothing_else() {
        let entry = format!("{LIST_A}/0");
        let accepted =
            format!(r#"{{"entry":"{entry}","caseReference":"CASE-1","reason":"lost-device"}}"#);
        assert!(change_body(accepted.as_bytes()).is_some());
        for refused in [
            format!(r#"{{"entry":"{entry}","caseReference":"CASE-1"}}"#),
            format!(
                r#"{{"entry":"{entry}","caseReference":"CASE-1","reason":"lost-device","selector":"x"}}"#
            ),
            format!(
                r#"{{"entry":"{entry}","entry":"{entry}","caseReference":"CASE-1","reason":"lost-device"}}"#
            ),
            r#"{"entry":"short/1","caseReference":"CASE-1","reason":"lost-device"}"#.to_owned(),
            format!(r#"{{"entry":"{entry}","caseReference":"","reason":"lost-device"}}"#),
            format!(r#"{{"entry":"{entry}","caseReference":"CASE-1","reason":"Lost"}}"#),
            "not json".to_owned(),
        ] {
            assert!(change_body(refused.as_bytes()).is_none(), "{refused}");
        }
    }

    #[test]
    fn the_served_openapi_describes_every_operator_route_and_its_conflicts() {
        let document: serde_json::Value = serde_json::from_str(
            crate::contracts::served_openapi_document().expect("the OpenAPI document builds"),
        )
        .expect("the OpenAPI document parses");
        assert!(document["paths"][PENDING_ROUTE]["get"].is_object());
        for route in [SUSPENSIONS_ROUTE, REVOCATIONS_ROUTE, REINSTATEMENTS_ROUTE] {
            let operation = &document["paths"][route]["post"];
            assert_eq!(
                operation["parameters"][0]["name"], "Idempotency-Key",
                "{route}"
            );
            assert_eq!(operation["parameters"][0]["required"], true, "{route}");
            let conflicts = operation["responses"]["409"]["content"]["application/problem+json"]
                ["schema"]["oneOf"]
                .as_array()
                .expect("three conflicts")
                .iter()
                .map(|variant| variant["allOf"][1]["properties"]["code"]["enum"][0].clone())
                .collect::<Vec<_>>();
            assert_eq!(
                conflicts,
                [
                    "idempotency.key-reused",
                    "idempotency.in-progress",
                    "credential-status.transition-refused"
                ],
                "{route}"
            );
        }
    }

    #[test]
    fn an_admitted_operator_never_formats_its_subject() {
        assert!(!format!("{:?}", AdmittedOperator::new("operator-canary")).contains("canary"));
    }
}
